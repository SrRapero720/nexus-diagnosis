package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.support.Threads;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

// COMPRUEBA QUE UN SERVIDOR QUE RETIENE CABECERAS VENCE EL TIMEOUT DE LA PETICION Y NO INUTILIZA LA SIGUIENTE.
class HttpTest {
    @Test
    void stalledHeadersTimeOutAndNextRequestRecoversWithNewSetting() throws Exception {
        int previous = TIMEOUTS.httpMs;
        try (ServerSocket server = new ServerSocket(0)) {
            CountDownLatch firstAccepted = new CountDownLatch(1);
            Thread worker = Threads.factory("http-test").newThread(() -> {
                try (var first = server.accept()) {
                    firstAccepted.countDown();
                    Thread.sleep(700);
                } catch (Exception ignored) {}
                try (var second = server.accept(); OutputStream out = second.getOutputStream()) {
                    headers(second);
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Exception ignored) {}
            });
            worker.start();
            String url = "http://127.0.0.1:" + server.getLocalPort() + '/';
            TIMEOUTS.httpMs = 150;
            long start = System.nanoTime();
            assertThrows(HttpTimeoutException.class, () -> Http.text(Http.request(url).GET().build()));
            assertTrue((System.nanoTime() - start) / 1_000_000 < 600, "request timeout must bound stalled headers");
            assertTrue(firstAccepted.getCount() == 0);

            TIMEOUTS.httpMs = 1000;
            assertEquals("OK", Http.text(Http.request(url).GET().build()).body());
            worker.join(1000);
        } finally {
            TIMEOUTS.httpMs = previous;
        }
    }

    @Test
    void bandwidthFailureDoesNotPoisonTheNextLoopbackRun() throws Exception {
        int bloatTimeout = BANDWIDTH_TIMING.bloatTimeoutMs;
        BANDWIDTH_TIMING.bloatTimeoutMs = 100;
        try (ServerSocket stalled = new ServerSocket(0); ServerSocket healthy = new ServerSocket(0)) {
            Threads.factory("bandwidth-stalled").newThread(() -> {
                try (var peer = stalled.accept()) { Thread.sleep(1500); } catch (Exception ignored) {}
            }).start();
            Thread healthyWorker = Threads.factory("bandwidth-healthy").newThread(() -> {
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while (System.nanoTime() < until) {
                    try (var peer = healthy.accept(); OutputStream out = peer.getOutputStream()) {
                        headers(peer);
                        out.write("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        out.write(new byte[4096]);
                        out.flush();
                    } catch (Exception ignored) { return; }
                }
            });
            healthyWorker.start();
            CountDownLatch failed = new CountDownLatch(1), finished = new CountDownLatch(1);
            Bandwidth.run(listener(finished, failed), http("http://127.0.0.1:" + stalled.getLocalPort() + '/'));
            assertTrue(failed.await(100, TimeUnit.MILLISECONDS), "stalled HTTP body must report failure");

            Bandwidth.run(listener(finished, failed), http("http://127.0.0.1:" + healthy.getLocalPort() + '/'));
            assertTrue(finished.await(3, TimeUnit.SECONDS), "the next HTTP run must recover and finish");
            healthyWorker.join(1000);
        } finally {
            BANDWIDTH_TIMING.bloatTimeoutMs = bloatTimeout;
        }
    }

    // UNA DESCARGA HTTP DE UN SEGUNDO, IPV4 Y SIN REINTENTOS
    private static NexusConfig.Bandwidth http(String url) {
        NexusConfig.Bandwidth config = BANDWIDTH.copy();
        config.protocol = Protocol.HTTP;
        config.host = url;
        config.durationSec = 1;
        config.family = NexusConfig.Family.IPv4;
        config.retries = 0;
        return config;
    }

    private static Bandwidth.Listener listener(CountDownLatch finished, CountDownLatch failed) {
        return new Bandwidth.Listener() {
            @Override public void starting(boolean upload, int attempt, int attempts) {}
            @Override public void retrying(boolean upload, int retry, int retries, String reason) {}
            @Override public void completed(boolean upload, double mbps) {}
        @Override public void phase(boolean upload) {}
            @Override public void progress(boolean upload, double mbps) {}
            @Override public void settle(boolean upload, boolean nextPhase) {}
            @Override public void finished(double dlMbps, double ulMbps, double jitterMs) { finished.countDown(); }
            @Override public void failed(String reason) { failed.countDown(); }
        };
    }

    private static void headers(Socket peer) throws IOException {
        peer.setSoTimeout(1500);
        BufferedReader input = new BufferedReader(new InputStreamReader(peer.getInputStream(), StandardCharsets.US_ASCII));
        String line;
        while ((line = input.readLine()) != null && !line.isEmpty()) {}
    }
}
