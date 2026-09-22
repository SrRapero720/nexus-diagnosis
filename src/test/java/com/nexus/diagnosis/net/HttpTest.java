package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.HTTP_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.BLOAT_TIMEOUT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nexus.diagnosis.config.Settings;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

// COMPRUEBA QUE UN SERVIDOR QUE RETIENE CABECERAS VENCE EL TIMEOUT DE LA PETICION Y NO INUTILIZA LA SIGUIENTE.
class HttpTest {
    private static final Bandwidth.Listener SILENT = new Bandwidth.Listener() {
        @Override public void starting(boolean upload, int attempt, int attempts) {}
        @Override public void retrying(boolean upload, int retry, int retries, String reason) {}
        @Override public void completed(boolean upload, double mbps) {}
        @Override public void phase(boolean upload) {}
        @Override public void progress(boolean upload, double mbps) {}
        @Override public void settle(boolean upload, boolean nextPhase) {}
        @Override public void finished(double dlMbps, double ulMbps, double jitterMs) {}
        @Override public void failed(String reason) {}
    };

    @Test
    void stalledHeadersTimeOutAndNextRequestRecoversWithNewSetting() throws Exception {
        Settings settings = Settings.get();
        int previous = settings.timing(HTTP_TIMEOUT);
        try (ServerSocket server = new ServerSocket(0)) {
            CountDownLatch firstAccepted = new CountDownLatch(1);
            Thread worker = ThreadTool.daemon("http-test").newThread(() -> {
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
            settings.timing(HTTP_TIMEOUT, 150);
            long start = System.nanoTime();
            assertThrows(HttpTimeoutException.class, () -> Http.http().send(Http.request(url).GET().build(),
                    HttpResponse.BodyHandlers.ofString()));
            assertTrue((System.nanoTime() - start) / 1_000_000 < 600, "request timeout must bound stalled headers");
            assertTrue(firstAccepted.getCount() == 0);

            settings.timing(HTTP_TIMEOUT, 1000);
            assertEquals("OK", Http.http().send(Http.request(url).GET().build(), HttpResponse.BodyHandlers.ofString()).body());
            worker.join(1000);
        } finally {
            settings.timing(HTTP_TIMEOUT, previous);
        }
    }

    @Test
    void bandwidthBodyReadStopsAtItsTransferBudget() throws Exception {
        try (ServerSocket server = new ServerSocket(0); HttpClient client = HttpClient.newHttpClient()) {
            Thread worker = ThreadTool.daemon("http-body-test").newThread(() -> {
                try (var peer = server.accept(); OutputStream out = peer.getOutputStream()) {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    Thread.sleep(1000);
                } catch (Exception ignored) {}
            });
            worker.start();
            long start = System.nanoTime();
            assertThrows(IOException.class,
                    () -> Bandwidth.download(client, SILENT, "http://127.0.0.1:" + server.getLocalPort() + '/', 150));
            assertTrue((System.nanoTime() - start) / 1_000_000 < 700,
                    "a body that stops after headers must not outlive the transfer budget");
            worker.join(1200);
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {302, 404, 503})
    void bandwidthRejectsErrorAndRedirectBodies(int status) throws Exception {
        try (ServerSocket server = new ServerSocket(0); HttpClient client = HttpClient.newHttpClient()) {
            server.setSoTimeout(1000);
            Thread worker = ThreadTool.daemon("http-status-test").newThread(() -> {
                while (!server.isClosed()) {
                    try (Socket peer = server.accept(); OutputStream out = peer.getOutputStream()) {
                        headers(peer);
                        out.write(("HTTP/1.1 " + status + " Test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFAIL")
                                .getBytes(StandardCharsets.US_ASCII));
                    } catch (IOException e) { return; }
                }
            });
            worker.start();
            IOException failure = assertThrows(IOException.class,
                    () -> Bandwidth.download(client, SILENT, "http://127.0.0.1:" + server.getLocalPort() + '/', 500));
            assertTrue(failure.getMessage().contains(Integer.toString(status)), failure.getMessage());
        }
    }

    @Test
    void interruptedBandwidthClosesTheResponseBody() throws Exception {
        try (ServerSocket server = new ServerSocket(0); HttpClient client = HttpClient.newHttpClient()) {
            CountDownLatch bodySent = new CountDownLatch(1), disconnected = new CountDownLatch(1);
            Thread peerThread = ThreadTool.daemon("http-interrupt-peer").newThread(() -> {
                try (Socket peer = server.accept(); OutputStream out = peer.getOutputStream()) {
                    headers(peer);
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\nx"
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    bodySent.countDown();
                    if (peer.getInputStream().read() == -1) disconnected.countDown();
                } catch (IOException ignored) {}
            });
            peerThread.start();
            AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread caller = ThreadTool.daemon("http-interrupt-caller").newThread(() -> {
                try {
                    Bandwidth.download(client, SILENT, "http://127.0.0.1:" + server.getLocalPort() + '/', 10000);
                } catch (Throwable e) { failure.set(e); }
            });
            caller.start();
            try {
                assertTrue(bodySent.await(2, TimeUnit.SECONDS));
                caller.interrupt();
                caller.join(2000);
                assertTrue(failure.get() instanceof InterruptedException, "interruption must reach the caller");
                assertTrue(disconnected.await(2, TimeUnit.SECONDS), "cancellation must close the HTTP body");
            } finally {
                caller.interrupt();
                peerThread.join(2000);
            }
        }
    }

    @Test
    void bandwidthFailureDoesNotPoisonTheNextLoopbackRun() throws Exception {
        Settings config = Settings.get().copy();
        config.bwRetries = 0;
        config.timing(BLOAT_TIMEOUT, 100);
        try (ServerSocket stalled = new ServerSocket(0); ServerSocket healthy = new ServerSocket(0)) {
            ThreadTool.daemon("bandwidth-stalled").newThread(() -> {
                try (var peer = stalled.accept()) { Thread.sleep(1500); } catch (Exception ignored) {}
            }).start();
            Thread healthyWorker = ThreadTool.daemon("bandwidth-healthy").newThread(() -> {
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
            Bandwidth.run(listener(finished, failed), new Bandwidth.Target(Bandwidth.Mode.HTTP,
                    "http://127.0.0.1:" + stalled.getLocalPort() + '/', 0), 1, false, config);
            assertTrue(failed.await(100, TimeUnit.MILLISECONDS), "stalled HTTP body must report failure");

            Bandwidth.run(listener(finished, failed), new Bandwidth.Target(Bandwidth.Mode.HTTP,
                    "http://127.0.0.1:" + healthy.getLocalPort() + '/', 0), 1, false, config);
            assertTrue(finished.await(3, TimeUnit.SECONDS), "the next HTTP run must recover and finish");
            healthyWorker.join(1000);
        }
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

    @Test
    void routerBodyTimeoutRecoversWithTheNewTimeout() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread worker = ThreadTool.daemon("router-http-test").newThread(() -> {
                try (Socket first = server.accept(); OutputStream out = first.getOutputStream()) {
                    headers(first);
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    Thread.sleep(400);
                } catch (Exception ignored) {}
                try (Socket second = server.accept(); OutputStream out = second.getOutputStream()) {
                    headers(second);
                    byte[] body = "<title>Recovered router</title>".getBytes(StandardCharsets.US_ASCII);
                    out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    out.write(body);
                    out.flush();
                } catch (Exception ignored) {}
            });
            worker.start();
            String endpoint = "127.0.0.1:" + server.getLocalPort();
            long start = System.nanoTime();
            assertEquals("", Topology.routerLandingName(endpoint, "127.0.0.1", 100));
            assertTrue((System.nanoTime() - start) / 1_000_000L < 700);
            assertEquals("Recovered router", Topology.routerLandingName(endpoint, "127.0.0.1", 1000));
            worker.join(1500);
        }
    }
}
