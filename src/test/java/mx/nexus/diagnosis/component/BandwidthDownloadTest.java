package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// LA DESCARGA HTTP DE ANCHO DE BANDA RESPETA SU PRESUPUESTO, RECHAZA RESPUESTAS NO 200 Y CIERRA EL CUERPO AL INTERRUMPIR.
class BandwidthDownloadTest {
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
    void bandwidthBodyReadStopsAtItsTransferBudget() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread worker = Threads.factory("http-body-test").newThread(() -> {
                try (var peer = server.accept(); OutputStream out = peer.getOutputStream()) {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    Thread.sleep(1000);
                } catch (Exception ignored) {}
            });
            worker.start();
            long start = System.nanoTime();
            assertThrows(IOException.class, () -> download(server, 150));
            assertTrue((System.nanoTime() - start) / 1_000_000 < 700,
                    "a body that stops after headers must not outlive the transfer budget");
            worker.join(1200);
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {302, 404, 503})
    void bandwidthRejectsErrorAndRedirectBodies(int status) throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            server.setSoTimeout(1000);
            Thread worker = Threads.factory("http-status-test").newThread(() -> {
                while (!server.isClosed()) {
                    try (Socket peer = server.accept(); OutputStream out = peer.getOutputStream()) {
                        headers(peer);
                        out.write(("HTTP/1.1 " + status + " Test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFAIL")
                                .getBytes(StandardCharsets.US_ASCII));
                    } catch (IOException e) { return; }
                }
            });
            worker.start();
            IOException failure = assertThrows(IOException.class, () -> download(server, 500));
            assertTrue(failure.getMessage().contains(Integer.toString(status)), failure.getMessage());
        }
    }

    @Test
    void interruptedBandwidthClosesTheResponseBody() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            CountDownLatch bodySent = new CountDownLatch(1), disconnected = new CountDownLatch(1);
            Thread peerThread = Threads.factory("http-interrupt-peer").newThread(() -> {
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
            Thread caller = Threads.factory("http-interrupt-caller").newThread(() -> {
                try {
                    download(server, 10000);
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

    private static double download(ServerSocket server, long budgetMs) throws IOException, InterruptedException {
        return Bandwidth.download(SILENT, "http://127.0.0.1:" + server.getLocalPort() + '/', budgetMs, false, BANDWIDTH_TIMING.connectMs);
    }

    private static void headers(Socket peer) throws IOException {
        peer.setSoTimeout(1500);
        BufferedReader input = new BufferedReader(new InputStreamReader(peer.getInputStream(), StandardCharsets.US_ASCII));
        String line;
        while ((line = input.readLine()) != null && !line.isEmpty()) {}
    }
}
