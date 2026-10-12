package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Json;
import org.junit.jupiter.api.Test;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Iperf3TransferTest {
    private static final Iperf3.Listener SILENT = new Iperf3.Listener() {
        @Override public void phase(boolean upload) {}
        @Override public void progress(boolean upload, double mbps) {}
        @Override public void settle(boolean upload, boolean nextPhase) {}
    };

    @Test
    void earlyDownloadEofIsReportedAndSocketIsClosed() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            peer.close();
            try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, true)) {
                assertThrows(EOFException.class, () -> transfer.run(1, SILENT));
            }
            assertTrue(client.isClosed());
        }
    }

    @Test
    void partialDownloadEofIsNotAcceptedAsSuccess() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            peer.getOutputStream().write(new byte[4096]);
            peer.shutdownOutput();
            try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, true)) {
                assertThrows(EOFException.class, () -> transfer.run(1, SILENT));
                assertEquals(4096, transfer.total());
            }
            assertTrue(client.isClosed());
        }
    }

    @Test
    void uploadResetIsReportedAndSocketIsClosed() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            peer.setSoLinger(true, 0);
            peer.close();
            try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, false)) {
                assertThrows(IOException.class, () -> transfer.run(1, SILENT));
            }
            assertTrue(client.isClosed());
        }
    }

    @Test
    void interruptedTransferCleansUpWorkersAndSocket() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            Thread worker = Threads.factory("iperf3-transfer-test").newThread(() -> {
                try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, false)) {
                    transfer.run(30, SILENT);
                } catch (IOException ignored) {}
            });
            worker.start();
            Thread.sleep(100);
            worker.interrupt();
            worker.join(2_000);
            assertFalse(worker.isAlive());
            assertTrue(client.isClosed());
        }
    }

    @Test
    void downloadKeepsDrainingAfterTheWindowUntilClosed() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            AtomicLong written = new AtomicLong();
            CountDownLatch writing = new CountDownLatch(1);
            Thread producer = Threads.factory("iperf3-transfer-producer").newThread(() -> {
                byte[] block = new byte[65536];
                try {
                    OutputStream out = peer.getOutputStream();
                    writing.countDown();
                    while (true) {
                        out.write(block);
                        written.addAndGet(block.length);
                    }
                } catch (IOException ignored) {}
            });
            producer.start();
            assertTrue(writing.await(1, TimeUnit.SECONDS));
            try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, true)) {
                assertTrue(transfer.run(1, SILENT) > 0);
                long counted = transfer.total(), before = written.get();
                Thread.sleep(500);
                // SIN DRENAJE EL PRODUCTOR SE BLOQUEARIA TRAS LLENAR LOS BUFFERS (POCOS MiB)
                assertTrue(written.get() - before > 32L << 20, "the client must keep reading after the measured window");
                assertEquals(counted, transfer.total());
                assertFalse(client.isClosed());
                assertTrue(producer.isAlive());
            }
            assertTrue(client.isClosed());
            producer.join(2_000);
            assertFalse(producer.isAlive());
        }
    }

    @Test
    void uploadStopsWritingAtTheWindowButKeepsTheSocketOpen() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            peer.setSoTimeout(400);
            AtomicReference<String> end = new AtomicReference<>();
            Thread consumer = Threads.factory("iperf3-transfer-consumer").newThread(() -> {
                byte[] block = new byte[65536];
                try {
                    InputStream in = peer.getInputStream();
                    while (in.read(block) >= 0) {}
                    end.set("eof");
                } catch (SocketTimeoutException e) {
                    end.set("idle");
                } catch (IOException e) {
                    end.set("error " + e);
                }
            });
            consumer.start();
            try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, false)) {
                assertTrue(transfer.run(1, SILENT) > 0);
                consumer.join(3_000);
                // EL PAR DRENA LO PENDIENTE Y QUEDA EN SILENCIO: EL CLIENTE DEJO DE ESCRIBIR SIN CERRAR NI RESETEAR
                assertEquals("idle", end.get());
                assertFalse(client.isClosed());
            }
            assertTrue(client.isClosed());
        }
    }

    @Test
    void resultsReportEveryStreamWithIperfIdsAndWindowBytes() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            List<Socket> sockets = new ArrayList<>();
            Socket[] clients = new Socket[4];
            try {
                for (int i = 0; i < clients.length; i++) {
                    clients[i] = new Socket("127.0.0.1", server.getLocalPort());
                    Socket peer = server.accept();
                    sockets.add(clients[i]);
                    sockets.add(peer);
                    // CADA STREAM ENTREGA UNA CANTIDAD DISTINTA Y QUEDA ABIERTO EN SILENCIO
                    peer.getOutputStream().write(new byte[(i + 1) * 1000]);
                }
                try (Iperf3.Transfer transfer = new Iperf3.Transfer(clients, true)) {
                    assertTrue(transfer.run(1, SILENT) > 0);
                    Map<String, Object> report = Json.object(transfer.results());
                    List<Map<?, ?>> streams = ((List<?>) report.get("streams")).stream().<Map<?, ?>>map(s -> (Map<?, ?>) s).toList();
                    assertEquals(List.of(1L, 3L, 4L, 5L), streams.stream().map(s -> s.get("id")).toList());
                    assertEquals(List.of(1000L, 2000L, 3000L, 4000L), streams.stream().map(s -> s.get("bytes")).toList());
                    assertEquals(10_000, transfer.total());
                    for (Map<?, ?> s: streams) {
                        for (String key: List.of("retransmits", "jitter", "errors", "omitted_errors", "packets", "omitted_packets", "start_time"))
                            assertTrue(s.containsKey(key), key);
                        assertTrue(((Number) s.get("end_time")).doubleValue() >= 1.0);
                    }
                }
            } finally {
                for (Socket s: sockets) s.close();
            }
        }
    }

    @Test
    void silentOpenStreamCannotProduceASuccessfulMeasurement() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            try (Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, true)) {
                assertThrows(SocketTimeoutException.class, () -> transfer.run(1, SILENT));
            }
            assertTrue(client.isClosed());
        }
    }
}
