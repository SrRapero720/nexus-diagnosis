package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;

import java.io.EOFException;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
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
            Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, true);
            assertThrows(EOFException.class, () -> transfer.run(1, SILENT));
            assertTrue(client.isClosed());
        }
    }

    @Test
    void partialDownloadEofIsNotAcceptedAsSuccess() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            peer.getOutputStream().write(new byte[4096]);
            peer.shutdownOutput();
            Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, true);
            assertThrows(EOFException.class, () -> transfer.run(1, SILENT));
            assertEquals(4096, transfer.total());
            assertTrue(client.isClosed());
        }
    }

    @Test
    void uploadResetIsReportedAndSocketIsClosed() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            peer.setSoLinger(true, 0);
            peer.close();
            Iperf3.Transfer transfer = new Iperf3.Transfer(new Socket[]{client}, false);
            assertThrows(IOException.class, () -> transfer.run(1, SILENT));
            assertTrue(client.isClosed());
        }
    }

    @Test
    void interruptedTransferCleansUpWorkersAndSocket() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            Thread worker = ThreadTool.daemon("iperf3-transfer-test").newThread(() -> {
                try {
                    new Iperf3.Transfer(new Socket[]{client}, false).run(30, SILENT);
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
    void downloadCompletesWhenPeerStaysOpenUntilDeadline() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            CountDownLatch writing = new CountDownLatch(1);
            Thread producer = ThreadTool.daemon("iperf3-transfer-producer").newThread(() -> {
                byte[] bytes = new byte[4096];
                try {
                    writing.countDown();
                    while (!peer.isClosed()) peer.getOutputStream().write(bytes);
                } catch (IOException ignored) {}
            });
            producer.start();
            assertTrue(writing.await(1, TimeUnit.SECONDS));
            assertTrue(new Iperf3.Transfer(new Socket[]{client}, true).run(1, SILENT) > 0);
            producer.join(1_000);
            assertFalse(producer.isAlive());
            assertTrue(client.isClosed());
        }
    }

    @Test
    void silentOpenStreamCannotProduceASuccessfulMeasurement() throws Exception {
        try (ServerSocket server = new ServerSocket(0); Socket client = new Socket("127.0.0.1", server.getLocalPort());
             Socket peer = server.accept()) {
            assertThrows(SocketTimeoutException.class, () -> new Iperf3.Transfer(new Socket[]{client}, true).run(1, SILENT));
            assertTrue(client.isClosed());
        }
    }
}
