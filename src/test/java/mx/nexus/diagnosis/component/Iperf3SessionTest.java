package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// SESIONES COMPLETAS CONTRA UN SERVIDOR iperf3 SIMULADO: ORDEN DEL CIERRE Y TOLERANCIA A UN SERVIDOR AUN NO LISTO.
class Iperf3SessionTest {
    private static final byte TEST_START = 1, TEST_RUNNING = 2, TEST_END = 4, PARAM_EXCHANGE = 9, CREATE_STREAMS = 10,
            EXCHANGE_RESULTS = 13, DISPLAY_RESULTS = 14, IPERF_DONE = 16, ACCESS_DENIED = -1, SERVER_ERROR = -2;
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    private static final List<String> CLEAN = List.of("TEST_END", "results", "IPERF_DONE", "client FIN");

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void sessionEndsInProtocolOrderAndSettlesAfterTheServerCloses(boolean reverse) throws Exception {
        // EN DESCARGA EL SERVIDOR AUN ENVIA 32 MiB POR STREAM TRAS TEST_END: SIN DRENAJE SE BLOQUEARIA
        try (FakeServer server = new FakeServer(0, reverse ? 32 << 20 : 0)) {
            long[] settledAt = new long[1];
            double mbps = Iperf3.phase(LOOPBACK, server.port(), 1, reverse, true, listener(settledAt), limits());
            server.join();
            assertTrue(mbps > 0);
            assertEquals(CLEAN, server.events);
            assertTrue(settledAt[0] >= server.closedAt, "settle runs once the server closed the control connection");
            Map<String, Object> report = Json.object(server.report);
            List<?> ids = ((List<?>) report.get("streams")).stream().map(s -> ((Map<?, ?>) s).get("id")).toList();
            assertEquals(List.of(1L, 3L, 4L, 5L), ids);
        }
    }

    @Test
    void serverStillClosingThePreviousTestIsRetriedInsideThePhase() throws Exception {
        try (FakeServer server = new FakeServer(0, 0, "reset", "eof", "busy")) {
            assertTrue(Iperf3.phase(LOOPBACK, server.port(), 1, false, false, listener(new long[1]), limits()) > 0);
            server.join();
            assertEquals(4, server.accepted);
            assertEquals(CLEAN, server.events);
        }
    }

    @Test
    void refusedConnectionsAreRetriedUntilTheServerListensAgain() throws Exception {
        int port = freePort();
        AtomicReference<Object> outcome = new AtomicReference<>();
        Thread client = Threads.factory("iperf3-session-client").newThread(() -> {
            try {
                outcome.set(Iperf3.phase(LOOPBACK, port, 1, true, false, listener(new long[1]), limits()));
            } catch (IOException e) {
                outcome.set(e);
            }
        });
        client.start();
        Thread.sleep(300);
        try (FakeServer server = new FakeServer(port, 0)) {
            client.join(10_000);
            server.join();
            assertInstanceOf(Double.class, outcome.get(), String.valueOf(outcome.get()));
            assertEquals(CLEAN, server.events);
        }
    }

    @Test
    void serverErrorDuringHandshakeIsNotRetried() throws Exception {
        try (FakeServer server = new FakeServer(0, 0, "error")) {
            IOException e = assertThrows(IOException.class,
                    () -> Iperf3.phase(LOOPBACK, server.port(), 1, true, false, listener(new long[1]), limits()));
            assertEquals("iperf3 server error 118", e.getMessage());
            Thread.sleep(200);
            assertEquals(1, server.accepted);
        }
    }

    @Test
    void serverThatNeverListensFailsWithinTheReadinessWindow() throws Exception {
        int port = freePort();
        long start = System.nanoTime();
        assertThrows(ConnectException.class, () -> Iperf3.phase(LOOPBACK, port, 1, true, false, listener(new long[1]), limits()));
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        long windowMs = TimeUnit.NANOSECONDS.toMillis(Iperf3.READY_WAIT_NS);
        assertTrue(elapsedMs >= windowMs - 600 && elapsedMs <= windowMs + 1_500, elapsedMs + " ms");
    }

    @Test
    void cancellationStopsTheReadinessWaitPromptly() throws Exception {
        int port = freePort();
        AtomicReference<Object> outcome = new AtomicReference<>();
        boolean[] interrupted = new boolean[1];
        Thread client = Threads.factory("iperf3-session-cancel").newThread(() -> {
            try {
                outcome.set(Iperf3.phase(LOOPBACK, port, 1, true, false, listener(new long[1]), limits()));
            } catch (IOException e) {
                outcome.set(e);
            }
            interrupted[0] = Thread.currentThread().isInterrupted();
        });
        client.start();
        Thread.sleep(200);
        long cancelled = System.nanoTime();
        client.interrupt();
        client.join(2_000);
        assertFalse(client.isAlive());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - cancelled) < 1_000);
        assertInstanceOf(IOException.class, outcome.get());
        assertTrue(interrupted[0]);
    }

    private static Iperf3.Limits limits() {
        return new Iperf3.Limits(2_000, 3_000, 3_000, Diagnostics.selectionEpoch());
    }

    private static Iperf3.Listener listener(long[] settledAt) {
        return new Iperf3.Listener() {
            @Override public void phase(boolean upload) {}
            @Override public void progress(boolean upload, double mbps) {}
            @Override public void settle(boolean upload, boolean nextPhase) { settledAt[0] = System.nanoTime(); }
        };
    }

    private static int freePort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 50, LOOPBACK)) {
            return probe.getLocalPort();
        }
    }

    // SERVIDOR iperf3 MINIMO: RECHAZA LOS PRIMEROS CONTROLES SEGUN EL GUION Y ATIENDE UNA SESION COMO iperf3 3.x
    private static final class FakeServer implements AutoCloseable {
        private final ServerSocket listener;
        private final Deque<String> rejects;
        private final int tailBytes;
        private final List<String> events = new CopyOnWriteArrayList<>();
        private final Thread loop;
        private volatile int accepted;
        private volatile String report;
        private volatile long closedAt;
        private volatile boolean ended, closing;

        FakeServer(int port, int tailBytes, String... rejects) throws IOException {
            this.listener = new ServerSocket(port, 50, LOOPBACK);
            this.tailBytes = tailBytes;
            this.rejects = new ArrayDeque<>(List.of(rejects));
            this.loop = Threads.factory("fake-iperf3").newThread(this::serve);
            loop.start();
        }

        int port() {
            return listener.getLocalPort();
        }

        void join() throws InterruptedException {
            loop.join(10_000);
            assertFalse(loop.isAlive(), "fake server session did not finish");
        }

        private void serve() {
            try {
                while (true) {
                    Socket ctrl = listener.accept();
                    accepted++;
                    String reject = rejects.poll();
                    if (reject == null) {
                        session(ctrl);
                        return;
                    }
                    // LEER LA COOKIE ANTES DE CERRAR EVITA QUE EL CIERRE SE CONVIERTA EN RST
                    DataOutputStream out = new DataOutputStream(ctrl.getOutputStream());
                    if (!reject.equals("reset")) ctrl.getInputStream().readNBytes(37);
                    switch (reject) {
                        case "reset" -> ctrl.setSoLinger(true, 0);
                        case "busy" -> out.write(ACCESS_DENIED);
                        case "error" -> {
                            out.write(SERVER_ERROR);
                            out.writeInt(118);
                            out.writeInt(0);
                        }
                        default -> {}
                    }
                    ctrl.close();
                }
            } catch (Exception e) {
                if (!listener.isClosed()) events.add("server failure: " + e);
            }
        }

        private void session(Socket ctrl) throws Exception {
            ctrl.setSoTimeout(5_000);
            DataInputStream in = new DataInputStream(ctrl.getInputStream());
            DataOutputStream out = new DataOutputStream(ctrl.getOutputStream());
            byte[] cookie = in.readNBytes(37);
            out.write(PARAM_EXCHANGE);
            boolean reverse = new String(in.readNBytes(in.readInt()), StandardCharsets.UTF_8).contains("\"reverse\":true");
            out.write(CREATE_STREAMS);
            Socket[] streams = new Socket[4];
            Thread[] pumps = new Thread[streams.length];
            for (int i = 0; i < streams.length; i++) {
                streams[i] = listener.accept();
                streams[i].setSoTimeout(5_000);
                if (!Arrays.equals(cookie, streams[i].getInputStream().readNBytes(37))) events.add("stream cookie mismatch");
            }
            out.write(TEST_START);
            out.write(TEST_RUNNING);
            for (int i = 0; i < streams.length; i++) {
                Socket stream = streams[i];
                pumps[i] = Threads.factory("fake-iperf3-stream").newThread(() -> pump(stream, reverse));
                pumps[i].start();
            }
            int state = in.read();
            events.add(state == TEST_END ? "TEST_END" : "unexpected " + state);
            ended = true;
            // COMO iperf3: AL RECIBIR TEST_END TERMINA LO PENDIENTE Y CIERRA SUS STREAMS ANTES DE LOS INFORMES. LA
            // PAUSA DEJA LLEGAR UN CIERRE PREMATURO DEL CLIENTE QUE AUN VIAJE DETRAS DE SUS DATOS
            Thread.sleep(200);
            for (Thread pump: pumps) if (reverse) pump.join(5_000);
            for (Thread pump: pumps) if (pump.isAlive() && reverse) events.add("tail blocked: the client stopped reading");
            closing = true;
            for (Socket stream: streams) stream.close();
            for (Thread pump: pumps) pump.join(1_000);
            out.write(EXCHANGE_RESULTS);
            report = new String(in.readNBytes(in.readInt()), StandardCharsets.UTF_8);
            events.add("results");
            byte[] own = "{\"cpu_util_total\":0,\"cpu_util_user\":0,\"cpu_util_system\":0,\"sender_has_retransmits\":0,\"streams\":[]}"
                    .getBytes(StandardCharsets.UTF_8);
            out.writeInt(own.length);
            out.write(own);
            out.write(DISPLAY_RESULTS);
            state = in.read();
            events.add(state == IPERF_DONE ? "IPERF_DONE" : "unexpected " + state);
            events.add(in.read() < 0 ? "client FIN" : "client data after IPERF_DONE");
            Thread.sleep(150);
            closedAt = System.nanoTime();
            ctrl.close();
        }

        // DESCARGA: ENVIA HASTA TEST_END Y LUEGO tailBytes MAS; SUBIDA: LEE. EL CLIENTE NO DEBE CORTAR UN STREAM
        // (EOF O RESET) ANTES DE QUE EL SERVIDOR LO CIERRE
        private void pump(Socket stream, boolean reverse) {
            byte[] block = new byte[65536];
            try {
                if (reverse) {
                    OutputStream o = stream.getOutputStream();
                    while (!ended) o.write(block);
                    for (long left = tailBytes; left > 0; left -= block.length) o.write(block);
                } else {
                    InputStream i = stream.getInputStream();
                    while (i.read(block) >= 0) {}
                    if (!closing) events.add("stream EOF before the server closed it");
                }
            } catch (IOException e) {
                if (!closing) events.add("stream failure: " + e);
            }
        }

        @Override
        public void close() throws IOException {
            listener.close();
        }
    }
}
