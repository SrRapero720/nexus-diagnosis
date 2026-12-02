package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.SipAlgResult.Verdict;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica la detección de SIP ALG contra servidores SIP locales que devuelven o alteran las cabeceras. */
@DisplayName("Detección de SIP ALG")
public class SipAlgTest {
    private static final int TIMEOUT_MS = 600;

    @Nested
    @DisplayName("Contra servidores simulados")
    class Simulated {
        @Test
        @DisplayName("Cabeceras devueltas intactas por UDP y TCP: sin SIP ALG")
        void clean() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.ECHO, true, true); FakeSip two = new FakeSip("dos", Mode.ECHO, true, true)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target(), two.target()), List.of(), TIMEOUT_MS);
                assertEquals(Verdict.CLEAN, result.verdict());
                assertEquals(State.GOOD, result.state());
                assertEquals(4, result.probes().stream().filter(SipAlgResult.Probe::answered).count());
                assertTrue(result.probes().stream().allMatch(probe -> probe.differences().isEmpty()));
                assertTrue(result.localPort() > 0);
                assertTrue(one.requests().stream().anyMatch(request -> request.contains(";rport") && request.contains("branch=z9hG4bK")));
            }
        }

        @Test
        @DisplayName("Via reescrita en dos servidores: SIP ALG detectado con consejo")
        void rewrittenViaIsDetected() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.VIA, true, true); FakeSip two = new FakeSip("dos", Mode.VIA, true, false)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target(), two.target()), List.of(), TIMEOUT_MS);
                assertEquals(Verdict.DETECTED, result.verdict());
                assertEquals(State.BAD, result.state());
                assertFalse(result.advice().isBlank());
                assertTrue(result.summary().contains("Via reescrita"));
            }
        }

        @Test
        @DisplayName("Reescritura en un solo servidor de dos: posible SIP ALG")
        void singleRewriteIsPossible() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.ECHO, true, true); FakeSip two = new FakeSip("dos", Mode.CALL_ID, true, true)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target(), two.target()), List.of(), TIMEOUT_MS);
                assertEquals(Verdict.POSSIBLE, result.verdict());
                assertEquals(State.AMBER, result.state());
            }
        }

        @Test
        @DisplayName("Content-Length alterado en el único servidor que responde: SIP ALG detectado")
        void mangledLengthIsDetected() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.LENGTH, true, false)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target()), List.of(), TIMEOUT_MS);
                assertEquals(Verdict.DETECTED, result.verdict());
                assertTrue(result.summary().contains("Content-Length"));
            }
        }

        @Test
        @DisplayName("Respuesta por TCP pero no por UDP: posible SIP ALG que descarta el puerto")
        void udpSilenceWithTcpIsPossible() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.ECHO, false, true)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target()), List.of(), TIMEOUT_MS);
                assertEquals(Verdict.POSSIBLE, result.verdict());
            }
        }

        @Test
        @DisplayName("El control fuera de 5060 responde y el servidor no: posible SIP ALG")
        void controlAnswersAlone() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.ECHO, false, false); FakeSip control = new FakeSip("control", Mode.ECHO, true, false)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target()), List.of(control.target()), TIMEOUT_MS);
                assertEquals(Verdict.POSSIBLE, result.verdict());
            }
        }

        @Test
        @DisplayName("Sin respuestas no se concluye")
        void silenceIsInconclusive() throws IOException {
            try (FakeSip one = new FakeSip("uno", Mode.ECHO, false, false)) {
                final SipAlgResult result = SipAlg.measure(Ip.LOOPBACK, List.of(one.target()), List.of(), TIMEOUT_MS);
                assertEquals(Verdict.INCONCLUSIVE, result.verdict());
                assertEquals(State.NEUTRAL, result.state());
            }
        }
    }

    @Nested
    @DisplayName("Mensajes SIP")
    class Messages {
        @Test
        @DisplayName("received con la IP privada del equipo delata la reescritura")
        void privateReceivedIsFlagged() {
            final Ip local = Ip.parse("192.168.1.10");
            final NatBehavior.Target target = new NatBehavior.Target("srv", "sip.example", new InetSocketAddress("203.0.113.1", 5060));
            final SipAlg.Sent sent = SipAlg.request(target, "UDP", local, 5060);
            final String reply = "SIP/2.0 200 OK\r\nv: SIP/2.0/UDP 192.168.1.10:5060;branch=" + sent.branch() + ";received=192.168.1.10;rport=5060\r\n"
                    + "f: <" + sent.from() + ">;tag=x\r\ni: " + sent.callId() + "\r\nl: 0\r\n\r\n";
            final byte[] bytes = reply.getBytes(StandardCharsets.UTF_8);
            final List<String> differences = SipAlg.differences(sent, SipAlg.parse(bytes, bytes.length), local);
            assertEquals(1, differences.size());
            assertTrue(differences.getFirst().contains("received"));
        }

        @Test
        @DisplayName("Lee formas compactas, líneas continuadas y une varias Via")
        void parseCompactAndFolded() {
            final String reply = "SIP/2.0 404 Not Found\r\nv: SIP/2.0/UDP a:1;branch=z9hG4bKx\r\nVia: SIP/2.0/UDP b:2\r\n"
                    + "Call-ID: abc\r\n def\r\nl: 4\r\n\r\nbody";
            final byte[] bytes = reply.getBytes(StandardCharsets.UTF_8);
            final SipAlg.Message message = SipAlg.parse(bytes, bytes.length);
            assertNotNull(message);
            assertEquals(404, message.status());
            assertEquals("SIP/2.0/UDP a:1;branch=z9hG4bKx,SIP/2.0/UDP b:2", message.headers().get("via"));
            assertEquals("abc def", message.headers().get("call-id"));
            assertEquals(4, message.declared());
            assertEquals(4, message.body());
            assertNull(SipAlg.parse("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.UTF_8), 19));
        }
    }

    @Test
    @DisplayName("En vivo: los servidores SIP públicos responden OPTIONS")
    void live() {
        final SipAlgResult result = SipAlg.measure(2_500);
        assumeTrue(result.verdict() != Verdict.INCONCLUSIVE, "Sin red o sin servidores SIP alcanzables: " + result.summary());
        assertFalse(result.summary().isBlank());
        assertTrue(result.probes().stream().anyMatch(SipAlgResult.Probe::answered));
    }

    enum Mode { ECHO, VIA, CALL_ID, LENGTH }

    // SERVIDOR SIP LOCAL EN EL MISMO PUERTO UDP Y TCP: DEVUELVE LAS CABECERAS COMO RFC 3261 O LAS ALTERA COMO UN ALG
    static final class FakeSip implements AutoCloseable {
        private final String name;
        private final Mode mode;
        private final DatagramChannel udp;
        private final ServerSocket tcp;
        private final List<String> requests = new CopyOnWriteArrayList<>();

        FakeSip(String name, Mode mode, boolean answerUdp, boolean answerTcp) throws IOException {
            this.name = name;
            this.mode = mode;
            DatagramChannel channel = null;
            ServerSocket server = null;
            while (server == null) {
                final int port = ThreadLocalRandom.current().nextInt(20_000, 60_000);
                try {
                    channel = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", port));
                    server = new ServerSocket();
                    server.bind(new InetSocketAddress("127.0.0.1", port));
                } catch (IOException taken) {
                    if (channel != null) channel.close();
                    if (server != null) server.close();
                    server = null;
                }
            }
            this.udp = channel;
            this.tcp = server;
            Threads.start("sip-fake-udp", () -> {
                final ByteBuffer buffer = ByteBuffer.allocate(4_096);
                try {
                    while (true) {
                        buffer.clear();
                        final InetSocketAddress from = (InetSocketAddress) this.udp.receive(buffer);
                        final String request = new String(buffer.array(), 0, buffer.position(), StandardCharsets.UTF_8);
                        this.requests.add(request);
                        if (!answerUdp) continue;
                        // UNA RESPUESTA PROVISIONAL ANTES DE LA FINAL, COMO HACEN LOS PROXIES
                        this.udp.send(ByteBuffer.wrap("SIP/2.0 100 Trying\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.UTF_8)), from);
                        this.udp.send(ByteBuffer.wrap(answer(request, from)), from);
                    }
                } catch (IOException closed) { /* EL CIERRE DEL CANAL TERMINA EL HILO */ }
            });
            Threads.start("sip-fake-tcp", () -> {
                try {
                    while (true) try (Socket client = this.tcp.accept()) {
                        final InputStream input = client.getInputStream();
                        final ByteArrayOutputStream head = new ByteArrayOutputStream();
                        while (!head.toString(StandardCharsets.UTF_8).endsWith("\r\n\r\n")) {
                            final int value = input.read();
                            if (value < 0) break;
                            head.write(value);
                        }
                        this.requests.add(head.toString(StandardCharsets.UTF_8));
                        if (answerTcp) client.getOutputStream().write(answer(head.toString(StandardCharsets.UTF_8),
                                (InetSocketAddress) client.getRemoteSocketAddress()));
                        else Thread.sleep(2L * TIMEOUT_MS);
                    }
                } catch (IOException | InterruptedException closed) { /* EL CIERRE DEL SOCKET TERMINA EL HILO */ }
            });
        }

        NatBehavior.Target target() {
            return new NatBehavior.Target(this.name, "localhost", new InetSocketAddress("127.0.0.1", this.tcp.getLocalPort()));
        }

        List<String> requests() { return List.copyOf(this.requests); }

        private byte[] answer(String request, InetSocketAddress from) {
            final Map<String, String> headers = new LinkedHashMap<>();
            for (final String line: request.split("\r\n")) {
                final int colon = line.indexOf(':');
                if (colon > 0) headers.putIfAbsent(line.substring(0, colon).toLowerCase(Locale.ROOT), line.substring(colon + 1).strip());
            }
            String via = headers.get("via").replace(";rport", ";received=" + from.getAddress().getHostAddress() + ";rport=" + from.getPort());
            String callId = headers.get("call-id");
            if (this.mode == Mode.VIA) via = via.replaceFirst(" [0-9.]+:[0-9]+;", " 203.0.113.5:5060;");
            if (this.mode == Mode.CALL_ID) callId = callId.replaceFirst("@.*", "@203.0.113.5");
            final String body = "", length = this.mode == Mode.LENGTH ? "10" : "0";
            return ("SIP/2.0 200 OK\r\nVia: " + via + "\r\nFrom: " + headers.get("from") + "\r\nTo: " + headers.get("to") + ";tag=srv\r\n"
                    + "Call-ID: " + callId + "\r\nCSeq: " + headers.get("cseq") + "\r\nContent-Length: " + length + "\r\n\r\n" + body)
                    .getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public void close() throws IOException {
            this.udp.close();
            this.tcp.close();
        }
    }
}
