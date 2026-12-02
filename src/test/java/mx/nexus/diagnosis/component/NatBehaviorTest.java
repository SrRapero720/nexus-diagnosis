package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.NatResult.Classic;
import mx.nexus.diagnosis.data.NatResult.Filtering;
import mx.nexus.diagnosis.data.NatResult.Gaming;
import mx.nexus.diagnosis.data.NatResult.Hairpin;
import mx.nexus.diagnosis.data.NatResult.Mapping;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.ClosedSelectorException;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica la clasificación RFC 5780 del NAT contra servidores STUN locales que simulan cada comportamiento. */
@DisplayName("Comportamiento del NAT (RFC 5780)")
public class NatBehaviorTest {
    private static final int TIMEOUT_MS = 300, COOKIE = 0x2112A442;

    @Nested
    @DisplayName("Clasificación con un NAT simulado")
    class Simulated {
        @Test
        @DisplayName("Mapeo y filtrado independientes con hairpinning dan cono completo y NAT abierta")
        void fullCone() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.EIF, true, new Server(Other.FULL, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Mapping.ENDPOINT_INDEPENDENT, result.mapping());
                assertEquals(Filtering.ENDPOINT_INDEPENDENT, result.filtering());
                assertEquals(Classic.FULL_CONE, result.classic());
                assertEquals(Gaming.OPEN, result.gaming());
                assertEquals(Hairpin.SUPPORTED, result.hairpin());
                assertEquals(State.GOOD, result.state());
                assertEquals("srv0", result.server());
                assertEquals(Ip.parse("127.0.0.3"), result.publicIp());
                assertFalse(result.udpBlocked());
            }
        }

        @Test
        @DisplayName("Un filtro por dirección da cono restringido y NAT moderada")
        void restrictedCone() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.ADF, true, new Server(Other.FULL, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Filtering.ADDRESS_DEPENDENT, result.filtering());
                assertEquals(Classic.RESTRICTED_CONE, result.classic());
                assertEquals(Gaming.MODERATE, result.gaming());
                assertEquals(State.AMBER, result.state());
            }
        }

        @Test
        @DisplayName("Si el servidor ignora el cambio de puerto, otro que solo cambia de puerto decide el filtrado por puerto")
        void portRestrictedThroughPortOnlyServer() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.APDF, true, new Server(Other.FULL, false, false, false),
                    new Server(Other.PORT_ONLY, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Filtering.ADDRESS_PORT_DEPENDENT, result.filtering());
                assertEquals(Classic.PORT_RESTRICTED_CONE, result.classic());
                assertEquals("srv0", result.server());
            }
        }

        @Test
        @DisplayName("Sin un servidor que cambie de puerto el filtrado queda como dependiente del remitente")
        void ambiguousFilteringStaysDependent() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.APDF, true, new Server(Other.FULL, false, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Filtering.DEPENDENT, result.filtering());
                assertEquals(Gaming.MODERATE, result.gaming());
            }
        }

        @Test
        @DisplayName("Un puerto público por destino es NAT simétrica y estricta")
        void symmetric() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.APDM, Filter.APDF, false, new Server(Other.FULL, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Mapping.ADDRESS_PORT_DEPENDENT, result.mapping());
                assertEquals(Classic.SYMMETRIC, result.classic());
                assertEquals(Gaming.STRICT, result.gaming());
                assertEquals(State.BAD, result.state());
                // CON MAPEO SIMETRICO UN HAIRPIN FALLIDO NO PRUEBA SU AUSENCIA
                assertEquals(Hairpin.UNKNOWN, result.hairpin());
            }
            try (FakeNat nat = new FakeNat(MapMode.ADM, Filter.APDF, false, new Server(Other.FULL, true, false, false))) {
                assertEquals(Mapping.ADDRESS_DEPENDENT, NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS).mapping());
            }
        }

        @Test
        @DisplayName("Un servidor sin OTHER-ADDRESS se descarta y el siguiente con otra IP dirige la prueba")
        void serverWithoutAlternateIsSkipped() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.EIF, true, new Server(Other.NONE, true, false, false),
                    new Server(Other.FULL, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals("srv1", result.server());
                assertEquals(Mapping.ENDPOINT_INDEPENDENT, result.mapping());
            }
        }

        @Test
        @DisplayName("Un servidor clásico RFC 3489 con MAPPED y CHANGED-ADDRESS también sirve")
        void legacyServer() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.ADF, true, new Server(Other.FULL, true, true, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Mapping.ENDPOINT_INDEPENDENT, result.mapping());
                assertEquals(Filtering.ADDRESS_DEPENDENT, result.filtering());
            }
        }

        @Test
        @DisplayName("Sin respuestas UDP el resultado marca UDP bloqueado")
        void udpBlocked() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.EIF, true, new Server(Other.FULL, true, false, true),
                    new Server(Other.FULL, true, false, true))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertTrue(result.udpBlocked());
                assertEquals(State.BAD, result.state());
                assertNull(result.publicIp());
            }
        }

        @Test
        @DisplayName("Sin NAT y sin filtro es Internet abierta")
        void noNat() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.NONE, Filter.EIF, true, new Server(Other.FULL, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Mapping.NONE, result.mapping());
                assertEquals(Classic.OPEN, result.classic());
                assertEquals(Gaming.OPEN, result.gaming());
                assertEquals(result.localPort(), result.publicPort());
            }
        }

        @Test
        @DisplayName("Un NAT de cono sin hairpinning lo informa")
        void hairpinUnsupported() throws IOException {
            try (FakeNat nat = new FakeNat(MapMode.EIM, Filter.EIF, false, new Server(Other.FULL, true, false, false))) {
                final NatResult result = NatBehavior.measure(Ip.LOOPBACK, nat.targets(), TIMEOUT_MS);
                assertEquals(Hairpin.UNSUPPORTED, result.hairpin());
                assertTrue(result.summary().contains("hairpinning"));
            }
        }
    }

    @Nested
    @DisplayName("Mensajes STUN y veredicto")
    class Pure {
        @Test
        @DisplayName("Lee XOR-MAPPED por encima de MAPPED, OTHER-ADDRESS y el origen, y rechaza otra transacción")
        void parse() {
            final byte[] transaction = new byte[12];
            ThreadLocalRandom.current().nextBytes(transaction);
            final InetSocketAddress from = new InetSocketAddress("127.0.0.1", 3478);
            final byte[] packet = FakeNat.response(transaction, 0x0101, false, new InetSocketAddress("203.0.113.7", 40_001),
                    new InetSocketAddress("198.51.100.2", 3479), new InetSocketAddress("198.51.100.1", 3478));
            final NatBehavior.Reply reply = NatBehavior.parse(packet, transaction, from);
            assertNotNull(reply);
            assertEquals(new InetSocketAddress("203.0.113.7", 40_001), reply.mapped());
            assertEquals(new InetSocketAddress("198.51.100.2", 3479), reply.other());
            assertEquals(new InetSocketAddress("198.51.100.1", 3478), reply.origin());
            assertFalse(reply.error());
            final byte[] other = transaction.clone();
            other[0] ^= 1;
            assertNull(NatBehavior.parse(packet, other, from));
            assertNull(NatBehavior.parse(Arrays.copyOf(packet, packet.length - 4), transaction, from));
            final NatBehavior.Reply legacy = NatBehavior.parse(FakeNat.response(transaction, 0x0101, true,
                    new InetSocketAddress("203.0.113.7", 40_001), new InetSocketAddress("198.51.100.2", 3479), null), transaction, from);
            assertNotNull(legacy);
            assertEquals(new InetSocketAddress("198.51.100.2", 3479), legacy.other());
            assertTrue(NatBehavior.parse(FakeNat.response(transaction, 0x0111, false, null, null, null), transaction, from).error());
        }

        @Test
        @DisplayName("Una IP pública de CGNAT eleva el veredicto y lo explica")
        void cgnatIsFlagged() {
            final NatResult result = NatBehavior.classify(Mapping.ENDPOINT_INDEPENDENT, Filtering.ENDPOINT_INDEPENDENT, Hairpin.SUPPORTED,
                    Ip.parse("192.168.1.10"), 50_000, new InetSocketAddress("100.64.12.7", 40_000), "srv");
            assertTrue(result.cgnat());
            assertEquals(State.AMBER, result.state());
            assertTrue(result.summary().contains("CGNAT"));
        }

        @Test
        @DisplayName("El hairpin solo acepta una cabecera STUN completa con su transacción y un datagrama corto no aborta")
        void hairpinIgnoresShortDatagrams() {
            final byte[] transaction = new byte[12];
            for (int i = 0; i < 12; i++) transaction[i] = (byte) (i + 1);
            final byte[] mine = new byte[20];
            System.arraycopy(transaction, 0, mine, 8, 12);
            assertTrue(NatBehavior.carries(mine, transaction));
            for (final int length: new int[]{0, 1, 7, 8, 19})
                assertFalse(NatBehavior.carries(Arrays.copyOf(mine, length), transaction), length + " bytes");
            final byte[] other = mine.clone();
            other[19] ^= 1;
            assertFalse(NatBehavior.carries(other, transaction));
        }

        @Test
        @DisplayName("Sin servidor RFC 5780 el veredicto queda neutral con la IP pública")
        void unknownMappingIsNeutral() {
            final NatResult result = NatBehavior.classify(Mapping.UNKNOWN, Filtering.UNKNOWN, Hairpin.UNKNOWN, Ip.parse("192.168.1.10"),
                    50_000, new InetSocketAddress("203.0.113.9", 40_000), "");
            assertEquals(State.NEUTRAL, result.state());
            assertEquals(Gaming.UNKNOWN, result.gaming());
            assertEquals(Ip.parse("203.0.113.9"), result.publicIp());
        }
    }

    @Test
    @DisplayName("En vivo: los servidores públicos clasifican el NAT de esta red")
    void live() {
        final NatResult result = NatBehavior.measure(1_500);
        assumeTrue(result.publicIp() != null, "Sin red o sin servidores STUN alcanzables: " + result.summary());
        assertNotNull(result.gaming());
        assertFalse(result.summary().isBlank());
        assertTrue(result.publicPort() > 0);
    }

    enum MapMode { NONE, EIM, ADM, APDM }
    enum Filter { EIF, ADF, APDF }
    enum Other { FULL, PORT_ONLY, NONE }

    // PERFIL DE UN SERVIDOR SIMULADO: SU DIRECCION ALTERNA, SI HONRA EL CAMBIO SOLO DE PUERTO, SI ES RFC 3489 Y SI CALLA
    record Server(Other other, boolean changePort, boolean legacy, boolean silent) {}

    // NAT Y SERVIDORES STUN EN UN SOLO HILO: CADA SERVIDOR ESCUCHA EN 127.0.0.1 Y 127.0.0.2 CON DOS PUERTOS, EL MAPEO
    // PUBLICO ES UN REENVIADOR EN 127.0.0.3 QUE DEVUELVE EL TRAFICO AL CLIENTE SOLO SI HAY HAIRPINNING
    static final class FakeNat implements AutoCloseable {
        private final MapMode mapping;
        private final Filter filter;
        private final boolean hairpin;
        private final List<Server> servers;
        private final List<int[]> ports = new ArrayList<>();
        private final Selector selector = Selector.open();
        private final Map<Integer, Set<String>> contacted = new HashMap<>();
        private final Map<String, DatagramChannel> forwarders = new HashMap<>();
        private final Map<String, DatagramChannel> listeners = new HashMap<>();
        private volatile boolean closed;

        FakeNat(MapMode mapping, Filter filter, boolean hairpin, Server... servers) throws IOException {
            this.mapping = mapping;
            this.filter = filter;
            this.hairpin = hairpin;
            this.servers = List.of(servers);
            for (int index = 0; index < servers.length; index++) {
                while (true) {
                    final int first = ThreadLocalRandom.current().nextInt(20_000, 60_000), second = first + 1;
                    final List<DatagramChannel> opened = new ArrayList<>();
                    try {
                        for (final String ip: List.of("127.0.0.1", "127.0.0.2")) for (final int port: new int[]{first, second}) {
                            final DatagramChannel channel = DatagramChannel.open().bind(new InetSocketAddress(ip, port));
                            opened.add(channel);
                            channel.configureBlocking(false);
                            channel.register(this.selector, SelectionKey.OP_READ, new int[]{index});
                            this.listeners.put(ip + ':' + port, channel);
                        }
                        this.ports.add(new int[]{first, second});
                        break;
                    } catch (IOException taken) {
                        for (final DatagramChannel channel: opened) channel.close();
                    }
                }
            }
            Threads.start("nat-fake", this::serve);
        }

        List<NatBehavior.Target> targets() {
            final List<NatBehavior.Target> out = new ArrayList<>();
            for (int index = 0; index < this.servers.size(); index++)
                out.add(new NatBehavior.Target("srv" + index, "localhost", new InetSocketAddress("127.0.0.1", this.ports.get(index)[0])));
            return out;
        }

        private void serve() {
            final ByteBuffer buffer = ByteBuffer.allocate(2_048);
            try {
                while (!this.closed) {
                    this.selector.select(50);
                    for (final SelectionKey key: new ArrayList<>(this.selector.selectedKeys())) {
                        this.selector.selectedKeys().remove(key);
                        final DatagramChannel channel = (DatagramChannel) key.channel();
                        buffer.clear();
                        final InetSocketAddress from = (InetSocketAddress) channel.receive(buffer);
                        if (from == null) continue;
                        final byte[] data = Arrays.copyOf(buffer.array(), buffer.position());
                        if (key.attachment() instanceof int[] server) handle(server[0], channel, from, data);
                        else if (this.hairpin && key.attachment() instanceof InetSocketAddress owner) channel.send(ByteBuffer.wrap(data), owner);
                    }
                }
            } catch (IOException | ClosedSelectorException stopped) {
                // EL CIERRE DEL SELECTOR TERMINA EL HILO
            }
        }

        private void handle(int index, DatagramChannel channel, InetSocketAddress client, byte[] data) throws IOException {
            final InetSocketAddress server = (InetSocketAddress) channel.getLocalAddress();
            this.contacted.computeIfAbsent(client.getPort(), ignored -> new HashSet<>()).add(server.getAddress().getHostAddress() + ':' + server.getPort());
            final Server profile = this.servers.get(index);
            if (profile.silent() || data.length < 20) return;
            final byte[] transaction = Arrays.copyOfRange(data, 8, 20);
            final int change = data.length >= 28 ? ByteBuffer.wrap(data).getInt(24) : 0;
            final String primaryIp = "127.0.0.1", alternateIp = profile.other() == Other.FULL ? "127.0.0.2" : primaryIp;
            final int primaryPort = this.ports.get(index)[0], alternatePort = this.ports.get(index)[1];
            if (change != 0 && profile.other() == Other.NONE) {
                channel.send(ByteBuffer.wrap(response(transaction, 0x0111, false, null, null, null)), client);
                return;
            }
            if (change == 0x02 && !profile.changePort()) return;
            final String ip = (change & 0x04) != 0 ? alternateIp : server.getAddress().getHostAddress();
            final int port = (change & 0x02) != 0 ? (server.getPort() == primaryPort ? alternatePort : primaryPort) : server.getPort();
            final DatagramChannel responder = this.listeners.get(ip + ':' + port);
            final Set<String> seen = this.contacted.get(client.getPort());
            final boolean allowed = this.filter == Filter.EIF || this.filter == Filter.ADF && seen.stream().anyMatch(item -> item.startsWith(ip + ':'))
                    || seen.contains(ip + ':' + port);
            if (!allowed) return;
            final InetSocketAddress mapped = this.mapping == MapMode.NONE ? client : forwarder(client, server);
            final InetSocketAddress other = profile.other() == Other.NONE ? null : new InetSocketAddress(alternateIp, alternatePort);
            responder.send(ByteBuffer.wrap(response(transaction, 0x0101, profile.legacy(), mapped, other,
                    (InetSocketAddress) responder.getLocalAddress())), client);
        }

        // EL PUERTO PUBLICO DEPENDE DEL CLIENTE Y, SEGUN EL MAPEO, DE LA IP O DE LA IP Y EL PUERTO DESTINO
        private InetSocketAddress forwarder(InetSocketAddress client, InetSocketAddress server) throws IOException {
            final String key = client.getPort() + switch (this.mapping) {
                case ADM -> "|" + server.getAddress().getHostAddress();
                case APDM -> "|" + server.getAddress().getHostAddress() + ':' + server.getPort();
                default -> "";
            };
            DatagramChannel channel = this.forwarders.get(key);
            if (channel == null) {
                channel = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.3", 0));
                channel.configureBlocking(false);
                channel.register(this.selector, SelectionKey.OP_READ, client);
                this.forwarders.put(key, channel);
            }
            return (InetSocketAddress) channel.getLocalAddress();
        }

        static byte[] response(byte[] transaction, int type, boolean legacy, InetSocketAddress mapped, InetSocketAddress other,
                               InetSocketAddress origin) {
            final ByteBuffer body = ByteBuffer.allocate(64).order(ByteOrder.BIG_ENDIAN);
            if (mapped != null) {
                if (legacy) attribute(body, 0x0001, mapped, false);
                else {
                    attribute(body, 0x0001, new InetSocketAddress("10.9.9.9", 1), false);
                    attribute(body, 0x0020, mapped, true);
                }
            }
            if (other != null) attribute(body, legacy ? 0x0005 : 0x802C, other, false);
            if (origin != null) attribute(body, legacy ? 0x0004 : 0x802B, origin, false);
            final ByteBuffer packet = ByteBuffer.allocate(20 + body.position()).order(ByteOrder.BIG_ENDIAN);
            packet.putShort((short) type).putShort((short) body.position()).putInt(COOKIE).put(transaction).put(body.array(), 0, body.position());
            return packet.array();
        }

        private static void attribute(ByteBuffer body, int type, InetSocketAddress address, boolean xor) {
            final byte[] ip = address.getAddress().getAddress();
            body.putShort((short) type).putShort((short) 8).put((byte) 0).put((byte) 1)
                    .putShort((short) (address.getPort() ^ (xor ? COOKIE >>> 16 : 0))).putInt(ByteBuffer.wrap(ip).getInt() ^ (xor ? COOKIE : 0));
        }

        @Override
        public void close() throws IOException {
            this.closed = true;
            this.selector.close();
            for (final DatagramChannel channel: this.listeners.values()) channel.close();
            for (final DatagramChannel channel: this.forwarders.values()) channel.close();
        }
    }
}
