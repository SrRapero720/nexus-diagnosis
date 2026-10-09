package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MultiWanTest {
    @Test
    void partialAndSilentRoundsKeepAllRegisteredExitsForRevalidation() {
        try (MultiWan.Session session = new MultiWan.Session()) {
            long now = System.currentTimeMillis();
            session.merge(new MultiWan.Path(CANDIDATE, List.of(new MultiWan.Exit("8.8.8.8", 10, now, true),
                    new MultiWan.Exit("9.9.9.9", 10, now, true), new MultiWan.Exit("1.1.1.1", 4, now, true)), 24, 24, 3));
            session.merge(new MultiWan.Path(CANDIDATE, List.of(new MultiWan.Exit("8.8.8.8", 24, now + 1, true)), 24, 24, 3));
            MultiWan.Path retained = session.snapshot().paths().getFirst();
            assertEquals(3, retained.exits().size());
            assertEquals(3, retained.exits().stream().filter(MultiWan.Exit::revalidated).count());
            assertTrue(retained.multipleEgress());
            session.merge(new MultiWan.Path(CANDIDATE, List.of(), 24, 0, 0));
            retained = session.snapshot().paths().getFirst();
            assertEquals(3, retained.exits().size());
            assertTrue(retained.exits().stream().allMatch(MultiWan.Exit::revalidated));
        }
    }

    @Test
    void consecutiveRoundsReuseTwentyFlowsAndExploreFourNewPorts() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "9.9.9.9"), Integer.MAX_VALUE);
             MultiWan.Session session = new MultiWan.Session()) {
            assertEquals(24, session.sample(CANDIDATE, farm.endpoints(), 500, () -> true).answered());
            assertEquals(24, session.sample(CANDIDATE, farm.endpoints(), 500, () -> true).answered());
            assertEquals(28, Set.copyOf(farm.sourcePorts().values().stream().flatMap(Set::stream).toList()).size());
        }
    }

    @Test
    void twoFlowsPerRareExitAreProtectedFromCoverageRotation() throws Exception {
        List<String> exits = IntStream.range(0, 12)
                .mapToObj(index -> "8.8.8." + (index + 1)).toList();
        try (StunFarm farm = new StunFarm(exits, Integer.MAX_VALUE, true, false);
             MultiWan.Session session = new MultiWan.Session()) {
            assertEquals(12, session.sample(CANDIDATE, farm.endpoints(), 500, () -> true).exits().size());
            assertEquals(24, farm.sourcePorts().values().stream().flatMap(Set::stream).distinct().count());
            assertEquals(12, session.sample(CANDIDATE, farm.endpoints(), 500, () -> true).exits().size());
            assertEquals(24, farm.sourcePorts().values().stream().flatMap(Set::stream).distinct().count(),
                    "two live flows per public exit must not be rotated out");
        }
    }

    private static final int COOKIE = 0x2112A442;
    private static final String LOCAL = "127.0.0.1";
    private static final MultiWan.Candidate CANDIDATE =
            new MultiWan.Candidate("Loopback test", "{test}", Iphlp.adapters().stream()
                    .filter(adapter -> adapter.ifType() == 24).findFirst().orElseThrow().ifIndex(), LOCAL, LOCAL);

    @Test
    void pathCountsDistinctStableEgressesOnOneInterface() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), Integer.MAX_VALUE)) {
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 500, () -> true);

            assertEquals(24, path.attempted());
            assertEquals(24, path.answered());
            assertEquals(3, path.destinations());
            assertEquals(3, path.confirmedCount());
            assertTrue(path.multipleEgress());
            assertTrue(path.sufficient());
            assertEquals(24, Set.copyOf(farm.sourcePorts().values().stream().flatMap(Set::stream).toList()).size());
            assertEquals(48, farm.transactionIds().values().stream().mapToInt(Set::size).sum());
        }
    }

    @Test
    void oneDestinationCanExposeSeveralEgressesThroughSourcePortHashing() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9", "9.9.9.9"),
                Integer.MAX_VALUE, true, false)) {
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 500, () -> true);

            assertEquals(3, path.exits().size());
            assertEquals(3, path.confirmedCount());
            assertTrue(path.multipleEgress());
            assertEquals(1, path.destinations());
            assertFalse(path.sufficient());
        }
    }

    @Test
    void changedPublicIpBetweenPhasesIsNotCountedAsStableEgress() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"),
                Integer.MAX_VALUE, false, true)) {
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 500, () -> true);

            assertTrue(path.exits().isEmpty());
            assertEquals(0, path.answered());
            assertFalse(path.multipleEgress());
        }
    }

    @Test
    void endpointsResolveAllPublicIpv4AddressesAndDeduplicateThem() throws Exception {
        List<InetSocketAddress> endpoints = MultiWan.endpoints(500, () -> true, host -> switch (host) {
            case "stun.cloudflare.com" -> new InetAddress[]{
                    InetAddress.ofLiteral("8.8.8.8"), InetAddress.ofLiteral("8.8.8.9")};
            case "stun.l.google.com" -> new InetAddress[]{InetAddress.ofLiteral("9.9.9.9")};
            case "global.stun.twilio.com" -> new InetAddress[]{InetAddress.ofLiteral("8.8.8.9")};
            default -> throw new UnknownHostException(host);
        });

        assertEquals(3, Set.copyOf(endpoints.stream()
                .map(endpoint -> endpoint.getAddress().getHostAddress()).toList()).size());
        assertEquals(Set.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), Set.copyOf(endpoints.stream()
                .map(endpoint -> endpoint.getAddress().getHostAddress()).toList()));
        assertTrue(endpoints.stream().anyMatch(endpoint -> endpoint.getPort() == 19302));
    }

    @Test
    void blockedDnsProducesNoStunDestinationsWithinDeadline() {
        long started = System.nanoTime();
        List<InetSocketAddress> endpoints = MultiWan.endpoints(100, () -> true,
                host -> {
                    try { Thread.sleep(5000); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                    throw new UnknownHostException(host);
                });

        assertTrue(endpoints.isEmpty());
        assertTrue(System.nanoTime() - started < 1_000_000_000L, "DNS must not hold the probe until the resolver returns");
    }

    @Test
    void oneStableEgressIsNotMultiWanAndNeedsTwoDestinations() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8"), Integer.MAX_VALUE)) {
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 500, () -> true);

            assertEquals(1, path.exits().size());
            assertEquals(1, path.confirmedCount());
            assertFalse(path.multipleEgress());
            assertFalse(path.sufficient());
            assertEquals(1, path.destinations());
        }
    }

    @Test
    void partialRoundKeepsConfirmedEgressesButIsInsufficient() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), 2)) {
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 150, () -> true);

            assertEquals(24, path.attempted());
            assertEquals(6, path.answered());
            assertEquals(3, path.exits().size());
            assertEquals(3, path.confirmedCount());
            assertTrue(path.multipleEgress());
            assertFalse(path.sufficient());
        }
    }

    @Test
    void timeoutReturnsAnIncompletePath() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), 0)) {
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 100, () -> true);

            assertEquals(24, path.attempted());
            assertEquals(0, path.answered());
            assertTrue(path.exits().isEmpty());
            assertFalse(path.multipleEgress());
            assertFalse(path.sufficient());
        }
    }

    @Test
    void cancellationStopsTheRoundBeforeAllFlows() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), Integer.MAX_VALUE)) {
            AtomicBoolean current = new AtomicBoolean(true);
            AtomicInteger checks = new AtomicInteger();
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 500,
                    () -> checks.incrementAndGet() < 3 && current.get());

            assertTrue(path.attempted() < 24);
            assertTrue(path.answered() <= path.attempted());
        }
    }

    @Test
    void cancellationWhileSelectorWaitsStopsTheRound() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), 0)) {
            AtomicBoolean current = new AtomicBoolean(true);
            Thread canceller = new Thread(() -> {
                try {
                    Thread.sleep(50);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                current.set(false);
            }, "multiwan-cancel-test");
            long started = System.nanoTime();
            canceller.start();
            MultiWan.Path path = MultiWan.probe(CANDIDATE, farm.endpoints(), 1000, current::get);
            canceller.join(1000);

            assertTrue(path.attempted() <= 24);
            assertTrue(path.answered() <= path.attempted());
            assertTrue(path.exits().isEmpty());
            assertTrue(System.nanoTime() - started < 700_000_000L, "Cancellation must stop the selector before its timeout");
        }
    }

    @Test
    void pathCriteriaRequireTwoFlowsPerPublicIpAndEightAnswers() {
        MultiWan.Path path = new MultiWan.Path(CANDIDATE, List.of(
                new MultiWan.Exit("8.8.8.8", 2, 1, true),
                new MultiWan.Exit("8.8.8.9", 1, 1, true),
                new MultiWan.Exit("9.9.9.9", 2, 1, true)), 24, 8, 2);

        assertEquals(2, path.confirmedCount());
        assertTrue(path.multipleEgress());
        assertTrue(path.sufficient());

        MultiWan.Path unconfirmed = new MultiWan.Path(CANDIDATE,
                List.of(new MultiWan.Exit("8.8.8.8", 1, 1, true)), 24, 24, 2);
        assertEquals(0, unconfirmed.confirmedCount());
        assertFalse(unconfirmed.multipleEgress());
    }

    @Test
    void separateInterfacesEachWithOneEgressAreNotMultipleEgressesOnOnePath() {
        MultiWan.Candidate second = new MultiWan.Candidate("Wi-Fi", "{wifi}", 8, LOCAL, LOCAL);
        MultiWan.Result result = new MultiWan.Result(List.of(
                new MultiWan.Path(CANDIDATE, List.of(new MultiWan.Exit("8.8.8.8", 12, 1, true)), 24, 24, 2),
                new MultiWan.Path(second, List.of(new MultiWan.Exit("9.9.9.9", 12, 1, true)), 24, 24, 2)));

        assertTrue(result.paths().stream().noneMatch(MultiWan.Path::multipleEgress));
    }

    @Test
    void candidatesIncludeTunnelsWithIpv4DefaultRoutes() {
        IphlpAdapter ethernet = adapter(7, 6, "192.168.1.20", "192.168.1.1");
        IphlpAdapter wifi = adapter(8, 71, "10.0.0.20", "10.0.0.1");
        IphlpAdapter tunnel = adapter(9, 131, "172.16.0.20", "172.16.0.1");
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false),
                new IphlpRoute("0.0.0.0", 0, "10.0.0.1", 8, 20, false),
                new IphlpRoute("0.0.0.0", 0, "172.16.0.1", 9, 1, false));

        List<MultiWan.Candidate> found = MultiWan.candidates(List.of(ethernet, wifi, tunnel), routes);

        assertEquals(List.of("192.168.1.20", "10.0.0.20", "172.16.0.20"), found.stream().map(MultiWan.Candidate::localIp).toList());
        assertEquals(List.of("{7}", "{8}", "{9}"), found.stream().map(MultiWan.Candidate::guid).toList());
    }

    @Test
    void multihomedNicProducesOneCandidateAndUsesGatewaySubnet() {
        IphlpAdapter ethernet = adapter(7, 6, "192.168.1.1",
                List.of("8.8.8.8", "192.168.1.20", "100.64.1.20"));
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false));

        List<MultiWan.Candidate> found = MultiWan.candidates(List.of(ethernet), routes);

        assertEquals(1, found.size());
        assertEquals("192.168.1.20", found.getFirst().localIp());
        assertEquals("{7}", found.getFirst().guid());
    }

    @Test
    void parserAcceptsExactXorMappedIpv4AndRejectsInvalidPackets() {
        byte[] transaction = transaction(1);
        byte[] valid = response("8.8.8.8", transaction);

        assertEquals("8.8.8.8", MultiWan.parseMappedAddress(valid, transaction));
        assertEquals("", MultiWan.parseMappedAddress(valid, transaction(2)));
        assertEquals("", MultiWan.parseMappedAddress(response("192.168.1.1", transaction), transaction));

        byte[] mapped = response("8.8.8.8", transaction, 0x0001);
        assertEquals("", MultiWan.parseMappedAddress(mapped, transaction));

        byte[] trailing = Arrays.copyOf(valid, valid.length + 4);
        assertEquals("", MultiWan.parseMappedAddress(trailing, transaction));
        assertEquals("", MultiWan.parseMappedAddress(Arrays.copyOf(valid, valid.length - 1), transaction));
    }

    @Test
    void parserRejectsNonIpv4XorAttributeAndMalformedAttributeLength() {
        byte[] transaction = transaction(3);
        byte[] ipv6 = responseWithAttribute(transaction, 0x0020, 20,
                new byte[]{0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
        assertEquals("", MultiWan.parseMappedAddress(ipv6, transaction));

        byte[] truncated = responseWithAttribute(transaction, 0x0020, 8,
                new byte[]{0, 1, 0, 0}, 28);
        assertEquals("", MultiWan.parseMappedAddress(truncated, transaction));

        byte[] malformed = responseWithAttribute(transaction, 0x0020, 20,
                new byte[]{0, 1, 0, 0, 0, 0, 0, 0}, 32);
        assertEquals("", MultiWan.parseMappedAddress(malformed, transaction));
    }

    private static IphlpAdapter adapter(int ifIndex, int ifType, String ip, String gateway) {
        return adapter(ifIndex, ifType, gateway, List.of(ip));
    }

    private static IphlpAdapter adapter(int ifIndex, int ifType, String gateway, List<String> ips) {
        return new IphlpAdapter("NIC " + ifIndex, "NIC " + ifIndex, "AA:BB:CC:DD:EE:FF",
                "{" + ifIndex + "}", ifIndex, ifIndex, 1500, ifType, 1, 1_000_000_000L,
                1_000_000_000L, 10, 10, ips.stream()
                .map(ip -> new IphlpUnicast(ip, 24, 4, 0, 0)).toList(), List.of(),
                List.of(), List.of(), gateway, "", true, gateway, "");
    }

    private static byte[] transaction(int seed) {
        byte[] out = new byte[12];
        for (int i = 0; i < out.length; i++) out[i] = (byte) (seed + i);
        return out;
    }

    private static byte[] response(String ip, byte[] transaction) {
        return response(ip, transaction, 0x0020);
    }

    private static byte[] response(String ip, byte[] transaction, int attributeType) {
        byte[] address = ipv4(ip);
        for (int i = 0; i < 4; i++) address[i] ^= (byte) (COOKIE >>> (24 - i * 8));
        return responseWithAttribute(transaction, attributeType, 8,
                new byte[]{0, 1, 0, 0, address[0], address[1], address[2], address[3]});
    }

    private static byte[] responseWithAttribute(byte[] transaction, int type, int length, byte[] value) {
        return responseWithAttribute(transaction, type, length, value, 20 + 4 + ((length + 3) & ~3));
    }

    private static byte[] responseWithAttribute(byte[] transaction, int type, int length, byte[] value,
                                                int packetLength) {
        int messageLength = Math.max(0, packetLength - 20);
        byte[] packet = new byte[packetLength];
        ByteBuffer buffer = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        buffer.putShort((short) 0x0101).putShort((short) messageLength).putInt(COOKIE).put(transaction);
        if (packet.length >= 24) {
            buffer.putShort((short) type).putShort((short) length);
            int copy = Math.min(value.length, Math.max(0, packet.length - 24));
            buffer.put(value, 0, copy);
        }
        return packet;
    }

    private static byte[] ipv4(String ip) {
        String[] octets = ip.split("\\.");
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) out[i] = (byte) Integer.parseInt(octets[i]);
        return out;
    }

    private static final class StunFarm implements AutoCloseable {
        private final List<String> publicIps;
        private final int acceptedPortsPerDestination;
        private final boolean bySourcePort;
        private final boolean changeBetweenPhases;
        private final List<DatagramSocket> sockets = new ArrayList<>();
        private final List<Thread> workers = new ArrayList<>();
        private final List<InetSocketAddress> endpoints = new ArrayList<>();
        private final ConcurrentMap<Integer, Set<Integer>> sourcePorts = new ConcurrentHashMap<>();
        private final ConcurrentMap<Integer, Set<String>> transactionIds = new ConcurrentHashMap<>();
        private final ConcurrentMap<Integer, Set<Integer>> acceptedPorts = new ConcurrentHashMap<>();
        private final ConcurrentMap<Integer, Integer> requestsByPort = new ConcurrentHashMap<>();
        private final ConcurrentMap<Integer, String> assignedIps = new ConcurrentHashMap<>();
        private final AtomicInteger nextIp = new AtomicInteger();
        private final AtomicBoolean closed = new AtomicBoolean();

        private StunFarm(List<String> publicIps, int acceptedPortsPerDestination) throws SocketException {
            this(publicIps, acceptedPortsPerDestination, false, false);
        }

        private StunFarm(List<String> publicIps, int acceptedPortsPerDestination,
                         boolean bySourcePort, boolean changeBetweenPhases) throws SocketException {
            this.publicIps = List.copyOf(publicIps);
            this.acceptedPortsPerDestination = acceptedPortsPerDestination;
            this.bySourcePort = bySourcePort;
            this.changeBetweenPhases = changeBetweenPhases;
            int serverCount = bySourcePort || changeBetweenPhases ? 1 : publicIps.size();
            for (int i = 0; i < serverCount; i++) {
                String bindIp = "127.0.0." + (i + 1);
                DatagramSocket socket = new DatagramSocket(new InetSocketAddress(bindIp, 0));
                sockets.add(socket);
                int endpoint = i;
                endpoints.add(new InetSocketAddress((Inet4Address) socket.getLocalAddress(), socket.getLocalPort()));
                sourcePorts.put(endpoint, ConcurrentHashMap.newKeySet());
                transactionIds.put(endpoint, ConcurrentHashMap.newKeySet());
                acceptedPorts.put(endpoint, ConcurrentHashMap.newKeySet());
                Thread worker = new Thread(() -> serve(socket, endpoint), "multiwan-stun-test-" + i);
                worker.setDaemon(true);
                worker.start();
                workers.add(worker);
            }
        }

        private List<InetSocketAddress> endpoints() {
            return List.copyOf(endpoints);
        }

        private ConcurrentMap<Integer, Set<Integer>> sourcePorts() {
            return sourcePorts;
        }

        private ConcurrentMap<Integer, Set<String>> transactionIds() {
            return transactionIds;
        }

        private void serve(DatagramSocket socket, int endpoint) {
            byte[] data = new byte[2048];
            while (!closed.get()) {
                try {
                    DatagramPacket request = new DatagramPacket(data, data.length);
                    socket.receive(request);
                    if (request.getLength() < 20) continue;
                    byte[] txid = Arrays.copyOfRange(request.getData(), request.getOffset() + 8,
                            request.getOffset() + 20);
                    int sourcePort = request.getPort();
                    sourcePorts.get(endpoint).add(sourcePort);
                    transactionIds.get(endpoint).add(Arrays.toString(txid));
                    Set<Integer> accepted = acceptedPorts.get(endpoint);
                    boolean reply;
                    synchronized (accepted) {
                        reply = accepted.contains(sourcePort)
                                || acceptedPortsPerDestination > accepted.size()
                                && accepted.add(sourcePort);
                    }
                    if (!reply) continue;
                    byte[] response = response(publicIp(endpoint, sourcePort), txid);
                    socket.send(new DatagramPacket(response, response.length, request.getAddress(), request.getPort()));
                } catch (IOException e) {
                    if (!closed.get()) throw new AssertionError(e);
                }
            }
        }

        private String publicIp(int endpoint, int sourcePort) {
            if (changeBetweenPhases) {
                int phase = requestsByPort.merge(sourcePort, 1, Integer::sum);
                return publicIps.get(Math.min(phase - 1, publicIps.size() - 1));
            }
            if (!bySourcePort) return publicIps.get(endpoint);
            return assignedIps.computeIfAbsent(sourcePort,
                    ignored -> publicIps.get(Math.floorMod(nextIp.getAndIncrement(), publicIps.size())));
        }

        @Override public void close() {
            closed.set(true);
            sockets.forEach(DatagramSocket::close);
            for (Thread worker: workers) {
                try {
                    worker.join(500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }
}
