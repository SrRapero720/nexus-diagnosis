package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// MEDICION DEL VALIDADOR WAN: STUN SOBRE FLUJOS PERSISTENTES, CODIFICACION DE LA TRAZA Y LECTURA DE CITAS ICMP.
class WanValidatorTest {
    private static final int COOKIE = 0x2112A442;
    private static final Ip LOCAL = Ip.LOOPBACK;
    private static final Wan.Connection CONNECTION = new Wan.Connection("Loopback test", "{test}", Iphlp.adapters().stream()
            .filter(adapter -> adapter.ifType() == 24).findFirst().orElseThrow().ifIndex(), LOCAL, LOCAL);

    @Test
    void consecutiveRoundsReuseTwentyFlowsAndExploreFourNewPorts() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "9.9.9.9"), Integer.MAX_VALUE);
             WanValidator validator = new WanValidator()) {
            assertEquals(24, validator.sample(CONNECTION, farm.endpoints(), 500, budget(), () -> true).answered());
            assertEquals(24, validator.sample(CONNECTION, farm.endpoints(), 500, budget(), () -> true).answered());
            assertEquals(28, Set.copyOf(farm.sourcePorts().values().stream().flatMap(Set::stream).toList()).size());
        }
    }

    @Test
    void twoFlowsPerRareExitAreProtectedFromCoverageRotation() throws Exception {
        List<String> exits = IntStream.range(0, 12).mapToObj(index -> "8.8.8." + (index + 1)).toList();
        try (StunFarm farm = new StunFarm(exits, Integer.MAX_VALUE, true, false);
             WanValidator validator = new WanValidator()) {
            assertEquals(12, publics(validator.sample(CONNECTION, farm.endpoints(), 500, budget(), () -> true)));
            assertEquals(24, farm.sourcePorts().values().stream().flatMap(Set::stream).distinct().count());
            assertEquals(12, publics(validator.sample(CONNECTION, farm.endpoints(), 500, budget(), () -> true)));
            assertEquals(24, farm.sourcePorts().values().stream().flatMap(Set::stream).distinct().count(),
                    "two live flows per public exit must not be rotated out");
        }
    }

    @Test
    void everyStableFlowReportsItsOwnMappingAndPort() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), Integer.MAX_VALUE)) {
            WanValidator.Sample sample = probe(farm.endpoints(), 500, () -> true);

            assertEquals(24, sample.attempted());
            assertEquals(24, sample.answered());
            assertEquals(3, sample.destinations());
            assertEquals(3, publics(sample));
            assertEquals(24, sample.traces().stream().map(WanValidator.Trace::port).distinct().count());
            assertTrue(sample.traces().stream().allMatch(trace -> trace.hops().isEmpty()), "without a raw ICMP socket no route is claimed");
            assertTrue(sample.route().isEmpty());
            assertEquals(24, Set.copyOf(farm.sourcePorts().values().stream().flatMap(Set::stream).toList()).size());
            assertEquals(48, farm.transactionIds().values().stream().mapToInt(Set::size).sum());
        }
    }

    @Test
    void oneDestinationCanExposeSeveralEgressesThroughSourcePortHashing() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), Integer.MAX_VALUE, true, false)) {
            WanValidator.Sample sample = probe(farm.endpoints(), 500, () -> true);

            assertEquals(3, publics(sample));
            assertEquals(1, sample.destinations());
            assertFalse(new WanPath(CONNECTION, List.of(), sample.attempted(), sample.answered(), sample.destinations()).sufficient());
        }
    }

    @Test
    void changedPublicIpBetweenPhasesIsNotAStableMapping() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), Integer.MAX_VALUE, false, true)) {
            WanValidator.Sample sample = probe(farm.endpoints(), 500, () -> true);

            assertEquals(0, publics(sample));
            assertEquals(0, sample.answered());
        }
    }

    @Test
    void endpointsResolveAllPublicIpv4AddressesAndDeduplicateThem() {
        List<InetSocketAddress> endpoints = WanValidator.endpoints(500, () -> true, host -> switch (host) {
            case "stun.cloudflare.com" -> new InetAddress[]{
                    InetAddress.ofLiteral("8.8.8.8"), InetAddress.ofLiteral("8.8.8.9")};
            case "stun.l.google.com" -> new InetAddress[]{InetAddress.ofLiteral("9.9.9.9")};
            case "global.stun.twilio.com" -> new InetAddress[]{InetAddress.ofLiteral("8.8.8.9"), InetAddress.ofLiteral("192.168.1.1")};
            default -> throw new UnknownHostException(host);
        });

        assertEquals(Set.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), Set.copyOf(endpoints.stream()
                .map(endpoint -> endpoint.getAddress().getHostAddress()).toList()));
        assertEquals(3, endpoints.size());
        assertTrue(endpoints.stream().anyMatch(endpoint -> endpoint.getPort() == 19302));
    }

    @Test
    void blockedDnsProducesNoStunDestinationsWithinDeadline() {
        long started = System.nanoTime();
        List<InetSocketAddress> endpoints = WanValidator.endpoints(100, () -> true, host -> {
            try { Thread.sleep(5000); }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            throw new UnknownHostException(host);
        });

        assertTrue(endpoints.isEmpty());
        assertTrue(System.nanoTime() - started < 1_000_000_000L, "DNS must not hold the round until the resolver returns");
    }

    @Test
    void partialRoundKeepsEveryAnsweredMappingButIsInsufficient() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9", "9.9.9.9"), 2)) {
            WanValidator.Sample sample = probe(farm.endpoints(), 150, () -> true);

            assertEquals(24, sample.attempted());
            assertEquals(6, sample.answered());
            assertEquals(3, publics(sample));
            assertFalse(new WanPath(CONNECTION, List.of(), sample.attempted(), sample.answered(), sample.destinations()).sufficient());
        }
    }

    @Test
    void timeoutReturnsNoMapping() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), 0)) {
            WanValidator.Sample sample = probe(farm.endpoints(), 100, () -> true);

            assertEquals(24, sample.attempted());
            assertEquals(0, sample.answered());
            assertTrue(sample.traces().isEmpty());
        }
    }

    @Test
    void cancellationStopsTheRoundBeforeAllFlows() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), Integer.MAX_VALUE)) {
            AtomicInteger checks = new AtomicInteger();
            WanValidator.Sample sample = probe(farm.endpoints(), 500, () -> checks.incrementAndGet() < 3);

            assertTrue(sample.attempted() < 24);
            assertTrue(sample.traces().isEmpty());
        }
    }

    @Test
    void cancellationWhileWaitingForRepliesStopsTheRound() throws Exception {
        try (StunFarm farm = new StunFarm(List.of("8.8.8.8", "8.8.8.9"), 0)) {
            AtomicBoolean current = new AtomicBoolean(true);
            Thread canceller = new Thread(() -> {
                try { Thread.sleep(50); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                current.set(false);
            }, "wan-cancel-test");
            long started = System.nanoTime();
            canceller.start();
            WanValidator.Sample sample = probe(farm.endpoints(), 1000, current::get);
            canceller.join(1000);

            assertTrue(sample.traces().isEmpty());
            assertTrue(System.nanoTime() - started < 700_000_000L, "Cancellation must stop the wait before its timeout");
        }
    }

    @Test
    void multipleEgressNeedsTwoPublicIpsWithTwoFlowsEachOrTwoPrivateBranchesAndCoverageNeedsEightAnswers() {
        Wan.Connection second = new Wan.Connection("Wi-Fi", "{wifi}", 8, LOCAL, LOCAL);
        WanPath one = new WanPath(CONNECTION, List.of(wan(CONNECTION, "8.8.8.8", 1), wan(CONNECTION, "8.8.8.8", 1)), 24, 8, 2);
        WanPath other = new WanPath(second, List.of(wan(second, "9.9.9.9", 5)), 24, 7, 2);

        assertFalse(one.multipleEgress(), "one public IP is a single egress");
        assertFalse(other.multipleEgress());
        assertTrue(one.sufficient());
        assertFalse(other.sufficient());
        assertFalse(new WanPath(CONNECTION, List.of(wan(CONNECTION, "8.8.8.8", 1), wan(CONNECTION, "9.9.9.9", 6)), 24, 24, 3)
                .multipleEgress(), "a public IP seen by a single flow may be a stray NAT mapping");
        assertTrue(new WanPath(CONNECTION, List.of(wan(CONNECTION, "8.8.8.8", 2), wan(CONNECTION, "9.9.9.9", 2)), 24, 24, 3).multipleEgress());
        assertTrue(new WanPath(CONNECTION, List.of(new Wan(CONNECTION, Ip.parse("192.168.2.1"), "path:a", Ip.parse("8.8.8.8"), 1, 1, 1),
                new Wan(CONNECTION, Ip.parse("192.168.3.1"), "path:b", Ip.parse("8.8.8.8"), 1, 1, 1)), 24, 24, 3).multipleEgress(),
                "two private branches are two observed routes");
        assertTrue(new WanPath(CONNECTION, List.of(), 24, 8, 2, false, true).sufficient(), "the indicators are always recomputed");
        assertFalse(new WanPath(CONNECTION, List.of(), 24, 8, 2, false, true).multipleEgress());
    }

    @Test
    void connectionsIncludeTunnelsWithIpv4DefaultRoutes() {
        Adapter ethernet = adapter(7, 6, "192.168.1.20", "192.168.1.1");
        Adapter wifi = adapter(8, 71, "10.0.0.20", "10.0.0.1");
        Adapter tunnel = adapter(9, 131, "172.16.0.20", "172.16.0.1");
        List<Route> routes = List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("10.0.0.1"), 8, 20, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("172.16.0.1"), 9, 1, false));

        List<Wan.Connection> found = WanValidator.connections(List.of(ethernet, wifi, tunnel), routes);

        assertEquals(List.of(Ip.parse("192.168.1.20"), Ip.parse("10.0.0.20"), Ip.parse("172.16.0.20")),
                found.stream().map(Wan.Connection::source).toList());
        assertEquals(List.of("{7}", "{8}", "{9}"), found.stream().map(Wan.Connection::adapterId).toList());
        assertEquals("path:7:192.168.1.20:192.168.1.1", found.getFirst().routeScope());
    }

    @Test
    void aPointToPointLinkHasNoGateway() {
        Adapter ppp = adapter(59, 23, "192.168.0.201", "0.0.0.0");
        List<Wan.Connection> found = WanValidator.connections(List.of(ppp),
                List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.ANY_V4, 59, 1, false)));
        assertNull(found.getFirst().gateway());
        assertEquals("path:59:192.168.0.201:", found.getFirst().routeScope());
    }

    @Test
    void multihomedNicProducesOneConnectionAndUsesTheGatewaySubnet() {
        Adapter ethernet = adapter(7, 6, "192.168.1.1", List.of("8.8.8.8", "192.168.1.20", "100.64.1.20"));
        List<Wan.Connection> found = WanValidator.connections(List.of(ethernet),
                List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false)));

        assertEquals(1, found.size());
        assertEquals(Ip.parse("192.168.1.20"), found.getFirst().source());
    }

    @Test
    void connectionIdentityIgnoresTheVisibleNameAndGuidCase() {
        Wan.Connection renamed = new Wan.Connection("Renamed", "{TEST}", CONNECTION.ifIndex(), LOCAL, LOCAL);
        assertEquals(CONNECTION, renamed);
        assertEquals(CONNECTION.hashCode(), renamed.hashCode());
        assertFalse(CONNECTION.equals(new Wan.Connection("Loopback test", "{test}", CONNECTION.ifIndex(), LOCAL, null)));
    }

    @Test
    void parserAcceptsExactXorMappedIpv4AndRejectsInvalidPackets() {
        byte[] transaction = transaction(1);
        byte[] valid = response("8.8.8.8", transaction);

        assertEquals(Ip.parse("8.8.8.8"), WanValidator.parseMappedAddress(valid, transaction));
        assertNull(WanValidator.parseMappedAddress(valid, transaction(2)));
        assertNull(WanValidator.parseMappedAddress(response("192.168.1.1", transaction), transaction));
        assertNull(WanValidator.parseMappedAddress(response("100.64.0.1", transaction), transaction), "CGNAT is never a public mapping");
        assertNull(WanValidator.parseMappedAddress(response("8.8.8.8", transaction, 0x0001), transaction));
        assertNull(WanValidator.parseMappedAddress(Arrays.copyOf(valid, valid.length + 4), transaction));
        assertNull(WanValidator.parseMappedAddress(Arrays.copyOf(valid, valid.length - 1), transaction));
    }

    @Test
    void parserRejectsNonIpv4XorAttributeAndMalformedAttributeLength() {
        byte[] transaction = transaction(3);
        assertNull(WanValidator.parseMappedAddress(responseWithAttribute(transaction, 0x0020, 20,
                new byte[]{0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), transaction));
        assertNull(WanValidator.parseMappedAddress(responseWithAttribute(transaction, 0x0020, 8,
                new byte[]{0, 1, 0, 0}, 28), transaction));
        assertNull(WanValidator.parseMappedAddress(responseWithAttribute(transaction, 0x0020, 20,
                new byte[]{0, 1, 0, 0, 0, 0, 0, 0}, 32), transaction));
    }

    @Test
    void ttlTagsChangeChecksumWithoutChangingUdpPortsOrStunValidity() {
        Ip source = Ip.parse("192.168.1.20");
        var endpoint = new InetSocketAddress(InetAddress.ofLiteral("1.1.1.1"), 3478);
        byte[] previous = null;
        for (int tag = 0x6200; tag < 0x6240; tag++) {
            byte[] packet = WanValidator.packet(source, endpoint, 45000, tag);
            assertEquals(tag, ~WanValidator.udpSum(source, endpoint, 45000, packet) & 65535);
            assertEquals(28, packet.length);
            assertEquals(COOKIE, ByteBuffer.wrap(packet).getInt(4));
            assertEquals(8, ByteBuffer.wrap(packet).getShort(2));
            if (previous != null) assertFalse(Arrays.equals(Arrays.copyOfRange(previous, 8, 20), Arrays.copyOfRange(packet, 8, 20)));
            previous = packet;
        }
    }

    @Test
    void parsesTheQuotedUdpTupleAndRejectsTruncationOtherProtocolsAndFragments() {
        byte[] packet = quote();
        WanValidator.Quote quote = WanValidator.quote(packet);
        assertNotNull(quote);
        assertEquals(Ip.parse("192.168.100.1"), quote.router());
        assertEquals(Ip.parse("192.168.1.20"), quote.source());
        assertEquals(Ip.parse("1.1.1.1"), quote.destination());
        assertEquals(45000, quote.sourcePort());
        assertEquals(3478, quote.destinationPort());
        assertEquals(0x6211, quote.checksum());
        assertArrayEquals(new byte[0], quote.transaction(), "a minimal quote carries no STUN nonce");
        assertNull(WanValidator.quote(Arrays.copyOf(packet, 55)));
        packet[37] = 6;
        assertNull(WanValidator.quote(packet));
        packet = quote();
        packet[35] = 1;
        assertNull(WanValidator.quote(packet));
        packet = quote();
        packet[20] = 3;
        assertNull(WanValidator.quote(packet));
    }

    @Test
    void onlyHopsRepeatedAtTheSameTtlInBothPassesFormTheRoute() {
        Ip gateway = Ip.parse("192.168.1.1"), router = Ip.parse("192.168.0.1");
        assertEquals(List.of(gateway, router), WanValidator.stableHops(new Ip[]{gateway, router, null, Ip.parse("10.0.0.1")},
                new Ip[]{gateway, router, Ip.parse("10.0.0.1"), null}));
        assertEquals(List.of(gateway), WanValidator.stableHops(new Ip[]{gateway, router, Ip.parse("192.168.3.1")},
                new Ip[]{gateway, Ip.parse("192.168.2.1"), Ip.parse("192.168.3.1")}), "the first divergence cuts the route");
        assertEquals(List.of(gateway), WanValidator.stableHops(new Ip[]{gateway, gateway}, new Ip[]{gateway, gateway}));
    }

    @Test
    void aRateLimitedHoleEndsTheRouteInsteadOfSplicingTheNextHopToTheGateway() {
        Ip gateway = Ip.parse("192.168.1.1"), wan = Ip.parse("192.168.2.1"), operator = Ip.parse("10.13.64.1");
        assertEquals(List.of(gateway), WanValidator.stableHops(new Ip[]{gateway, null, operator}, new Ip[]{gateway, wan, operator}));
        assertEquals(List.of(gateway), WanValidator.stableHops(new Ip[]{gateway, wan, operator}, new Ip[]{gateway, null, operator}));
        assertEquals(List.of(), WanValidator.stableHops(new Ip[]{null, wan}, new Ip[]{gateway, wan}));
        Wan.Connection ethernet = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.20"), gateway);
        List<List<Ip>> routes = List.of(WanValidator.stableHops(new Ip[]{gateway, wan, operator}, new Ip[]{gateway, wan, operator}),
                WanValidator.stableHops(new Ip[]{gateway, null, operator}, new Ip[]{gateway, wan, operator}));
        assertTrue(Topology.planPaths(ethernet, routes, new Prefix(ethernet.source(), 24)).stream().noneMatch(node -> node.devices().getFirst().ip().equals(operator)
                && node.parentId().startsWith("lan:")), "no operator hop may hang from the gateway");
    }

    @Test
    void hopsBehindCgnatNeverBecomeCustomerBranches() {
        Ip gateway = Ip.parse("192.168.1.1"), ont = Ip.parse("192.168.100.1"), cgnat = Ip.parse("100.64.0.1");
        Ip[] first = {gateway, ont, cgnat, Ip.parse("10.10.1.1"), Ip.parse("201.1.1.1")};
        Ip[] second = {gateway, ont, cgnat, Ip.parse("10.10.2.1"), Ip.parse("201.1.1.1")};
        assertEquals(List.of(gateway, ont), WanValidator.stableHops(first, first));
        assertEquals(List.of(gateway, ont), WanValidator.stableHops(second, second));
        Wan.Connection ethernet = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.20"), gateway);
        List<Segment> nodes = Topology.planPaths(ethernet, List.of(WanValidator.stableHops(first, first),
                WanValidator.stableHops(second, second)), new Prefix(ethernet.source(), 24));
        assertEquals(1, nodes.size());
        assertEquals(Segment.Kind.ONT, nodes.getFirst().kind());
    }

    @Test
    void echoRoutesKeepOnlyHopsRepeatedInBothPassesAndNeverClaimAPublicMapping() {
        Wan.Connection ethernet = new Wan.Connection("Ethernet", "guid-12", 12, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
        InetAddress target = InetAddress.ofLiteral("1.1.1.1");
        AtomicInteger passes = new AtomicInteger();
        WanValidator.Echo route = WanValidator.echoRoute(ethernet, target, 12, 200, System.nanoTime() + 2_000_000_000L,
                () -> true, (source, destination, ttl, timeout) -> {
                    assertEquals(ethernet.source().inet(), source);
                    assertTrue(timeout > 0 && timeout <= 200);
                    if (ttl == 1) passes.incrementAndGet();
                    String ip = switch (ttl) {
                        case 1 -> "192.168.1.1";
                        case 2 -> "192.168.0.1";
                        case 3 -> "100.64.0.1";
                        default -> "203.0.113.1";
                    };
                    return new IcmpEcho.Reply(11013, Ip.parse(ip).inet(), 1);
                });
        assertEquals(2, passes.get());
        assertEquals(List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.0.1")), route.hops());
        assertEquals(List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.0.1"), Ip.parse("100.64.0.1"), Ip.parse("203.0.113.1")),
                route.raw(), "the first pass continues through CGNAT to the first public hop");

        passes.set(0);
        WanValidator.Echo unstable = WanValidator.echoRoute(ethernet, target, 12, 200, System.nanoTime() + 2_000_000_000L,
                () -> true, (source, destination, ttl, timeout) -> {
                    if (ttl == 1) passes.incrementAndGet();
                    String ip = ttl == 1 ? "192.168.1.1" : ttl == 2 ? passes.get() == 1 ? "192.168.0.1" : "192.168.2.1" : "1.1.1.1";
                    return new IcmpEcho.Reply(ttl == 3 ? 0 : 11013, Ip.parse(ip).inet(), 1);
                });
        assertEquals(List.of(Ip.parse("192.168.1.1")), unstable.hops());
    }

    @Test
    void aSilentTtlInTheEchoConfirmationEndsTheRouteWithoutSplicing() {
        Wan.Connection ethernet = new Wan.Connection("Ethernet", "guid-12", 12, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
        AtomicInteger passes = new AtomicInteger();
        List<Integer> probed = new ArrayList<>();
        WanValidator.Echo route = WanValidator.echoRoute(ethernet, InetAddress.ofLiteral("1.1.1.1"), 12, 200,
                System.nanoTime() + 2_000_000_000L, () -> true, (source, destination, ttl, timeout) -> {
                    if (ttl == 1) passes.incrementAndGet();
                    if (passes.get() == 2) probed.add(ttl);
                    if (ttl == 2 && passes.get() == 2) return new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1);
                    String ip = ttl == 1 ? "192.168.1.1" : ttl == 2 ? "192.168.0.1" : ttl == 3 ? "192.168.5.1" : "8.8.8.8";
                    return new IcmpEcho.Reply(11013, Ip.parse(ip).inet(), 1);
                });
        assertEquals(List.of(Ip.parse("192.168.1.1")), route.hops());
        assertEquals(List.of(1, 2), probed, "the confirmation pass stops at its first silent TTL");
        assertEquals(Ip.parse("8.8.8.8"), route.raw().getLast());
    }

    @Test
    void cancelledAndExpiredEchoRoutesNeverStartNewProbes() {
        Wan.Connection ethernet = new Wan.Connection("Ethernet", "guid-12", 12, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
        Topology.EchoProbe unexpected = (source, target, ttl, timeout) -> { throw new AssertionError("probe after deadline/cancellation"); };
        assertTrue(WanValidator.echoRoute(ethernet, InetAddress.ofLiteral("1.1.1.1"), 12, 200, System.nanoTime() - 1,
                () -> true, unexpected).hops().isEmpty());
        assertThrows(CancellationException.class, () -> WanValidator.echoRoute(ethernet, InetAddress.ofLiteral("1.1.1.1"),
                12, 200, Long.MAX_VALUE, () -> false, unexpected));
    }

    @Test
    void cgnatEvidencePrefersTheRouteThatReachedThePublicBoundary() {
        List<Ip> reached = List.of(Ip.parse("192.168.1.1"), Ip.parse("8.8.8.8"));
        List<Ip> longer = List.of(Ip.parse("192.168.1.1"), Ip.parse("10.0.0.1"), Ip.parse("100.64.0.1"));
        assertEquals(reached, WanValidator.deeper(longer, reached));
        assertEquals(reached, WanValidator.deeper(reached, longer));
        assertEquals(longer, WanValidator.deeper(List.of(Ip.parse("192.168.1.1")), longer));
        assertEquals(reached, WanValidator.deeper(reached, List.of()));
    }

    @Test
    void destinationAffinityLendsTheEchoRouteToTheFlowsOfThatDestination() {
        InetAddress a = InetAddress.ofLiteral("203.0.113.1"), b = InetAddress.ofLiteral("203.0.113.2"), c = InetAddress.ofLiteral("203.0.113.3");
        Ip viaA = Ip.parse("8.8.8.8"), viaB = Ip.parse("9.9.9.9"), viaC = Ip.parse("1.1.1.1");
        InetSocketAddress toA = new InetSocketAddress(a, 3478), toB = new InetSocketAddress(b, 3478), toC = new InetSocketAddress(c, 3478);
        Map<Integer, InetSocketAddress> destinations = new HashMap<>();
        List<WanValidator.Trace> traces = new ArrayList<>();
        // DOCE FLUJOS SOBRE TRES DESTINOS: CADA DESTINO SIEMPRE SALE POR SU PROPIA IP PUBLICA (NUEVE COINCIDENCIAS)
        for (int port = 40000; port < 40012; port++) {
            InetSocketAddress destination = port % 3 == 0 ? toA : port % 3 == 1 ? toB : toC;
            destinations.put(port, destination);
            traces.add(new WanValidator.Trace(port, destination == toA ? viaA : destination == toB ? viaB : viaC, List.of()));
        }
        traces.add(new WanValidator.Trace(0, null, List.of(Ip.parse("192.168.1.1"))));
        Map<InetAddress, List<Ip>> echoes = Map.of(a, List.of(Ip.parse("192.168.1.1")), b, List.of(Ip.parse("192.168.2.1")));
        assertEquals(Boolean.TRUE, WanValidator.associate(traces, destinations, sameRound(destinations), echoes, null));
        assertEquals(4, traces.stream().filter(trace -> viaA.equals(trace.publicIp()) && trace.hops().equals(List.of(Ip.parse("192.168.1.1")))).count());
        assertEquals(4, traces.stream().filter(trace -> viaB.equals(trace.publicIp()) && trace.hops().equals(List.of(Ip.parse("192.168.2.1")))).count());
        assertTrue(traces.stream().filter(trace -> viaC.equals(trace.publicIp())).allMatch(trace -> trace.hops().isEmpty()), "no echo route for that destination");
        assertEquals(1, traces.stream().filter(trace -> trace.port() == 0).count(), "the plain echo trace is kept");
    }

    @Test
    void perFlowBalancingOrScarceEvidenceNeverLendsEchoRoutes() {
        InetAddress a = InetAddress.ofLiteral("203.0.113.1"), b = InetAddress.ofLiteral("203.0.113.2");
        Ip viaA = Ip.parse("8.8.8.8"), viaB = Ip.parse("9.9.9.9");
        InetSocketAddress toA = new InetSocketAddress(a, 3478), toB = new InetSocketAddress(b, 3478);
        Map<InetAddress, List<Ip>> echoes = Map.of(a, List.of(Ip.parse("192.168.1.1")), b, List.of(Ip.parse("192.168.2.1")));
        // CADA DESTINO ALTERNA IP PUBLICAS ENTRE SUS FLUJOS: REPARTO POR FLUJO
        Map<Integer, InetSocketAddress> destinations = new HashMap<>();
        List<WanValidator.Trace> traces = new ArrayList<>();
        for (int port = 40000; port < 40024; port++) {
            destinations.put(port, port % 2 == 0 ? toA : toB);
            traces.add(new WanValidator.Trace(port, port % 4 < 2 ? viaA : viaB, List.of()));
        }
        assertEquals(Boolean.FALSE, WanValidator.associate(traces, destinations, sameRound(destinations), echoes, Boolean.TRUE));
        assertTrue(traces.stream().allMatch(trace -> trace.hops().isEmpty()));
        // UN FLUJO VIEJO FIJADO A OTRA WAN NI CUENTA NI HEREDA LA RUTA DE LA ASIGNACION VIGENTE
        Map<Integer, InetSocketAddress> aged = new HashMap<>();
        Map<Integer, Long> generations = new HashMap<>();
        List<WanValidator.Trace> drifted = new ArrayList<>();
        for (int port = 40000; port < 40024; port++) {
            aged.put(port, port % 2 == 0 ? toA : toB);
            generations.put(port, port == 40002 ? 1L : 2L);
            drifted.add(new WanValidator.Trace(port, port == 40002 ? viaB : port % 2 == 0 ? viaA : viaB, List.of()));
        }
        assertEquals(Boolean.TRUE, WanValidator.associate(drifted, aged, generations, echoes, null));
        assertTrue(drifted.stream().filter(trace -> trace.port() == 40002).allMatch(trace -> trace.hops().isEmpty()));
        assertEquals(11, drifted.stream().filter(trace -> viaA.equals(trace.publicIp()) && trace.hops().equals(List.of(Ip.parse("192.168.1.1")))).count());
        assertEquals(12, drifted.stream().filter(trace -> viaB.equals(trace.publicIp()) && trace.hops().equals(List.of(Ip.parse("192.168.2.1")))).count());
        // DOS DESTINOS CON DOS FLUJOS CADA UNO SON SOLO DOS COINCIDENCIAS: SIN VEREDICTO PREVIO NO HAY EMPAREJAMIENTO
        Map<Integer, InetSocketAddress> few = Map.of(40000, toA, 40001, toA, 40002, toB, 40003, toB);
        List<WanValidator.Trace> scarce = new ArrayList<>(List.of(new WanValidator.Trace(40000, viaA, List.of()), new WanValidator.Trace(40001, viaA, List.of()),
                new WanValidator.Trace(40002, viaB, List.of()), new WanValidator.Trace(40003, viaB, List.of())));
        assertNull(WanValidator.associate(scarce, few, sameRound(few), echoes, null));
        assertTrue(scarce.stream().allMatch(trace -> trace.hops().isEmpty()));
        // CON EL VEREDICTO ANTERIOR, LA MISMA EVIDENCIA ESCASA SI EMPAREJA
        assertEquals(Boolean.TRUE, WanValidator.associate(scarce, few, sameRound(few), echoes, Boolean.TRUE));
        assertTrue(scarce.stream().allMatch(trace -> !trace.hops().isEmpty()));
        // FLUJOS DE RONDAS DISTINTAS NO SE COMPARAN: SIN PAREJAS DE LA MISMA RONDA SE CONSERVA EL VEREDICTO ANTERIOR
        Map<Integer, Long> scattered = new HashMap<>();
        List<WanValidator.Trace> mixed = new ArrayList<>();
        for (int port = 40000; port < 40024; port++) {
            scattered.put(port, (long) port);
            mixed.add(new WanValidator.Trace(port, port % 4 < 2 ? viaA : viaB, List.of()));
        }
        assertNull(WanValidator.associate(mixed, destinations, scattered, echoes, null));
        assertEquals(Boolean.FALSE, WanValidator.associate(mixed, destinations, scattered, echoes, Boolean.FALSE));
        assertTrue(mixed.stream().allMatch(trace -> trace.hops().isEmpty()));
        // LA MISMA IP EN DOS PUERTOS QUE SALEN POR WAN DISTINTAS SIGUE SIENDO AFINIDAD POR DESTINO, PERO SU ECO NO SE EMPAREJA
        InetSocketAddress toA443 = new InetSocketAddress(a, 443);
        Map<Integer, InetSocketAddress> ports = new HashMap<>();
        List<WanValidator.Trace> split = new ArrayList<>();
        for (int port = 40000; port < 40024; port++) {
            InetSocketAddress destination = port % 3 == 0 ? toA : port % 3 == 1 ? toA443 : toB;
            ports.put(port, destination);
            split.add(new WanValidator.Trace(port, destination == toB ? viaB : destination == toA ? viaA : Ip.parse("1.1.1.1"), List.of()));
        }
        assertEquals(Boolean.TRUE, WanValidator.associate(split, ports, sameRound(ports), echoes, null));
        assertTrue(split.stream().filter(trace -> !viaB.equals(trace.publicIp())).allMatch(trace -> trace.hops().isEmpty()));
        assertEquals(8, split.stream().filter(trace -> viaB.equals(trace.publicIp()) && trace.hops().equals(List.of(Ip.parse("192.168.2.1")))).count());
    }

    @Test
    void aPlainNetworkPairsItsPublicIpWithTheLanRootThroughTheGateway() {
        Wan.Connection plain = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
        Device router = new Device(Ip.parse("192.168.1.1"), null, true, null, null);
        Segment root = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router", Segment.Kind.PRIMARY_DHCP,
                Segment.Layout.CHAIN, 0, List.of(router), "", "");
        NetworkMap.Frame frame = new NetworkMap.Frame(List.of(root), Set.of());
        WanValidator.Branch gateway = new WanValidator.Branch(router.ip(), root.id());
        assertEquals(gateway, WanValidator.correlate(frame, plain, List.of(router.ip())), "the gateway is the only private hop");
        assertEquals(gateway, WanValidator.correlate(frame, plain, List.of()), "a silent trace exits through the root's own router");
        Segment unswept = new Segment(root.id(), "", root.anchor(), "Router", root.kind(), root.layout(), 0, List.of(), "", "");
        assertNull(WanValidator.correlate(new NetworkMap.Frame(List.of(unswept), Set.of()), plain, List.of()),
                "a silent trace needs the gateway as a device of the root");
        assertNull(WanValidator.correlate(frame, plain, List.of(router.ip(), Ip.parse("192.168.50.1"))), "deeper unmatched hops stay branchless");
        Segment branch = new Segment("path:7:wan", root.id(), Ip.parse("192.168.2.1"), "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 1,
                List.of(new Device(Ip.parse("192.168.2.1"), null, true, null, null)), "", "");
        assertNull(WanValidator.correlate(new NetworkMap.Frame(List.of(root, branch), Set.of()), plain, List.of(router.ip())),
                "a map with deeper routes never credits the gateway with a flow whose trace stopped there");
        Segment vpn = new Segment("vpn:59:vpn", "", Prefix.parse("192.168.0.0/24"), "VPN", Segment.Kind.VPN, Segment.Layout.CHAIN, 100,
                List.of(new Device(Ip.parse("192.168.0.1"), null, true, null, null)), "", "");
        assertNull(WanValidator.correlate(new NetworkMap.Frame(List.of(vpn), Set.of()),
                new Wan.Connection("VPN", "{vpn}", 59, Ip.parse("192.168.0.90"), null), List.of(Ip.parse("192.168.0.1"))));
        try (WanValidator validator = new WanValidator()) {
            List<Wan> wans = validator.ingest(new WanValidator.Round(List.of(plain), List.of(new WanValidator.Sample(plain,
                    List.of(new WanValidator.Trace(41001, Ip.parse("8.8.8.8"), List.of(router.ip()))), List.of(), List.of(), 24, 24, 3))), frame, 100)
                    .getFirst().wans();
            assertEquals(List.of(new Wan(plain, router.ip(), root.id(), Ip.parse("8.8.8.8"), 1, 1, 100)), wans);
        }
    }

    private static Map<Integer, Long> sameRound(Map<Integer, InetSocketAddress> destinations) {
        Map<Integer, Long> born = new HashMap<>();
        for (Integer port: destinations.keySet()) born.put(port, 7L);
        return born;
    }

    @Test
    void endpointsPreferOneAddressPerServiceAndCapAtTwelveDestinations() {
        ConcurrentMap<String, Integer> numbers = new ConcurrentHashMap<>();
        AtomicInteger next = new AtomicInteger(1);
        List<InetSocketAddress> endpoints = WanValidator.endpoints(2000, () -> true, host -> {
            int number = numbers.computeIfAbsent(host, ignored -> next.getAndIncrement());
            return new InetAddress[]{InetAddress.ofLiteral("8.8.8." + number), InetAddress.ofLiteral("9.9.9." + number)};
        });
        assertEquals(12, endpoints.size());
        assertEquals(12, endpoints.stream().distinct().count());
        assertTrue(endpoints.stream().allMatch(endpoint -> endpoint.getAddress().getHostAddress().startsWith("8.8.8.")),
                "second addresses only enter after every service contributed one");
        assertEquals(1, endpoints.stream().filter(endpoint -> endpoint.getPort() == 443).count(), "the same host on another port is another destination");
        assertEquals(InetSocketAddress.class, endpoints.getFirst().getClass());
        assertEquals(3478, endpoints.getFirst().getPort());
        assertTrue(endpoints.stream().anyMatch(endpoint -> endpoint.getPort() == 19302));
    }

    private static long publics(WanValidator.Sample sample) {
        return sample.traces().stream().map(WanValidator.Trace::publicIp).filter(Objects::nonNull).distinct().count();
    }

    private static WanValidator.Sample probe(List<InetSocketAddress> endpoints, int timeout, BooleanSupplier current) {
        List<WanValidator.Flow> flows = new ArrayList<>();
        try {
            return WanValidator.probe(CONNECTION, endpoints, timeout, Long.MAX_VALUE, current, flows, null);
        } finally {
            for (WanValidator.Flow flow: flows) flow.channel.close();
        }
    }

    private static Wan wan(Wan.Connection connection, String publicIp, int flows) {
        return new Wan(connection, null, "", Ip.parse(publicIp), flows, 1, 1);
    }

    private static long budget() {
        return System.nanoTime() + 12_000_000_000L;
    }

    private static Adapter adapter(int ifIndex, int ifType, String ip, String gateway) {
        return adapter(ifIndex, ifType, gateway, List.of(ip));
    }

    private static Adapter adapter(int ifIndex, int ifType, String gateway, List<String> ips) {
        return new Adapter("NIC " + ifIndex, "NIC " + ifIndex, Mac.parse("AA:BB:CC:DD:EE:FF"), "{" + ifIndex + "}",
                Adapter.category(ifType, "NIC " + ifIndex), true, ifType, ifIndex, ifIndex, 1_000_000_000L,
                1_000_000_000L, 1500, 1500, 10, 10, true, Ip.parse(gateway), "", ips.stream()
                .map(ip -> new AssignedIp(Ip.parse(ip), 24, 4, 0, 0)).toList(), List.of(), List.of(), List.of(), Ip.parse(gateway), null, false, false);
    }

    private static byte[] quote() {
        byte[] bytes = new byte[56];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);
        b.put(0, (byte) 0x45).putShort(2, (short) bytes.length).put(9, (byte) 1);
        b.position(12);
        b.put(InetAddress.ofLiteral("192.168.100.1").getAddress());
        b.put(20, (byte) 11).put(28, (byte) 0x45).putShort(30, (short) 56).put(37, (byte) 17);
        b.position(40);
        b.put(InetAddress.ofLiteral("192.168.1.20").getAddress()).put(InetAddress.ofLiteral("1.1.1.1").getAddress());
        b.putShort(48, (short) 45000).putShort(50, (short) 3478).putShort(52, (short) 36).putShort(54, (short) 0x6211);
        return bytes;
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
        byte[] address = Ip.parse(ip).bytes();
        for (int i = 0; i < 4; i++) address[i] ^= (byte) (COOKIE >>> (24 - i * 8));
        return responseWithAttribute(transaction, attributeType, 8,
                new byte[]{0, 1, 0, 0, address[0], address[1], address[2], address[3]});
    }

    private static byte[] responseWithAttribute(byte[] transaction, int type, int length, byte[] value) {
        return responseWithAttribute(transaction, type, length, value, 20 + 4 + ((length + 3) & ~3));
    }

    private static byte[] responseWithAttribute(byte[] transaction, int type, int length, byte[] value, int packetLength) {
        int messageLength = Math.max(0, packetLength - 20);
        byte[] packet = new byte[packetLength];
        ByteBuffer buffer = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        buffer.putShort((short) 0x0101).putShort((short) messageLength).putInt(COOKIE).put(transaction);
        if (packet.length >= 24) {
            buffer.putShort((short) type).putShort((short) length);
            buffer.put(value, 0, Math.min(value.length, Math.max(0, packet.length - 24)));
        }
        return packet;
    }

    // SERVIDORES STUN LOCALES: CADA PUERTO DE ORIGEN RECIBE UNA IP PUBLICA SEGUN EL DESTINO O SEGUN SU PROPIO PUERTO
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
        private volatile boolean closed;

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
                DatagramSocket socket = new DatagramSocket(new InetSocketAddress("127.0.0." + (i + 1), 0));
                sockets.add(socket);
                int endpoint = i;
                endpoints.add(new InetSocketAddress((Inet4Address) socket.getLocalAddress(), socket.getLocalPort()));
                sourcePorts.put(endpoint, ConcurrentHashMap.newKeySet());
                transactionIds.put(endpoint, ConcurrentHashMap.newKeySet());
                acceptedPorts.put(endpoint, ConcurrentHashMap.newKeySet());
                Thread worker = new Thread(() -> serve(socket, endpoint), "wan-stun-test-" + i);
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
            while (!closed) {
                try {
                    DatagramPacket request = new DatagramPacket(data, data.length);
                    socket.receive(request);
                    if (request.getLength() < 20) continue;
                    byte[] txid = Arrays.copyOfRange(request.getData(), request.getOffset() + 8, request.getOffset() + 20);
                    int sourcePort = request.getPort();
                    sourcePorts.get(endpoint).add(sourcePort);
                    transactionIds.get(endpoint).add(Arrays.toString(txid));
                    Set<Integer> accepted = acceptedPorts.get(endpoint);
                    boolean reply;
                    synchronized (accepted) {
                        reply = accepted.contains(sourcePort) || acceptedPortsPerDestination > accepted.size() && accepted.add(sourcePort);
                    }
                    if (!reply) continue;
                    byte[] response = response(publicIp(endpoint, sourcePort), txid);
                    socket.send(new DatagramPacket(response, response.length, request.getAddress(), request.getPort()));
                } catch (IOException e) {
                    if (!closed) throw new AssertionError(e);
                }
            }
        }

        private String publicIp(int endpoint, int sourcePort) {
            if (changeBetweenPhases) {
                int phase = requestsByPort.merge(sourcePort, 1, Integer::sum);
                return publicIps.get(Math.min(phase - 1, publicIps.size() - 1));
            }
            if (!bySourcePort) return publicIps.get(endpoint);
            return assignedIps.computeIfAbsent(sourcePort, ignored -> publicIps.get(Math.floorMod(nextIp.getAndIncrement(), publicIps.size())));
        }

        @Override
        public void close() {
            closed = true;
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
