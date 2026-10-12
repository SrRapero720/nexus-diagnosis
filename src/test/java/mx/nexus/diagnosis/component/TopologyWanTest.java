package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.data.Neighbor;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.AssignedIp;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class TopologyWanTest {
    private static final Wan.Connection SOURCE = new Wan.Connection("Ethernet", "guid-12", 12,
            Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
    private static final Ip LOCAL = SOURCE.source(), GATEWAY = SOURCE.gateway();
    private static final Prefix NETWORK = new Prefix(LOCAL, 24);
    private static final Adapter NIC = new Adapter("Ethernet", "Ethernet", Mac.parse("AA:BB:CC:DD:EE:12"), "guid-12",
            Adapter.Category.ETHERNET, true, 6, 12, 12, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true, GATEWAY, "",
            List.of(new AssignedIp(LOCAL, 24, 4, 3, 3)), List.of(), List.of(), List.of(), GATEWAY, null, false, false);

    @Test
    void branchesKeepStableIdentityAndAttachToTheActualFork() {
        List<List<Ip>> paths = List.of(ips("192.168.5.1", "192.168.3.1"),
                ips("192.168.5.1", "192.168.0.1"), ips("192.168.5.1", "192.168.2.1"));
        List<Segment> nodes = Topology.planPaths(SOURCE, paths, NETWORK);
        Segment trunk = nodes.getFirst();
        assertEquals(Segment.Kind.UPSTREAM_ROUTER, trunk.kind());
        assertEquals("lan:12:192.168.1.0/24", trunk.parentId());
        assertEquals(List.of("WAN 0", "WAN 1", "WAN 2"), nodes.subList(1, 4).stream().map(Segment::label).toList());
        assertTrue(nodes.subList(1, 4).stream().allMatch(node -> node.parentId().equals(trunk.id())
                && node.kind() == Segment.Kind.WAN && node.layout() == Segment.Layout.BRANCH));
        assertTrue(nodes.stream().allMatch(node -> node.anchor().text().endsWith("/24")));
        List<List<Ip>> reversed = new ArrayList<>(paths);
        Collections.reverse(reversed);
        assertEquals(identities(nodes), identities(Topology.planPaths(SOURCE, reversed, NETWORK)));
        assertEquals(nodes, Topology.planPaths(SOURCE, reversed, NETWORK));
    }

    @Test
    void aSinglePathStaysAChainAndCarrierHopsNeverBecomeWindows() {
        List<Segment> nodes = Topology.planPaths(SOURCE,
                List.of(ips("192.168.0.1", "100.64.0.1", "192.168.3.1")), NETWORK);
        assertEquals(1, nodes.size());
        assertEquals(Segment.Kind.ONT, nodes.getFirst().kind());
        assertEquals(Segment.Layout.CHAIN, nodes.getFirst().layout());
        assertEquals("192.168.0.0/24", nodes.getFirst().anchor().text());
        assertTrue(Topology.planPaths(SOURCE, List.of(ips("10.0.0.1", "192.168.3.1")), NETWORK).isEmpty());
        assertTrue(Topology.planPaths(SOURCE, List.of(ips("8.8.8.8")), NETWORK).isEmpty());
    }

    @Test
    void knownMasksAreReportedWithoutTurningARegionalGuessIntoAnActualPrefix() {
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(ips("192.168.0.1")),
                new Prefix(LOCAL, 16));
        assertEquals("192.168.0.0/16", nodes.getFirst().anchor().text());
        assertEquals("192.168.0.0/24", Topology.planPaths(SOURCE, List.of(ips("192.168.0.1")), NETWORK).getFirst().anchor().text());
    }

    @Test
    void repeatedPrivateWanForksAreObservedWithoutInventingTheirMasks() {
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(
                ips("192.168.1.2", "10.23.0.1"),
                ips("192.168.1.2", "172.22.0.1")), NETWORK);

        assertEquals(List.of("192.168.1.0/24", "10.23.0.1", "172.22.0.1"),
                nodes.stream().map(node -> node.anchor().text()).toList());
        assertEquals(List.of(Segment.Kind.UPSTREAM_ROUTER, Segment.Kind.WAN, Segment.Kind.WAN),
                nodes.stream().map(Segment::kind).toList());
        assertEquals(List.of("10.23.0.1", "172.22.0.1"),
                nodes.subList(1, 3).stream().map(node -> node.anchor().text()).toList());
        assertTrue(nodes.subList(1, 3).stream().allMatch(node -> !node.anchor().text().contains("/")));
        assertTrue(nodes.subList(1, 3).stream().allMatch(node -> node.coverage().contains("No se sondeó")));

        List<Segment> lone = Topology.planPaths(SOURCE,
                List.of(ips("192.168.1.2", "10.23.0.1")), NETWORK);
        assertTrue(lone.stream().noneMatch(node -> node.anchor().text().equals("10.23.0.1")));

        List<Segment> gatewayFork = Topology.planPaths(SOURCE, List.of(
                ips(GATEWAY.text(), "10.23.0.1"),
                ips(GATEWAY.text(), "172.22.0.1")), NETWORK);
        assertEquals(ips("10.23.0.1", "172.22.0.1"), gatewayFork.stream()
                .map(node -> node.devices().getFirst().ip()).toList());
        assertTrue(gatewayFork.stream().allMatch(node -> node.parentId().equals("lan:12:192.168.1.0/24")));
        assertTrue(gatewayFork.stream().allMatch(node -> node.kind() == Segment.Kind.WAN
                && !node.anchor().text().contains("/") && node.coverage().contains("No se sondeó")));
        assertTrue(Topology.planPaths(SOURCE, List.of(ips(GATEWAY.text(), "10.23.0.1")), NETWORK).isEmpty());
        assertTrue(Topology.planPaths(SOURCE, List.of(
                ips(GATEWAY.text(), "100.64.0.1", "10.23.0.1"),
                ips(GATEWAY.text(), "1.1.1.1", "172.22.0.1")), NETWORK).isEmpty());
    }

    @Test
    void unknownPrivateTerminalDoesNotHideTheLastConfirmedRouter() {
        List<Segment> nodes = Topology.planPaths(SOURCE,
                List.of(ips("192.168.0.1", "10.23.0.1")), NETWORK);

        assertEquals(1, nodes.size());
        assertEquals(Ip.parse("192.168.0.1"), nodes.getFirst().devices().getFirst().ip());
        assertEquals(Segment.Kind.ONT, nodes.getFirst().kind());
    }

    @Test
    void privateWanForksAreNotScannedAsIfTheirMasksWereKnown() {
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(
                ips("192.168.1.2", "10.23.0.1"),
                ips("192.168.1.2", "172.22.0.1")), NETWORK);
        AtomicInteger probes = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(NIC),
                    (source, destination, ttl, timeout) -> {
                        probes.incrementAndGet();
                        return new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1);
                    }, (source, destination, timeout) -> new IcmpEcho.RouteReply(null, List.of()),
                    (source, destination, port, timeout) -> false, pool, 100, 100);
            assertEquals(0, probes.get());
            assertTrue(scanned.subList(1, 3).stream().allMatch(node -> node.coverage().contains("No se sondeó")));
        }
    }

    @Test
    void anUnknownPrivateBranchDoesNotSuppressItsScannableSibling() {
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(
                ips(GATEWAY.text(), "10.23.0.1"),
                ips(GATEWAY.text(), "192.168.2.1")), NETWORK);
        AtomicInteger probes = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(NIC),
                    (source, destination, ttl, timeout) -> {
                        assertTrue(destination.getHostAddress().startsWith("192.168.2."));
                        probes.incrementAndGet();
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, (source, destination, timeout) -> {
                        assertEquals("192.168.2.1", destination.getHostAddress());
                        return new IcmpEcho.RouteReply(null, List.of());
                    }, (source, destination, port, timeout) -> { fail("all scanned hosts answered ICMP"); return false; },
                    pool, 100, 100);
            assertEquals(254, probes.get());
            assertEquals(List.of("10.23.0.1", "192.168.2.0/24"), scanned.stream().map(node -> node.anchor().text()).toList());
            assertEquals(1, scanned.getFirst().devices().size());
            assertEquals(254, scanned.getLast().devices().size());
        }
    }

    @Test
    void upstreamWindowLimitLeavesTheNinthRouterUnscanned() {
        List<Ip> path = new ArrayList<>();
        for (int octet = 10; octet < 19; octet++) path.add(Ip.parse("192.168." + octet + ".1"));
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(path), NETWORK);
        AtomicInteger icmp = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(16)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(NIC),
                    (source, destination, ttl, timeout) -> {
                        if (destination.getHostAddress().startsWith("192.168.18."))
                            fail("the ninth WAN window must not be probed");
                        icmp.incrementAndGet();
                        return new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1);
                    }, (source, destination, timeout) -> {
                        if (destination.getHostAddress().startsWith("192.168.18."))
                            fail("the ninth WAN window must not use Record Route");
                        return new IcmpEcho.RouteReply(null, List.of());
                    }, (source, destination, port, timeout) -> {
                        if (destination.getHostAddress().startsWith("192.168.18."))
                            fail("the ninth WAN window must not use TCP probes");
                        return false;
                    }, pool, 100, 100);

            assertEquals(8 * 254, icmp.get());
            assertEquals(9, scanned.size());
            assertEquals(ips("192.168.18.1"), scanned.getLast().devices().stream()
                    .map(Device::ip).toList());
            assertTrue(scanned.getLast().coverage().contains("límite de 8 ventanas"));
        }
    }


    @Test
    void devicesStayInsideTheirObservedWindowAndSharedWanRangesAreNotGuessed() {
        List<Segment> nodes = Topology.planPaths(SOURCE,
                List.of(ips("192.168.0.1"), ips("192.168.2.1")), NETWORK);
        AtomicInteger probes = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(NIC),
                    (source, destination, ttl, timeout) -> {
                        probes.incrementAndGet();
                        String ip = destination.getHostAddress();
                        return ip.endsWith(".10") ? new IcmpEcho.Reply(0, destination, 1)
                                : new IcmpEcho.Reply(11010, null, -1);
                    }, (source, destination, timeout) -> new IcmpEcho.RouteReply(null, List.of()),
                    (source, destination, port, timeout) -> false, pool, 100, 100);
            assertEquals(508, probes.get());
            assertEquals(ips("192.168.0.1", "192.168.0.10"), scanned.get(0).devices().stream().map(Device::ip).toList());
            assertEquals(ips("192.168.2.1", "192.168.2.10"), scanned.get(1).devices().stream().map(Device::ip).toList());
            assertTrue(scanned.stream().allMatch(node -> node.coverage().contains("se desconoce la máscara remota")));

            probes.set(0);
            List<Segment> overlapping = Topology.planPaths(SOURCE,
                    List.of(ips("192.168.0.1"), ips("192.168.0.254")), NETWORK);
            List<Segment> ambiguous = Topology.scanUpstream(LOCAL, GATEWAY, overlapping, List.of(NIC),
                    (source, destination, ttl, timeout) -> { probes.incrementAndGet(); return null; },
                    (source, destination, timeout) -> { fail("no attribution across overlapping WANs"); return null; },
                    (source, destination, port, timeout) -> { fail("no scan across overlapping WANs"); return false; }, pool, 100, 100);
            assertEquals(0, probes.get());
            assertTrue(ambiguous.stream().allMatch(node -> node.devices().size() == 1 && node.coverage().contains("Rango compartido")));
        }
    }
    @Test
    void remoteMacsRemainUnknownAndLocalFamilyMatchesAreOnlyAnnotated() {
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(ips("192.168.0.1")), NETWORK);
        Mac related = Mac.parse("00:11:22:33:44:11");
        List<Neighbor> neighbors = List.of(
                new Neighbor(12, GATEWAY, Mac.parse("00:11:22:33:44:10"), 5),
                new Neighbor(12, Ip.parse("192.168.0.1"), related, 5));
        assertNull(Topology.withLocalMacs(nodes, SOURCE, List.of(NETWORK), neighbors).getFirst().devices().getFirst().mac());
        List<Prefix> wide = List.of(new Prefix(LOCAL, 16));
        Segment observed = Topology.withLocalMacs(nodes, SOURCE, wide, neighbors).getFirst();
        assertEquals(related, observed.devices().getFirst().mac());
        assertTrue(observed.coverage().contains("indicio de familia, no identidad confirmada"));
        assertEquals(nodes.getFirst().id(), observed.id());
        assertNull(Topology.withLocalMacs(nodes, SOURCE, wide,
                List.of(new Neighbor(13, Ip.parse("192.168.0.1"), related, 5)))
                .getFirst().devices().getFirst().mac());
    }

    @Test
    void macFamilyNeedsTheSameFirstFourOctetsAndTwoDistinctUnicastStations() {
        List<Segment> nodes = Topology.planPaths(SOURCE, List.of(ips("192.168.0.1")), NETWORK);
        List<Prefix> wide = List.of(new Prefix(LOCAL, 16));
        for (String[] pair: new String[][]{{"00:11:22:33:44:10", "00:11:22:22:44:11"}, {"00:11:22:33:44:10", "00:11:22:33:44:10"},
                {"01:11:22:33:44:10", "01:11:22:33:44:11"}})
            assertFalse(Topology.withLocalMacs(nodes, SOURCE, wide, List.of(
                    new Neighbor(12, GATEWAY, Mac.parse(pair[0]), 5),
                    new Neighbor(12, Ip.parse("192.168.0.1"), Mac.parse(pair[1]), 5))).getFirst().coverage()
                    .contains("indicio de familia"), String.join(" / ", pair));
    }

    private static List<Ip> ips(String... literals) {
        return Arrays.stream(literals).map(Ip::parse).toList();
    }

    private static Map<Ip, String> identities(List<Segment> nodes) {
        return nodes.stream().collect(Collectors.toMap(node -> node.devices().getFirst().ip(), Segment::id));
    }
}
