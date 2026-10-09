package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class TopologyWanTest {
    private static final MultiWan.Candidate SOURCE = new MultiWan.Candidate("Ethernet", "guid-12", 12,
            "192.168.1.20", "192.168.1.1");
    private static final List<Topology.OnLink> LINKS = List.of(new Topology.OnLink(12, SOURCE.localIp(), 24));

    @Test
    void branchesKeepStableIdentityAndAttachToTheActualFork() {
        List<List<String>> paths = List.of(List.of("192.168.5.1", "192.168.3.1"),
                List.of("192.168.5.1", "192.168.0.1"), List.of("192.168.5.1", "192.168.2.1"));
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, paths, LINKS);
        TopologySubnet trunk = nodes.getFirst();
        assertEquals(Topology.Kind.UPSTREAM_ROUTER, trunk.kind());
        assertEquals("lan:12:192.168.1.0/24", trunk.parentId());
        assertEquals(List.of("WAN 0", "WAN 1", "WAN 2"), nodes.subList(1, 4).stream().map(TopologySubnet::label).toList());
        assertTrue(nodes.subList(1, 4).stream().allMatch(node -> node.parentId().equals(trunk.id())
                && node.kind() == Topology.Kind.WAN && node.layout() == Topology.Layout.BRANCH));
        assertTrue(nodes.stream().allMatch(node -> node.cidr().endsWith("/24")));
        List<List<String>> reversed = new ArrayList<>(paths);
        Collections.reverse(reversed);
        assertEquals(identities(nodes), identities(Topology.planPaths(SOURCE, reversed, LINKS)));
        assertEquals(nodes, Topology.planPaths(SOURCE, reversed, LINKS));
    }

    @Test
    void aSinglePathStaysAChainAndCarrierHopsNeverBecomeWindows() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE,
                List.of(List.of("192.168.0.1", "100.64.0.1", "192.168.3.1")), LINKS);
        assertEquals(1, nodes.size());
        assertEquals(Topology.Kind.ONT, nodes.getFirst().kind());
        assertEquals(Topology.Layout.CHAIN, nodes.getFirst().layout());
        assertEquals("192.168.0.0/24", nodes.getFirst().cidr());
        assertTrue(Topology.planPaths(SOURCE, List.of(List.of("10.0.0.1", "192.168.3.1")), LINKS).isEmpty());
        assertTrue(Topology.planPaths(SOURCE, List.of(List.of("8.8.8.8")), LINKS).isEmpty());
    }

    @Test
    void knownMasksAreReportedWithoutTurningARegionalGuessIntoAnActualPrefix() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, List.of(List.of("192.168.0.1")),
                List.of(new Topology.OnLink(12, SOURCE.localIp(), 16)));
        assertEquals("192.168.0.0/16", nodes.getFirst().cidr());
        assertEquals("192.168.0.0/24", Topology.planPaths(SOURCE, List.of(List.of("192.168.0.1")), LINKS).getFirst().cidr());
    }

    @Test
    void repeatedPrivateWanForksAreObservedWithoutInventingTheirMasks() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, List.of(
                List.of("192.168.1.2", "10.23.0.1"),
                List.of("192.168.1.2", "172.22.0.1")), LINKS);

        assertEquals(List.of("192.168.1.0/24", "10.23.0.1", "172.22.0.1"),
                nodes.stream().map(TopologySubnet::cidr).toList());
        assertEquals(List.of(Topology.Kind.UPSTREAM_ROUTER, Topology.Kind.WAN, Topology.Kind.WAN),
                nodes.stream().map(TopologySubnet::kind).toList());
        assertEquals(List.of("10.23.0.1", "172.22.0.1"),
                nodes.subList(1, 3).stream().map(TopologySubnet::cidr).toList());
        assertTrue(nodes.subList(1, 3).stream().allMatch(node -> !node.cidr().contains("/")));
        assertTrue(nodes.subList(1, 3).stream().allMatch(node -> node.coverage().contains("No se sondeó")));

        List<TopologySubnet> lone = Topology.planPaths(SOURCE,
                List.of(List.of("192.168.1.2", "10.23.0.1")), LINKS);
        assertTrue(lone.stream().noneMatch(node -> node.cidr().equals("10.23.0.1")));

        List<TopologySubnet> gatewayFork = Topology.planPaths(SOURCE, List.of(
                List.of(SOURCE.gateway(), "10.23.0.1"),
                List.of(SOURCE.gateway(), "172.22.0.1")), LINKS);
        assertEquals(List.of("10.23.0.1", "172.22.0.1"), gatewayFork.stream()
                .map(node -> node.hosts().getFirst().ip()).toList());
        assertTrue(gatewayFork.stream().allMatch(node -> node.parentId().equals("lan:12:192.168.1.0/24")));
        assertTrue(gatewayFork.stream().allMatch(node -> node.kind() == Topology.Kind.WAN
                && !node.cidr().contains("/") && node.coverage().contains("No se sondeó")));
        assertTrue(Topology.planPaths(SOURCE, List.of(List.of(SOURCE.gateway(), "10.23.0.1")), LINKS).isEmpty());
        assertTrue(Topology.planPaths(SOURCE, List.of(
                List.of(SOURCE.gateway(), "100.64.0.1", "10.23.0.1"),
                List.of(SOURCE.gateway(), "1.1.1.1", "172.22.0.1")), LINKS).isEmpty());
    }

    @Test
    void unknownPrivateTerminalDoesNotHideTheLastConfirmedRouter() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE,
                List.of(List.of("192.168.0.1", "10.23.0.1")), LINKS);

        assertEquals(1, nodes.size());
        assertEquals("192.168.0.1", nodes.getFirst().hosts().getFirst().ip());
        assertEquals(Topology.Kind.ONT, nodes.getFirst().kind());
    }

    @Test
    void privateWanForksAreNotScannedAsIfTheirMasksWereKnown() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, List.of(
                List.of("192.168.1.2", "10.23.0.1"),
                List.of("192.168.1.2", "172.22.0.1")), LINKS);
        AtomicInteger probes = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream(SOURCE.localIp(), SOURCE.gateway(), nodes, LINKS,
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
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, List.of(
                List.of(SOURCE.gateway(), "10.23.0.1"),
                List.of(SOURCE.gateway(), "192.168.2.1")), LINKS);
        AtomicInteger probes = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream(SOURCE.localIp(), SOURCE.gateway(), nodes, LINKS,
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
            assertEquals(List.of("10.23.0.1", "192.168.2.0/24"), scanned.stream().map(TopologySubnet::cidr).toList());
            assertEquals(1, scanned.getFirst().hosts().size());
            assertEquals(254, scanned.getLast().hosts().size());
        }
    }

    @Test
    void upstreamWindowLimitLeavesTheNinthRouterUnscanned() {
        List<String> path = new ArrayList<>();
        for (int octet = 10; octet < 19; octet++) path.add("192.168." + octet + ".1");
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, List.of(path), LINKS);
        AtomicInteger icmp = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(16)) {
            List<TopologySubnet> scanned = Topology.scanUpstream(SOURCE.localIp(), SOURCE.gateway(), nodes, LINKS,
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
            assertEquals(List.of("192.168.18.1"), scanned.getLast().hosts().stream()
                    .map(TopologyHost::ip).toList());
            assertTrue(scanned.getLast().coverage().contains("límite de 8 ventanas"));
        }
    }

    @Test
    void twoMatchingTracesRetainOnlyStablePrivateHops() {
        AtomicInteger passes = new AtomicInteger();
        MultiWan.Route path = MultiWan.observeRoute(SOURCE, "1.1.1.1", 12, 200,
                System.nanoTime() + 2_000_000_000L, () -> true, (source, destination, ttl, timeout) -> {
                    assertEquals(SOURCE.localIp(), source.getHostAddress());
                    assertTrue(timeout > 0 && timeout <= 200);
                    if (ttl == 1) passes.incrementAndGet();
                    String ip = switch (ttl) {
                        case 1 -> SOURCE.gateway();
                        case 2 -> "192.168.0.1";
                        case 3 -> "100.64.0.1";
                        default -> "203.0.113.1";
                    };
                    return new IcmpEcho.Reply(11013, IpTools.parseIp(ip), 1);
                });
        assertEquals(2, passes.get());
        assertEquals(List.of(SOURCE.gateway(), "192.168.0.1"), path.observation().privateHops());
        assertEquals("203.0.113.1", path.raw().getLast());
        assertTrue(path.observation().publicIp().isEmpty(), "ICMP must not claim a UDP public mapping");

        passes.set(0);
        MultiWan.Route unstable = MultiWan.observeRoute(SOURCE, "1.1.1.1", 12, 200,
                System.nanoTime() + 2_000_000_000L, () -> true, (source, destination, ttl, timeout) -> {
                    if (ttl == 1) passes.incrementAndGet();
                    String ip = ttl == 1 ? SOURCE.gateway() : ttl == 2
                            ? passes.get() == 1 ? "192.168.0.1" : "192.168.2.1" : "1.1.1.1";
                    return new IcmpEcho.Reply(ttl == 3 ? 0 : 11013, IpTools.parseIp(ip), 1);
                });
        assertEquals(List.of(SOURCE.gateway()), unstable.observation().privateHops());
    }

    @Test
    void cancelledAndExpiredTracesNeverStartNewProbes() {
        Topology.EchoProbe unexpected = (source, target, ttl, timeout) -> { fail("probe after deadline/cancellation"); return null; };
        assertTrue(MultiWan.observeRoute(SOURCE, "1.1.1.1", 12, 200, System.nanoTime() - 1,
                () -> true, unexpected).observation().privateHops().isEmpty());
        assertThrows(CancellationException.class, () -> MultiWan.observeRoute(SOURCE, "1.1.1.1",
                12, 200, Long.MAX_VALUE, () -> false, unexpected));
    }

    @Test
    void devicesStayInsideTheirObservedWindowAndSharedWanRangesAreNotGuessed() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE,
                List.of(List.of("192.168.0.1"), List.of("192.168.2.1")), LINKS);
        AtomicInteger probes = new AtomicInteger();
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream(SOURCE.localIp(), SOURCE.gateway(), nodes, LINKS,
                    (source, destination, ttl, timeout) -> {
                        probes.incrementAndGet();
                        String ip = destination.getHostAddress();
                        return ip.endsWith(".10") ? new IcmpEcho.Reply(0, destination, 1)
                                : new IcmpEcho.Reply(11010, null, -1);
                    }, (source, destination, timeout) -> new IcmpEcho.RouteReply(null, List.of()),
                    (source, destination, port, timeout) -> false, pool, 100, 100);
            assertEquals(508, probes.get());
            assertEquals(List.of("192.168.0.1", "192.168.0.10"), scanned.get(0).hosts().stream().map(TopologyHost::ip).toList());
            assertEquals(List.of("192.168.2.1", "192.168.2.10"), scanned.get(1).hosts().stream().map(TopologyHost::ip).toList());
            assertTrue(scanned.stream().allMatch(node -> node.coverage().contains("se desconoce la máscara remota")));

            probes.set(0);
            List<TopologySubnet> overlapping = Topology.planPaths(SOURCE,
                    List.of(List.of("192.168.0.1"), List.of("192.168.0.254")), LINKS);
            List<TopologySubnet> ambiguous = Topology.scanUpstream(SOURCE.localIp(), SOURCE.gateway(), overlapping, LINKS,
                    (source, destination, ttl, timeout) -> { probes.incrementAndGet(); return null; },
                    (source, destination, timeout) -> { fail("no attribution across overlapping WANs"); return null; },
                    (source, destination, port, timeout) -> { fail("no scan across overlapping WANs"); return false; }, pool, 100, 100);
            assertEquals(0, probes.get());
            assertTrue(ambiguous.stream().allMatch(node -> node.hosts().size() == 1 && node.coverage().contains("Rango compartido")));
        }
    }

    @Test
    void remoteMacsRemainUnknownAndLocalFamilyMatchesAreOnlyAnnotated() {
        List<TopologySubnet> nodes = Topology.planPaths(SOURCE, List.of(List.of("192.168.0.1")), LINKS);
        List<Iphlp.Neighbor> neighbors = List.of(
                new Iphlp.Neighbor(12, SOURCE.gateway(), "00:11:22:33:44:10", 5),
                new Iphlp.Neighbor(12, "192.168.0.1", "00:11:22:33:44:11", 5));
        assertEquals("", Topology.withLocalMacs(nodes, SOURCE, LINKS, neighbors).getFirst().hosts().getFirst().mac());
        List<Topology.OnLink> wide = List.of(new Topology.OnLink(12, SOURCE.localIp(), 16));
        TopologySubnet observed = Topology.withLocalMacs(nodes, SOURCE, wide, neighbors).getFirst();
        assertEquals("00:11:22:33:44:11", observed.hosts().getFirst().mac());
        assertTrue(observed.coverage().contains("indicio de familia, no identidad confirmada"));
        assertEquals(nodes.getFirst().id(), observed.id());
        assertEquals("", Topology.withLocalMacs(nodes, SOURCE, wide,
                List.of(new Iphlp.Neighbor(13, "192.168.0.1", "00:11:22:33:44:11", 5)))
                .getFirst().hosts().getFirst().mac());
    }

    private static Map<String, String> identities(List<TopologySubnet> nodes) {
        return nodes.stream().collect(Collectors.toMap(node -> node.hosts().getFirst().ip(), TopologySubnet::id));
    }
}
