package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.data.TopologyHost;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.stream.IntStream;
import static org.junit.jupiter.api.Assertions.*;

class TopologyVpnPlanTest {
    @Test
    void peerAndCarrierPrivateRangesNeverBecomeAutomaticScanWindows() {
        var vpn = adapter();
        var old = new TopologySubnet("vpn:59:vpn:net:172.31.1.0/24", "vpn:59:vpn", "172.31.1.0/24", "Router VPN",
                Topology.Kind.UPSTREAM_ROUTER, Topology.Layout.CHAIN, 1, List.of(new TopologyHost("172.31.1.1", "", true, "", "")), "", "");
        var routes = List.of(new IphlpRoute("0.0.0.0", 0, "0.0.0.0", 59, 1, false),
                new IphlpRoute("172.31.0.1", 32, "0.0.0.0", 59, 1, false),
                new IphlpRoute("192.168.0.201", 32, "0.0.0.0", 59, 1, false));
        var plans = Topology.vpnPlans(vpn, routes, List.of("192.168.0.0/24"), List.of(old),
                List.of(path("172.31.0.1", "172.31.1.1", "192.168.100.1", "10.5.1.1", "192.168.50.1"),
                        path("172.31.0.1", "192.168.1.1", "100.64.0.1")), "172.31.0.1");
        assertEquals(List.of("192.168.0.0/24", "192.168.100.0/24", "192.168.1.0/24"), plans.stream().map(TopologySubnet::cidr).toList());
        assertEquals(Topology.Kind.LAN, plans.getFirst().kind());
        assertEquals("192.168.0.1", plans.getFirst().detail());
        assertTrue(plans.stream().allMatch(node -> node.parentId().equals("vpn:59:vpn")));
        assertTrue(plans.subList(1, plans.size()).stream().allMatch(node -> node.kind() == Topology.Kind.WAN));
    }

    @Test
    void anExplicitPrivateLanCanUse172Or10WithoutBeingConfusedWithCarrierHops() {
        var plans = Topology.vpnPlans(adapter(), List.of(new IphlpRoute("10.10.1.0", 24, "0.0.0.0", 59, 1, false)),
                List.of("172.31.1.0/24"), List.of(), List.of(path("172.31.0.1", "172.31.1.1")), "172.31.0.1");
        assertEquals(2, plans.size());
        assertTrue(plans.stream().allMatch(node -> node.kind() == Topology.Kind.LAN));
        assertEquals(List.of("172.31.1.0/24", "10.10.1.0/24"), plans.stream().map(TopologySubnet::cidr).toList());
    }

    @Test
    void knownWanWindowsSurviveASilentTraceWithoutRestoringAnInferredPeerSubnet() {
        var before = Topology.vpnPlans(adapter(), List.of(), List.of("192.168.0.0/24"), List.of(),
                List.of(path("172.31.0.1", "192.168.100.1", "192.168.1.1")), "172.31.0.1");
        var after = Topology.vpnPlans(adapter(), List.of(), List.of("192.168.0.0/24"), before, List.of(), "172.31.0.1");
        assertEquals(before.stream().map(TopologySubnet::id).toList(), after.stream().map(TopologySubnet::id).toList());
        assertEquals(before.getLast().parentId(), after.getLast().parentId());
    }

    private static List<Traceroute.Hop> path(String... ips) {
        return IntStream.range(0, ips.length).mapToObj(i -> new Traceroute.Hop(i + 1, ips[i], "", true, "1 ms")).toList();
    }
    private static IphlpAdapter adapter() {
        return new IphlpAdapter("vpn", "PPTP", "", "vpn", 59, 59, 1400, 23, 1, 1000, 1000, 25, 25,
                List.of(new IphlpUnicast("192.168.0.201", 32, 4, 0, 0)), List.of(), List.of("192.168.0.1"), List.of(), "0.0.0.0", "", false, "", "");
    }
}
