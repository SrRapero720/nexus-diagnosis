package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class TopologyVpnPlanTest {
    @Test
    void ipv6OnlyPlansUseKnownTargetsAndNeverEnumerateThePrefix() {
        var vpn = new IphlpAdapter("vpn", "VPN", "", "vpn", 59, 60, 1400, 131, 1, 1000, 1000, 25, 25,
                List.of(), List.of(new IphlpUnicast("fd00::5", 128, 4, 0, 0)), List.of(), List.of(), "", "", false, "", "");
        var routes = List.of(new IphlpRoute("fd00::", 64, "::", 60, 1, false),
                new IphlpRoute("fd00::9", 128, "::", 60, 1, false));
        var plans = Topology.vpnV6Plans(vpn, routes, List.of("fd00::/64", "fd00::8/128"), List.of(),
                List.of(new Iphlp.Neighbor(22, "fd00::10", "78:20:51:11:22:33", 5)));
        var ips = plans.stream().flatMap(plan -> plan.hosts().stream()).map(TopologyHost::ip).toList();
        assertEquals(2, ips.size());
        assertTrue(ips.stream().anyMatch(ip -> IpTools.sameIp(ip, "fd00::8")));
        assertTrue(ips.stream().anyMatch(ip -> IpTools.sameIp(ip, "fd00::9")));
        assertFalse(ips.stream().anyMatch(ip -> IpTools.sameIp(ip, "fd00::10")));
        assertTrue(plans.stream().flatMap(plan -> plan.hosts().stream()).allMatch(host -> host.mac().isBlank()));
        assertTrue(Topology.vpnV6Plans(vpn, List.of(), List.of("fd00::/64"), List.of(), List.of()).isEmpty());
    }

    @Test
    void peerAndCarrierPrivateRangesNeverBecomeAutomaticScanWindows() {
        var vpn = adapter();
        var old = new TopologySubnet("vpn:59:vpn:net:172.31.1.0/24", "vpn:59:vpn", "172.31.1.0/24", "Router VPN",
                Topology.Kind.UPSTREAM_ROUTER, Topology.Layout.CHAIN, 1, List.of(new TopologyHost("172.31.1.1", "", true, "", "")), "", "");
        var routes = List.of(new IphlpRoute("0.0.0.0", 0, "0.0.0.0", 59, 1, false),
                new IphlpRoute("172.31.0.1", 32, "0.0.0.0", 59, 1, false),
                new IphlpRoute("192.168.0.201", 32, "0.0.0.0", 59, 1, false));
        var plans = Topology.vpnPlans(vpn, routes, List.of("192.168.0.0/24"), List.of(old), "172.31.0.1");
        assertEquals(List.of("192.168.0.0/24"), plans.stream().map(TopologySubnet::cidr).toList());
        assertEquals(Topology.Kind.LAN, plans.getFirst().kind());
        assertEquals("192.168.0.1", plans.getFirst().detail());
    }

    @Test
    void anExplicitPrivateLanCanUse172Or10WithoutBeingConfusedWithCarrierHops() {
        var plans = Topology.vpnPlans(adapter(), List.of(new IphlpRoute("10.10.1.0", 24, "0.0.0.0", 59, 1, false)),
                List.of("172.31.1.0/24"), List.of(), "172.31.0.1");
        assertEquals(2, plans.size());
        assertTrue(plans.stream().allMatch(node -> node.kind() == Topology.Kind.LAN));
        assertEquals(List.of("172.31.1.0/24", "10.10.1.0/24"), plans.stream().map(TopologySubnet::cidr).toList());
    }

    @Test
    void deviceScanKeepsAllCoreWanWindowsWithTheirIdentityAndParent() {
        String parent = "vpn:59:vpn";
        var first = new TopologySubnet("path:59:192.168.0.201:0.0.0.0/192.168.100.1", parent,
                "192.168.100.0/24", "VPN-WAN0", Topology.Kind.WAN, Topology.Layout.BRANCH, 10,
                List.of(new TopologyHost("192.168.100.1", "", true, "", "")), "", "192.168.100.1");
        var second = new TopologySubnet("path:59:192.168.0.201:0.0.0.0/192.168.100.1/192.168.1.1", first.id(),
                "192.168.1.0/24", "VPN-WAN1", Topology.Kind.WAN, Topology.Layout.CHAIN, 11,
                List.of(new TopologyHost("192.168.1.1", "", true, "", "")), "", "192.168.1.1");
        var third = new TopologySubnet("path:59:192.168.0.201:0.0.0.0/192.168.2.1", parent,
                "192.168.2.0/24", "VPN-WAN2", Topology.Kind.WAN, Topology.Layout.BRANCH, 12,
                List.of(new TopologyHost("192.168.2.1", "", true, "", "")), "", "192.168.2.1");
        var plans = Topology.vpnPlans(adapter(), List.of(), List.of("192.168.0.0/24"),
                List.of(first, second, third), "172.31.0.1");
        assertEquals(List.of(first, second, third), plans.subList(1, plans.size()));
    }

    private static IphlpAdapter adapter() {
        return new IphlpAdapter("vpn", "PPTP", "", "vpn", 59, 59, 1400, 23, 1, 1000, 1000, 25, 25,
                List.of(new IphlpUnicast("192.168.0.201", 32, 4, 0, 0)), List.of(), List.of("192.168.0.1"), List.of(), "0.0.0.0", "", false, "", "");
    }
}
