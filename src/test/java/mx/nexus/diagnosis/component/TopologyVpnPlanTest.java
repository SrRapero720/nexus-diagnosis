package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Neighbor;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class TopologyVpnPlanTest {
    @Test
    void ipv6OnlyPlansUseKnownTargetsAndNeverEnumerateThePrefix() {
        var vpn = new Adapter("vpn", "VPN", null, "vpn", Adapter.category(131, "VPN"), true, 131, 59, 60, 1000, 1000,
                1400, 1400, 25, 25, false, null, "", List.of(), List.of(new AssignedIp(Ip.parse("fd00::5"), 128, 4, 0, 0)),
                List.of(), List.of(), null, null, false, false);
        var routes = List.of(new Route(Prefix.parse("fd00::/64"), Ip.parse("::"), 60, 1, false),
                new Route(Prefix.parse("fd00::9/128"), Ip.parse("::"), 60, 1, false));
        var plans = Topology.vpnV6Plans(vpn, routes, List.of(Prefix.parse("fd00::/64"), Prefix.parse("fd00::8/128")), List.of(),
                List.of(new Neighbor(22, Ip.parse("fd00::10"), Mac.parse("78:20:51:11:22:33"), 5)));
        var ips = plans.stream().flatMap(plan -> plan.devices().stream()).map(Device::ip).toList();
        assertEquals(2, ips.size());
        assertTrue(ips.contains(Ip.parse("fd00::8")));
        assertTrue(ips.contains(Ip.parse("fd00::9")));
        assertFalse(ips.contains(Ip.parse("fd00::10")));
        assertTrue(plans.stream().flatMap(plan -> plan.devices().stream()).allMatch(host -> host.mac() == null));
        assertTrue(Topology.vpnV6Plans(vpn, List.of(), List.of(Prefix.parse("fd00::/64")), List.of(), List.of()).isEmpty());
    }

    @Test
    void peerAndCarrierPrivateRangesNeverBecomeAutomaticScanWindows() {
        var vpn = adapter();
        var old = new Segment("vpn:59:vpn:net:172.31.1.0/24", "vpn:59:vpn", Prefix.parse("172.31.1.0/24"), "Router VPN",
                Segment.Kind.UPSTREAM_ROUTER, Segment.Layout.CHAIN, 1, List.of(new Device(Ip.parse("172.31.1.1"), null, true, null, null)), "", "");
        var routes = List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("0.0.0.0"), 59, 1, false),
                new Route(Prefix.parse("172.31.0.1/32"), Ip.parse("0.0.0.0"), 59, 1, false),
                new Route(Prefix.parse("192.168.0.201/32"), Ip.parse("0.0.0.0"), 59, 1, false));
        var plans = Topology.vpnPlans(vpn, routes, List.of(Prefix.parse("192.168.0.0/24")), List.of(old), Ip.parse("172.31.0.1"));
        assertEquals(List.of("192.168.0.0/24"), plans.stream().map(node -> node.anchor().text()).toList());
        assertEquals(Segment.Kind.LAN, plans.getFirst().kind());
        assertEquals("192.168.0.1", plans.getFirst().detail());
    }

    @Test
    void anExplicitPrivateLanCanUse172Or10WithoutBeingConfusedWithCarrierHops() {
        var plans = Topology.vpnPlans(adapter(), List.of(new Route(Prefix.parse("10.10.1.0/24"), Ip.parse("0.0.0.0"), 59, 1, false)),
                List.of(Prefix.parse("172.31.1.0/24")), List.of(), Ip.parse("172.31.0.1"));
        assertEquals(2, plans.size());
        assertTrue(plans.stream().allMatch(node -> node.kind() == Segment.Kind.LAN));
        assertEquals(List.of("172.31.1.0/24", "10.10.1.0/24"), plans.stream().map(node -> node.anchor().text()).toList());
    }

    @Test
    void deviceScanKeepsAllCoreWanWindowsWithTheirIdentityAndParent() {
        String parent = "vpn:59:vpn";
        var first = new Segment("path:59:192.168.0.201:0.0.0.0/192.168.100.1", parent,
                Prefix.parse("192.168.100.0/24"), "VPN-WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 10,
                List.of(new Device(Ip.parse("192.168.100.1"), null, true, null, null)), "", "192.168.100.1");
        var second = new Segment("path:59:192.168.0.201:0.0.0.0/192.168.100.1/192.168.1.1", first.id(),
                Prefix.parse("192.168.1.0/24"), "VPN-WAN1", Segment.Kind.WAN, Segment.Layout.CHAIN, 11,
                List.of(new Device(Ip.parse("192.168.1.1"), null, true, null, null)), "", "192.168.1.1");
        var third = new Segment("path:59:192.168.0.201:0.0.0.0/192.168.2.1", parent,
                Prefix.parse("192.168.2.0/24"), "VPN-WAN2", Segment.Kind.WAN, Segment.Layout.BRANCH, 12,
                List.of(new Device(Ip.parse("192.168.2.1"), null, true, null, null)), "", "192.168.2.1");
        var plans = Topology.vpnPlans(adapter(), List.of(), List.of(Prefix.parse("192.168.0.0/24")),
                List.of(first, second, third), Ip.parse("172.31.0.1"));
        assertEquals(List.of(first, second, third), plans.subList(1, plans.size()));
    }

    @Test
    void deviceScanKeepsAnAddressAnchoredCpeAsRouteEvidenceWithoutAWindow() {
        var cpe = new Segment("path:59:192.168.0.201:0.0.0.0/10.0.0.1", "vpn:59:vpn", Ip.parse("10.0.0.1"), "VPN-WAN2", Segment.Kind.WAN,
                Segment.Layout.BRANCH, 12, List.of(new Device(Ip.parse("10.0.0.1"), null, true, null, null)), "", "10.0.0.1");
        var carrier = new Segment("path:59:192.168.0.201:0.0.0.0/10.9.0.1", "vpn:59:vpn", Prefix.parse("10.9.0.0/24"), "VPN-WAN3", Segment.Kind.WAN,
                Segment.Layout.BRANCH, 13, List.of(new Device(Ip.parse("10.9.0.1"), null, true, null, null)), "", "10.9.0.1");
        var plans = Topology.vpnPlans(adapter(), List.of(), List.of(Prefix.parse("192.168.0.0/24")), List.of(cpe, carrier), Ip.parse("172.31.0.1"));
        assertEquals(List.of(cpe), plans.subList(1, plans.size()));
        assertNull(cpe.network());
    }

    private static Adapter adapter() {
        return new Adapter("vpn", "PPTP", null, "vpn", Adapter.category(23, "PPTP"), true, 23, 59, 59, 1000, 1000,
                1400, 1400, 25, 25, false, null, "", List.of(new AssignedIp(Ip.parse("192.168.0.201"), 32, 4, 0, 0)),
                List.of(), List.of(Ip.parse("192.168.0.1")), List.of(), Ip.ANY_V4, null, false, false);
    }
}
