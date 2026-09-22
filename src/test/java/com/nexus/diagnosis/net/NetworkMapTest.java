package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.data.TopologyHost;
import com.nexus.diagnosis.win.Ras;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

class NetworkMapTest {
    @Test
    void browserRouteDistinguishesOverlappingLanFromRemoteWanAlias() {
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        var adapters = new AdapterFacts.Snapshot(List.of(ethernet, vpn), ethernet, List.of(
                new IphlpRoute("192.168.0.0", 24, "0.0.0.0", 22, 256, false),
                new IphlpRoute("0.0.0.0", 0, "0.0.0.0", 59, 1, false),
                new IphlpRoute("10.160.129.226", 32, "192.168.0.1", 22, 1, false)));
        assertEquals(22, AdapterFacts.routeIfIndex(adapters, "192.168.0.1", -1));
        assertEquals(59, AdapterFacts.routeIfIndex(adapters, "192.168.100.200", -1));
        assertEquals(22, NetworkMap.carrier(adapters, tunnel()));
    }

    @Test
    void directOntAndVpnLanAreSingleNodesWithPrivateWansAndNegotiatedAlias() {
        NetworkMap map = new NetworkMap();
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        var wifi = nic(20, "wifi", "10.0.0.5", false);
        var adapters = snapshot(ethernet, vpn, wifi);
        String root = "lan:22:192.168.0.0/24", remote = "vpn:59:vpn:net:192.168.0.0/24";
        var main = node(remote, "vpn:59:vpn", "192.168.0.0/24", "LAN VPN", Topology.Kind.LAN, 10,
                List.of(host("192.168.0.1", true), host("192.168.0.67", false)), "192.168.0.1");
        List<TopologySubnet> raw = new ArrayList<>(List.of(
                node(root, "", "192.168.0.0/24", "HUAWEI", Topology.Kind.PRIMARY_DHCP, 0,
                        List.of(host("192.168.0.1", true), host("192.168.0.67", false)), ""),
                node("lan:20:10.0.0.0/24", "", "10.0.0.0/24", "Wi-Fi", Topology.Kind.SECONDARY_ROUTER, 1, List.of(), ""),
                node("vpn:59:vpn", "", "", "VPN · vpn", Topology.Kind.VPN, 100, List.of(host("192.168.0.75", false)), ""), main,
                node("vpn:59:vpn:net:192.168.1.0/24", remote, "192.168.1.0/24", "WAN", Topology.Kind.WAN, 11,
                        List.of(host("192.168.1.1", true)), "192.168.1.1"),
                node("vpn:59:vpn:net:192.168.100.0/24", remote, "192.168.100.0/24", "WAN", Topology.Kind.WAN, 12,
                        List.of(host("192.168.100.1", true)), "192.168.100.1")));
        raw.add(node("transport:59:vpn:1", "", "192.168.0.1", "hop", Topology.Kind.TRANSIT, 1, List.of(), ""));
        raw.add(node("transport:59:vpn:7", "", "10.160.129.226", "hop", Topology.Kind.TRANSIT, 7, List.of(), ""));
        var frame = map.update(raw, adapters, List.of(tunnel()));
        var nodes = index(frame);
        assertEquals(2, nodes.get(root).hosts().size());
        assertEquals("HUAWEI", nodes.get(root).label());
        assertFalse(nodes.containsKey(remote));
        assertTrue(nodes.keySet().stream().noneMatch(id -> id.startsWith("connection:") || id.startsWith("exit:")));
        assertEquals(3, nodes.get("vpn:59:vpn").hosts().size());
        assertEquals("192.168.0.1\nAlias PPP: 172.31.1.1", nodes.get("vpn:59:vpn").detail());
        assertEquals("192.168.0.0/24", nodes.get("vpn:59:vpn").cidr());
        assertEquals(root, nodes.get("transport:59:vpn").parentId());
        assertEquals("[6]", nodes.get("transport:59:vpn").label());
        assertEquals("transport:59:vpn", nodes.get("vpn:59:vpn").parentId());
        assertEquals("", nodes.get("lan:20:10.0.0.0/24").parentId());
        var wans = frame.nodes().stream().filter(node -> node.kind() == Topology.Kind.WAN).toList();
        assertEquals(Set.of("VPN-WAN0", "VPN-WAN1"), wans.stream().map(TopologySubnet::label).collect(Collectors.toSet()));
        assertTrue(wans.stream().allMatch(node -> node.parentId().equals("vpn:59:vpn")));
        assertEquals(1, wans.stream().filter(node -> node.layout() == Topology.Layout.CHAIN).count());
        assertTrue(frame.measured().contains("vpn:59:vpn"));
        var metadata = map.update(List.of(raw.get(2)), adapters, List.of());
        assertFalse(metadata.measured().contains("vpn:59:vpn"));
        assertEquals(3, index(metadata).get("vpn:59:vpn").hosts().size());
        assertEquals(frame.nodes().size(), metadata.nodes().size());
    }

    @Test
    void vpnUsesItsObservedWanWithoutRemovingOtherWanRoutesAndAdditionalLansStaySeparate() {
        NetworkMap map = new NetworkMap();
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        String root = "lan:22:192.168.0.0/24";
        List<TopologySubnet> raw = new ArrayList<>(List.of(
                node(root, "", "192.168.0.0/24", "Router", Topology.Kind.PRIMARY_DHCP, 0, List.of(host("192.168.0.1", true)), ""),
                node("vpn:59:vpn", "", "", "VPN", Topology.Kind.VPN, 100, List.of(), "")));
        for (int n = 1; n <= 3; n++) raw.add(node("path:22:wan" + n, root, "192.168." + n + ".0/24", "WAN", Topology.Kind.WAN,
                n, List.of(host("192.168." + n + ".1", true)), ""));
        raw.add(node("transport:59:vpn:1", "", "192.168.0.1", "hop", Topology.Kind.TRANSIT, 1, List.of(), ""));
        raw.add(node("transport:59:vpn:2", "", "192.168.2.1", "hop", Topology.Kind.TRANSIT, 2, List.of(), ""));
        raw.add(node("transport:59:vpn:4", "", "10.160.129.226", "hop", Topology.Kind.TRANSIT, 4, List.of(), ""));
        raw.add(node("vpn:59:vpn:net:192.168.0.0/24", "vpn:59:vpn", "192.168.0.0/24", "LAN", Topology.Kind.LAN, 10, List.of(), "192.168.0.1"));
        raw.add(node("vpn:59:vpn:net:10.20.0.0/24", "vpn:59:vpn", "10.20.0.0/24", "LAN", Topology.Kind.LAN, 11, List.of(), "10.20.0.1"));
        var nodes = index(map.update(raw, snapshot(ethernet, vpn), List.of(tunnel())));
        assertEquals("path:22:wan2", nodes.get("transport:59:vpn").parentId());
        assertEquals("[2]", nodes.get("transport:59:vpn").label());
        assertEquals(3, nodes.values().stream().filter(node -> node.kind() == Topology.Kind.WAN).count());
        assertEquals("vpn:59:vpn", nodes.get("vpn:59:vpn:net:10.20.0.0/24").parentId());
        assertEquals("Router", nodes.get(root).label());
    }

    @Test
    void emptyInventoryRetainsEvidenceWhileAnActualRemovalDropsTheConnection() {
        NetworkMap map = new NetworkMap();
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var first = map.update(List.of(node("lan:22:192.168.0.0/24", "", "192.168.0.0/24", "Router",
                Topology.Kind.PRIMARY_DHCP, 0, List.of(), "")), snapshot(ethernet), List.of());
        assertEquals("ONT", first.nodes().getFirst().label());
        assertEquals(first.nodes(), map.update(List.of(), new AdapterFacts.Snapshot(List.of(), null, List.of()), List.of()).nodes());
        assertTrue(map.update(List.of(), snapshot(nic(20, "wifi", "10.0.0.5", false)), List.of()).nodes().isEmpty());
    }

    private static Map<String, TopologySubnet> index(NetworkMap.Frame frame) {
        return frame.nodes().stream().collect(Collectors.toMap(TopologySubnet::id, node -> node));
    }
    private static Ras.Connection tunnel() { return new Ras.Connection("vpn", "", "10.160.129.226", "192.168.0.75", "172.31.1.1"); }
    private static TopologyHost host(String ip, boolean router) { return new TopologyHost(ip, "", router, "", ""); }
    private static AdapterFacts.Snapshot snapshot(AdapterFacts.Nic... nics) {
        return new AdapterFacts.Snapshot(List.of(nics), nics[0], List.of(new IphlpRoute("10.160.129.226", 32, "192.168.0.1", 22, 1, false)));
    }
    private static AdapterFacts.Nic nic(int index, String name, String ip, boolean vpn) {
        return new AdapterFacts.Nic(name, name, "", name, vpn ? AdapterFacts.Category.TUNNEL : AdapterFacts.Category.ETHERNET,
                true, vpn ? 23 : 6, index, index, 1000, 1000, 1500, 1500, 10, 10, false, "", "",
                List.of(new IphlpUnicast(ip, vpn ? 32 : 24, 4, 0, 0)), List.of(), List.of(), List.of(),
                vpn ? "0.0.0.0" : "192.168.0.1", "", false, false);
    }
    private static TopologySubnet node(String id, String parent, String cidr, String label, Topology.Kind kind,
                                        int order, List<TopologyHost> hosts, String detail) {
        return new TopologySubnet(id, parent, cidr, label, kind, Topology.Layout.CHAIN, order, hosts, "", detail);
    }
}
