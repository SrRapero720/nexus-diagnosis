package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.nativebridge.Ras;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

class NetworkMapTest {
    @Test
    void multiWanRoutesArrivingBeforeLocalInventoryProduceAllThreeBranchesAndSurvivePartialRounds() {
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        var adapters = snapshot(vpn);
        NetworkMap map = new NetworkMap();
        map.update(List.of(), adapters, List.of(tunnel()));
        var candidate = new MultiWan.Candidate("VPN", "vpn", 59, "192.168.0.75", "0.0.0.0");
        long now = System.currentTimeMillis();
        List<WanProbe.Observation> routes = List.of("192.168.1.1", "192.168.2.1", "192.168.100.1").stream()
                .map(ip -> new WanProbe.Observation(candidate, "", List.of("172.31.1.1", ip), "stun-" + ip, 0, now, 2)).toList();
        assertTrue(map.observeWanBranches(routes).nodes().isEmpty());
        TopologySubnet root = node("vpn:59:vpn", "", "192.168.0.0/24", "VPN", Topology.Kind.VPN, 0,
                List.of(host("192.168.0.75", false)), "");
        NetworkMap.Frame frame = map.update(List.of(root), adapters, List.of(tunnel()));
        var wans = frame.nodes().stream().filter(node -> node.kind() == Topology.Kind.WAN).toList();
        assertEquals(Set.of("192.168.1.0/24", "192.168.2.0/24", "192.168.100.0/24"),
                wans.stream().map(TopologySubnet::cidr).collect(Collectors.toSet()));
        assertTrue(wans.stream().allMatch(node -> node.parentId().equals(root.id()) && node.hosts().size() == 1));
        Set<String> ids = wans.stream().map(TopologySubnet::id).collect(Collectors.toSet());
        map.observeWanBranches(List.of(routes.getFirst()));
        for (int round = 0; round < 4; round++) frame = map.update(List.of(root), adapters, List.of(tunnel()));
        assertEquals(ids, frame.nodes().stream().filter(node -> node.kind() == Topology.Kind.WAN)
                .map(TopologySubnet::id).collect(Collectors.toSet()));
        assertTrue(frame.measured().stream().noneMatch(ids::contains), "retaining a route must not remeasure its devices");
        assertTrue(map.update(List.of(), snapshot(nic(59, "vpn", "192.168.9.75", true)), List.of()).nodes().isEmpty());
    }

    @Test
    void wanCorrelationSkipsGatewayAndPppAliasAndPrefersKnownBranch() {
        MultiWan.Candidate candidate = new MultiWan.Candidate("VPN", "vpn", 59, "192.168.0.201", "172.31.1.1");
        TopologySubnet root = new TopologySubnet("vpn:59:vpn", "", "", "VPN", Topology.Kind.VPN,
                Topology.Layout.CHAIN, 0, List.of(new TopologyHost("192.168.0.201", "", false, "", "")), "", "");
        TopologySubnet known = new TopologySubnet("path:59:known", root.id(), "192.168.100.1", "WAN0", Topology.Kind.WAN,
                Topology.Layout.BRANCH, 1, List.of(new TopologyHost("192.168.100.1", "", true, "", "")), "", "");
        NetworkMap.WanCorrelation correlation = NetworkMap.correlateWan(
                new NetworkMap.Frame(List.of(root, known), Set.of(root.id(), known.id()), Map.of(59, "10.160.129.226")), candidate,
                List.of("172.31.1.1", "10.160.129.226", "192.168.100.1", "10.0.12.130"));
        assertEquals("192.168.100.1", correlation.localIp());
        assertEquals(known.id(), correlation.branchId());
    }

    @Test
    void duplicateSourceAcrossConnectionsRefusesWanCorrelation() {
        MultiWan.Candidate first = new MultiWan.Candidate("Ethernet", "a", 7, "192.168.1.20", "192.168.1.1");
        MultiWan.Candidate second = new MultiWan.Candidate("VPN", "b", 59, "192.168.1.20", "172.31.1.1");
        List<WanProbe.Observation> observations = List.of(
                new WanProbe.Observation(first, "8.8.8.8", List.of("192.168.2.1"), "stun", 40001, 1, 2),
                new WanProbe.Observation(second, "9.9.9.9", List.of("192.168.3.1"), "stun", 40002, 1, 2));
        assertEquals(Set.of("192.168.1.20"), NetworkMap.ambiguousSources(observations));
        NetworkMap map = new NetworkMap();
        NetworkMap.Frame frame = map.observeWanBranches(observations);
        assertTrue(frame.nodes().isEmpty());
    }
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
        for (int i = 0; i < 5; i++) {
            var localRefresh = map.update(List.of(raw.get(0), raw.get(2)), adapters, List.of());
            assertFalse(localRefresh.measured().contains("vpn:59:vpn"));
            assertEquals("192.168.0.0/24", index(localRefresh).get("vpn:59:vpn").cidr());
            assertEquals(3, index(localRefresh).get("vpn:59:vpn").hosts().size());
        }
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
