package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Anchor;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

class NetworkMapTest {
    @Test
    void validatorRoutesArrivingBeforeLocalInventoryProduceAllThreeBranchesAndSurvivePartialRounds() {
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        var adapters = snapshot(vpn);
        NetworkMap map = new NetworkMap();
        map.update(List.of(), adapters, List.of(tunnel()));
        var connection = new Wan.Connection("VPN", "vpn", 59, Ip.parse("192.168.0.75"), Ip.ANY_V4);
        List<WanValidator.Trace> traces = List.of("192.168.1.1", "192.168.2.1", "192.168.100.1").stream()
                .map(ip -> new WanValidator.Trace(40000, null, List.of(Ip.parse("172.31.1.1"), Ip.parse(ip)))).toList();
        WanValidator.Round routes = new WanValidator.Round(List.of(connection),
                List.of(new WanValidator.Sample(connection, traces, List.of(), List.of(), 24, 0, 0)));
        assertTrue(map.observeWanBranches(routes).nodes().isEmpty());
        Segment root = node("vpn:59:vpn", "", "192.168.0.0/24", "VPN", Segment.Kind.VPN, 0,
                List.of(host("192.168.0.75", false)), "");
        NetworkMap.Frame frame = map.update(List.of(root), adapters, List.of(tunnel()));
        var wans = frame.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN).toList();
        assertEquals(Set.of("192.168.1.0/24", "192.168.2.0/24", "192.168.100.0/24"),
                wans.stream().map(node -> node.anchor().text()).collect(Collectors.toSet()));
        assertTrue(wans.stream().allMatch(node -> node.parentId().equals(root.id()) && node.devices().size() == 1));
        Set<String> ids = wans.stream().map(Segment::id).collect(Collectors.toSet());
        map.observeWanBranches(new WanValidator.Round(List.of(connection),
                List.of(new WanValidator.Sample(connection, List.of(traces.getFirst()), List.of(), List.of(), 24, 0, 0))));
        for (int round = 0; round < 4; round++) frame = map.update(List.of(root), adapters, List.of(tunnel()));
        assertEquals(ids, frame.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN)
                .map(Segment::id).collect(Collectors.toSet()));
        assertTrue(frame.measured().stream().noneMatch(ids::contains), "retaining a route must not remeasure its devices");
        assertTrue(map.update(List.of(), snapshot(nic(59, "vpn", "192.168.9.75", true)), List.of()).nodes().isEmpty());
    }

    @Test
    void duplicateSourceAcrossConnectionsRefusesWanBranches() {
        Wan.Connection first = new Wan.Connection("Ethernet", "a", 7, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
        Wan.Connection second = new Wan.Connection("VPN", "b", 59, Ip.parse("192.168.1.20"), Ip.parse("172.31.1.1"));
        WanValidator.Round samples = new WanValidator.Round(List.of(first), List.of(
                new WanValidator.Sample(first, List.of(new WanValidator.Trace(40001, Ip.parse("8.8.8.8"), List.of(Ip.parse("192.168.2.1")))), List.of(), List.of(), 24, 1, 1),
                new WanValidator.Sample(second, List.of(new WanValidator.Trace(40002, Ip.parse("9.9.9.9"), List.of(Ip.parse("192.168.3.1")))), List.of(), List.of(), 24, 1, 1)));
        assertEquals(Set.of(Ip.parse("192.168.1.20")), WanValidator.ambiguousSources(samples));
        NetworkMap map = new NetworkMap();
        NetworkMap.Frame frame = map.observeWanBranches(samples);
        assertTrue(frame.nodes().isEmpty());
    }
    @Test
    void forgettingAnUnresponsiveRouterRemovesItsBranchAndDescendantsButKeepsSiblings() {
        var ethernet = nic(7, "ethernet", "192.168.1.20", false);
        var adapters = new Adapter.Snapshot(List.of(ethernet), ethernet,
                List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.0.1"), 7, 1, false)));
        NetworkMap map = new NetworkMap();
        Segment root = node("lan:7:192.168.1.0/24", "", "192.168.1.0/24", "Router", Segment.Kind.PRIMARY_DHCP, 0, List.of(), "");
        map.update(List.of(root), adapters, List.of());
        var connection = new Wan.Connection("Ethernet", "ethernet", 7, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
        List<WanValidator.Trace> traces = List.of(
                new WanValidator.Trace(40001, null, List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.2.1"), Ip.parse("192.168.20.1"))),
                new WanValidator.Trace(40002, null, List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.3.1"))));
        NetworkMap.Frame frame = map.observeWanBranches(new WanValidator.Round(List.of(connection),
                List.of(new WanValidator.Sample(connection, traces, List.of(), List.of(), 24, 0, 0))));
        assertEquals(3, frame.nodes().stream().filter(item -> item.id().startsWith("path:")).count());
        map.forget(7, Ip.parse("192.168.2.1"));
        frame = map.update(List.of(), adapters, List.of());
        assertEquals(List.of(Ip.parse("192.168.3.1")), frame.nodes().stream().filter(item -> item.id().startsWith("path:"))
                .map(item -> item.devices().getFirst().ip()).toList());
        assertTrue(map.retained().stream().noneMatch(item -> item.devices().stream().anyMatch(host -> host.ip().same(Ip.parse("192.168.20.1")))));
    }

    @Test
    void browserRouteDistinguishesOverlappingLanFromRemoteWanAlias() {
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        var adapters = new Adapter.Snapshot(List.of(ethernet, vpn), ethernet, List.of(
                new Route(Prefix.parse("192.168.0.0/24"), Ip.parse("0.0.0.0"), 22, 256, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("0.0.0.0"), 59, 1, false),
                new Route(Prefix.parse("10.160.129.226/32"), Ip.parse("192.168.0.1"), 22, 1, false)));
        assertEquals(22, AdapterFacts.routeIfIndex(adapters, Ip.parse("192.168.0.1"), -1));
        assertEquals(59, AdapterFacts.routeIfIndex(adapters, Ip.parse("192.168.100.200"), -1));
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
        var main = node(remote, "vpn:59:vpn", "192.168.0.0/24", "LAN VPN", Segment.Kind.LAN, 10,
                List.of(host("192.168.0.1", true), host("192.168.0.67", false)), "192.168.0.1");
        List<Segment> raw = new ArrayList<>(List.of(
                node(root, "", "192.168.0.0/24", "HUAWEI", Segment.Kind.PRIMARY_DHCP, 0,
                        List.of(host("192.168.0.1", true), host("192.168.0.67", false)), ""),
                node("lan:20:10.0.0.0/24", "", "10.0.0.0/24", "Wi-Fi", Segment.Kind.SECONDARY_ROUTER, 1, List.of(), ""),
                node("vpn:59:vpn", "", "", "VPN · vpn", Segment.Kind.VPN, 100, List.of(host("192.168.0.75", false)), ""), main,
                node("vpn:59:vpn:net:192.168.1.0/24", remote, "192.168.1.0/24", "WAN", Segment.Kind.WAN, 11,
                        List.of(host("192.168.1.1", true)), "192.168.1.1"),
                node("vpn:59:vpn:net:192.168.100.0/24", remote, "192.168.100.0/24", "WAN", Segment.Kind.WAN, 12,
                        List.of(host("192.168.100.1", true)), "192.168.100.1")));
        raw.add(node("transport:59:vpn:1", "", "192.168.0.1", "hop", Segment.Kind.TRANSIT, 1, List.of(), ""));
        raw.add(node("transport:59:vpn:7", "", "10.160.129.226", "hop", Segment.Kind.TRANSIT, 7, List.of(), ""));
        var frame = map.update(raw, adapters, List.of(tunnel()));
        var nodes = index(frame);
        assertEquals(2, nodes.get(root).devices().size());
        assertEquals("HUAWEI", nodes.get(root).label());
        assertFalse(nodes.containsKey(remote));
        assertTrue(nodes.keySet().stream().noneMatch(id -> id.startsWith("connection:") || id.startsWith("exit:")));
        assertEquals(3, nodes.get("vpn:59:vpn").devices().size());
        assertEquals("192.168.0.1\nAlias PPP: 172.31.1.1", nodes.get("vpn:59:vpn").detail());
        assertEquals("192.168.0.0/24", nodes.get("vpn:59:vpn").anchor().text());
        assertEquals(root, nodes.get("transport:59:vpn").parentId());
        assertEquals("[6]", nodes.get("transport:59:vpn").label());
        assertEquals("transport:59:vpn", nodes.get("vpn:59:vpn").parentId());
        assertEquals("", nodes.get("lan:20:10.0.0.0/24").parentId());
        var wans = frame.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN).toList();
        assertEquals(Set.of("VPN-WAN0", "VPN-WAN1"), wans.stream().map(Segment::label).collect(Collectors.toSet()));
        assertTrue(wans.stream().allMatch(node -> node.parentId().equals("vpn:59:vpn")));
        assertEquals(1, wans.stream().filter(node -> node.layout() == Segment.Layout.CHAIN).count());
        assertTrue(frame.measured().contains("vpn:59:vpn"));
        var metadata = map.update(List.of(raw.get(2)), adapters, List.of());
        assertFalse(metadata.measured().contains("vpn:59:vpn"));
        assertEquals(3, index(metadata).get("vpn:59:vpn").devices().size());
        assertEquals(frame.nodes().size(), metadata.nodes().size());
        for (int i = 0; i < 5; i++) {
            var localRefresh = map.update(List.of(raw.get(0), raw.get(2)), adapters, List.of());
            assertFalse(localRefresh.measured().contains("vpn:59:vpn"));
            assertEquals("192.168.0.0/24", index(localRefresh).get("vpn:59:vpn").anchor().text());
            assertEquals(3, index(localRefresh).get("vpn:59:vpn").devices().size());
        }
    }

    @Test
    void vpnUsesItsObservedWanWithoutRemovingOtherWanRoutesAndAdditionalLansStaySeparate() {
        NetworkMap map = new NetworkMap();
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        String root = "lan:22:192.168.0.0/24";
        List<Segment> raw = new ArrayList<>(List.of(
                node(root, "", "192.168.0.0/24", "Router", Segment.Kind.PRIMARY_DHCP, 0, List.of(host("192.168.0.1", true)), ""),
                node("vpn:59:vpn", "", "", "VPN", Segment.Kind.VPN, 100, List.of(), "")));
        for (int n = 1; n <= 3; n++) raw.add(node("path:22:wan" + n, root, "192.168." + n + ".0/24", "WAN", Segment.Kind.WAN,
                n, List.of(host("192.168." + n + ".1", true)), ""));
        raw.add(node("transport:59:vpn:1", "", "192.168.0.1", "hop", Segment.Kind.TRANSIT, 1, List.of(), ""));
        raw.add(node("transport:59:vpn:2", "", "192.168.2.1", "hop", Segment.Kind.TRANSIT, 2, List.of(), ""));
        raw.add(node("transport:59:vpn:4", "", "10.160.129.226", "hop", Segment.Kind.TRANSIT, 4, List.of(), ""));
        raw.add(node("vpn:59:vpn:net:192.168.0.0/24", "vpn:59:vpn", "192.168.0.0/24", "LAN", Segment.Kind.LAN, 10, List.of(), "192.168.0.1"));
        raw.add(node("vpn:59:vpn:net:10.20.0.0/24", "vpn:59:vpn", "10.20.0.0/24", "LAN", Segment.Kind.LAN, 11, List.of(), "10.20.0.1"));
        var nodes = index(map.update(raw, snapshot(ethernet, vpn), List.of(tunnel())));
        assertEquals("path:22:wan2", nodes.get("transport:59:vpn").parentId());
        assertEquals("[2]", nodes.get("transport:59:vpn").label());
        assertEquals(3, nodes.values().stream().filter(node -> node.kind() == Segment.Kind.WAN).count());
        assertEquals("vpn:59:vpn", nodes.get("vpn:59:vpn:net:10.20.0.0/24").parentId());
        assertEquals("Router", nodes.get(root).label());
    }

    @Test
    void emptyInventoryRetainsEvidenceWhileAnActualRemovalDropsTheConnection() {
        NetworkMap map = new NetworkMap();
        var ethernet = nic(22, "ethernet", "192.168.0.103", false);
        var first = map.update(List.of(node("lan:22:192.168.0.0/24", "", "192.168.0.0/24", "Router",
                Segment.Kind.PRIMARY_DHCP, 0, List.of(), "")), snapshot(ethernet), List.of());
        assertEquals("ONT", first.nodes().getFirst().label());
        assertEquals(first.nodes(), map.update(List.of(), new Adapter.Snapshot(List.of(), null, List.of()), List.of()).nodes());
        assertTrue(map.update(List.of(), snapshot(nic(20, "wifi", "10.0.0.5", false)), List.of()).nodes().isEmpty());
    }

    @Test
    void vpnForkKeepsACpeOutsideHomeRangeAsRouteEvidenceWithoutAWindow() {
        var vpn = nic(59, "vpn", "192.168.0.75", true);
        var adapters = snapshot(nic(22, "ethernet", "192.168.0.103", false), vpn);
        var connection = new Wan.Connection("VPN", "vpn", 59, Ip.parse("192.168.0.75"), Ip.ANY_V4);
        Segment root = node("vpn:59:vpn", "", "", "VPN", Segment.Kind.VPN, 0, List.of(host("192.168.0.75", false)), "");
        Segment main = node("vpn:59:vpn:net:192.168.0.0/24", root.id(), "192.168.0.0/24", "LAN VPN", Segment.Kind.LAN, 10,
                List.of(host("192.168.0.1", true)), "192.168.0.1");
        Segment declared = node("vpn:59:vpn:net:10.20.0.0/24", root.id(), "10.20.0.0/24", "LAN VPN", Segment.Kind.LAN, 11, List.of(), "10.20.0.1");
        NetworkMap map = new NetworkMap();
        map.update(List.of(root, main, declared), adapters, List.of(tunnel()));
        // TRES SALIDAS DESDE EL ROUTER REMOTO: DOS CPE 192.168 Y UNO 10/8; UNA RUTA CRUZA LA LAN DECLARADA
        List<WanValidator.Trace> traces = List.of(
                new WanValidator.Trace(40001, null, List.of(Ip.parse("192.168.0.1"), Ip.parse("192.168.1.1"))),
                new WanValidator.Trace(40002, null, List.of(Ip.parse("192.168.0.1"), Ip.parse("10.20.0.1"), Ip.parse("192.168.100.1"))),
                new WanValidator.Trace(40003, null, List.of(Ip.parse("192.168.0.1"), Ip.parse("10.0.0.1"), Ip.parse("10.50.0.1"))));
        var frame = map.observeWanBranches(new WanValidator.Round(List.of(connection),
                List.of(new WanValidator.Sample(connection, traces, List.of(), List.of(), 24, 0, 0))));
        var wans = frame.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN).toList();
        assertEquals(Set.of("192.168.1.0/24", "192.168.100.0/24", "10.0.0.1"), wans.stream().map(node -> node.anchor().text()).collect(Collectors.toSet()));
        assertTrue(wans.stream().allMatch(node -> node.parentId().equals(root.id()) && node.devices().size() == 1 && node.devices().getFirst().router()));
        Segment cpe = wans.stream().filter(node -> node.anchor() instanceof Ip).findFirst().orElseThrow();
        assertNull(cpe.network());
        assertEquals(Ip.parse("10.0.0.1"), cpe.router());
        assertEquals("path:59:192.168.0.75:0.0.0.0/10.0.0.1", cpe.id());
        assertTrue(frame.nodes().stream().noneMatch(node -> node.devices().stream().anyMatch(device -> device.ip().same(Ip.parse("10.50.0.1")))));
        // EL INVENTARIO SIGUIENTE CONSERVA LAS TRES RAMAS Y EL CPE SIGUE ANCLADO EN SU DIRECCION
        var refreshed = map.update(List.of(root, main, declared), adapters, List.of(tunnel()));
        assertEquals(wans.stream().map(Segment::id).collect(Collectors.toSet()),
                refreshed.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN).map(Segment::id).collect(Collectors.toSet()));
        assertTrue(refreshed.nodes().stream().anyMatch(node -> node.id().equals(cpe.id()) && node.anchor() instanceof Ip && node.label().startsWith("VPN-WAN")));
        // SIN HERMANOS, UN SALTO 10/8 PUEDE SER LA RED DEL OPERADOR Y NO SE DIBUJA
        NetworkMap lone = new NetworkMap();
        lone.update(List.of(root, main), adapters, List.of(tunnel()));
        var single = lone.observeWanBranches(new WanValidator.Round(List.of(connection),
                List.of(new WanValidator.Sample(connection, List.of(traces.getLast()), List.of(), List.of(), 24, 0, 0))));
        assertTrue(single.nodes().stream().noneMatch(node -> node.kind() == Segment.Kind.WAN));
    }

    @Test
    void aTunnelAddressInsideTheLocalPrefixKeepsTheRemoteLanAsVpnFabricBeforeAndAfterItsSweep() {
        // EQUIPO REPORTADO: ETHERNET 192.168.0.72/24 Y UNA L2TP 192.168.0.90/32 QUE SALE POR EL TUNEL SIN RED DECLARADA
        var ethernet = nic(21, "ethernet", "192.168.0.72", false);
        var adapters = new Adapter.Snapshot(List.of(ethernet, nic(58, "vpn", "192.168.0.90", true)), ethernet, List.of(
                new Route(Prefix.parse("192.168.0.0/24"), Ip.ANY_V4, 21, 256, false),
                new Route(Prefix.parse("10.227.229.236/32"), Ip.parse("192.168.0.1"), 21, 1, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.ANY_V4, 58, 1, false)));
        String lan = "lan:21:192.168.0.0/24", root = "vpn:58:vpn", remote = root + ":net:192.168.0.0/24";
        NetworkMap map = new NetworkMap();
        map.update(List.of(node(lan, "", "192.168.0.0/24", "Router", Segment.Kind.PRIMARY_DHCP, 0,
                        List.of(host("192.168.0.1", true), host("192.168.0.115", false)), ""),
                node(root, "", "", "VPN · vpn", Segment.Kind.VPN, 100, List.of(host("192.168.0.90", false)), "")), adapters, List.of(tunnel()));
        // LA RONDA WAN LLEGA ANTES DEL BARRIDO: EL ROUTER DE LA LAN REMOTA NO ES UNA SALIDA, SOLO EL CPE QUE CUELGA DE EL
        var connection = new Wan.Connection("VPN", "vpn", 58, Ip.parse("192.168.0.90"), Ip.ANY_V4);
        var frame = map.observeWanBranches(new WanValidator.Round(List.of(connection), List.of(new WanValidator.Sample(connection,
                List.of(new WanValidator.Trace(40001, null, List.of(Ip.parse("192.168.0.1"), Ip.parse("192.168.100.1")))), List.of(), List.of(), 24, 0, 0))));
        assertEquals("192.168.0.0/24", index(frame).get(root).anchor().text());
        assertEquals(List.of("192.168.100.0/24"), frame.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN)
                .map(node -> node.anchor().text()).toList());
        frame = map.update(List.of(node(remote, root, "192.168.0.0/24", "LAN VPN", Segment.Kind.LAN, 10,
                List.of(host("192.168.0.1", true), host("192.168.0.3", false), host("192.168.0.4", false)), "192.168.0.1")), adapters, List.of(tunnel()));
        var nodes = index(frame);
        assertFalse(nodes.containsKey(remote));
        assertTrue(frame.measured().contains(root));
        assertEquals(Set.of("192.168.0.1", "192.168.0.3", "192.168.0.4", "192.168.0.90"),
                nodes.get(root).devices().stream().map(device -> device.ip().text()).collect(Collectors.toSet()));
        assertEquals(Set.of("192.168.0.1", "192.168.0.115"), nodes.get(lan).devices().stream().map(device -> device.ip().text()).collect(Collectors.toSet()));
        assertEquals(1, frame.nodes().stream().filter(node -> node.kind() == Segment.Kind.WAN).count());
    }

    private static Map<String, Segment> index(NetworkMap.Frame frame) {
        return frame.nodes().stream().collect(Collectors.toMap(Segment::id, node -> node));
    }
    private static Ras.Connection tunnel() {
        return new Ras.Connection("vpn", null, Ip.parse("10.160.129.226"), Ip.parse("192.168.0.75"), Ip.parse("172.31.1.1"));
    }
    private static Device host(String ip, boolean router) { return new Device(Ip.parse(ip), null, router, null, null); }
    private static Adapter.Snapshot snapshot(Adapter... nics) {
        return new Adapter.Snapshot(List.of(nics), nics[0], List.of(new Route(Prefix.parse("10.160.129.226/32"), Ip.parse("192.168.0.1"), 22, 1, false)));
    }
    private static Adapter nic(int index, String name, String ip, boolean vpn) {
        return new Adapter(name, name, null, name, vpn ? Adapter.Category.TUNNEL : Adapter.Category.ETHERNET,
                true, vpn ? 23 : 6, index, index, 1000, 1000, 1500, 1500, 10, 10, false, null, "",
                List.of(new AssignedIp(Ip.parse(ip), vpn ? 32 : 24, 4, 0, 0)), List.of(), List.of(), List.of(),
                Ip.parse(vpn ? "0.0.0.0" : "192.168.0.1"), null, false, false);
    }
    private static Segment node(String id, String parent, String cidr, String label, Segment.Kind kind,
                                        int order, List<Device> hosts, String detail) {
        Anchor anchor = cidr.isEmpty() ? null : cidr.contains("/") ? Prefix.parse(cidr) : Ip.parse(cidr);
        return new Segment(id, parent, anchor, label, kind, Segment.Layout.CHAIN, order, hosts, "", detail);
    }
}
