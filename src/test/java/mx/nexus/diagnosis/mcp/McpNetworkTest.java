package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.DeviceInventory;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Segment;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class McpNetworkTest {
    @Test
    void pagedReadsKeepOverlappingAddressSpacesSeparateAndExposeMissingEvidence() {
        DeviceInventory inventory = new DeviceInventory();
        var seed = new Device(Ip.parse("192.168.0.60"), null, false, null, null);
        var second = new Device(Ip.parse("192.168.0.61"), null, false, null, null);
        inventory.update("vpn:52:vpn", List.of(seed, second), true, 10);
        inventory.update("lan:20:ethernet", List.of(seed), true, 11);
        List<Computer.Link> adapters = List.of(adapter("vpn", 52, "vpn:52:vpn", inventory), adapter("ethernet", 20, "lan:20:ethernet", inventory));
        var snapshot = new Computer(23, 42, adapters);
        var facts = new Adapter.Snapshot(List.of(), null, List.of());
        Map<String, Object> first = McpNetwork.read(snapshot, facts, "devices", "vpn", "", "", "any", true, false, 0, 1);
        assertEquals(2, first.get("total"));
        assertEquals(1, first.get("nextOffset"));
        Map<?, ?> device = (Map<?, ?>) ((List<?>) first.get("items")).getFirst();
        assertEquals("vpn:52:vpn", device.get("networkId"));
        assertNull(device.get("mac"));
        assertFalse(device.containsKey("evidence"));
        Map<String, Object> next = McpNetwork.read(snapshot, facts, "devices", "vpn", "", "", "any", true, true, 1, 1);
        assertNull(next.get("nextOffset"));
        assertNotEquals(device.get("id"), ((Map<?, ?>) ((List<?>) next.get("items")).getFirst()).get("id"));
        assertEquals(1, McpNetwork.read(snapshot, facts, "devices", "ethernet", "", "192.168.0.60", "ipv4", true, false, 0, 50).get("total"));
        assertEquals(0, McpNetwork.read(snapshot, facts, "devices", "vpn", "", "192.168.0.60", "ipv6", true, false, 0, 50).get("total"));
    }

    @Test
    void adapterAddressesCarryScopeOriginDadAndFamilyMtu() {
        AssignedIp v4 = new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3), duplicate = new AssignedIp(Ip.parse("198.18.0.1"), 30, 2, 1, 1),
                v6 = new AssignedIp(Ip.parse("2806:2f0:71c0:f527::20"), 64, 4, 4, 5);
        var nic = new Adapter("Ethernet", "", null, "eth", Adapter.Category.ETHERNET, true, 6, 20, 20, 1000, 1000, 1500, 1480,
                1, 1, true, null, "", List.of(v4, duplicate), List.of(v6), List.of(), List.of(), null, null, false, false);
        var adapter = new Computer.Link(nic, List.of(), List.of());
        Map<String, Object> read = McpNetwork.read(new Computer(1, 1, List.of(adapter)), new Adapter.Snapshot(List.of(), null, List.of()),
                "adapters", "", "", "", "any", true, false, 0, 10);
        List<?> addresses = (List<?>) ((Map<?, ?>) ((List<?>) read.get("items")).getFirst()).get("addresses");
        Map<?, ?> first = (Map<?, ?>) addresses.get(0), tunnel = (Map<?, ?>) addresses.get(1), global = (Map<?, ?>) addresses.get(2);
        assertEquals(Ip.Scope.PRIVATE, first.get("scope"));
        assertEquals(AssignedIp.Origin.DHCP, first.get("origin"));
        assertEquals(1500, first.get("interfaceMtu"));
        assertEquals(Ip.Scope.RESERVED, tunnel.get("scope"));
        assertEquals(true, tunnel.get("duplicate"));
        assertEquals(AssignedIp.Origin.TEMPORARY, global.get("origin"));
        assertEquals(1480, global.get("interfaceMtu"));
        String json = McpJson.write(read);
        assertTrue(json.contains("\"ip\":\"2806:2f0:71c0:f527::20\"") && json.contains("\"scope\":\"GLOBAL\""), json);
    }

    private static Computer.Link adapter(String guid, int index, String scope, DeviceInventory inventory) {
        var network = new Segment(scope, "", Prefix.parse("192.168.0.0/24"), guid, Segment.Kind.LAN, Segment.Layout.CHAIN, 0,
                inventory.snapshot(scope), List.of(), "", "");
        var nic = new Adapter(guid, "", null, guid, Adapter.Category.TUNNEL, true, 131, index, index, 1000, 1000, 1500, 1500, 1, 1,
                false, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
        return new Computer.Link(nic, List.of(network), List.of());
    }
}
