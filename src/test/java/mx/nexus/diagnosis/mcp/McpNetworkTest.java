package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.DeviceInventory;
import mx.nexus.diagnosis.backend.Topology;
import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.model.Network;
import mx.nexus.diagnosis.model.NetworkAdapter;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class McpNetworkTest {
    @Test
    void pagedReadsKeepOverlappingAddressSpacesSeparateAndExposeMissingEvidence() {
        DeviceInventory inventory = new DeviceInventory();
        var seed = new DeviceInventory.Seed("192.168.0.60", "", false, "", "", "", HostEvidence.NONE);
        var second = new DeviceInventory.Seed("192.168.0.61", "", false, "", "", "", HostEvidence.NONE);
        inventory.update("vpn:52:vpn", List.of(seed, second), true, 10);
        inventory.update("lan:20:ethernet", List.of(seed), true, 11);
        List<NetworkAdapter> adapters = List.of(adapter("vpn", 52, "vpn:52:vpn", inventory), adapter("ethernet", 20, "lan:20:ethernet", inventory));
        var snapshot = new Computer.Snapshot(23, 42, adapters);
        var facts = new AdapterFacts.Snapshot(List.of(), null, List.of());
        Map<String, Object> first = McpNetwork.read(snapshot, facts, "devices", "vpn", "", "", "any", true, false, 0, 1);
        assertEquals(2, first.get("total"));
        assertEquals(1, first.get("nextOffset"));
        Map<?, ?> device = (Map<?, ?>) ((List<?>) first.get("items")).getFirst();
        assertEquals("vpn:52:vpn", device.get("networkId"));
        assertEquals("", device.get("mac"));
        assertFalse(device.containsKey("evidence"));
        Map<String, Object> next = McpNetwork.read(snapshot, facts, "devices", "vpn", "", "", "any", true, true, 1, 1);
        assertNull(next.get("nextOffset"));
        assertNotEquals(device.get("id"), ((Map<?, ?>) ((List<?>) next.get("items")).getFirst()).get("id"));
        assertEquals(1, McpNetwork.read(snapshot, facts, "devices", "ethernet", "", "192.168.0.60", "ipv4", true, false, 0, 50).get("total"));
        assertEquals(0, McpNetwork.read(snapshot, facts, "devices", "vpn", "", "192.168.0.60", "ipv6", true, false, 0, 50).get("total"));
    }

    private static NetworkAdapter adapter(String guid, int index, String scope, DeviceInventory inventory) {
        var network = new Network(scope, "", index, guid, "192.168.0.0/24", "", Topology.Kind.LAN, Topology.Layout.CHAIN, 0,
                inventory.snapshot(scope), List.of(), "", "");
        return new NetworkAdapter(guid, index, index, guid, "", "", AdapterFacts.Category.TUNNEL, true, 1000, 1000,
                List.of(), List.of(), List.of(), List.of(network), List.of(), null);
    }
}
