package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.backend.result.ServiceInfo;
import mx.nexus.diagnosis.model.NetworkDevice;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceInventoryTest {
    @Test
    void oneRouteReplyRestoresOnlyItsDeviceWithoutAgingOtherDevicesOrOtherScopes() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("wan", List.of(seed("192.168.1.1", ""), seed("192.168.1.2", "")), true, 1);
        inventory.update("other", List.of(seed("192.168.1.1", "")), true, 1);
        for (int round = 0; round < 3; round++) {
            inventory.update("wan", List.of(), true, 2 + round);
            inventory.update("other", List.of(), true, 2 + round);
        }
        inventory.seen("wan", "192.168.1.1", 10);
        assertEquals(NetworkDevice.Presence.OBSERVED, inventory.snapshot("wan").getFirst().presence());
        assertEquals(NetworkDevice.Presence.UNRESPONSIVE, inventory.snapshot("wan").getLast().presence());
        assertEquals(NetworkDevice.Presence.UNRESPONSIVE, inventory.snapshot("other").getFirst().presence());
    }

    private static final String MAC_A = "02:11:22:33:44:55";
    private static final String MAC_B = "02:11:22:33:44:66";

    @Test
    void silentRoundsRetainFactsAndThenMarkDeviceOffline() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("route", List.of(seed("192.168.1.2", MAC_A)), true, 1);
        inventory.enrich("route", "192.168.1.2", MAC_A, "Printer", "Impresora", "HP", "printer.local",
                new ServiceInfo("Printer", "printer.local", "LaserJet", "HP", true, List.of(), "IPP"), 2);
        inventory.update("route", List.of(), true, 3);
        inventory.update("route", List.of(), true, 4);
        NetworkDevice pending = inventory.snapshot("route").getFirst();
        assertEquals(NetworkDevice.Presence.PENDING, pending.presence());
        assertEquals("LaserJet", pending.evidence().services().model());

        inventory.update("route", List.of(), true, 5);
        NetworkDevice offline = inventory.snapshot("route").getFirst();
        assertEquals(NetworkDevice.Presence.UNRESPONSIVE, offline.presence());
        assertEquals("Printer", offline.name());
    }

    @Test
    void macMoveKeepsMetadataButMacReplacementAtSameIpDoesNot() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("route", List.of(seed("192.168.1.2", MAC_A)), true, 1);
        inventory.enrich("route", "192.168.1.2", MAC_A, "Laptop", "Portátil", "Vendor", "host", ServiceInfo.NONE, 2);
        inventory.update("route", List.of(seed("192.168.1.3", MAC_A)), true, 3);
        assertEquals("Laptop", inventory.snapshot("route").getFirst().name());

        inventory.update("route", List.of(seed("192.168.1.3", MAC_B)), true, 4);
        NetworkDevice replacement = inventory.snapshot("route").getFirst();
        assertEquals("192.168.1.3", replacement.name());
        assertEquals(MAC_B, replacement.mac());
        assertFalse(replacement.hostname().equals("host"));
    }

    @Test
    void sharedMacKeepsTwoDistinctRowsAndScopesNeverMerge() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("ethernet", List.of(seed("192.168.1.2", MAC_A), seed("192.168.1.3", MAC_A)), true, 1);
        inventory.update("vpn", List.of(seed("192.168.1.2", MAC_A)), true, 1);
        assertEquals(2, inventory.snapshot("ethernet").size());
        assertEquals(1, inventory.snapshot("vpn").size());
        assertEquals(2, inventory.snapshot("ethernet").stream().map(NetworkDevice::id).distinct().count());
    }

    @Test
    void refreshedIpv6ReplacesOldAddressWithoutErasingIdentity() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("route", List.of(new DeviceInventory.Seed("192.168.1.2", MAC_A, false, "Dispositivo", "2001:db8::1", "fe80::1", HostEvidence.NONE)), true, 1);
        inventory.enrich("route", "192.168.1.2", MAC_A, "Laptop", "", "", "host", ServiceInfo.NONE, 2);
        inventory.update("route", List.of(new DeviceInventory.Seed("192.168.1.2", MAC_A, false, "Dispositivo", "2001:db8::2", "fe80::2", HostEvidence.NONE)), true, 3);
        var device = inventory.snapshot("route").getFirst();
        assertEquals("host", device.hostname());
        assertTrue(device.addresses().stream().anyMatch(address -> IpTools.sameIp(address.value(), "2001:db8::2")));
        assertFalse(device.addresses().stream().anyMatch(address -> IpTools.sameIp(address.value(), "2001:db8::1")));
    }

    private static DeviceInventory.Seed seed(String ip, String mac) {
        return new DeviceInventory.Seed(ip, mac, false, "Dispositivo", "", "", HostEvidence.NONE);
    }

    @Test
    void directServiceReplyRestoresPresenceButCachedNameDoesNot() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("vpn", List.of(seed("192.168.0.60", "")), true, 1);
        for (int i = 0; i < 3; i++) inventory.update("vpn", List.of(), true, 2 + i);
        inventory.enrich("vpn", "192.168.0.60", "", "cached-name", "", "", "", ServiceInfo.NONE, 6);
        assertEquals(NetworkDevice.Presence.UNRESPONSIVE, inventory.snapshot("vpn").getFirst().presence());
        inventory.enrich("vpn", "192.168.0.60", "", "", "", "", "", new ServiceInfo("", "", "", "", false,
                List.of("http://192.168.0.60/"), ""), 7);
        assertEquals(NetworkDevice.Presence.OBSERVED, inventory.snapshot("vpn").getFirst().presence());
        inventory.interfaceIdentity("vpn", "192.168.0.60", "", "78:20:51:11:22:33", List.of("fd00::60"));
        assertEquals("78:20:51:11:22:33", inventory.snapshot("vpn").getFirst().mac());
        assertTrue(inventory.enrich("vpn", "192.168.0.60", "", "fresh", "", "", "", ServiceInfo.NONE, 8));
        assertTrue(inventory.snapshot("vpn").getFirst().addresses().stream().anyMatch(ip -> IpTools.sameIp(ip.value(), "fd00::60")));
        inventory.interfaceIdentity("vpn", "192.168.0.60", "", "78:20:51:44:55:66", List.of());
        assertTrue(inventory.snapshot("vpn").getFirst().hostname().isBlank());
        assertFalse(inventory.snapshot("vpn").getFirst().name().equals("fresh"));
        assertEquals(ServiceInfo.NONE, inventory.snapshot("vpn").getFirst().evidence().services());
        assertEquals(1, inventory.snapshot("vpn").getFirst().addresses().size());
    }
}
