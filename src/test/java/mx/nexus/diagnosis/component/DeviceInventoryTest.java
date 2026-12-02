package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.ServiceInfo;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceInventoryTest {
    private static final Mac MAC_A = Mac.parse("02:11:22:33:44:55");
    private static final Mac MAC_B = Mac.parse("02:11:22:33:44:66");
    private static final Ip ROUTER = Ip.parse("192.168.1.1"), HOST = Ip.parse("192.168.1.2"), MOVED = Ip.parse("192.168.1.3"),
            VPN_HOST = Ip.parse("192.168.0.60");

    @Test
    void oneRouteReplyRestoresOnlyItsDeviceWithoutAgingOtherDevicesOrOtherScopes() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("wan", List.of(seed(ROUTER, null), seed(HOST, null)), true, 1);
        inventory.update("other", List.of(seed(ROUTER, null)), true, 1);
        for (int round = 0; round < 3; round++) {
            inventory.update("wan", List.of(), true, 2 + round);
            inventory.update("other", List.of(), true, 2 + round);
        }
        inventory.seen("wan", ROUTER, 10);
        assertEquals(Device.Presence.OBSERVED, inventory.snapshot("wan").getFirst().presence());
        assertEquals(Device.Presence.UNRESPONSIVE, inventory.snapshot("wan").getLast().presence());
        assertEquals(Device.Presence.UNRESPONSIVE, inventory.snapshot("other").getFirst().presence());
    }

    @Test
    void silentRoundsRetainFactsAndThenMarkDeviceOffline() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("route", List.of(seed(HOST, MAC_A)), true, 1);
        inventory.enrich("route", HOST, MAC_A, "Printer", DeviceKind.PRINTER, "HP", "printer.local",
                new ServiceInfo("Printer", "printer.local", "LaserJet", "HP", true, List.of(), "IPP"), 2);
        inventory.update("route", List.of(), true, 3);
        inventory.update("route", List.of(), true, 4);
        Device pending = inventory.snapshot("route").getFirst();
        assertEquals(Device.Presence.PENDING, pending.presence());
        assertEquals("LaserJet", pending.evidence().services().model());

        inventory.update("route", List.of(), true, 5);
        Device offline = inventory.snapshot("route").getFirst();
        assertEquals(Device.Presence.UNRESPONSIVE, offline.presence());
        assertEquals("Printer", offline.name());
    }

    @Test
    void macMoveKeepsMetadataButMacReplacementAtSameIpDoesNot() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("route", List.of(seed(HOST, MAC_A)), true, 1);
        inventory.enrich("route", HOST, MAC_A, "Laptop", DeviceKind.LAPTOP, "Vendor", "host", ServiceInfo.NONE, 2);
        inventory.update("route", List.of(seed(MOVED, MAC_A)), true, 3);
        assertEquals("Laptop", inventory.snapshot("route").getFirst().name());

        inventory.update("route", List.of(seed(MOVED, MAC_B)), true, 4);
        Device replacement = inventory.snapshot("route").getFirst();
        assertEquals("192.168.1.3", replacement.name());
        assertEquals(MAC_B, replacement.mac());
        assertFalse(replacement.hostname().equals("host"));
    }

    @Test
    void sharedMacKeepsTwoDistinctRowsAndScopesNeverMerge() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("ethernet", List.of(seed(HOST, MAC_A), seed(MOVED, MAC_A)), true, 1);
        inventory.update("vpn", List.of(seed(HOST, MAC_A)), true, 1);
        assertEquals(2, inventory.snapshot("ethernet").size());
        assertEquals(1, inventory.snapshot("vpn").size());
        assertEquals(2, inventory.snapshot("ethernet").stream().map(Device::id).distinct().count());
    }

    @Test
    void refreshedIpv6ReplacesOldAddressWithoutErasingIdentity() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("route", List.of(new Device(HOST, MAC_A, false, Ip.parse("2001:db8::1"), Ip.parse("fe80::1"))), true, 1);
        inventory.enrich("route", HOST, MAC_A, "Laptop", null, "", "host", ServiceInfo.NONE, 2);
        inventory.update("route", List.of(new Device(HOST, MAC_A, false, Ip.parse("2001:db8::2"), Ip.parse("fe80::2"))), true, 3);
        var device = inventory.snapshot("route").getFirst();
        assertEquals("host", device.hostname());
        assertTrue(device.addresses().contains(Ip.parse("2001:db8::2")));
        assertFalse(device.addresses().contains(Ip.parse("2001:db8::1")));
    }

    private static Device seed(Ip ip, Mac mac) {
        return new Device(ip, mac, false, null, null);
    }

    @Test
    void directServiceReplyRestoresPresenceButCachedNameDoesNot() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("vpn", List.of(seed(VPN_HOST, null)), true, 1);
        for (int i = 0; i < 3; i++) inventory.update("vpn", List.of(), true, 2 + i);
        inventory.enrich("vpn", VPN_HOST, null, "cached-name", null, "", "", ServiceInfo.NONE, 6);
        assertEquals(Device.Presence.UNRESPONSIVE, inventory.snapshot("vpn").getFirst().presence());
        inventory.enrich("vpn", VPN_HOST, null, "", null, "", "", new ServiceInfo("", "", "", "", false,
                List.of("http://192.168.0.60/"), ""), 7);
        assertEquals(Device.Presence.OBSERVED, inventory.snapshot("vpn").getFirst().presence());
        inventory.interfaceIdentity("vpn", VPN_HOST, null, Mac.parse("78:20:51:11:22:33"), List.of(Ip.parse("fd00::60")));
        assertEquals(Mac.parse("78:20:51:11:22:33"), inventory.snapshot("vpn").getFirst().mac());
        assertTrue(inventory.enrich("vpn", VPN_HOST, null, "fresh", null, "", "", ServiceInfo.NONE, 8));
        assertTrue(inventory.snapshot("vpn").getFirst().addresses().contains(Ip.parse("fd00::60")));
        inventory.interfaceIdentity("vpn", VPN_HOST, null, Mac.parse("78:20:51:44:55:66"), List.of());
        assertTrue(inventory.snapshot("vpn").getFirst().hostname().isBlank());
        assertFalse(inventory.snapshot("vpn").getFirst().name().equals("fresh"));
        assertEquals(ServiceInfo.NONE, inventory.snapshot("vpn").getFirst().evidence().services());
        assertEquals(1, inventory.snapshot("vpn").getFirst().addresses().size());
    }

    @Test
    void userKindReplacesTheAutomaticOneOnlyWhenPublished() {
        DeviceOverrides overrides = new DeviceOverrides(null);
        DeviceInventory inventory = new DeviceInventory(overrides);
        inventory.update("lan", List.of(seed(HOST, MAC_A), seed(MOVED, null)), true, 1);
        inventory.enrich("lan", HOST, MAC_A, "DESKTOP-4F2K9", null, "", "DESKTOP-4F2K9", ServiceInfo.NONE, 2);
        Device automatic = inventory.snapshot("lan").getFirst();
        assertEquals(DeviceKind.DESKTOP, automatic.kind());
        overrides.kind("lan", automatic, DeviceKind.NAS);
        overrides.kind("lan", inventory.snapshot("lan").getLast(), DeviceKind.PRINTER);
        // UNA RONDA Y UN ENRIQUECIMIENTO NUEVOS NO PISAN LO QUE ELIGIO EL USUARIO
        inventory.update("lan", List.of(seed(HOST, MAC_A), seed(MOVED, null)), true, 3);
        inventory.enrich("lan", HOST, MAC_A, "", DeviceKind.LAPTOP, "", "", ServiceInfo.NONE, 4);
        Device chosen = inventory.snapshot("lan").getFirst();
        assertEquals(DeviceKind.NAS, chosen.kind());
        assertTrue(chosen.evidence().chosen());
        assertEquals(DeviceKind.PRINTER, inventory.snapshot("lan").getLast().kind(), "a device without MAC is keyed by its IP in its network");
        assertEquals(DeviceKind.GENERIC, new DeviceInventory(overrides).update("other", List.of(seed(MOVED, null)), true, 1)
                .getFirst().kind(), "the same IP in another network is another device");
        overrides.kind("lan", chosen, null);
        Device restored = inventory.snapshot("lan").getFirst();
        assertEquals(DeviceKind.DESKTOP, restored.kind(), "clearing the choice brings back the automatic kind");
        assertFalse(restored.evidence().chosen());
    }

    @Test
    void roundsAndEnrichmentAgreeOnTheAccumulatedIdentity() {
        DeviceInventory inventory = new DeviceInventory();
        inventory.update("lan", List.of(seed(HOST, MAC_A)), true, 1);
        inventory.enrich("lan", HOST, MAC_A, "DESKTOP-4F2K9", DeviceKind.DESKTOP, "", "DESKTOP-4F2K9", ServiceInfo.NONE, 2);
        // QUICK SHARE DE WINDOWS DECLARA "LAPTOP" PARA CUALQUIER PC: LA RONDA YA NO CAMBIA EL TIPO QUE DIO EL NOMBRE
        Device shared = new Device(HOST, MAC_A, false, null, null, HostEvidence.NONE.withMobile(false, false,
                false, true, false, HostEvidence.Form.LAPTOP, "", ""));
        inventory.update("lan", List.of(shared), true, 3);
        assertEquals(DeviceKind.DESKTOP, inventory.snapshot("lan").getFirst().kind());
        // UNA IMPRESORA IDENTIFICADA SIGUE SIENDOLO AUNQUE LA SIGUIENTE SONDA NO RESPONDA
        inventory.update("lan", List.of(seed(MOVED, MAC_B)), true, 4);
        inventory.enrich("lan", MOVED, MAC_B, "", DeviceKind.PRINTER, "HP", "", new ServiceInfo("Oficina", "", "HP LaserJet M404",
                "HP", true, List.of(), "IPP"), 5);
        inventory.enrich("lan", MOVED, MAC_B, "", DeviceKind.GENERIC, "", "", ServiceInfo.NONE, 6);
        Device printer = inventory.snapshot("lan").stream().filter(device -> device.ip().equals(MOVED)).findFirst().orElseThrow();
        assertEquals(DeviceKind.PRINTER, printer.kind());
        assertEquals("Oficina", printer.name());
    }
}
