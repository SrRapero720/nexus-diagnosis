package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

// PRUEBA LA CLASIFICACION SIN MODIFICAR PUENTES, ICS NI REENVIO EN EL EQUIPO DE DESARROLLO.
class BridgeAuditTest {

    @Test
    void oneInterfaceAndAllChecksCleanIsClean() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(nic("Ethernet", AdapterFacts.Category.ETHERNET,
                6, 7, "192.168.1.10", 24)), raw(List.of(), List.of(), List.of()));

        assertEquals(BridgeAudit.Verdict.CLEAN, audit.verdict());
        assertTrue(audit.ethernetActive());
        assertFalse(audit.wifiActive());
    }

    @Test
    void dualAttachmentOnSameSubnetWithoutRelayIsNotAccusedAsLoop() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(
                nic("Ethernet", AdapterFacts.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", AdapterFacts.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of(), List.of(), List.of()));

        assertEquals(BridgeAudit.Verdict.DUAL_NO_RELAY, audit.verdict());
        assertTrue(audit.sameSubnet());
    }

    @Test
    void windowsBridgeWithBothMediaIsLayerTwoRisk() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(
                nic("Ethernet", AdapterFacts.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", AdapterFacts.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of("{11111111-2222-3333-4444-555555555555}"), List.of(), List.of()));

        assertEquals(BridgeAudit.Verdict.BRIDGE_RISK, audit.verdict());
        assertTrue(audit.bridgePresent());
    }

    @Test
    void forwardingIsRoutingWarningRatherThanLayerTwoLoop() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(
                nic("Ethernet", AdapterFacts.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", AdapterFacts.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of(), List.of(), List.of("Ethernet [if=7, IPv4]")));

        assertEquals(BridgeAudit.Verdict.ROUTING_ACTIVE, audit.verdict());
        assertTrue(audit.forwardingEnabled());
        assertTrue(audit.reason().contains("no demuestra un bucle L2"));
    }

    @Test
    void partialChecksStayUnknown() {
        BridgeAudit.Raw partial = new BridgeAudit.Raw(true, List.of(), "", false, List.of(), "acceso denegado",
                true, List.of(), "");
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(nic("Ethernet", AdapterFacts.Category.ETHERNET,
                6, 7, "192.168.1.10", 24)), partial);

        assertEquals(BridgeAudit.Verdict.UNKNOWN, audit.verdict());
        assertTrue(audit.reason().contains("ICS=acceso denegado"));
    }

    @Test
    void helperPayloadRoundTripsAndRejectsMalformedData() {
        BridgeAudit.Audit expected = BridgeAudit.assess(snapshot(
                nic("Ethernet", AdapterFacts.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", AdapterFacts.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of(), List.of("Wi-Fi [guid] tipo=0"), List.of()));

        assertEquals(expected, BridgeAudit.decode(BridgeAudit.encode(expected)));
        assertNull(BridgeAudit.decode(new byte[]{'{', '}'}));
        assertNull(BridgeAudit.decode(null));
    }

    private static BridgeAudit.Raw raw(List<String> bridges, List<String> shared, List<String> forwarding) {
        return new BridgeAudit.Raw(true, bridges, "", true, shared, "", true, forwarding, "");
    }

    private static AdapterFacts.Snapshot snapshot(AdapterFacts.Nic... nics) {
        return new AdapterFacts.Snapshot(List.of(nics), nics.length == 0 ? null : nics[0], List.of());
    }

    private static AdapterFacts.Nic nic(String name, AdapterFacts.Category category, int ifType, int ifIndex,
                                        String ipv4, int prefix) {
        return new AdapterFacts.Nic(name, name, "00:11:22:33:44:" + ifIndex, "{00000000-0000-0000-0000-00000000000" + ifIndex + '}',
                category, true, ifType, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L,
                1500, 1500, 25, 25, true, "192.168.1.1", "lan",
                List.of(new IphlpUnicast(ipv4, prefix, 4, 3, 3)), List.of(), List.of("192.168.1.1"), List.of(),
                "192.168.1.1", "", false, false);
    }
}
