package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// PRUEBA LA CLASIFICACION SIN MODIFICAR PUENTES, ICS NI REENVIO EN EL EQUIPO DE DESARROLLO.
class BridgeAuditTest {

    @Test
    void oneInterfaceAndAllChecksCleanIsClean() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(nic("Ethernet", Adapter.Category.ETHERNET,
                6, 7, "192.168.1.10", 24)), raw(List.of(), List.of(), List.of()));

        assertEquals(BridgeAudit.Verdict.CLEAN, audit.verdict());
        assertTrue(audit.ethernetActive());
        assertFalse(audit.wifiActive());
    }

    @Test
    void dualAttachmentOnSameSubnetWithoutRelayIsNotAccusedAsLoop() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(
                nic("Ethernet", Adapter.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", Adapter.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of(), List.of(), List.of()));

        assertEquals(BridgeAudit.Verdict.DUAL_NO_RELAY, audit.verdict());
        assertTrue(audit.sameSubnet());
    }

    @Test
    void windowsBridgeWithBothMediaIsLayerTwoRisk() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(
                nic("Ethernet", Adapter.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", Adapter.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of("{11111111-2222-3333-4444-555555555555}"), List.of(), List.of()));

        assertEquals(BridgeAudit.Verdict.BRIDGE_RISK, audit.verdict());
        assertTrue(audit.bridgePresent());
    }

    @Test
    void forwardingIsRoutingWarningRatherThanLayerTwoLoop() {
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(
                nic("Ethernet", Adapter.Category.ETHERNET, 6, 7, "192.168.1.10", 24),
                nic("Wi-Fi", Adapter.Category.WIFI, 71, 8, "192.168.1.11", 24)),
                raw(List.of(), List.of(), List.of("Ethernet [if=7, IPv4]")));

        assertEquals(BridgeAudit.Verdict.ROUTING_ACTIVE, audit.verdict());
        assertTrue(audit.forwardingEnabled());
        assertTrue(audit.reason().contains("no demuestra un bucle L2"));
    }

    @Test
    void partialChecksStayUnknown() {
        BridgeAudit.Raw partial = new BridgeAudit.Raw(true, List.of(), "", false, List.of(), "acceso denegado",
                true, List.of(), "");
        BridgeAudit.Audit audit = BridgeAudit.assess(snapshot(nic("Ethernet", Adapter.Category.ETHERNET,
                6, 7, "192.168.1.10", 24)), partial);

        assertEquals(BridgeAudit.Verdict.UNKNOWN, audit.verdict());
        assertTrue(audit.reason().contains("ICS=acceso denegado"));
    }

    @Test
    void forwardingMatchesTheWindowsInterfaceTable() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        long expected = TestShell.firstLong(TestShell.ps("@(Get-NetIPInterface | Where-Object { $_.Forwarding -eq 'Enabled' -and $_.InterfaceIndex -ne 1 }).Count"));
        assumeTrue(expected >= 0, "PowerShell reported no interface table");
        BridgeAudit.Raw raw = BridgeAudit.raw();
        assertTrue(raw.forwardingMeasured());
        assertEquals(expected, raw.forwarding().size());
        // SIN ELEVACION HNetCfg DENIEGA LAS CONEXIONES: PUENTE E ICS QUEDAN SIN MEDIR, NUNCA LIMPIOS
        if (!Privilege.elevated()) assertFalse(raw.sharingMeasured() || raw.bridgeMeasured());
    }

    private static BridgeAudit.Raw raw(List<String> bridges, List<String> shared, List<String> forwarding) {
        return new BridgeAudit.Raw(true, bridges, "", true, shared, "", true, forwarding, "");
    }

    private static Adapter.Snapshot snapshot(Adapter... nics) {
        return new Adapter.Snapshot(List.of(nics), nics.length == 0 ? null : nics[0], List.of());
    }

    private static Adapter nic(String name, Adapter.Category category, int ifType, int ifIndex,
                                        String ipv4, int prefix) {
        return new Adapter(name, name, Mac.parse(String.format("00:11:22:33:44:%02X", ifIndex)), "{00000000-0000-0000-0000-00000000000" + ifIndex + '}',
                category, true, ifType, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L,
                1500, 1500, 25, 25, true, Ip.parse("192.168.1.1"), "lan",
                List.of(new AssignedIp(Ip.parse(ipv4), prefix, 4, 3, 3)), List.of(), List.of(Ip.parse("192.168.1.1")), List.of(),
                Ip.parse("192.168.1.1"), null, false, false);
    }
}
