package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.TestShell;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class VpnConnectionTest {
    @Test
    void pppTunnelAndKnownVpnDriversShareTheTunnelCategory() {
        for (IphlpAdapter adapter: List.of(adapter(23, "WAN Miniport (PPTP)"), adapter(131, "Tunnel"),
                adapter(6, "TAP-Windows Adapter V9"), adapter(53, "WireGuard Tunnel"), adapter(6, "Wintun Userspace Tunnel")))
            assertEquals(AdapterFacts.Category.TUNNEL, AdapterFacts.category(adapter));
        assertEquals(AdapterFacts.Category.ETHERNET, AdapterFacts.category(adapter(6, "Hyper-V Virtual Ethernet Adapter")));
    }

    @Test
    void pairedHalfRoutesQualifyWhileASingleHalfDoesNot() {
        IphlpAdapter vpn = adapter(23, "PPTP");
        IphlpRoute lower = new IphlpRoute("0.0.0.0", 1, "0.0.0.0", 59, 50, false);
        IphlpRoute upper = new IphlpRoute("128.0.0.0", 1, "0.0.0.0", 59, 50, false);
        assertTrue(MultiWan.candidates(List.of(vpn), List.of(lower)).isEmpty());
        assertEquals(1, MultiWan.candidates(List.of(vpn), List.of(lower, upper)).size());
        assertEquals(2, AdapterFacts.internetRoutes(List.of(new IphlpRoute("::", 1, "::", 59, 1, false),
                new IphlpRoute("8000::", 1, "::", 59, 1, false))).size());
    }

    @Test
    void tunnelConnectionKeepsBothAssignedFamiliesWithoutInventingASubnet() {
        var connections = Topology.vpnConnections(List.of(adapter(23, "PPTP")));
        assertEquals(1, connections.size());
        var connection = connections.getFirst();
        assertTrue(connection.id().startsWith("vpn:59:"));
        assertTrue(connection.cidr().isEmpty());
        assertEquals("192.168.0.201", connection.hosts().getFirst().ip());
        assertEquals("2806:1234::201", connection.hosts().getFirst().v6());
    }

    @Test
    void nativeDefaultRouteRestrictionMatchesWindowsForEveryActiveFamily() {
        for (var nic: AdapterFacts.capture().nics()) {
            if (!nic.up() || nic.category() == AdapterFacts.Category.LOOPBACK) continue;
            for (boolean ipv6: new boolean[]{false, true}) {
                if ((ipv6 ? nic.unicastV6() : nic.unicastV4()).isEmpty()) continue;
                int index = ipv6 ? nic.ipv6IfIndex() : nic.ifIndex();
                String value = TestShell.ps("[int](Get-NetIPInterface -InterfaceIndex " + index
                        + " -AddressFamily " + (ipv6 ? "IPv6" : "IPv4") + ").IgnoreDefaultRoutes");
                long expected = TestShell.firstLong(value);
                assertTrue(expected == 0 || expected == 1, value);
                assertEquals(expected == 1, ipv6 ? nic.defaultV6Disabled() : nic.defaultV4Disabled());
            }
        }
    }

    private static IphlpAdapter adapter(int type, String description) {
        return new IphlpAdapter("VPN test", description, "", "vpn", 59, 59, 1400, type, 1,
                1_000, 1_000, 25, 25, List.of(new IphlpUnicast("192.168.0.201", 32, 4, 0, 0)),
                List.of(new IphlpUnicast("2806:1234::201", 128, 4, 0, 0)), List.of(), List.of(),
                "0.0.0.0", "::", false, "", "");
    }
}
