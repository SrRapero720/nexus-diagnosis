package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.TestShell;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class VpnConnectionTest {
    @Test
    void pppTunnelAndKnownVpnDriversShareTheTunnelCategory() {
        for (Adapter adapter: List.of(adapter(23, "WAN Miniport (PPTP)"), adapter(131, "Tunnel"),
                adapter(6, "TAP-Windows Adapter V9"), adapter(53, "WireGuard Tunnel"), adapter(6, "Wintun Userspace Tunnel")))
            assertEquals(Adapter.Category.TUNNEL, adapter.category());
        assertEquals(Adapter.Category.ETHERNET, adapter(6, "Hyper-V Virtual Ethernet Adapter").category());
    }

    @Test
    void pairedHalfRoutesQualifyWhileASingleHalfDoesNot() {
        Adapter vpn = adapter(23, "PPTP");
        Route lower = new Route(Prefix.parse("0.0.0.0/1"), Ip.parse("0.0.0.0"), 59, 50, false);
        Route upper = new Route(Prefix.parse("128.0.0.0/1"), Ip.parse("0.0.0.0"), 59, 50, false);
        assertTrue(WanValidator.connections(List.of(vpn), List.of(lower)).isEmpty());
        assertEquals(1, WanValidator.connections(List.of(vpn), List.of(lower, upper)).size());
        assertEquals(2, AdapterFacts.internetRoutes(List.of(new Route(Prefix.parse("::/1"), Ip.parse("::"), 59, 1, false),
                new Route(Prefix.parse("8000::/1"), Ip.parse("::"), 59, 1, false))).size());
    }

    @Test
    void tunnelConnectionKeepsBothAssignedFamiliesWithoutInventingASubnet() {
        var connections = Topology.vpnConnections(List.of(adapter(23, "PPTP")));
        assertEquals(1, connections.size());
        var connection = connections.getFirst();
        assertTrue(connection.id().startsWith("vpn:59:"));
        assertNull(connection.anchor());
        assertEquals(Ip.parse("192.168.0.201"), connection.devices().getFirst().ip());
        assertEquals(Ip.parse("2806:1234::201"), connection.devices().getFirst().v6());
    }

    @Test
    void nativeDefaultRouteRestrictionMatchesWindowsForEveryActiveFamily() {
        for (var nic: AdapterFacts.capture().nics()) {
            if (!nic.up() || nic.category() == Adapter.Category.LOOPBACK) continue;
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

    private static Adapter adapter(int type, String description) {
        return new Adapter("VPN test", description, null, "vpn", Adapter.category(type, description), true, type, 59,
                59, 1_000, 1_000, 1400, 1400, 25, 25, false, null, "",
                List.of(new AssignedIp(Ip.parse("192.168.0.201"), 32, 4, 0, 0)),
                List.of(new AssignedIp(Ip.parse("2806:1234::201"), 128, 4, 0, 0)), List.of(), List.of(), Ip.ANY_V4,
                Ip.parse("::"), false, false);
    }
}
