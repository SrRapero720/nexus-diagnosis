package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

// REGLAS DEL ADAPTADOR: IPV4 LOCAL DE LA CONEXION Y ORIGEN POR DESTINO SEGUN RFC 6724.
class AdapterTest {

    @Test
    void localV4KeepsReservedTunnelAddressesAndRanksPrivateFirst() {
        // CLASH/MIHOMO TUN (198.18/15) Y CLAT 464XLAT (192.0.0/24) SOLO TIENEN UNA DIRECCION RESERVADA: SIGUE SIENDO SU ORIGEN
        assertEquals(Ip.parse("198.18.0.1"), nic(List.of(assigned("198.18.0.1", 30, 4)), List.of()).localV4(null));
        assertEquals(Ip.parse("192.0.0.4"), nic(List.of(assigned("192.0.0.4", 29, 4)), List.of()).localV4(null));
        List<AssignedIp> multihomed = List.of(assigned("169.254.4.4", 16, 4), assigned("100.64.1.2", 10, 4),
                assigned("187.191.7.20", 24, 4), assigned("192.168.1.20", 24, 4));
        assertEquals(Ip.parse("192.168.1.20"), nic(multihomed, List.of()).localV4(null));
        assertEquals(Ip.parse("187.191.7.20"), nic(multihomed.subList(0, 3), List.of()).localV4(null));
        assertEquals(Ip.parse("100.64.1.2"), nic(multihomed.subList(0, 2), List.of()).localV4(null));
        // EL GATEWAY ON-LINK PESA MAS QUE EL TIPO DE RED; APIPA, 0/8 Y 240/4 NUNCA SON ORIGEN
        assertEquals(Ip.parse("100.64.1.2"), nic(multihomed, List.of()).localV4(Ip.parse("100.64.0.1")));
        assertNull(nic(List.of(assigned("169.254.4.4", 16, 4), assigned("0.1.2.3", 8, 4), assigned("240.0.0.1", 4, 4)),
                List.of()).localV4(null));
    }

    @Test
    void sourcePrefersTheMostSpecificNetworkAndSkipsUnusableAddresses() {
        Adapter nic = nic(List.of(assigned("10.0.0.5", 8, 4), assigned("10.1.2.3", 24, 4), assigned("10.1.2.9", 24, 2)), List.of());
        assertEquals(Ip.parse("10.1.2.3"), nic.source(Ip.parse("10.1.2.200")).ip());
        assertEquals(Ip.parse("10.0.0.5"), nic.source(Ip.parse("10.200.0.1")).ip());
        assertEquals(Ip.parse("10.0.0.5"), nic.source(Ip.parse("8.8.8.8")).ip());
        assertNull(nic(List.of(assigned("10.0.0.5", 8, 1)), List.of()).source(Ip.parse("10.0.0.1")));
    }

    @Test
    void ipv6SourceMatchesLinkScopeAndPrefersAGlobalAddressTowardsInternet() {
        Adapter nic = nic(List.of(), List.of(assigned("fe80::1", 64, 4), assigned("fd00::1", 64, 4),
                assigned("2001:db8::7", 64, 3), assigned("2806:2f0::7", 64, 4)));
        assertEquals(Ip.parse("fe80::1"), nic.source(Ip.parse("fe80::99")).ip());
        assertEquals(Ip.parse("fd00::1"), nic.source(Ip.parse("fd00::99")).ip());
        assertEquals(Ip.parse("2806:2f0::7"), nic.source(Ip.parse("2606:4700:4700::1111")).ip());
        assertNull(nic(List.of(), List.of(assigned("fe80::1", 64, 4))).source(Ip.parse("2606:4700:4700::1111")));
    }

    @Test
    void apipaIsALastResortAndTemporaryAddressesWinTowardsInternet() {
        Adapter apipa = nic(List.of(assigned("169.254.10.5", 16, 4), assigned("192.168.1.10", 24, 4)), List.of());
        assertEquals(Ip.parse("192.168.1.10"), apipa.source(Ip.parse("8.8.8.8")).ip());
        assertEquals(Ip.parse("169.254.10.5"), apipa.source(Ip.parse("169.254.1.1")).ip());
        assertEquals(Ip.parse("169.254.10.5"), nic(List.of(assigned("169.254.10.5", 16, 4)), List.of()).source(Ip.parse("8.8.8.8")).ip());
        Adapter privacy = nic(List.of(), List.of(new AssignedIp(Ip.parse("2806:2f0:1::10"), 64, 4, 4, 4),
                new AssignedIp(Ip.parse("2806:2f0:1:0:aaaa:bbbb:cccc:dddd"), 64, 4, 4, 5)));
        assertEquals(Ip.parse("2806:2f0:1:0:aaaa:bbbb:cccc:dddd"), privacy.source(Ip.parse("2606:4700::1")).ip());
    }

    @Test
    void localV4SkipsDuplicateAndTentativeAddresses() {
        Adapter nic = nic(List.of(assigned("192.168.1.20", 24, 2), assigned("192.168.1.25", 24, 1), assigned("192.168.1.30", 24, 4)), List.of());
        assertEquals(Ip.parse("192.168.1.30"), nic.localV4());
    }

    @Test
    void knownVpnDriversAreTunnelsWhateverTheirInterfaceType() {
        assertEquals(Adapter.Category.TUNNEL, Adapter.category(6, "WireGuard Tunnel"));
        assertEquals(Adapter.Category.TUNNEL, Adapter.category(23, "WAN Miniport (PPTP)"));
        assertEquals(Adapter.Category.ETHERNET, Adapter.category(6, "Intel(R) Ethernet Connection"));
        assertEquals(Adapter.Category.WIFI, Adapter.category(71, "Intel(R) Wi-Fi 6E"));
        assertEquals(Adapter.Category.LOOPBACK, Adapter.category(24, "Software Loopback Interface 1"));
    }

    private static AssignedIp assigned(String ip, int prefix, int dadState) {
        return new AssignedIp(Ip.parse(ip), prefix, dadState, 1, 1);
    }

    private static Adapter nic(List<AssignedIp> v4, List<AssignedIp> v6) {
        return new Adapter("Ethernet", "Ethernet", null, "{7}", Adapter.Category.ETHERNET, true, 6, 7, 7, 1_000_000_000L,
                1_000_000_000L, 1500, 1500, 10, 10, false, null, "", v4, v6, List.of(), List.of(), null, null, false, false);
    }
}
