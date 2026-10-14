package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.ui.components.AdapterHeaderModel;

import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdapterHeaderModelTest {
    @Test
    void vpnHalfRoutesBeatPhysicalDefaultsIndependentlyForEachFamily() {
        Adapter physical = nic("Ethernet", "ethernet", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter vpn = nic("VPN", "vpn", 59, Adapter.Category.TUNNEL, true, 200);
        var source = new Adapter.Snapshot(List.of(physical, vpn), physical, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 1, false),
                new Route(Prefix.parse("0.0.0.0/1"), Ip.parse("0.0.0.0"), 59, 1000, false),
                new Route(Prefix.parse("128.0.0.0/1"), Ip.parse("0.0.0.0"), 59, 1000, false),
                new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 7, 1, false)));
        assertEquals("vpn", AdapterFacts.effective(source, List.of(), false).guid());
        assertEquals("ethernet", AdapterFacts.effective(source, List.of(), true).guid());
        assertFalse(source.defaultRouteConflictV4());
    }

    @Test
    void bluetoothWinsAndOtherIsNotInferredAsTunnel() {
        Adapter bluetooth = nic("Bluetooth", "bt", 7, Adapter.Category.OTHER, true, 10);
        Adapter other = nic("Virtual Adapter", "other", 8, Adapter.Category.OTHER, true, 10);
        List<AdapterHeaderModel.Row> result = map(List.of(bluetooth, other),
                List.of(stats(7, 10), stats(8, 0)), List.of(), null,
                List.of());

        assertEquals(Adapter.Category.BLUETOOTH, result.get(0).category());
        assertEquals(Adapter.Category.OTHER, result.get(1).category());
    }

    @Test
    void keepsDisconnectedAndExcludesOnlyLoopback() {
        Adapter primary = nic("Marvell Ethernet", "primary-guid", 7, Adapter.Category.ETHERNET, true, 0);
        Adapter disconnected = nic("TP-Link Wi-Fi", "wifi-guid", 8, Adapter.Category.WIFI, false, 0);
        Adapter loopback = nic("Loopback", "loop-guid", 1, Adapter.Category.LOOPBACK, true, 0);
        LanAnomalies.Access access = new LanAnomalies.Access(8, "TP-Link Wi-Fi", "WIFI", false, true,
                Ip.parse("192.168.2.4"), Ip.parse("192.168.2.1"), Ip.parse("192.168.2.1"), 1,
                LanAnomalies.Level.GOOD, "ok", LanAnomalies.Level.GOOD, "ok");
        LanAnomalies.Traffic traffic = new LanAnomalies.Traffic(8, "TP-Link Wi-Fi", 1,
                1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, false, false, false,
                1, 1, 1, 1, 1, 1, 1, 1, 1, LanAnomalies.Level.GOOD, LanAnomalies.Level.GOOD, "ok");
        LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(8, "TP-Link Wi-Fi", Ip.parse("192.168.2.4"),
                List.of(Mac.parse("aa:bb:cc:dd:ee:ff")), LanAnomalies.Level.WARNING, "DAD");
        LanAnomalies anomalies = new LanAnomalies(4, List.of(access), null, List.of(traffic),
                LanAnomalies.Level.WARNING, "DAD", List.of(conflict));
        List<AdapterHeaderModel.Row> result = map(List.of(primary, disconnected, loopback),
                List.of(stats(7, 1), stats(8, 2)),
                List.of(new NicHardware.NicDevice("TP-Link Wi-Fi", "TP", "USB", "1", "2024", "TP", 0, "OK")),
                anomalies, List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false)));

        assertEquals(2, result.size());
        AdapterHeaderModel.Row row = result.get(1);
        assertEquals("wifi-guid", row.health().nic().guid());
        assertFalse(row.health().nic().up());
        assertNotNull(row.health().stats());
        assertNotNull(row.health().device());
        assertEquals(access, row.access());
        assertEquals(traffic, row.traffic());
        assertEquals(List.of(conflict), row.conflicts());
    }

    @Test
    void sortsPrimaryThenUpConnectedThenNameAndMarksV6ByEffectiveMetric() {
        Adapter namedPrimary = nic("Z primary", "primary", 4, Adapter.Category.ETHERNET, true, 20);
        Adapter connected = nic("A connected", "connected", 5, Adapter.Category.WIFI, true, 10);
        Adapter down = nic("A down", "down", 6, Adapter.Category.WIFI, false, 0);
        List<Route> routes = List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 4, 10, false),
                new Route(Prefix.parse("0:0:0:0:0:0:0:0/0"), Ip.parse("fe80::1"), 4, 100, false),
                new Route(Prefix.parse("0:0:0:0:0:0:0:0/0"), Ip.parse("fe80::1"), 5, 50, false),
                new Route(Prefix.parse("0:0:0:0:0:0:0:0/0"), Ip.parse("fe80::1"), 6, 0, false));
        List<AdapterHeaderModel.Row> result = map(List.of(connected, down, namedPrimary),
                List.of(stats(4, 1), stats(5, 1), stats(6, 1)), List.of(), null, routes);

        assertEquals(List.of("primary", "connected", "down"), result.stream().map(row -> row.health().nic().guid()).toList());
        assertTrue(result.get(0).effectiveV4());
        assertTrue(result.get(1).effectiveV6());
        assertFalse(result.get(2).effectiveV6());
    }

    @Test
    void effectiveV4UsesRoutePlusInterfaceMetricInsteadOfSnapshotPrimary() {
        Adapter stalePrimary = nic("Stale", "primary", 4, Adapter.Category.ETHERNET, true, 0);
        Adapter preferred = new Adapter("Preferred", "Preferred", null, "preferred",
                Adapter.Category.ETHERNET, true, 6, 5, 5, 1_000, 1_000, 1500, 1500, 2, 10,
                true, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
        List<Route> routes = List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 4, 50, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("10.0.0.1"), 5, 5, false));
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(stalePrimary, preferred), stalePrimary, routes);

        List<AdapterHeaderModel.Row> result = AdapterHeaderModel.map(source,
                List.of(stats(4, 1), stats(5, 0)), List.of(), null, null, List.of());

        assertEquals("preferred", result.getFirst().health().nic().guid());
        assertTrue(result.getFirst().effectiveV4());
        assertEquals("preferred", AdapterFacts.effective(source, List.of(stats(4, 1), stats(5, 0)), false).guid());
    }

    @Test
    void ipv6RouteUsesTheFamilySpecificInterfaceIndex() {
        Adapter split = new Adapter("Split index", "Split index", null, "split",
                Adapter.Category.ETHERNET, true, 6, 7, 70, 1_000, 1_000, 1500, 1500, 10, 4,
                true, null, "", List.of(), List.of(new AssignedIp(Ip.parse("2806:2f0::7"), 64, 4, 4, 5)),
                List.of(), List.of(), null, Ip.parse("fe80::1"), false, false);
        Route v6 = new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 70, 3, false);

        AdapterHeaderModel.Row row = AdapterHeaderModel.map(
                new Adapter.Snapshot(List.of(split), null, List.of(v6)), List.of(stats(7, 1)),
                List.of(), null, null, List.of()).getFirst();

        assertTrue(row.effectiveV6());
        assertEquals(List.of(v6), row.routes());
    }

    @Test
    void capturedPrimaryKeepsTheV4SignatureWhenTheRouteSnapshotIsTemporarilyEmpty() {
        Adapter primary = nic("Primary", "primary", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(primary), primary, List.of());

        AdapterHeaderModel.Row row = AdapterHeaderModel.map(source, List.of(stats(7, 0)),
                List.of(), null, null, List.of()).getFirst();

        assertTrue(row.effectiveV4());
        assertEquals("primary", AdapterFacts.effective(source, List.of(stats(7, 0)), false).guid());
    }

    @Test
    void disconnectedDefaultRouteDoesNotCreateAConflict() {
        Adapter connected = nic("Connected", "connected", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter disconnected = nic("Disconnected", "disconnected", 8, Adapter.Category.WIFI, false, 10);
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(connected, disconnected), connected, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.2.1"), 8, 1, false)));

        assertFalse(source.defaultRouteConflictV4());
    }

    @Test
    void backupDefaultRouteWithWorseMetricDoesNotCreateAConflict() {
        // ZEROTIER: PUERTO VIRTUAL ETHERNET CON RUTA /0 DE METRICA 9999 QUE NUNCA GANA A LA DEL WI-FI
        Adapter wifi = nic("Wi-Fi", "wifi", 16, Adapter.Category.WIFI, true, 10);
        Adapter zeroTier = nic("ZeroTier One", "zerotier", 42, Adapter.Category.ETHERNET, true, 10);
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(wifi, zeroTier), wifi, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.0.1"), 16, 0, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("25.255.255.254"), 42, 9999, false)));

        assertFalse(source.defaultRouteConflictV4());
    }

    @Test
    void tiedDefaultRoutesWithDistinctGatewaysConflict() {
        Adapter ethernet = nic("Ethernet", "ethernet", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter wifi = nic("Wi-Fi", "wifi", 8, Adapter.Category.WIFI, true, 10);
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(ethernet, wifi), ethernet, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 256, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.2.1"), 8, 256, false)));

        assertTrue(source.defaultRouteConflictV4());
        // LA MISMA PUERTA DE ENLACE POR DOS ADAPTADORES ES UN SOLO CAMINO, NO UN CONFLICTO
        assertFalse(new Adapter.Snapshot(List.of(ethernet, wifi), ethernet, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 256, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 8, 256, false))).defaultRouteConflictV4());
    }

    private static List<AdapterHeaderModel.Row> map(List<Adapter> nics, List<Iphlp.IfStats> stats,
                                                   List<NicHardware.NicDevice> devices, LanAnomalies anomalies,
                                                   List<Route> routes) {
        Adapter primary = nics.stream().filter(n -> "primary-guid".equals(n.guid()) || "primary".equals(n.guid())).findFirst().orElse(null);
        return AdapterHeaderModel.map(new Adapter.Snapshot(nics, primary, routes), stats, devices, anomalies, null, List.of());
    }

    @Test
    void wireGuardHalfRoutesRideInsideThePrimaryEthernet() {
        Adapter ethernet = nic("Ethernet", "ethernet", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter wireGuard = new Adapter("wg0", "WireGuard Tunnel", null, "wg", Adapter.category(53, "WireGuard Tunnel"), true,
                53, 30, 30, 0, 0, 1420, 1420, 5, 5, false, null, "",
                List.of(new AssignedIp(Ip.parse("10.66.0.2"), 32, 4, 0, 0)), List.of(), List.of(Ip.parse("10.66.0.1")), List.of(),
                null, null, false, false);
        Route defaultRoute = new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false);
        Route lower = new Route(Prefix.parse("0.0.0.0/1"), Ip.parse("0.0.0.0"), 30, 0, false);
        Route upper = new Route(Prefix.parse("128.0.0.0/1"), Ip.parse("0.0.0.0"), 30, 0, false);
        var source = new Adapter.Snapshot(List.of(ethernet, wireGuard), ethernet, List.of(defaultRoute, lower, upper));

        List<AdapterHeaderModel.Row> rows = AdapterHeaderModel.map(source, List.of(stats(7, 0), stats(30, 0)), List.of(), null,
                null, List.of());

        assertEquals(Adapter.Category.TUNNEL, wireGuard.category());
        assertEquals(1, rows.size(), "the full tunnel is not a separate row");
        AdapterHeaderModel.Row row = rows.getFirst();
        assertEquals("ethernet", row.health().nic().guid());
        assertEquals(List.of(wireGuard), row.tunnels());
        assertEquals(List.of(ethernet, wireGuard), row.adapters());
        assertTrue(row.effectiveV4(), "the tunnel carries the effective IPv4 route of its carrier row");
        assertTrue(row.owns("WG") && row.owns("ethernet") && !row.owns("") && !row.owns("other"));
        assertEquals(List.of(defaultRoute, lower, upper), row.routes());
    }

    @Test
    void zeroTierWithoutInternetRouteStaysItsOwnRow() {
        Adapter ethernet = nic("Ethernet", "ethernet", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter zeroTier = new Adapter("ZeroTier One", "ZeroTier Virtual Port", Mac.parse("02:11:22:33:44:55"), "zt",
                Adapter.category(6, "ZeroTier Virtual Port"), true, 6, 40, 40, 100_000_000, 100_000_000, 2800, 2800, 25, 25,
                false, null, "", List.of(new AssignedIp(Ip.parse("10.147.17.5"), 24, 4, 0, 0)), List.of(), List.of(), List.of(),
                null, null, false, false);
        var source = new Adapter.Snapshot(List.of(ethernet, zeroTier), ethernet, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false),
                new Route(Prefix.parse("10.147.17.0/24"), Ip.parse("0.0.0.0"), 40, 0, false)));

        List<AdapterHeaderModel.Row> rows = AdapterHeaderModel.map(source, List.of(stats(7, 0), stats(40, 0)), List.of(), null,
                null, List.of());

        assertEquals(Adapter.Category.ETHERNET, zeroTier.category());
        assertEquals(Adapter.Category.TUNNEL, Adapter.category(53, "Tailscale Tunnel"));
        assertEquals(List.of("ethernet", "zt"), rows.stream().map(row -> row.health().nic().guid()).toList());
        assertTrue(rows.stream().allMatch(row -> row.tunnels().isEmpty()));
        assertTrue(rows.get(1).routes().isEmpty());
    }

    @Test
    void tunnelWithoutAnyCarrierKeepsItsRow() {
        Adapter vpn = new Adapter("VPN", "WAN Miniport (SSTP)", null, "vpn", Adapter.Category.TUNNEL, true, 23, 59, 59, 0, 0,
                1400, 1400, 25, 25, false, null, "", List.of(new AssignedIp(Ip.parse("10.8.0.6"), 32, 4, 0, 0)), List.of(),
                List.of(), List.of(), null, null, false, false);
        Adapter wifi = nic("Wi-Fi", "wifi", 8, Adapter.Category.WIFI, false, 10);
        var source = new Adapter.Snapshot(List.of(vpn, wifi), null, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("0.0.0.0"), 59, 1, false)));

        List<AdapterHeaderModel.Row> rows = AdapterHeaderModel.map(source, List.of(), List.of(), null, null, List.of());

        assertEquals(List.of("vpn", "wifi"), rows.stream().map(row -> row.health().nic().guid()).toList());
        assertTrue(rows.getFirst().effectiveV4());
        assertTrue(rows.getFirst().tunnels().isEmpty());
    }

    @Test
    void rasEndpointPicksTheCarrierAndMobileBroadbandIsNeverEmbedded() {
        Adapter ethernet = nic("Ethernet", "ethernet", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter wifi = new Adapter("Wi-Fi", "Wi-Fi", Mac.parse("02:00:00:00:00:08"), "wifi", Adapter.Category.WIFI, true, 71, 8, 8,
                1_000, 1_000, 1500, 1500, 30, 30, true, Ip.parse("192.168.2.1"), "",
                List.of(new AssignedIp(Ip.parse("192.168.2.20"), 24, 4, 3, 3)), List.of(), List.of(), List.of(),
                Ip.parse("192.168.2.1"), null, false, false);
        Adapter vpn = new Adapter("Oficina", "WAN Miniport (IKEv2)", null, "vpn", Adapter.Category.TUNNEL, true, 23, 59, 59, 0, 0,
                1400, 1400, 1, 1, false, null, "", List.of(new AssignedIp(Ip.parse("10.8.0.6"), 32, 4, 0, 0)), List.of(),
                List.of(), List.of(), null, null, false, false);
        Adapter cellular = new Adapter("Celular", "Mobile Broadband", null, "wwan", Adapter.Category.OTHER, true, 243, 70, 70, 0, 0,
                1500, 1500, 90, 90, false, null, "", List.of(new AssignedIp(Ip.parse("100.70.1.2"), 30, 4, 0, 0)), List.of(),
                List.of(), List.of(), null, null, false, false);
        var source = new Adapter.Snapshot(List.of(ethernet, wifi, vpn, cellular), ethernet, List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 7, 10, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.2.1"), 8, 10, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("0.0.0.0"), 59, 1, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("100.70.1.1"), 70, 1, false)));
        Ras.Connection oficina = new Ras.Connection("Oficina", Ip.parse("192.168.2.20"), Ip.parse("203.0.113.9"), Ip.parse("10.8.0.6"),
                Ip.parse("10.8.0.1"));

        List<AdapterHeaderModel.Row> rows = AdapterHeaderModel.map(source, List.of(), List.of(), null, null, List.of(oficina));

        AdapterHeaderModel.Row carrier = rows.stream().filter(row -> row.health().nic().guid().equals("wifi")).findFirst().orElseThrow();
        assertEquals(List.of(vpn), carrier.tunnels(), "the RAS outer endpoint belongs to Wi-Fi, not to the primary Ethernet");
        assertTrue(rows.stream().filter(row -> !row.health().nic().guid().equals("wifi")).allMatch(row -> row.tunnels().isEmpty()));
        assertTrue(rows.stream().anyMatch(row -> row.health().nic().guid().equals("wwan")), "mobile broadband keeps its own row");
        assertEquals(3, rows.size());
    }

    private static Adapter nic(String name, String guid, int ifIndex, Adapter.Category category,
                                        boolean up, int ipv6Metric) {
        return new Adapter(name, name, Mac.parse("AA:BB:CC:DD:EE:FF"), guid, category, up, 6, ifIndex, ifIndex,
                1_000, 1_000, 1500, 1500, 10, ipv6Metric, true, Ip.parse("192.168.1.1"), "",
                List.of(new AssignedIp(Ip.parse("192.168.1.5"), 24, 4, 3, 3)), List.of(), List.of(), List.of(), Ip.parse("192.168.1.1"), null, false, false);
    }

    private static Iphlp.IfStats stats(int ifIndex, int physicalMedium) {
        return new Iphlp.IfStats(ifIndex, "alias-" + ifIndex, "description-" + ifIndex, 0, physicalMedium,
                1, 1, 1, 0, 1_000, 1_000,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0);
    }
}
