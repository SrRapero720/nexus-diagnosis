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
                1, 1, 1, 1, 1, 1, 1, 1, 1, LanAnomalies.Level.GOOD, "ok");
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
                Adapter.Category.OTHER, true, 131, 5, 5, 1_000, 1_000, 1500, 1500, 2, 10,
                true, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
        List<Route> routes = List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 4, 50, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("10.0.0.1"), 5, 5, false));
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(stalePrimary, preferred), stalePrimary, routes);

        List<AdapterHeaderModel.Row> result = AdapterHeaderModel.map(source,
                List.of(stats(4, 1), stats(5, 0)), List.of(), null, null);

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
                List.of(), null, null).getFirst();

        assertTrue(row.effectiveV6());
        assertEquals(List.of(v6), row.routes());
    }

    @Test
    void capturedPrimaryKeepsTheV4SignatureWhenTheRouteSnapshotIsTemporarilyEmpty() {
        Adapter primary = nic("Primary", "primary", 7, Adapter.Category.ETHERNET, true, 10);
        Adapter.Snapshot source = new Adapter.Snapshot(List.of(primary), primary, List.of());

        AdapterHeaderModel.Row row = AdapterHeaderModel.map(source, List.of(stats(7, 0)),
                List.of(), null, null).getFirst();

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
        return AdapterHeaderModel.map(new Adapter.Snapshot(nics, primary, routes), stats, devices, anomalies, null);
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
