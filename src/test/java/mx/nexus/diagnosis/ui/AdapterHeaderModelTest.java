package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.components.AdapterHeaderModel;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.LanAnomalies;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdapterHeaderModelTest {
    @Test
    void vpnHalfRoutesBeatPhysicalDefaultsIndependentlyForEachFamily() {
        AdapterFacts.Nic physical = nic("Ethernet", "ethernet", 7, AdapterFacts.Category.ETHERNET, true, 10);
        AdapterFacts.Nic vpn = nic("VPN", "vpn", 59, AdapterFacts.Category.TUNNEL, true, 200);
        var source = new AdapterFacts.Snapshot(List.of(physical, vpn), physical, List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 1, false),
                new IphlpRoute("0.0.0.0", 1, "0.0.0.0", 59, 1000, false),
                new IphlpRoute("128.0.0.0", 1, "0.0.0.0", 59, 1000, false),
                new IphlpRoute("::", 0, "fe80::1", 7, 1, false)));
        assertEquals("vpn", AdapterHeaderModel.effectiveV4Guid(source, List.of()));
        assertEquals("ethernet", AdapterHeaderModel.effectiveV6Guid(source, List.of()));
        assertFalse(source.defaultRouteConflictV4());
    }

    @Test
    void bluetoothWinsAndOtherIsNotInferredAsTunnel() {
        AdapterFacts.Nic bluetooth = nic("Bluetooth", "bt", 7, AdapterFacts.Category.OTHER, true, 10);
        AdapterFacts.Nic other = nic("Virtual Adapter", "other", 8, AdapterFacts.Category.OTHER, true, 10);
        AdapterHeaderModel.Snapshot result = map(List.of(bluetooth, other),
                List.of(stats(7, 10), stats(8, 0)), List.of(), null,
                List.of());

        assertEquals(AdapterHeaderModel.Category.BLUETOOTH, result.adapters().get(0).category());
        assertEquals(AdapterHeaderModel.Category.OTHER, result.adapters().get(1).category());
    }

    @Test
    void keepsDisconnectedAndExcludesOnlyLoopback() {
        AdapterFacts.Nic primary = nic("Marvell Ethernet", "primary-guid", 7, AdapterFacts.Category.ETHERNET, true, 0);
        AdapterFacts.Nic disconnected = nic("TP-Link Wi-Fi", "wifi-guid", 8, AdapterFacts.Category.WIFI, false, 0);
        AdapterFacts.Nic loopback = nic("Loopback", "loop-guid", 1, AdapterFacts.Category.LOOPBACK, true, 0);
        LanAnomalies.Access access = new LanAnomalies.Access(8, "TP-Link Wi-Fi", "WIFI", false, true,
                "192.168.2.4", "192.168.2.1", "192.168.2.1", 1,
                LanAnomalies.Level.GOOD, "ok", LanAnomalies.Level.GOOD, "ok");
        LanAnomalies.Traffic traffic = new LanAnomalies.Traffic(8, "TP-Link Wi-Fi", 1,
                1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, false, false, false,
                1, 1, 1, 1, 1, 1, 1, 1, 1, LanAnomalies.Level.GOOD, "ok");
        LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(8, "TP-Link Wi-Fi", "192.168.2.4",
                List.of("aa:bb:cc:dd:ee:ff"), LanAnomalies.Level.WARNING, "DAD");
        LanAnomalies anomalies = new LanAnomalies(4, List.of(access), null, List.of(traffic),
                LanAnomalies.Level.WARNING, "DAD", List.of(conflict));
        AdapterHeaderModel.Snapshot result = map(List.of(primary, disconnected, loopback),
                List.of(stats(7, 1), stats(8, 2)),
                List.of(new NicHardware.NicDevice("TP-Link Wi-Fi", "TP", "USB", "1", "2024", "TP", 0, "OK")),
                anomalies, List.of(new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false)));

        assertEquals(2, result.adapters().size());
        AdapterHeaderModel.Adapter row = result.adapters().get(1);
        assertEquals("wifi-guid", row.guid());
        assertFalse(row.nic().up());
        assertNotNull(row.stats());
        assertNotNull(row.hardware());
        assertEquals(access, row.access());
        assertEquals(traffic, row.traffic());
        assertEquals(List.of(conflict), row.conflicts());
    }

    @Test
    void sortsPrimaryThenUpConnectedThenNameAndMarksV6ByEffectiveMetric() {
        AdapterFacts.Nic namedPrimary = nic("Z primary", "primary", 4, AdapterFacts.Category.ETHERNET, true, 20);
        AdapterFacts.Nic connected = nic("A connected", "connected", 5, AdapterFacts.Category.WIFI, true, 10);
        AdapterFacts.Nic down = nic("A down", "down", 6, AdapterFacts.Category.WIFI, false, 0);
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 4, 10, false),
                new IphlpRoute("0:0:0:0:0:0:0:0", 0, "fe80::1", 4, 100, false),
                new IphlpRoute("0:0:0:0:0:0:0:0", 0, "fe80::1", 5, 50, false),
                new IphlpRoute("0:0:0:0:0:0:0:0", 0, "fe80::1", 6, 0, false));
        AdapterHeaderModel.Snapshot result = map(List.of(connected, down, namedPrimary),
                List.of(stats(4, 1), stats(5, 1), stats(6, 1)), List.of(), null, routes);

        assertEquals(1234, result.capturedAt());
        assertEquals(List.of("primary", "connected", "down"), result.adapters().stream().map(AdapterHeaderModel.Adapter::guid).toList());
        assertTrue(result.adapters().get(0).effectiveV4());
        assertTrue(result.adapters().get(1).effectiveV6());
        assertFalse(result.adapters().get(2).effectiveV6());
        assertNull(result.adapters().get(0).effectiveV6Route());
    }

    @Test
    void effectiveV4UsesRoutePlusInterfaceMetricInsteadOfSnapshotPrimary() {
        AdapterFacts.Nic stalePrimary = nic("Stale", "primary", 4, AdapterFacts.Category.ETHERNET, true, 0);
        AdapterFacts.Nic preferred = new AdapterFacts.Nic("Preferred", "Preferred", "AA", "preferred",
                AdapterFacts.Category.OTHER, true, 131, 5, 5, 1_000, 1_000, 1500, 1500, 2, 10,
                true, "", "", List.of(), List.of(), List.of(), List.of(), "", "", false, false);
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 4, 50, false),
                new IphlpRoute("0.0.0.0", 0, "10.0.0.1", 5, 5, false));
        AdapterFacts.Snapshot source = new AdapterFacts.Snapshot(List.of(stalePrimary, preferred), stalePrimary, routes);

        AdapterHeaderModel.Snapshot result = AdapterHeaderModel.map(source,
                List.of(stats(4, 1), stats(5, 0)), List.of(), null, 8);

        assertEquals("preferred", result.adapters().getFirst().guid());
        assertTrue(result.adapters().getFirst().effectiveV4());
        assertEquals("preferred", AdapterHeaderModel.effectiveV4Guid(source, List.of(stats(4, 1), stats(5, 0))));
    }

    @Test
    void ipv6RouteUsesTheFamilySpecificInterfaceIndex() {
        AdapterFacts.Nic split = new AdapterFacts.Nic("Split index", "Split index", "AA", "split",
                AdapterFacts.Category.ETHERNET, true, 6, 7, 70, 1_000, 1_000, 1500, 1500, 10, 4,
                true, "", "", List.of(), List.of(new IphlpUnicast("2001:db8::7", 64, 4, 4, 5)),
                List.of(), List.of(), "", "fe80::1", false, false);
        IphlpRoute v6 = new IphlpRoute("::", 0, "fe80::1", 70, 3, false);

        AdapterHeaderModel.Adapter row = AdapterHeaderModel.map(
                new AdapterFacts.Snapshot(List.of(split), null, List.of(v6)), List.of(stats(7, 1)),
                List.of(), null, 10).adapters().getFirst();

        assertTrue(row.effectiveV6());
        assertEquals(v6, row.effectiveV6Route());
        assertEquals(List.of(v6), row.routes());
    }

    @Test
    void capturedPrimaryKeepsTheV4SignatureWhenTheRouteSnapshotIsTemporarilyEmpty() {
        AdapterFacts.Nic primary = nic("Primary", "primary", 7, AdapterFacts.Category.ETHERNET, true, 10);
        AdapterFacts.Snapshot source = new AdapterFacts.Snapshot(List.of(primary), primary, List.of());

        AdapterHeaderModel.Adapter row = AdapterHeaderModel.map(source, List.of(stats(7, 0)),
                List.of(), null, 10).adapters().getFirst();

        assertTrue(row.effectiveV4());
        assertEquals("primary", AdapterHeaderModel.effectiveV4Guid(source, List.of(stats(7, 0))));
    }

    @Test
    void disconnectedDefaultRouteDoesNotCreateAConflict() {
        AdapterFacts.Nic connected = nic("Connected", "connected", 7, AdapterFacts.Category.ETHERNET, true, 10);
        AdapterFacts.Nic disconnected = nic("Disconnected", "disconnected", 8, AdapterFacts.Category.WIFI, false, 10);
        AdapterFacts.Snapshot source = new AdapterFacts.Snapshot(List.of(connected, disconnected), connected, List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false),
                new IphlpRoute("0.0.0.0", 0, "192.168.2.1", 8, 1, false)));

        assertFalse(source.defaultRouteConflictV4());
    }

    private static AdapterHeaderModel.Snapshot map(List<AdapterFacts.Nic> nics, List<Iphlp.IfStats> stats,
                                                   List<NicHardware.NicDevice> devices, LanAnomalies anomalies,
                                                   List<IphlpRoute> routes) {
        AdapterFacts.Nic primary = nics.stream().filter(n -> "primary-guid".equals(n.guid()) || "primary".equals(n.guid())).findFirst().orElse(null);
        return AdapterHeaderModel.map(new AdapterFacts.Snapshot(nics, primary, routes), stats, devices, anomalies, 1234);
    }

    private static AdapterFacts.Nic nic(String name, String guid, int ifIndex, AdapterFacts.Category category,
                                        boolean up, int ipv6Metric) {
        return new AdapterFacts.Nic(name, name, "AA:BB:CC:DD:EE:FF", guid, category, up, 6, ifIndex, ifIndex,
                1_000, 1_000, 1500, 1500, 10, ipv6Metric, true, "192.168.1.1", "",
                List.of(new IphlpUnicast("192.168.1.5", 24, 4, 3, 3)), List.of(), List.of(), List.of(), "192.168.1.1", "", false, false);
    }

    private static Iphlp.IfStats stats(int ifIndex, int physicalMedium) {
        return new Iphlp.IfStats(ifIndex, "alias-" + ifIndex, "description-" + ifIndex, 0, physicalMedium,
                1, 1, 1, 0, 1_000, 1_000,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0);
    }
}
