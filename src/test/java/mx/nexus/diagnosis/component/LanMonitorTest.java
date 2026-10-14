package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.LanAnomalies.DhcpScan;
import mx.nexus.diagnosis.data.LanAnomalies.DhcpServer;
import mx.nexus.diagnosis.data.LanAnomalies.Level;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.LanAnomalies;
import java.util.List;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;

import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Tcpip4199;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Neighbor;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LanMonitorTest {
    @Test
    void configuredFiveSecondSamplingKeepsValidTrafficRates() {
        int previous = MONITOR.lanMs;
        try {
            MONITOR.lanMs = 5000;
            LanMonitor monitor = new LanMonitor();
            Adapter.Snapshot adapters = snapshot(nic(IF1, false));
            monitor.sample(adapters, List.of(stats(IF1, 0, 0, 0, 0, 0)), dad(IF1, 1), List.of(), 0, 0);
            LanAnomalies result = monitor.sample(adapters,
                    List.of(stats(IF1, 5000000, 10000, 2500, 500000, 0)), dad(IF1, 1), List.of(), 5 * SECOND, 5000);
            assertEquals(5000, result.traffic().getFirst().sampleMs());
            assertEquals(500, result.traffic().getFirst().inNonUnicastPps());
        } finally {
            MONITOR.lanMs = previous;
        }
    }

    private static final int IF1 = 7, IF2 = 11;
    private static final long SECOND = 1_000_000_000L;

    @Test
    void actualNanoIntervalNormalizesRates() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        monitor.sample(adapters, List.of(stats(IF1, 0, 0, 0, 0, 0)), dad(IF1, 1), List.of(), 0, 0);

        LanAnomalies result = monitor.sample(adapters,
                List.of(stats(IF1, 2_000_000, 4_000, 1_000, 200_000, 0)), dad(IF1, 1), List.of(),
                2 * SECOND, 2_000);

        LanAnomalies.Traffic traffic = result.traffic().getFirst();
        assertEquals(2_000, traffic.sampleMs());
        assertEquals(500, traffic.inNonUnicastPps());
        assertEquals(20.0, traffic.nonUnicastPct(), 0.0001);
        assertEquals(Level.UNKNOWN, traffic.level(), "una sola muestra no debe declarar la LAN normal");
        assertEquals(Level.UNKNOWN, traffic.nonUnicastLevel());
    }

    @Test
    void elevatedTrafficNeedsThreeIntervalsAndNamesMulticast() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        long octets = 0, unicast = 0, nonUnicast = 0, multicast = 0;
        monitor.sample(adapters, List.of(stats(IF1, octets, unicast, nonUnicast, multicast, 0)),
                dad(IF1, 1), List.of(), 0, 0);

        LanAnomalies result = null;
        for (int i = 1; i <= 3; i++) {
            octets += 500_000;
            unicast += 2_000;
            nonUnicast += 500;
            multicast += 100_000;
            result = monitor.sample(adapters, List.of(stats(IF1, octets, unicast, nonUnicast, multicast, 0)),
                    dad(IF1, 1), List.of(), i * SECOND, i * 1_000L);
            assertEquals(i < 3 ? Level.UNKNOWN : Level.WARNING, result.traffic().getFirst().level());
        }
        assertTrue(result.traffic().getFirst().reason().contains("multicast"));
        assertEquals(Level.WARNING, result.traffic().getFirst().nonUnicastLevel());
    }

    @Test
    void broadcastByteThresholdAlsoRaisesWarningAfterPersistence() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        long octets = 0, unicast = 0, nonUnicast = 0, broadcast = 0;
        monitor.sample(adapters, List.of(stats(IF1, 0, 0, 0, 0, 0)), dad(IF1, 1), List.of(), 0, 0);
        LanAnomalies result = null;
        for (int i = 1; i <= 3; i++) {
            octets += 2_000_000;
            unicast += 90;
            nonUnicast += 10;
            broadcast += 125_000;
            result = monitor.sample(adapters, List.of(stats(IF1, octets, unicast, nonUnicast, 0, broadcast)),
                    dad(IF1, 1), List.of(), i * SECOND, i * 1_000L);
        }
        assertEquals(Level.WARNING, result.traffic().getFirst().level());
        assertEquals(1_000_000, result.traffic().getFirst().inBroadcastBps());
        assertEquals(6.25, result.traffic().getFirst().broadcastPct(), 0.0001);
    }

    @Test
    void severePeakWarnsAndThreeSevereIntervalsBecomeDanger() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        Counts counts = new Counts();
        monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(), 0, 0);

        LanAnomalies result = null;
        for (int i = 1; i <= 3; i++) {
            counts.severeIn();
            result = monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(),
                    i * SECOND, i * 1_000L);
            assertEquals(i < 3 ? Level.WARNING : Level.DANGER, result.traffic().getFirst().level());
        }
        assertTrue(result.traffic().getFirst().reason().contains("sostenida"));
        assertTrue(result.traffic().getFirst().reason().contains("broadcast"));
        assertEquals(Level.DANGER, result.traffic().getFirst().nonUnicastLevel());
    }

    @Test
    void saturatedUnicastIsDetectedWithoutABroadcastStorm() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        long octets = 0, packets = 0;
        monitor.sample(adapters, List.of(detailedStats(IF1, 0, octets, packets, 0, 0, 0)),
                dad(IF1, 1), List.of(), 0, 0);

        LanAnomalies result = null;
        for (int i = 1; i <= 3; i++) {
            octets += 125_000_000;
            packets += 100_000;
            result = monitor.sample(adapters, List.of(detailedStats(IF1, 0, octets, packets, 0, 0, 0)),
                    dad(IF1, 1), List.of(), i * SECOND, i * 1_000L);
        }

        LanAnomalies.Traffic traffic = result.traffic().getFirst();
        assertEquals(Level.DANGER, traffic.level());
        assertEquals(1_000_000_000L, traffic.inBps());
        assertEquals(100.0, traffic.inUtilizationPct(), 0.0001);
        assertTrue(traffic.reason().contains("saturación"));
        assertEquals(0, traffic.inNonUnicastPps());
        assertEquals(Level.GOOD, traffic.nonUnicastLevel(), "la saturación unicast no es una tormenta no unicast");
    }

    @Test
    void pausedNdisInterfaceRaisesImmediateEvidence() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        monitor.sample(adapters, List.of(detailedStats(IF1, 0, 0, 0, 0, 0, 0)),
                dad(IF1, 1), List.of(), 0, 0);

        LanAnomalies.Traffic traffic = monitor.sample(adapters,
                List.of(detailedStats(IF1, 0x20, 100, 1, 0, 0, 0)), dad(IF1, 1), List.of(),
                SECOND, 1_000).traffic().getFirst();

        assertEquals(Level.WARNING, traffic.level());
        assertTrue(traffic.paused());
        assertTrue(traffic.reason().contains("NDIS"));
    }

    @Test
    void dangerNeedsFiveConsecutiveCleanIntervalsToRecover() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        Counts counts = danger(monitor, adapters);

        LanAnomalies result = null;
        for (int i = 4; i <= 8; i++) {
            counts.cleanIn();
            result = monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(),
                    i * SECOND, i * 1_000L);
            assertEquals(i < 8 ? Level.DANGER : Level.GOOD, result.traffic().getFirst().level());
        }
    }

    @Test
    void warningNeedsThreeConsecutiveCleanIntervalsToRecover() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        Counts counts = new Counts();
        monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(), 0, 0);
        counts.severeIn();
        LanAnomalies result = monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(),
                SECOND, 1_000);
        assertEquals(Level.WARNING, result.traffic().getFirst().level());

        for (int i = 2; i <= 4; i++) {
            counts.cleanIn();
            result = monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(),
                    i * SECOND, i * 1_000L);
            assertEquals(i < 4 ? Level.WARNING : Level.GOOD, result.traffic().getFirst().level());
        }
    }

    @Test
    void invalidIntervalAndCounterResetAreRejected() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        monitor.sample(adapters, List.of(stats(IF1, 100, 100, 0, 0, 0)), dad(IF1, 1), List.of(), 0, 0);

        LanAnomalies invalid = monitor.sample(adapters, List.of(stats(IF1, 200, 200, 0, 0, 0)),
                dad(IF1, 1), List.of(), 100_000_000L, 100);
        assertEquals(Level.UNKNOWN, invalid.traffic().getFirst().level());
        assertTrue(invalid.traffic().getFirst().reason().contains("Intervalo"));

        LanAnomalies valid = monitor.sample(adapters, List.of(stats(IF1, 300, 300, 0, 0, 0)),
                dad(IF1, 1), List.of(), 1_100_000_000L, 1_100);
        assertEquals(Level.UNKNOWN, valid.traffic().getFirst().level());

        LanAnomalies reset = monitor.sample(adapters, List.of(stats(IF1, 10, 10, 0, 0, 0)),
                dad(IF1, 1), List.of(), 2_100_000_000L, 2_100);
        assertEquals(Level.UNKNOWN, reset.traffic().getFirst().level());
        assertTrue(reset.traffic().getFirst().reason().contains("reiniciaron"));
    }

    @Test
    void rejectedSampleCannotClearAnExistingDanger() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        Counts counts = danger(monitor, adapters);
        counts.cleanIn();
        LanAnomalies result = monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(),
                3 * SECOND + 100_000_000L, 3_100);
        assertEquals(Level.DANGER, result.traffic().getFirst().level());
        assertTrue(result.traffic().getFirst().reason().contains("conservada"));
    }

    @Test
    void dadDisabledIsUnknownDuringWarmupAndWarningAfterMeasurement() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        LanAnomalies warmup = monitor.sample(adapters, List.of(stats(IF1, 0, 0, 0, 0, 0)),
                dad(IF1, 0), List.of(), 0, 0);
        assertEquals(Level.UNKNOWN, warmup.traffic().getFirst().level());
        assertEquals(Level.WARNING, warmup.conflictLevel());
        assertTrue(warmup.conflictReason().contains("deshabilitado"));

        LanAnomalies measured = null;
        for (int i = 1; i <= 5; i++) {
            measured = monitor.sample(adapters, List.of(stats(IF1, i * 100L, i * 10L, 0, 0, 0)),
                    dad(IF1, 0), List.of(), i * SECOND, i * 1_000L);
        }
        assertEquals(Level.GOOD, measured.traffic().getFirst().level());
        assertEquals(Level.WARNING, measured.conflictLevel());
    }

    @Test
    void dadDuplicateIsDangerAndRemainsForSixtySeconds() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot duplicate = snapshot(nic(IF1, true));
        Adapter.Snapshot clean = snapshot(nic(IF1, false));
        LanAnomalies first = monitor.sample(duplicate, List.of(stats(IF1, 0, 0, 0, 0, 0)),
                dad(IF1, 1), List.of(), 0, 0);
        assertEquals(Level.UNKNOWN, first.traffic().getFirst().level());
        assertEquals(Level.DANGER, first.conflictLevel());
        assertEquals(1, first.conflicts().size());
        assertTrue(first.conflicts().getFirst().evidence().contains("DAD"));

        LanAnomalies retained = monitor.sample(clean, List.of(stats(IF1, 100, 10, 0, 0, 0)),
                dad(IF1, 1), List.of(), SECOND, 59_999);
        assertEquals(Level.UNKNOWN, retained.traffic().getFirst().level());
        assertEquals(Level.DANGER, retained.conflictLevel());
        assertEquals(1, retained.conflicts().size());

        LanAnomalies expired = monitor.sample(clean, List.of(stats(IF1, 200, 20, 0, 0, 0)),
                dad(IF1, 1), List.of(), 2 * SECOND, 60_001);
        assertEquals(Level.UNKNOWN, expired.traffic().getFirst().level());
        assertEquals(Level.GOOD, expired.conflictLevel());
        assertTrue(expired.conflicts().isEmpty());
    }

    @Test
    void tcpip4199IsDangerForPreferredIpv4AndWarningWhileTentative() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot preferred = snapshot(nic(IF1, false));
        List<Tcpip4199.Observation> event = List.of(new Tcpip4199.Observation(IF1, "Ethernet " + IF1,
                Ip.parse("192.168.1." + IF1), Mac.parse("66:77:88:99:AA:BB"), 4, 99));
        // EL REGISTRO DE EVENTOS SE LEE APARTE; LA SIGUIENTE MUESTRA YA INCLUYE EL CONFLICTO
        monitor.system4199(preferred, event, 0);
        LanAnomalies danger = monitor.sample(preferred, List.of(stats(IF1, 0, 0, 0, 0, 0)), dad(IF1, 1), List.of(),
                List.of(), 0, 0);
        assertEquals(Level.DANGER, danger.conflictLevel());
        assertTrue(danger.conflictReason().contains("Tcpip 4199"));
        assertEquals(2, danger.conflicts().getFirst().macs().size());

        LanMonitor tentativeMonitor = new LanMonitor();
        List<Tcpip4199.Observation> tentative = List.of(new Tcpip4199.Observation(IF1, "Ethernet " + IF1,
                Ip.parse("192.168.1." + IF1), Mac.parse("66:77:88:99:AA:BB"), 1, 100));
        tentativeMonitor.system4199(preferred, tentative, 0);
        LanAnomalies warning = tentativeMonitor.sample(preferred, List.of(stats(IF1, 0, 0, 0, 0, 0)), dad(IF1, 1),
                List.of(), List.of(), 0, 0);
        assertEquals(Level.WARNING, warning.conflictLevel());

        LanAnomalies retained = monitor.sample(preferred, List.of(stats(IF1, 10, 10, 0, 0, 0)), dad(IF1, 1),
                List.of(), List.of(), SECOND, 59_999);
        assertEquals(Level.DANGER, retained.conflictLevel());
        LanAnomalies expired = monitor.sample(preferred, List.of(stats(IF1, 20, 20, 0, 0, 0)), dad(IF1, 1),
                List.of(), List.of(), 2 * SECOND, 60_001);
        assertEquals(Level.GOOD, expired.conflictLevel());
    }

    @Test
    void arpFlappingAndMultipleMacsAreScopedByInterfaceAndRetained() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false), nic(IF2, false));
        List<Iphlp.IfStats> baseline = List.of(stats(IF1, 0, 0, 0, 0, 0), stats(IF2, 0, 0, 0, 0, 0));
        monitor.sample(adapters, baseline, List.of(dadRow(IF1, 1), dadRow(IF2, 1)),
                List.of(neighbor(IF1, "192.168.1.20", "AA:AA:AA:AA:AA:AA"),
                        neighbor(IF2, "192.168.1.20", "CC:CC:CC:CC:CC:CC")), 0, 0);

        LanAnomalies conflict = monitor.sample(adapters, baseline, List.of(dadRow(IF1, 1), dadRow(IF2, 1)),
                List.of(neighbor(IF1, "192.168.1.20", "BB:BB:BB:BB:BB:BB"),
                        neighbor(IF1, "192.168.1.30", "11:11:11:11:11:11"),
                        neighbor(IF1, "192.168.1.30", "22:22:22:22:22:22"),
                        neighbor(IF2, "192.168.1.20", "CC:CC:CC:CC:CC:CC"),
                        neighbor(99, "192.168.1.99", "DD:DD:DD:DD:DD:DD")), SECOND, 1_000);
        assertEquals(2, conflict.conflicts().size());
        assertTrue(conflict.conflicts().stream().allMatch(value -> value.ifIndex() == IF1));
        assertTrue(conflict.conflicts().stream().allMatch(value -> value.macs().size() == 2));
        assertEquals(Level.WARNING, conflict.conflicts().stream()
                .filter(value -> value.ip().text().endsWith(".20")).findFirst().orElseThrow().level());
        assertEquals(Level.DANGER, conflict.conflicts().stream()
                .filter(value -> value.ip().text().endsWith(".30")).findFirst().orElseThrow().level());
        assertEquals(Level.DANGER, conflict.conflictLevel());

        LanAnomalies retained = monitor.sample(adapters, baseline, List.of(dadRow(IF1, 1), dadRow(IF2, 1)),
                List.of(), 2 * SECOND, 60_999);
        assertEquals(2, retained.conflicts().size());
        LanAnomalies expired = monitor.sample(adapters, baseline, List.of(dadRow(IF1, 1), dadRow(IF2, 1)),
                List.of(), 3 * SECOND, 61_001);
        assertTrue(expired.conflicts().isEmpty());
    }

    @Test
    void conflictStateStaysUnknownUntilDadAndTwoNeighborSnapshotsExist() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        LanAnomalies unavailable = monitor.sample(adapters, List.of(), List.of(), null, 0, 0);
        assertEquals(Level.UNKNOWN, unavailable.conflictLevel());

        monitor.sample(adapters, List.of(), dad(IF1, 1), List.of(), SECOND, 1_000);
        LanAnomalies measured = monitor.sample(adapters, List.of(), dad(IF1, 1), List.of(), 2 * SECOND, 2_000);
        assertEquals(Level.GOOD, measured.conflictLevel());
    }

    @Test
    void repeatedArpTransitionsEscalateFromWarningToDanger() {
        LanMonitor monitor = new LanMonitor();
        Adapter.Snapshot adapters = snapshot(nic(IF1, false));
        List<Iphlp.IfStats> stats = List.of(stats(IF1, 0, 0, 0, 0, 0));
        monitor.sample(adapters, stats, dad(IF1, 1),
                List.of(neighbor(IF1, "192.168.1.20", "AA:AA:AA:AA:AA:AA")), 0, 0);
        LanAnomalies warning = monitor.sample(adapters, stats, dad(IF1, 1),
                List.of(neighbor(IF1, "192.168.1.20", "BB:BB:BB:BB:BB:BB")), SECOND, 1_000);
        assertEquals(Level.WARNING, warning.conflictLevel());
        LanAnomalies danger = monitor.sample(adapters, stats, dad(IF1, 1),
                List.of(neighbor(IF1, "192.168.1.20", "AA:AA:AA:AA:AA:AA")), 2 * SECOND, 2_000);
        assertEquals(Level.DANGER, danger.conflictLevel());
    }

    @Test
    void latestDhcpScanIsExposedWithoutMutation() {
        LanMonitor monitor = new LanMonitor();
        DhcpScan scan = new DhcpScan(50, true, "", false,
                List.of(new DhcpServer(Ip.parse("192.168.1.1"), Ip.parse("192.168.1.1"),
                        Ip.parse("192.168.1.50"), Ip.parse("255.255.255.0"), Ip.parse("192.168.1.1"), List.of(Ip.parse("1.1.1.1")),
                        "lan", "", "", List.of(), 86_400)));
        monitor.updateDhcp(scan);

        LanAnomalies result = monitor.sample(snapshot(nic(IF1, false)), List.of(), dad(IF1, 1), List.of(), 0, 50);
        assertEquals(scan, result.dhcp());
        monitor.updateDhcp(null);
        assertEquals(false, monitor.sample(snapshot(nic(IF1, false)), List.of(), dad(IF1, 1), List.of(), 0, 51)
                .dhcp().attempted());
    }

    @Test
    void dhcpAndGatewayFailuresAreReportedForEthernetAndWifi() {
        LanMonitor monitor = new LanMonitor();
        Adapter ethernet = nic(IF1, Adapter.Category.ETHERNET, true,
                "169.254.10.20", "", "192.168.1.1");
        Adapter wifi = nic(IF2, Adapter.Category.WIFI, true,
                "", "", "192.168.2.1");
        Adapter.Snapshot adapters = snapshot(ethernet, wifi);
        List<LanMonitor.GatewayCheck> checks = List.of(
                new LanMonitor.GatewayCheck(IF1, Ip.parse("192.168.1.1"), 5_000,
                        new Iphlp.NeighborResolution(true, null, 1232)),
                new LanMonitor.GatewayCheck(IF2, Ip.parse("192.168.2.1"), 5_000,
                        new Iphlp.NeighborResolution(true, null, 1232)));

        LanAnomalies result = monitor.sample(adapters, List.of(),
                List.of(dadRow(IF1, 1), dadRow(IF2, 1)), List.of(), checks, SECOND, 5_000);

        assertEquals(2, result.access().size());
        assertTrue(result.access().stream().anyMatch(a -> "ETHERNET".equals(a.category())));
        assertTrue(result.access().stream().anyMatch(a -> "WIFI".equals(a.category())));
        assertTrue(result.access().stream().allMatch(a -> a.dhcpLevel() == Level.DANGER));
        assertTrue(result.access().stream().allMatch(a -> a.gatewayLevel() == Level.DANGER));
        assertTrue(result.access().getFirst().dhcpReason().contains("ningún servidor DHCP"));
    }

    @Test
    void staticIpv4DoesNotRequireDhcpAndArpProvesTheGateway() {
        LanMonitor monitor = new LanMonitor();
        Adapter ethernet = nic(IF1, Adapter.Category.ETHERNET, false,
                "192.168.1.20", "", "192.168.1.1");
        LanMonitor.GatewayCheck check = new LanMonitor.GatewayCheck(IF1, Ip.parse("192.168.1.1"), 5_000,
                new Iphlp.NeighborResolution(true, Mac.parse("AA:BB:CC:DD:EE:FF"), 0));

        LanAnomalies.Access access = monitor.sample(snapshot(ethernet), List.of(), dad(IF1, 1), List.of(),
                List.of(check), SECOND, 5_000).access().getFirst();

        assertEquals(Level.GOOD, access.dhcpLevel());
        assertTrue(access.dhcpReason().contains("no es requerido"));
        assertEquals(Level.GOOD, access.gatewayLevel());
        assertTrue(access.gatewayReason().contains("capa 2"));
    }

    @Test
    void connectedAdapterWithoutAnyIpv4RouteStillBecomesTheFailedPrimary() {
        LanMonitor monitor = new LanMonitor();
        Adapter wifi = nic(IF2, Adapter.Category.WIFI, true, "", "", "");
        Adapter.Snapshot adapters = new Adapter.Snapshot(List.of(wifi), AdapterFacts.primary(List.of(wifi), List.of()), List.of());

        LanAnomalies.Access access = monitor.sample(adapters, List.of(), dad(IF2, 1), List.of(),
                List.of(), SECOND, 5_000).access().getFirst();

        assertTrue(access.primary());
        assertEquals(Level.DANGER, access.dhcpLevel());
        assertEquals(Level.DANGER, access.gatewayLevel());
    }

    @Test
    void primaryAccessUsesRoutePlusInterfaceMetric() {
        LanMonitor monitor = new LanMonitor();
        Adapter lowRoute = nicWithMetric(IF1, 100);
        Adapter lowTotal = nicWithMetric(IF2, 1);
        List<Route> routes = List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), IF1, 1, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.2.1"), IF2, 50, false));
        Adapter.Snapshot adapters = new Adapter.Snapshot(List.of(lowRoute, lowTotal), AdapterFacts.primary(List.of(lowRoute, lowTotal), routes), routes);

        LanAnomalies result = monitor.sample(adapters,
                List.of(stats(IF1, 0, 0, 0, 0, 0), stats(IF2, 0, 0, 0, 0, 0)),
                List.of(dadRow(IF1, 1), dadRow(IF2, 1)), List.of(), List.of(), SECOND, 5_000);

        assertEquals(IF2, result.access().stream().filter(LanAnomalies.Access::primary).findFirst().orElseThrow().ifIndex());
    }

    private static Counts danger(LanMonitor monitor, Adapter.Snapshot adapters) {
        Counts counts = new Counts();
        monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(), 0, 0);
        for (int i = 1; i <= 3; i++) {
            counts.severeIn();
            monitor.sample(adapters, List.of(counts.row(IF1)), dad(IF1, 1), List.of(),
                    i * SECOND, i * 1_000L);
        }
        return counts;
    }

    private static Adapter.Snapshot snapshot(Adapter... nics) {
        return new Adapter.Snapshot(List.of(nics), nics.length == 0 ? null : nics[0], List.<Route>of());
    }

    private static Adapter nic(int ifIndex, boolean duplicate) {
        return new Adapter("Ethernet " + ifIndex, "NIC " + ifIndex, mac(ifIndex),
                "{00000000-0000-0000-0000-00000000000" + ifIndex + "}", Adapter.Category.ETHERNET,
                true, 6, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true, Ip.parse("192.168.1.1"),
                "lan", List.of(new AssignedIp(Ip.parse("192.168.1." + ifIndex), 24, duplicate ? 2 : 4, 3, 3)), List.of(),
                List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse("192.168.1.1"), null, false, false);
    }

    private static Adapter nic(int ifIndex, Adapter.Category category, boolean dhcpEnabled,
                                        String ipv4, String dhcpServer, String gateway) {
        List<AssignedIp> addresses = ipv4.isBlank() ? List.of() : List.of(new AssignedIp(Ip.parse(ipv4), 24, 4, 3, 3));
        return new Adapter((category == Adapter.Category.WIFI ? "WiFi " : "Ethernet ") + ifIndex,
                "NIC " + ifIndex, mac(ifIndex),
                "{00000000-0000-0000-0000-00000000000" + ifIndex + "}", category, true,
                category == Adapter.Category.WIFI ? 71 : 6, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L,
                1500, 1500, 10, 10, dhcpEnabled, Ip.parse(dhcpServer), "lan", addresses, List.of(),
                List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse(gateway), null, false, false);
    }

    private static Adapter nicWithMetric(int ifIndex, int metric) {
        return new Adapter("Ethernet " + ifIndex, "NIC " + ifIndex, mac(ifIndex),
                "{00000000-0000-0000-0000-00000000000" + ifIndex + "}", Adapter.Category.ETHERNET,
                true, 6, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L, 1500, 1500, metric, metric,
                true, Ip.parse("192.168." + ifIndex + ".1"), "lan",
                List.of(new AssignedIp(Ip.parse("192.168." + ifIndex + ".2"), 24, 4, 3, 3)), List.of(),
                List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse("192.168." + ifIndex + ".1"), null, false, false);
    }

    private static List<Iphlp.IfRow> dad(int ifIndex, int transmits) {
        return List.of(dadRow(ifIndex, transmits));
    }

    private static Iphlp.IfRow dadRow(int ifIndex, int transmits) {
        return new Iphlp.IfRow(2, ifIndex, 1500, 10, transmits, 1_000, false, false);
    }

    private static Neighbor neighbor(int ifIndex, String ip, String mac) {
        return new Neighbor(ifIndex, Ip.parse(ip), Mac.parse(mac), 5);
    }

    // MAC UNICAST PROPIA DE CADA NIC DE PRUEBA, CON EL INDICE COMO ULTIMO OCTETO
    private static Mac mac(int ifIndex) {
        return Mac.parse(String.format("00:11:22:33:44:%02X", ifIndex));
    }

    private static Iphlp.IfStats stats(int ifIndex, long inOctets, long inUcast, long inNonUnicast,
                                       long inMulticast, long inBroadcast) {
        return new Iphlp.IfStats(ifIndex, "Ethernet " + ifIndex, "NIC " + ifIndex, 0, 0, 1, 1, 1,
                0, 1_000_000_000L, 1_000_000_000L, inOctets, inUcast, inNonUnicast, inMulticast, inBroadcast,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }

    private static Iphlp.IfStats detailedStats(int ifIndex, int flags, long inOctets, long inUcast,
                                               long inErrors, long inDiscards, long inUnknown) {
        return new Iphlp.IfStats(ifIndex, "Ethernet " + ifIndex, "NIC " + ifIndex, 0, 0, 1, 1, 1,
                flags, 1_000_000_000L, 1_000_000_000L, inOctets, inUcast, 0, 0, 0,
                inErrors, inDiscards, inUnknown, 0, 0, 0, 0, 0, 0, 0);
    }

    private static final class Counts {
        private long inOctets, inUcast, inNonUnicast, inMulticast, inBroadcast;

        private void severeIn() {
            inOctets += 2_000_000;
            inUcast += 5_000;
            inNonUnicast += 5_000;
            inMulticast += 300_000;
            inBroadcast += 700_000;
        }

        private void cleanIn() {
            inOctets += 100_000;
            inUcast += 100;
        }

        private Iphlp.IfStats row(int ifIndex) {
            return stats(ifIndex, inOctets, inUcast, inNonUnicast, inMulticast, inBroadcast);
        }
    }
}
