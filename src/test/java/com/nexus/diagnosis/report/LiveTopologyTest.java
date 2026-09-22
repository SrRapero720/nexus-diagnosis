package com.nexus.diagnosis.report;

import com.nexus.diagnosis.data.ServiceInfo;

import java.util.List;
import java.util.Set;
import java.util.AbstractList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.nexus.diagnosis.data.HostEvidence;
import com.nexus.diagnosis.net.Topology;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LiveTopologyTest {
    @Test
    void silentServiceProbesKeepPrinterIdentityAndMetadataRefreshDoesNotAgePresence() {
        LiveTopology topology = new LiveTopology();
        var seed = new LiveTopology.TopoSeed("192.168.0.67", "", false, "Dispositivo", "", "");
        topology.upsert("vpn", "", "192.168.0.0/24", "LAN VPN", "", Topology.Kind.LAN, Topology.Layout.BRANCH, 1,
                List.of(seed), "", true);
        var printer = new ServiceInfo("ImpresoraAbyy", "NPI123.local", "HP LaserJet Professional P1102w", "HP", true,
                List.of("http://192.168.0.67/"), "IPP");
        topology.enrich("vpn", seed.ip(), "", printer.name(), "Impresora", "HP", printer.hostname(), printer);
        for (int round = 0; round < 5; round++) {
            topology.upsert("vpn", "", "192.168.0.0/24", "LAN VPN", "", Topology.Kind.LAN, Topology.Layout.BRANCH, 1,
                    List.of(), "", false);
            topology.enrich("vpn", seed.ip(), "", seed.ip(), "Dispositivo", "", "", ServiceInfo.NONE);
        }
        var device = topology.snapshot().getFirst().devices().getFirst();
        assertEquals(printer.name(), device.name());
        assertEquals(printer.hostname(), device.hostname());
        assertEquals(printer.model(), device.evidence().services().model());
        assertEquals("HP", device.vendor());
        assertEquals("Impresora", device.kindLabel());
        assertTrue(device.online());
    }

    @Test
    void dhcpMoveKeepsTheNameAndRemovesTheOldAddress() {
        LiveTopology topology = new LiveTopology();
        String mac = "02:11:22:33:44:55";
        topology.upsert("lan", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.20", mac, false, "Dispositivo", "", "")), "", true);
        topology.enrich("lan", "192.168.1.20", mac, "Laptop", "Portátil", "Vendor", "HOST", ServiceInfo.NONE);
        topology.upsert("lan", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.40", mac, false, "Dispositivo", "", "")), "", true);
        var devices = topology.snapshot().getFirst().devices();
        assertEquals(1, devices.size());
        assertEquals("192.168.1.40", devices.getFirst().ip());
        assertEquals("Laptop", devices.getFirst().name());
        assertEquals("HOST", devices.getFirst().hostname());
        topology.enrich("lan", "192.168.1.20", mac, "Late old IP", "", "", "", ServiceInfo.NONE);
        assertEquals("Laptop", topology.snapshot().getFirst().devices().getFirst().name());
    }


    @Test
    void aNewBranchIsNotVisibleUntilItsFirstStateIsComplete() throws Exception {
        LiveTopology topology = new LiveTopology();
        CountDownLatch readingSeed = new CountDownLatch(1), releaseSeed = new CountDownLatch(1);
        List<LiveTopology.TopoSeed> seeds = new AbstractList<>() {
            @Override
            public LiveTopology.TopoSeed get(int index) {
                readingSeed.countDown();
                try {
                    if (!releaseSeed.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Seed was not released");
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException(exception);
                }
                return new LiveTopology.TopoSeed("10.0.0.1", "", true, "Router", "", "");
            }

            @Override
            public int size() { return 1; }
        };
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var write = workers.submit(() -> topology.upsert("wan", "router", "", "WAN0", "",
                    Topology.Kind.WAN, Topology.Layout.BRANCH, 0, seeds, "Ruta observada", true));
            try {
                assertTrue(readingSeed.await(5, TimeUnit.SECONDS));
                assertTrue(workers.submit(topology::snapshot).get(2, TimeUnit.SECONDS).isEmpty());
            } finally {
                releaseSeed.countDown();
                write.get(5, TimeUnit.SECONDS);
            }
        }
        DiagnosisReport.SubnetNode published = topology.snapshot().getFirst();
        assertEquals("wan", published.id());
        assertEquals("router", published.parentId());
        assertEquals("WAN0", published.label());
        assertEquals(Topology.Kind.WAN, published.kind());
        assertEquals(1, published.devices().size());
    }

    @Test
    void duplicateCidrsAndIpsKeepTheirOwnParentsAndEnrichment() {
        LiveTopology topology = new LiveTopology();
        String cidr = "192.168.1.0/24", ip = "192.168.1.1", mac = "AA:BB:CC:DD:EE:01";
        List<LiveTopology.TopoSeed> seed = List.of(new LiveTopology.TopoSeed(ip, mac, true, "Router", "", ""));
        topology.upsert("router-b/wan-0", "router-b", cidr, "WAN0", "", Topology.Kind.WAN,
                Topology.Layout.BRANCH, 0, seed, "Ruta observada B", true);
        topology.upsert("router-a/wan-0", "router-a", cidr, "WAN0", "", Topology.Kind.WAN,
                Topology.Layout.BRANCH, 0, seed, "Ruta observada A", true);
        topology.upsert("router-b", "", cidr, "Router B", "", Topology.Kind.PRIMARY_DHCP,
                Topology.Layout.CHAIN, 1, List.of(), "", true);
        topology.upsert("router-a", "", cidr, "Router A", "", Topology.Kind.PRIMARY_DHCP,
                Topology.Layout.CHAIN, 0, List.of(), "", true);
        topology.enrich("router-a/wan-0", ip, mac, "only-on-a", "Router", "Vendor A", "HOST-A", ServiceInfo.NONE);

        List<DiagnosisReport.SubnetNode> first = topology.snapshot();
        assertEquals(List.of("router-a", "router-a/wan-0", "router-b", "router-b/wan-0"),
                first.stream().map(DiagnosisReport.SubnetNode::id).toList());
        assertEquals("only-on-a", first.get(1).devices().getFirst().name());
        assertEquals(ip, first.get(3).devices().getFirst().name());
        assertEquals("router-a", first.get(1).parentId());
        assertEquals(cidr, first.get(1).cidr());
        assertEquals(Topology.Kind.WAN, first.get(1).kind());
        assertEquals(Topology.Layout.BRANCH, first.get(1).layout());
        assertEquals(0, first.get(1).order());

        topology.upsert("router-a/wan-0", "router-b", "", "Ruta actualizada", "", Topology.Kind.WAN,
                Topology.Layout.BRANCH, 4, seed, "Otra evidencia", true);
        topology.enrich("router-a/wan-0", ip, mac, "updated", "Router", "Vendor", "HOST", ServiceInfo.NONE);
        assertEquals("router-a", first.get(1).parentId());
        assertEquals(cidr, first.get(1).cidr());
        assertEquals("only-on-a", first.get(1).devices().getFirst().name());
        assertThrows(UnsupportedOperationException.class, first::clear);
        assertThrows(UnsupportedOperationException.class, first.get(1).devices()::clear);

        topology.reconcile(Set.of("router-a", "router-b", "router-a/wan-0"), false);
        topology.reconcile(Set.of("router-a", "router-b", "router-a/wan-0"), false);
        assertFalse(topology.snapshot().stream().anyMatch(subnet -> subnet.id().equals("router-b/wan-0")));
        assertTrue(topology.snapshot().stream().anyMatch(subnet -> subnet.id().equals("router-a/wan-0")));
    }

    @Test
    void incompleteOrCyclicParentsDoNotDropOrDuplicateBranches() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("cycle-a", "cycle-b", "", "A", "", Topology.Kind.WAN, Topology.Layout.BRANCH, 0, List.of(), "", true);
        topology.upsert("cycle-b", "cycle-a", "", "B", "", Topology.Kind.WAN, Topology.Layout.BRANCH, 1, List.of(), "", true);
        topology.upsert("orphan", "missing", "", "C", "", Topology.Kind.WAN, Topology.Layout.BRANCH, 2, List.of(), "", true);
        List<String> ids = topology.snapshot().stream().map(DiagnosisReport.SubnetNode::id).toList();
        assertEquals(3, ids.size());
        assertEquals(Set.of("cycle-a", "cycle-b", "orphan"), Set.copyOf(ids));
    }

    @Test
    void unrelatedRoundsNeitherAgeNorResetMissingBranches() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("lan", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP,
                Topology.Layout.CHAIN, 0, List.of(), "", true);
        topology.upsert("wan", "lan", "", "WAN0", "", Topology.Kind.WAN,
                Topology.Layout.BRANCH, 0, List.of(), "Ruta observada", true);

        topology.reconcile(Set.of("lan"), false);
        for (int round = 0; round < 6; round++) {
            // LA UNIÓN RETENIDA PUEDE INCLUIR O NO LA RAMA; NINGUNO DE LOS CASOS REVALIDA LA WAN.
            topology.reconcile(round % 2 == 0 ? Set.of("lan", "wan") : Set.of("lan"), true);
            assertTrue(topology.snapshot().stream().anyMatch(subnet -> subnet.id().equals("wan")));
        }
        topology.reconcile(Set.of("lan"), false);
        assertEquals(List.of("lan"), topology.snapshot().stream().map(DiagnosisReport.SubnetNode::id).toList());

        topology.reconcile(Set.of(), true);
        for (int round = 0; round < 6; round++) topology.reconcile(Set.of("lan"), false);
        assertFalse(topology.isEmpty());
        topology.reconcile(Set.of(), true);
        assertTrue(topology.isEmpty());
    }

    @Test
    void aSeenBranchResetsMissesOnlyWhenItsOwnScopeWasMeasured() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("wan", "", "", "WAN0", "", Topology.Kind.WAN,
                Topology.Layout.BRANCH, 0, List.of(), "Ruta observada", true);
        topology.reconcile(Set.of(), false);
        topology.reconcile(Set.of("wan"), false);
        topology.reconcile(Set.of(), false);
        assertFalse(topology.isEmpty());
        topology.reconcile(Set.of(), false);
        assertTrue(topology.isEmpty());
    }

    @Test
    void upstreamRescanRetainsCoverageAndMarksMissingHostsOffline() {
        LiveTopology topology = new LiveTopology();
        String coverage = "Inferred probe window 192.168.0.0/24; reachable hosts only";
        topology.upsert("192.168.0.1", "", "192.168.0.1", "ONT", "", Topology.Kind.ONT, Topology.Layout.CHAIN, 1,
                List.of(new LiveTopology.TopoSeed("192.168.0.42", "", false, "Device", "", "")), coverage, true);
        DiagnosisReport.SubnetNode first = topology.snapshot().getFirst();
        for (int round = 0; round < 3; round++) topology.upsert("192.168.0.1", "", "192.168.0.1", "ONT", "", Topology.Kind.ONT, Topology.Layout.CHAIN, 1,
                List.of(), "No replies in " + coverage, true);

        DiagnosisReport.SubnetNode next = topology.snapshot().getFirst();
        assertEquals(coverage, first.coverage());
        assertTrue(first.devices().getFirst().online());
        assertThrows(UnsupportedOperationException.class, first.devices()::clear);
        assertThrows(UnsupportedOperationException.class, topology.snapshot()::clear);
        assertEquals("No replies in " + coverage, next.coverage());
        assertFalse(next.devices().getFirst().online());
        assertEquals("", next.devices().getFirst().mac());
    }

    @Test
    void snapshotKeepsTopologyOrderInsteadOfConcurrentArrivalOrder() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.3.1", "", "192.168.3.1", "Router 2", "", Topology.Kind.UPSTREAM_ROUTER, Topology.Layout.CHAIN, 1, List.of(), "", true);
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), "", true);
        topology.upsert("10.0.0.0/24", "", "10.0.0.0/24", "Router (DHCP 2)", "", Topology.Kind.SECONDARY_ROUTER, Topology.Layout.BRANCH, 1, List.of(), "", true);
        topology.upsert("192.168.4.1", "", "192.168.4.1", "ONT", "", Topology.Kind.ONT, Topology.Layout.CHAIN, 2, List.of(), "", true);

        assertEquals(List.of("Router", "Router (DHCP 2)", "Router 2", "ONT"),
                topology.snapshot().stream().map(DiagnosisReport.SubnetNode::label).toList());
    }

    @Test
    void subnetNeedsTwoMissedRoundsBeforeItIsRemoved() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), "", true);
        topology.upsert("192.168.0.1", "", "192.168.0.1", "ONT", "", Topology.Kind.ONT, Topology.Layout.CHAIN, 1, List.of(), "", true);

        topology.reconcile(Set.of("192.168.1.0/24"), false);
        assertEquals(List.of("Router", "ONT"), topology.snapshot().stream().map(DiagnosisReport.SubnetNode::label).toList());

        topology.reconcile(Set.of("192.168.1.0/24"), false);
        assertEquals(List.of("Router"), topology.snapshot().stream().map(DiagnosisReport.SubnetNode::label).toList());
    }

    @Test
    void lateEnrichmentCannotOverwriteAReusedIpWithAnotherMac() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.20", "AA:BB:CC:DD:EE:01", false,
                        "Dispositivo", "", "")), "", true);
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.20", "AA:BB:CC:DD:EE:02", false,
                        "Dispositivo", "", "")), "", true);

        topology.enrich("192.168.1.0/24", "192.168.1.20", "AA:BB:CC:DD:EE:01",
                "old-device", "Portátil", "Old vendor", "OLD", ServiceInfo.NONE);

        DiagnosisReport.TopologyDevice device = topology.snapshot().getFirst().devices().getFirst();
        assertEquals("192.168.1.20", device.name());
        assertEquals("AA:BB:CC:DD:EE:02", device.mac());
    }

    @Test
    void devicesAreSnapshottedInNumericIpv4Order() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.100", "", false, "Dispositivo", "", ""),
                        new LiveTopology.TopoSeed("192.168.1.3", "", false, "Dispositivo", "", ""),
                        new LiveTopology.TopoSeed("192.168.1.20", "", false, "Dispositivo", "", "")), "", true);

        assertEquals(List.of("192.168.1.3", "192.168.1.20", "192.168.1.100"),
                topology.snapshot().getFirst().devices().stream().map(DiagnosisReport.TopologyDevice::ip).toList());
    }

    @Test
    void structuredIpv6AndAdbEvidenceSurvivesSilentRescansButNotMacReuse() {
        LiveTopology topology = new LiveTopology();
        HostEvidence evidence = new HostEvidence(HostEvidence.Ipv6Source.EUI64_ICMP, true, false, false,
                "Pixel 8", "Jorge Pixel");
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.42", "AA:BB:CC:DD:EE:01", false,
                        "Móvil", "2806:2f0::42", "fe80::42", evidence)), "", true);
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.42", "AA:BB:CC:DD:EE:01", false,
                        "Móvil", "", "")), "", true);

        assertTrue(topology.snapshot().getFirst().devices().getFirst().evidence().android());
        assertEquals(HostEvidence.Ipv6Source.EUI64_ICMP,
                topology.snapshot().getFirst().devices().getFirst().evidence().ipv6Source());

        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.42", "AA:BB:CC:DD:EE:01", false,
                        "Móvil", "", "")), "", true);
        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.42", "AA:BB:CC:DD:EE:01", false,
                        "Móvil", "", "")), "", true);
        assertFalse(topology.snapshot().getFirst().devices().getFirst().evidence().android());
        assertEquals(HostEvidence.Ipv6Source.EUI64_ICMP,
                topology.snapshot().getFirst().devices().getFirst().evidence().ipv6Source());

        topology.upsert("192.168.1.0/24", "", "192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.42", "AA:BB:CC:DD:EE:02", false,
                        "Dispositivo", "", "")), "", true);
        assertFalse(topology.snapshot().getFirst().devices().getFirst().evidence().android());
    }
}
