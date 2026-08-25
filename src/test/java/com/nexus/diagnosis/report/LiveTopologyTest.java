package com.nexus.diagnosis.report;

import java.util.List;
import java.util.Set;

import com.nexus.diagnosis.net.Topology;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LiveTopologyTest {

    @Test
    void snapshotKeepsTopologyOrderInsteadOfConcurrentArrivalOrder() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.3.1", "Router 2", "", Topology.Kind.UPSTREAM_ROUTER, Topology.Layout.CHAIN, 1, List.of());
        topology.upsert("192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of());
        topology.upsert("10.0.0.0/24", "Router (DHCP 2)", "", Topology.Kind.SECONDARY_ROUTER, Topology.Layout.BRANCH, 1, List.of());
        topology.upsert("192.168.4.1", "ONT", "", Topology.Kind.ONT, Topology.Layout.CHAIN, 2, List.of());

        assertEquals(List.of("Router", "Router (DHCP 2)", "Router 2", "ONT"),
                topology.snapshot().stream().map(DiagnosisReport.SubnetNode::label).toList());
    }

    @Test
    void subnetNeedsTwoMissedRoundsBeforeItIsRemoved() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of());
        topology.upsert("192.168.0.1", "ONT", "", Topology.Kind.ONT, Topology.Layout.CHAIN, 1, List.of());

        topology.reconcile(Set.of("192.168.1.0/24"));
        assertEquals(List.of("Router", "ONT"), topology.snapshot().stream().map(DiagnosisReport.SubnetNode::label).toList());

        topology.reconcile(Set.of("192.168.1.0/24"));
        assertEquals(List.of("Router"), topology.snapshot().stream().map(DiagnosisReport.SubnetNode::label).toList());
    }

    @Test
    void lateEnrichmentCannotOverwriteAReusedIpWithAnotherMac() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.20", "AA:BB:CC:DD:EE:01", false,
                        "Dispositivo", "", "")));
        topology.upsert("192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.20", "AA:BB:CC:DD:EE:02", false,
                        "Dispositivo", "", "")));

        topology.enrich("192.168.1.0/24", "192.168.1.20", "AA:BB:CC:DD:EE:01",
                "old-device", "Portátil", "Old vendor", "OLD");

        DiagnosisReport.TopologyDevice device = topology.snapshot().getFirst().devices().getFirst();
        assertEquals("192.168.1.20", device.name());
        assertEquals("AA:BB:CC:DD:EE:02", device.mac());
    }

    @Test
    void devicesAreSnapshottedInNumericIpv4Order() {
        LiveTopology topology = new LiveTopology();
        topology.upsert("192.168.1.0/24", "Router", "", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new LiveTopology.TopoSeed("192.168.1.100", "", false, "Dispositivo", "", ""),
                        new LiveTopology.TopoSeed("192.168.1.3", "", false, "Dispositivo", "", ""),
                        new LiveTopology.TopoSeed("192.168.1.20", "", false, "Dispositivo", "", "")));

        assertEquals(List.of("192.168.1.3", "192.168.1.20", "192.168.1.100"),
                topology.snapshot().getFirst().devices().stream().map(DiagnosisReport.TopologyDevice::ip).toList());
    }
}
