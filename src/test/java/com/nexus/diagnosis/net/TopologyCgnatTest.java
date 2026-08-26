package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.Asn;
import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.data.SecondaryPool;
import com.nexus.diagnosis.win.Iphlp;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifica el criterio (c) de CGNAT afinado con ASN ({@link Topology#cgnatByAsn}) con cadenas y ASN sinteticos:
 * hay CGNAT solo cuando existe una capa privada por encima del gateway y el primer salto publico comparte AS
 * con la IP publica.
 */
class TopologyCgnatTest {
    private static final Asn UNINET = new Asn(8151, "UNINET", "189.128.0.0/12", "MX");
    private static final Asn UNINET2 = new Asn(8151, "Uninet S.A. de C.V.", "201.144.0.0/13", "MX");
    private static final Asn CLOUDFLARE = new Asn(13335, "CLOUDFLARENET", "1.1.1.0/24", "US");

    @Test
    void cgnatWhenFirstPublicSharesAsnWithPublicIp() {
        // MISMO AS (8151) AUNQUE EL NOMBRE/PREFIJO DIFIERAN, Y HAY UNA CAPA PRIVADA ARRIBA
        assertTrue(Topology.cgnatByAsn(1, UNINET, UNINET2));
        assertTrue(Topology.cgnatByAsn(2, UNINET, UNINET));
    }

    @Test
    void noCgnatWhenDifferentAsn() {
        assertFalse(Topology.cgnatByAsn(1, CLOUDFLARE, UNINET));
    }

    @Test
    void noCgnatWithoutPrivateLayer() {
        assertFalse(Topology.cgnatByAsn(0, UNINET, UNINET2));
    }

    @Test
    void noCgnatWhenAsnMissingOrZero() {
        assertFalse(Topology.cgnatByAsn(1, null, UNINET));
        assertFalse(Topology.cgnatByAsn(1, UNINET, null));
        assertFalse(Topology.cgnatByAsn(1, new Asn(0, null, null, null), new Asn(0, null, null, null)));
    }

    @Test
    void carrierPrivateHopsNeverBecomeLocalDevices() {
        Topology.UpstreamPlan plan = Topology.planUpstream("192.168.1.1", List.of(
                "192.168.1.1", "10.0.0.1", "172.16.4.1", "100.64.8.1", "198.51.100.1"),
                List.of(new Topology.OnLink(12, "192.168.1.20", 24)));

        assertTrue(plan.visible().isEmpty());
        assertEquals("198.51.100.1", plan.egress());
        assertTrue(plan.cgnat());
        assertTrue(plan.reasons().contains(com.nexus.diagnosis.data.TopologyUpstream.CgnatCriterion.SHARED_RANGE));
    }

    @Test
    void gatewaySharedByRouterAndOntIsNotDuplicated() {
        Topology.UpstreamPlan plan = Topology.planUpstream("192.168.0.1", List.of(
                "192.168.0.1", "192.168.0.1", "198.51.100.1"),
                List.of(new Topology.OnLink(12, "192.168.0.20", 24)));

        assertTrue(plan.visible().isEmpty());
    }

    @Test
    void immediatePrivateOntStaysVisibleBeforeCarrierNetwork() {
        Topology.UpstreamPlan plan = Topology.planUpstream("192.168.1.1", List.of(
                "192.168.1.1", "192.168.0.1", "10.13.64.1", "10.180.47.66", "198.51.100.1"),
                List.of(new Topology.OnLink(12, "192.168.1.20", 24)));

        assertEquals(List.of("192.168.0.1"), plan.visible().stream().map(TopologySubnet::cidr).toList());
        assertEquals(List.of("ONT"), plan.visible().stream().map(TopologySubnet::label).toList());
        assertTrue(plan.cgnat());
    }

    @Test
    void distinctOnLinkTraceNodesKeepTheirMeasuredOrder() {
        Topology.UpstreamPlan plan = Topology.planUpstream("192.168.0.1", List.of(
                "192.168.0.1", "192.168.0.2", "192.168.0.3", "198.51.100.1"),
                List.of(new Topology.OnLink(12, "192.168.0.20", 24)));

        assertEquals(List.of("192.168.0.2", "192.168.0.3"),
                plan.visible().stream().map(TopologySubnet::cidr).toList());
        assertEquals(List.of("Router 2", "ONT"), plan.visible().stream().map(TopologySubnet::label).toList());
    }

    @Test
    void secondaryPoolsUseOnlyObservedOnLinkNeighbors() {
        List<Topology.OnLink> links = List.of(new Topology.OnLink(12, "192.168.0.20", 16));
        List<Iphlp.Neighbor> neighbors = List.of(
                new Iphlp.Neighbor(12, "192.168.0.1", "AA:BB:CC:DD:EE:FF", 5),
                new Iphlp.Neighbor(12, "192.168.1.1", "AA:BB:CC:DD:EE:FF", 5),
                new Iphlp.Neighbor(12, "100.64.1.1", "AA:BB:CC:DD:EE:FF", 5),
                new Iphlp.Neighbor(15, "192.168.2.1", "AA:BB:CC:DD:EE:FF", 5));

        List<SecondaryPool> pools = Topology.secondaryPools("192.168.0.20", "192.168.0.1", links, neighbors);

        assertEquals(List.of("192.168.1.0/24"), pools.stream().map(SecondaryPool::prefix).toList());
        assertFalse(new Topology.OnLink(12, "100.64.1.20", 24).trusted());
    }

    @Test
    void secondaryPoolsIgnoreNeighborsWithoutAValidUnicastMac() {
        List<Topology.OnLink> links = List.of(new Topology.OnLink(12, "192.168.0.20", 16));
        List<Iphlp.Neighbor> neighbors = List.of(
                new Iphlp.Neighbor(12, "192.168.0.1", "", 5),
                new Iphlp.Neighbor(12, "192.168.1.1", "", 5),
                new Iphlp.Neighbor(12, "192.168.2.1", "not-a-mac", 5),
                new Iphlp.Neighbor(12, "192.168.3.1", "FF:FF:FF:FF:FF:FF", 5));

        assertTrue(Topology.secondaryPools("192.168.0.20", "192.168.0.1", links, neighbors).isEmpty());
    }

    @Test
    void observedOnLinkNeighborAppearsWithoutPingReply() {
        Topology.OnLink active = new Topology.OnLink(12, "192.168.1.20", 24);
        List<String> observed = Topology.observedIps(List.of("192.168.1.1"), List.of(
                new Iphlp.Neighbor(12, "192.168.1.44", "AA:BB:CC:DD:EE:FF", 5),
                new Iphlp.Neighbor(15, "192.168.1.45", "AA:BB:CC:DD:EE:01", 5),
                new Iphlp.Neighbor(12, "100.64.1.1", "AA:BB:CC:DD:EE:02", 5)), active);

        assertEquals(List.of("192.168.1.1", "192.168.1.44"), observed);
    }

    @Test
    void observedDevicesAreUniqueAndNumericallyOrdered() {
        Topology.OnLink active = new Topology.OnLink(12, "192.168.1.20", 24);
        List<String> observed = Topology.observedIps(List.of("192.168.1.100", "192.168.1.2"), List.of(
                new Iphlp.Neighbor(12, "192.168.1.20", "AA:BB:CC:DD:EE:20", 5),
                new Iphlp.Neighbor(12, "192.168.1.3", "AA:BB:CC:DD:EE:03", 5),
                new Iphlp.Neighbor(12, "192.168.1.2", "AA:BB:CC:DD:EE:02", 5)), active);

        assertEquals(List.of("192.168.1.2", "192.168.1.3", "192.168.1.20", "192.168.1.100"), observed);
    }

    @Test
    void ipv6CorrelationIsBoundToInterfaceAndKeepsGlobalAndLinkLocal() {
        List<Iphlp.Neighbor> neighbors = List.of(
                new Iphlp.Neighbor(12, "2001:db8::20", "aa:bb:cc:dd:ee:ff", 5),
                new Iphlp.Neighbor(12, "fe80::20", "AA:BB:CC:DD:EE:FF", 5),
                new Iphlp.Neighbor(13, "2001:db8::99", "AA:BB:CC:DD:EE:FF", 5));

        Map<String, String[]> byMac = Topology.v6ByMac(12, neighbors);

        assertEquals(List.of("2001:db8::20", "fe80::20"),
                List.of(byMac.get("AA:BB:CC:DD:EE:FF")[0], byMac.get("AA:BB:CC:DD:EE:FF")[1]));
    }

    @Test
    void ipv6CorrelationPrefersGuaOverUla() {
        List<Iphlp.Neighbor> neighbors = List.of(
                new Iphlp.Neighbor(12, "fd00::20", "AA:BB:CC:DD:EE:FF", 5),
                new Iphlp.Neighbor(12, "2001:db8::20", "AA:BB:CC:DD:EE:FF", 5));

        assertEquals("2001:db8::20",
                Topology.v6ByMac(12, neighbors).get("AA:BB:CC:DD:EE:FF")[0]);
    }

    @Test
    void discoversEachPhysicalOnLinkNetworkAndPrioritizesDefaultRoute() {
        List<Topology.LocalNetwork> networks = Topology.localNetworks(List.of(
                adapter(12, 6, "Ethernet", "192.168.1.20", "192.168.1.1"),
                adapter(13, 71, "Wi-Fi", "192.168.0.20", "192.168.0.1"),
                adapter(14, 6, "Carrier", "100.64.1.20", "100.64.1.1")), List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 12, 100, false),
                new IphlpRoute("0.0.0.0", 0, "192.168.0.1", 13, 20, false)));

        assertEquals(List.of("192.168.0.20", "192.168.1.20"),
                networks.stream().map(network -> network.active().address()).toList());
        assertTrue(networks.getFirst().primary());
        assertFalse(networks.get(1).primary());
        assertEquals(List.of(0, 1), networks.stream().map(Topology.LocalNetwork::order).toList());
    }

    @Test
    void sameCidrOnTwoPhysicalAdaptersKeepsTwoNetworkIdentities() {
        List<Topology.LocalNetwork> networks = Topology.localNetworks(List.of(
                adapter(12, 6, "Ethernet", "192.168.0.20", "192.168.0.1"),
                adapter(13, 71, "Wi-Fi", "192.168.0.30", "192.168.0.1")), List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.0.1", 12, 10, false),
                new IphlpRoute("0.0.0.0", 0, "192.168.0.1", 13, 20, false)));

        assertEquals(2, networks.size());
        assertEquals(List.of("192.168.0.0/24 · Ethernet (if 12)", "192.168.0.0/24 · Wi-Fi (if 13)"),
                Topology.networkIds(networks));
    }

    @Test
    void routerLabelsPreferSpecificLandingEvidenceAndKeepDhcpRole() {
        assertEquals("TP-Link Archer AX55", Topology.titleFromLanding("<title>TP-Link Archer AX55</title>"));
        assertEquals("Router (DHCP 2) · TP-Link Archer AX55",
                Topology.mergeRouterLabel("Router (DHCP 2)", "TP-Link Archer AX55"));
        assertEquals("Router", Topology.mergeRouterLabel("Router", "Login"));
    }

    private static IphlpAdapter adapter(int ifIndex, int ifType, String name, String ip, String gateway) {
        return new IphlpAdapter(name, name, "AA:BB:CC:DD:EE:FF", "{" + ifIndex + "}", ifIndex, ifIndex, 1500,
                ifType, 1, 1_000_000_000L, 1_000_000_000L, 10, 10,
                List.of(new IphlpUnicast(ip, 24, 4, 3, 3)), List.of(),
                List.of(), List.of(), gateway, "", true, gateway, "");
    }

}
