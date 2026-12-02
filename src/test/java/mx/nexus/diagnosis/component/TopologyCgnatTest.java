package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.SecondaryPool;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.data.Neighbor;
import org.junit.jupiter.api.Test;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

// VERIFICA CGNAT POR ASN CON DATOS SINTÉTICOS: EXIGE CAPA PRIVADA SOBRE LA PUERTA DE ENLACE
// Y QUE EL PRIMER SALTO PÚBLICO COMPARTA AS CON LA IP PÚBLICA.
class TopologyCgnatTest {
    private static final int ICMP_TIMEOUT = LAN.icmpMs;
    private static final int TCP_TIMEOUT = LAN.tcpMs;
    private static final Asn UNINET = new Asn(8151, "UNINET", Prefix.parse("189.128.0.0/12"), "MX");
    private static final Asn UNINET2 = new Asn(8151, "Uninet S.A. de C.V.", Prefix.parse("201.144.0.0/13"), "MX");
    private static final Asn CLOUDFLARE = new Asn(13335, "CLOUDFLARENET", Prefix.parse("1.1.1.0/24"), "US");
    private static final Mac PHONE = Mac.parse("1A:A9:02:F6:F4:B6");
    private static final Ip LOCAL = Ip.parse("192.168.1.20"), GATEWAY = Ip.parse("192.168.1.1");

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
        Topology.UpstreamPlan plan = Topology.planUpstream(GATEWAY,
                ips("192.168.1.1", "10.0.0.1", "172.16.4.1", "100.64.8.1", "198.51.100.1"), List.of(link(LOCAL, 24)));

        assertTrue(plan.visible().isEmpty());
        assertEquals(Ip.parse("198.51.100.1"), plan.evidence().egress());
        assertTrue(plan.evidence().cgnat());
        assertTrue(plan.evidence().reasons().contains(TopologyUpstream.CgnatCriterion.SHARED_RANGE));
    }

    @Test
    void gatewaySharedByRouterAndOntIsNotDuplicated() {
        Topology.UpstreamPlan plan = Topology.planUpstream(Ip.parse("192.168.0.1"),
                ips("192.168.0.1", "192.168.0.1", "198.51.100.1"), List.of(link(Ip.parse("192.168.0.20"), 24)));

        assertTrue(plan.visible().isEmpty());
    }

    @Test
    void immediatePrivateOntStaysVisibleBeforeCarrierNetwork() {
        Topology.UpstreamPlan plan = Topology.planUpstream(GATEWAY,
                ips("192.168.1.1", "192.168.0.1", "10.13.64.1", "10.180.47.66", "198.51.100.1"), List.of(link(LOCAL, 24)));

        assertEquals(List.of("192.168.0.1"), plan.visible().stream().map(node -> node.anchor().text()).toList());
        assertEquals(List.of("ONT"), plan.visible().stream().map(Segment::label).toList());
        assertTrue(plan.evidence().cgnat());
    }

    @Test
    void distinctOnLinkTraceNodesKeepTheirMeasuredOrder() {
        Topology.UpstreamPlan plan = Topology.planUpstream(Ip.parse("192.168.0.1"),
                ips("192.168.0.1", "192.168.0.2", "192.168.0.3", "198.51.100.1"), List.of(link(Ip.parse("192.168.0.20"), 24)));

        assertEquals(List.of("192.168.0.2", "192.168.0.3"),
                plan.visible().stream().map(node -> node.anchor().text()).toList());
        assertEquals(List.of("Router 2", "ONT"), plan.visible().stream().map(Segment::label).toList());
    }

    @Test
    void secondaryPoolsUseOnlyObservedOnLinkNeighbors() {
        Adapter nic = nic(12, Ip.parse("192.168.0.20"), 16);
        List<Neighbor> neighbors = List.of(
                neighbor(12, "192.168.0.1", "AA:BB:CC:DD:EE:FF", 5),
                neighbor(12, "192.168.1.1", "AA:BB:CC:DD:EE:FF", 5),
                neighbor(12, "100.64.1.1", "AA:BB:CC:DD:EE:FF", 5),
                neighbor(15, "192.168.2.1", "AA:BB:CC:DD:EE:FF", 5));

        List<SecondaryPool> pools = Topology.secondaryPools(nic, nic.unicastV4().getFirst(), neighbors);

        assertEquals(List.of(Prefix.parse("192.168.1.0/24")), pools.stream().map(SecondaryPool::prefix).toList());
        Adapter carrier = nic(12, Ip.parse("100.64.1.20"), 24);
        assertTrue(Topology.secondaryPools(carrier, carrier.unicastV4().getFirst(), neighbors).isEmpty());
    }

    @Test
    void secondaryPoolsIgnoreNeighborsWithoutAValidUnicastMac() {
        Adapter nic = nic(12, Ip.parse("192.168.0.20"), 16);
        List<Neighbor> neighbors = List.of(
                neighbor(12, "192.168.0.1", "", 5),
                neighbor(12, "192.168.1.1", "", 5),
                neighbor(12, "192.168.2.1", "not-a-mac", 5),
                neighbor(12, "192.168.3.1", "FF:FF:FF:FF:FF:FF", 5));

        assertTrue(Topology.secondaryPools(nic, nic.unicastV4().getFirst(), neighbors).isEmpty());
    }

    @Test
    void observedOnLinkNeighborAppearsWithoutPingReply() {
        List<Ip> observed = Topology.observedIps(List.of(GATEWAY), List.of(
                neighbor(12, "192.168.1.44", "AA:BB:CC:DD:EE:FF", 5),
                neighbor(15, "192.168.1.45", "AA:BB:CC:DD:EE:01", 5),
                neighbor(12, "100.64.1.1", "AA:BB:CC:DD:EE:02", 5)), 12, Topology.window(LOCAL, 24));

        assertEquals(ips("192.168.1.1", "192.168.1.44"), observed);
    }

    @Test
    void observedDevicesAreUniqueAndNumericallyOrdered() {
        List<Ip> observed = Topology.observedIps(ips("192.168.1.100", "192.168.1.2"), List.of(
                neighbor(12, "192.168.1.20", "AA:BB:CC:DD:EE:20", 5),
                neighbor(12, "192.168.1.3", "AA:BB:CC:DD:EE:03", 5),
                neighbor(12, "192.168.1.2", "AA:BB:CC:DD:EE:02", 5)), 12, Topology.window(LOCAL, 24));

        assertEquals(ips("192.168.1.2", "192.168.1.3", "192.168.1.20", "192.168.1.100"), observed);
    }

    @Test
    void ipv6CorrelationIsBoundToInterfaceAndKeepsGlobalAndLinkLocal() {
        List<Neighbor> neighbors = List.of(
                neighbor(12, "2806:2f0:71c0:f527::20", "aa:bb:cc:dd:ee:ff", 5),
                neighbor(12, "fe80::20", "AA:BB:CC:DD:EE:FF", 5),
                neighbor(13, "2806:2f0:71c0:f527::99", "AA:BB:CC:DD:EE:FF", 5));

        Ip[] addresses = Topology.v6ByMac(12, neighbors).get(Mac.parse("AA:BB:CC:DD:EE:FF"));

        assertEquals(ips("2806:2f0:71c0:f527::20", "fe80::20"), List.of(addresses));
    }

    @Test
    void ipv6CorrelationPrefersGuaOverUla() {
        List<Neighbor> neighbors = List.of(
                neighbor(12, "fd00::20", "AA:BB:CC:DD:EE:FF", 5),
                neighbor(12, "2806:2f0:71c0:f527::20", "AA:BB:CC:DD:EE:FF", 5));

        assertEquals(Ip.parse("2806:2f0:71c0:f527::20"), Topology.v6ByMac(12, neighbors).get(Mac.parse("AA:BB:CC:DD:EE:FF"))[0]);
    }

    @Test
    void eui64CandidateRequiresTheExactMacIidAndAnOnLink64() {
        Ip link = Ip.parse("fe80::18a9:2ff:fef6:f4b6"), source = Ip.parse("2806:2f0:71c0:f527::1234");
        assertEquals(Ip.parse("2806:2f0:71c0:f527:18a9:2ff:fef6:f4b6"), Topology.eui64Candidate(source, 64, link, PHONE));
        assertNull(Topology.eui64Candidate(source, 56, link, PHONE));
        assertNull(Topology.eui64Candidate(source, 64, link, Mac.parse("1A:A9:02:F6:F4:B7")));
        assertNull(Topology.eui64Candidate(Ip.parse("fd00::1234"), 64, link, PHONE));
    }

    @Test
    void eui64CandidateIsPublishedOnlyAfterExactEchoAndMacConfirmation() {
        Adapter adapter = ipv6Adapter();
        Map<Mac, Ip[]> addresses = new LinkedHashMap<>();
        addresses.put(PHONE, new Ip[]{null, Ip.parse("fe80::18a9:2ff:fef6:f4b6")});
        try (var pool = Executors.newSingleThreadExecutor()) {
            Map<Mac, HostEvidence.Ipv6Source> evidence = Topology.validateEui64(adapter, addresses,
                    (source, destination, ttl, timeout) -> new IcmpEcho.Reply(0, destination, 1),
                    (ifIndex, ip) -> new Iphlp.NeighborResolution(ifIndex == 42, PHONE, 0), pool, ICMP_TIMEOUT);

            assertEquals(Ip.parse("2806:2f0:71c0:f527:18a9:2ff:fef6:f4b6"), addresses.get(PHONE)[0]);
            assertEquals(HostEvidence.Ipv6Source.EUI64_ICMP, evidence.get(PHONE));
        }
    }

    @Test
    void eui64CandidateWithAnotherResolvedMacIsNotAttributed() {
        Adapter adapter = ipv6Adapter();
        Map<Mac, Ip[]> addresses = new LinkedHashMap<>();
        addresses.put(PHONE, new Ip[]{null, Ip.parse("fe80::18a9:2ff:fef6:f4b6")});
        try (var pool = Executors.newSingleThreadExecutor()) {
            Map<Mac, HostEvidence.Ipv6Source> evidence = Topology.validateEui64(adapter, addresses,
                    (source, destination, ttl, timeout) -> new IcmpEcho.Reply(0, destination, 1),
                    (ifIndex, ip) -> new Iphlp.NeighborResolution(true, Mac.parse("AA:BB:CC:DD:EE:FF"), 0), pool, ICMP_TIMEOUT);

            assertNull(addresses.get(PHONE)[0]);
            assertFalse(evidence.containsKey(PHONE));
        }
    }

    @Test
    void localAdapterIpv6IsNotLabeledAsAnNdpDiscovery() {
        Adapter adapter = ipv6Adapter();
        Map<Mac, Ip[]> addresses = new LinkedHashMap<>();
        addresses.put(adapter.mac(), new Ip[]{Ip.parse("2806:2f0:71c0:f527::1234"), Ip.parse("fe80::1234")});

        Map<Mac, HostEvidence.Ipv6Source> evidence = Topology.validateEui64(adapter, addresses,
                null, null, null, ICMP_TIMEOUT);

        assertEquals(HostEvidence.Ipv6Source.ADAPTER, evidence.get(adapter.mac()));
        assertEquals("IPv6 leída del adaptador local",
                HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.ADAPTER).label());
    }

    @Test
    void adbMdnsEvidenceEnrichesOnlyTheMatchingHostAndKeepsIpv6Proof() {
        HostEvidence v6 = HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.EUI64_ICMP);
        List<Device> hosts = List.of(
                new Device(Ip.parse("192.168.1.42"), PHONE, false,
                        Ip.parse("2806:2f0:71c0:f527:18a9:2ff:fef6:f4b6"), Ip.parse("fe80::18a9:2ff:fef6:f4b6"), v6),
                new Device(Ip.parse("192.168.1.43"), Mac.parse("AA:BB:CC:DD:EE:FF"), false, null, null, HostEvidence.NONE));
        MobileDiscovery.Evidence adb = new MobileDiscovery.Evidence(ips("192.168.1.42"), "Pixel 8", "Jorge Pixel",
                true, false, false, false, false, HostEvidence.Form.UNKNOWN, null);
        MobileDiscovery.Evidence share = new MobileDiscovery.Evidence(ips("192.168.1.42"), "", "Pixel de Jorge",
                false, false, false, true, false, HostEvidence.Form.PHONE, null);

        List<Device> enriched = Topology.applyMobile(hosts, List.of(adb, share), ipv6Adapter(), List.of());

        assertTrue(enriched.getFirst().evidence().android());
        assertTrue(enriched.getFirst().evidence().quickShare());
        assertEquals("Pixel 8", enriched.getFirst().evidence().model());
        assertEquals("Jorge Pixel", enriched.getFirst().evidence().announcedName(), "the first announced name is kept");
        assertEquals(HostEvidence.Form.PHONE, enriched.getFirst().evidence().form());
        assertEquals(HostEvidence.Ipv6Source.EUI64_ICMP, enriched.getFirst().evidence().ipv6Source());
        assertFalse(enriched.get(1).evidence().mobile());
    }

    @Test
    void discoversEachPhysicalOnLinkNetworkAndPrioritizesDefaultRoute() {
        List<Topology.LocalNetwork> networks = Topology.localNetworks(snapshot(List.of(
                adapter(12, 6, "Ethernet", "192.168.1.20", "192.168.1.1"),
                adapter(13, 71, "Wi-Fi", "192.168.0.20", "192.168.0.1"),
                adapter(14, 6, "Carrier", "100.64.1.20", "100.64.1.1")), List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 12, 100, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.0.1"), 13, 20, false))));

        assertEquals(ips("192.168.0.20", "192.168.1.20"), networks.stream().map(network -> network.active().ip()).toList());
        assertTrue(networks.getFirst().primary());
        assertFalse(networks.get(1).primary());
        assertEquals(List.of(0, 1), networks.stream().map(Topology.LocalNetwork::order).toList());
    }

    @Test
    void aCgnatOnlyPrimaryLeavesThePrivateNetworksAsBranches() {
        // EL PRIMARIO DE LA CAPTURA SOLO TIENE CGNAT: NINGUNA OTRA LAN SE PRESENTA COMO LA RED PRIMARIA
        Adapter.Snapshot snapshot = snapshot(List.of(adapter(14, 6, "Carrier", "100.70.1.2", "100.64.0.1"),
                adapter(13, 71, "Wi-Fi", "192.168.50.20", "192.168.50.1")), List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("100.64.0.1"), 14, 5, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.50.1"), 13, 50, false)));
        List<Topology.LocalNetwork> networks = Topology.localNetworks(snapshot);

        assertEquals("Carrier", snapshot.primary().friendly());
        assertEquals(ips("192.168.50.20"), networks.stream().map(network -> network.active().ip()).toList());
        assertFalse(networks.getFirst().primary());
    }

    @Test
    void sameCidrOnTwoPhysicalAdaptersKeepsTwoNetworkIdentities() {
        List<Topology.LocalNetwork> networks = Topology.localNetworks(snapshot(List.of(
                adapter(12, 6, "Ethernet", "192.168.0.20", "192.168.0.1"),
                adapter(13, 71, "Wi-Fi", "192.168.0.30", "192.168.0.1")), List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.0.1"), 12, 10, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.0.1"), 13, 20, false))));

        assertEquals(2, networks.size());
        assertEquals(List.of("lan:12:192.168.0.0/24", "lan:13:192.168.0.0/24"),
                Topology.networkIds(networks));
    }

    private static Adapter.Snapshot snapshot(List<Adapter> nics, List<Route> routes) {
        return new Adapter.Snapshot(nics, AdapterFacts.primary(nics, routes), routes);
    }

    @Test
    void routerLabelsPreferSpecificLandingEvidenceAndKeepDhcpRole() {
        assertEquals("TP-Link Archer AX55", Topology.titleFromLanding("<title>TP-Link Archer AX55</title>"));
        assertEquals("Router (DHCP 2) · TP-Link Archer AX55",
                Topology.mergeRouterLabel("Router (DHCP 2)", "TP-Link Archer AX55"));
        assertEquals("Router", Topology.mergeRouterLabel("Router", "Login"));
    }

    @Test
    void upstreamWindowsAreBoundedSourceBoundAndDoNotInventRemoteMacs() {
        List<Segment> nodes = Topology.planUpstream(GATEWAY,
                ips("192.168.0.1", "192.168.2.1", "10.0.0.1", "192.168.3.1"), List.of(link(LOCAL, 24))).visible();
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(nic(12, LOCAL, 24)),
                    (source, destination, ttl, timeout) -> {
                        assertEquals("192.168.1.20", source.getHostAddress());
                        calls.add(destination.getHostAddress());
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, (source, destination, timeout) -> destination.getHostAddress().equals("192.168.0.1")
                            ? new IcmpEcho.RouteReply(new IcmpEcho.Reply(0, destination, 1),
                            List.of(Ip.parse("192.168.0.2").inet(), destination, GATEWAY.inet()))
                            : noRoute(), (source, destination, port, timeout) -> false, pool, ICMP_TIMEOUT, TCP_TIMEOUT);
            assertEquals(508, calls.size());
            assertEquals(List.of("192.168.0.1", "192.168.2.1"), scanned.stream().map(node -> node.anchor().text()).toList());
            assertTrue(scanned.stream().allMatch(node -> node.coverage().contains("Ventana de sondeo /24 inferida")));
            assertTrue(scanned.stream().flatMap(node -> node.devices().stream()).allMatch(host -> host.mac() == null));
            assertTrue(scanned.getFirst().devices().stream().anyMatch(host -> host.ip().equals(Ip.parse("192.168.0.2")) && host.router()));
            assertFalse(calls.stream().anyMatch(ip -> ip.startsWith("10.") || ip.startsWith("192.168.3.")));
        }
    }

    @Test
    void emptyUpstreamRoundDoesNotRequireConnectedSource() {
        assertEquals(List.of(), Topology.scanUpstream(null, null, List.of(), List.of(), null, null, null, null,
                ICMP_TIMEOUT, TCP_TIMEOUT));
        Segment branch = new Segment("secondary", "", Prefix.parse("192.168.1.0/24"), "Secondary", Segment.Kind.SECONDARY_ROUTER,
                Segment.Layout.BRANCH, 1, List.of(), "", "");
        assertEquals(List.of(), Topology.scanUpstream(null, null, List.of(branch), List.of(), null, null, null, null,
                ICMP_TIMEOUT, TCP_TIMEOUT));
        Segment router = new Segment("router", "", Ip.parse("192.168.0.1"), "ONT", Segment.Kind.ONT,
                Segment.Layout.CHAIN, 1, List.of(), "", "");
        assertThrows(IllegalArgumentException.class,
                () -> Topology.scanUpstream(null, null, List.of(router), List.of(), null, null, null, null,
                        ICMP_TIMEOUT, TCP_TIMEOUT));
    }

    @Test
    void malformedTraceAddressesCannotBecomeVisibleWindowsOrEgress() {
        Topology.UpstreamPlan plan = Topology.planUpstream(GATEWAY,
                ips("192.168.999.1", "192.168.invalid.1", "192.168.0.1.", "192.168.0.1", "198.51.100.1"),
                List.of(link(LOCAL, 24)));
        assertEquals(List.of("192.168.0.1"), plan.visible().stream().map(node -> node.anchor().text()).toList());
        assertEquals(Ip.parse("198.51.100.1"), plan.evidence().egress());
    }

    @Test
    void windowsDiscoveryPortsRevealAnIcmpSilentOntClient() {
        List<Segment> nodes = Topology.planUpstream(GATEWAY, ips("192.168.0.1"), List.of(link(LOCAL, 24))).visible();
        Set<Integer> ports = Collections.synchronizedSet(new HashSet<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(nic(12, LOCAL, 24)),
                    (source, destination, ttl, timeout) -> new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1),
                    (source, destination, timeout) -> destination.getHostAddress().equals("192.168.0.1")
                            ? new IcmpEcho.RouteReply(new IcmpEcho.Reply(0, destination, 1),
                            List.of(Ip.parse("192.168.0.2").inet(), destination)) : noRoute(),
                    (source, destination, port, timeout) -> {
                        for (int service: port) ports.add(service);
                        return destination.getHostAddress().equals("192.168.0.100");
                    }, pool, ICMP_TIMEOUT, TCP_TIMEOUT);

            assertEquals(ips("192.168.0.1", "192.168.0.2", "192.168.0.100"),
                    scanned.getFirst().devices().stream().map(Device::ip).toList());
            assertEquals(List.of(true, true, false),
                    scanned.getFirst().devices().stream().map(Device::router).toList());
            assertEquals(Set.of(80, 443, 631, 5357, 5985, 8006, 5001), ports);
        }
    }

    @Test
    void sharedAndLocalWindowsKeepRouterRowsWithoutDuplicatingEndpoints() {
        List<Segment> nodes = Topology.planUpstream(GATEWAY,
                ips("192.168.1.2", "192.168.0.1", "192.168.0.2"), List.of(link(LOCAL, 24))).visible();
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(LOCAL, GATEWAY, nodes, List.of(nic(12, LOCAL, 24)),
                    (source, destination, ttl, timeout) -> {
                        calls.add(destination.getHostAddress());
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, (source, destination, timeout) -> noRoute(),
                    (source, destination, port, timeout) -> false, pool, ICMP_TIMEOUT, TCP_TIMEOUT);
            assertEquals(254, calls.size());
            assertEquals(List.of(1, 253, 1), scanned.stream().map(node -> node.devices().size()).toList());
            assertTrue(scanned.getLast().coverage().contains("no se repite la lista de hosts"));
        }
    }

    @Test
    void narrowConnectedPrefixesAndOtherNicOverlapsAreNotSweptAgain() {
        List<Adapter> links = List.of(nic(12, Ip.parse("192.168.1.129"), 25), nic(13, Ip.parse("192.168.0.129"), 25));
        List<Segment> nodes = Topology.planUpstream(Ip.parse("192.168.1.130"),
                ips("192.168.1.131", "192.168.0.1"), List.of(link(Ip.parse("192.168.1.129"), 25))).visible();
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Segment> scanned = Topology.scanUpstream(Ip.parse("192.168.1.129"), Ip.parse("192.168.1.130"), nodes, links,
                    (source, destination, ttl, timeout) -> {
                        calls.add(destination.getHostAddress());
                        return new IcmpEcho.Reply(11010, null, -1);
                    }, (source, destination, timeout) -> noRoute(),
                    (source, destination, port, timeout) -> false, pool, ICMP_TIMEOUT, TCP_TIMEOUT);
            assertEquals(127, calls.size());
            assertTrue(scanned.getFirst().coverage().contains("192.168.1.128/25"));
            assertFalse(calls.contains("192.168.0.128"));
            assertFalse(calls.contains("192.168.0.200"));
        }
    }

    @Test
    void scanWindowsRespectRealMasksAndNeverExceed254Addresses() {
        assertEquals(254, Topology.scanIps(Topology.window(LOCAL, 16)).size());
        List<Ip> narrow = Topology.scanIps(Topology.window(Ip.parse("192.168.1.130"), 25));
        assertEquals(126, narrow.size());
        assertEquals(Ip.parse("192.168.1.129"), narrow.getFirst());
        assertEquals(Ip.parse("192.168.1.254"), narrow.getLast());
        assertEquals(ips("192.168.1.130", "192.168.1.131"), Topology.scanIps(Topology.window(Ip.parse("192.168.1.130"), 31)));
        assertEquals(ips("192.168.1.130"), Topology.scanIps(Topology.window(Ip.parse("192.168.1.130"), 32)));
    }

    @Test
    void staleAndInvalidNeighborsDoNotEstablishPresenceOrIpv6Correlation() {
        List<Neighbor> neighbors = List.of(
                neighbor(12, "192.168.1.2", "AA:BB:CC:DD:EE:FF", 4),
                neighbor(12, "192.168.1.3", "", 5),
                neighbor(12, "192.168.1.4", "01:00:00:00:00:01", 5),
                neighbor(12, "fe80::2", "AA:BB:CC:DD:EE:FF", 4));
        assertTrue(Topology.observedIps(List.of(), neighbors, 12, Topology.window(LOCAL, 24)).isEmpty());
        assertTrue(Topology.v6ByMac(12, neighbors).isEmpty());
    }

    @Test
    void onlySuccessfulMatchingDestinationRepliesCount() {
        try (var pool = Executors.newFixedThreadPool(2)) {
            assertTrue(Topology.pingAll(LOCAL, ips("192.168.0.2", "192.168.0.3"),
                    (source, destination, ttl, timeout) -> destination.getHostAddress().endsWith(".2")
                            ? new IcmpEcho.Reply(0, source, 1) : new IcmpEcho.Reply(11013, destination, 1), pool,
                    ICMP_TIMEOUT).isEmpty());
        }
    }

    @Test
    void queuedPingWorkersKeepTheRoundTimeoutAfterSettingsAreReplaced() {
        int live = LAN.icmpMs;
        List<Integer> received = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(2)) {
            Topology.pingAll(LOCAL, ips("192.168.0.2", "192.168.0.3"),
                    (source, destination, ttl, timeout) -> {
                        received.add(timeout);
                        LAN.icmpMs = 999;
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, pool, 321);
        } finally {
            LAN.icmpMs = live;
        }
        assertEquals(List.of(321, 321), received.stream().sorted().toList());
    }

    private static IcmpEcho.RouteReply noRoute() {
        return new IcmpEcho.RouteReply(new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1), List.of());
    }

    @Test
    void interruptionCancelsPendingProbesAndDoesNotReturnPartialRound() throws Exception {
        CountDownLatch started = new CountDownLatch(1), cancelled = new CountDownLatch(1);
        List<Throwable> failures = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newSingleThreadExecutor()) {
            Thread thread = new Thread(() -> {
                try {
                    assertThrows(CancellationException.class, () -> Topology.pingAll(LOCAL,
                            ips("192.168.0.1", "192.168.0.2"), (source, destination, ttl, timeout) -> {
                                started.countDown();
                                try {
                                    new CountDownLatch(1).await();
                                } catch (InterruptedException e) {
                                    cancelled.countDown();
                                    Thread.currentThread().interrupt();
                                }
                                return new IcmpEcho.Reply(0, destination, 1);
                            }, pool, ICMP_TIMEOUT));
                    assertTrue(Thread.currentThread().isInterrupted());
                } catch (Throwable failure) {
                    failures.add(failure);
                }
            });
            thread.start();
            assertTrue(started.await(5, TimeUnit.SECONDS));
            thread.interrupt();
            thread.join(5000);
            assertFalse(thread.isAlive());
            assertTrue(cancelled.await(5, TimeUnit.SECONDS));
            assertTrue(failures.isEmpty(), failures.toString());
        }
    }

    // LITERALES DE TRAZA TAL COMO LLEGAN: UNO MALFORMADO QUEDA COMO null Y EL PLAN LO DESCARTA
    private static List<Ip> ips(String... literals) {
        return Arrays.stream(literals).map(Ip::parse).toList();
    }

    private static Prefix link(Ip address, int length) {
        return new Prefix(address, length);
    }

    private static Adapter nic(int ifIndex, Ip address, int length) {
        return new Adapter("NIC " + ifIndex, "NIC " + ifIndex, Mac.parse("AA:BB:CC:DD:EE:" + ifIndex), "{" + ifIndex + "}",
                Adapter.Category.ETHERNET, true, 6, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true,
                GATEWAY, "", List.of(new AssignedIp(address, length, 4, 3, 3)), List.of(), List.of(), List.of(), GATEWAY, null,
                false, false);
    }

    private static Neighbor neighbor(int ifIndex, String ip, String mac, int state) {
        return new Neighbor(ifIndex, Ip.parse(ip), Mac.parse(mac), state);
    }

    private static Adapter adapter(int ifIndex, int ifType, String name, String ip, String gateway) {
        return new Adapter(name, name, Mac.parse("AA:BB:CC:DD:EE:FF"), "{" + ifIndex + "}", Adapter.category(ifType,
                name), true, ifType, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true,
                Ip.parse(gateway), "", List.of(new AssignedIp(Ip.parse(ip), 24, 4, 3, 3)), List.of(), List.of(),
                List.of(), Ip.parse(gateway), null, false, false);
    }

    private static Adapter ipv6Adapter() {
        return new Adapter("Wi-Fi", "Wi-Fi", Mac.parse("AA:BB:CC:DD:EE:FF"), "{12}", Adapter.category(71, "Wi-Fi"),
                true, 71, 12, 42, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true, GATEWAY, "",
                List.of(new AssignedIp(LOCAL, 24, 4, 3, 3)),
                List.of(new AssignedIp(Ip.parse("2806:2f0:71c0:f527::1234"), 64, 4, 4, 5)), List.of(), List.of(),
                GATEWAY, Ip.parse("fe80::1"), false, false);
    }
}
