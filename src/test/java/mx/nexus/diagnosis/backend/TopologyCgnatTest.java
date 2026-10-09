package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.Asn;
import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.SecondaryPool;
import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.config.Settings;
import static mx.nexus.diagnosis.config.Timing.DEVICE_ICMP_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.DEVICE_TCP_TIMEOUT;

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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

// VERIFICA CGNAT POR ASN CON DATOS SINTÉTICOS: EXIGE CAPA PRIVADA SOBRE LA PUERTA DE ENLACE
// Y QUE EL PRIMER SALTO PÚBLICO COMPARTA AS CON LA IP PÚBLICA.
class TopologyCgnatTest {
    private static final int ICMP_TIMEOUT = Settings.get().timing(DEVICE_ICMP_TIMEOUT);
    private static final int TCP_TIMEOUT = Settings.get().timing(DEVICE_TCP_TIMEOUT);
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
        assertTrue(plan.reasons().contains(mx.nexus.diagnosis.backend.result.TopologyUpstream.CgnatCriterion.SHARED_RANGE));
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
    void eui64CandidateRequiresTheExactMacIidAndAnOnLink64() {
        String link = "fe80::18a9:2ff:fef6:f4b6";
        assertEquals("2806:2f0:71c0:f527:18a9:2ff:fef6:f4b6",
                Topology.eui64Candidate("2806:2f0:71c0:f527::1234", 64, link, "1A:A9:02:F6:F4:B6"));
        assertEquals("", Topology.eui64Candidate("2806:2f0:71c0:f527::1234", 56, link,
                "1A:A9:02:F6:F4:B6"));
        assertEquals("", Topology.eui64Candidate("2806:2f0:71c0:f527::1234", 64, link,
                "1A:A9:02:F6:F4:B7"));
        assertEquals("", Topology.eui64Candidate("fd00::1234", 64, link, "1A:A9:02:F6:F4:B6"));
    }

    @Test
    void eui64CandidateIsPublishedOnlyAfterExactEchoAndMacConfirmation() {
        IphlpAdapter adapter = ipv6Adapter();
        Map<String, String[]> addresses = new java.util.LinkedHashMap<>();
        addresses.put("1A:A9:02:F6:F4:B6", new String[]{"", "fe80::18a9:2ff:fef6:f4b6"});
        try (var pool = Executors.newSingleThreadExecutor()) {
            Map<String, HostEvidence.Ipv6Source> evidence = Topology.validateEui64(adapter, addresses,
                    (source, destination, ttl, timeout) -> new IcmpEcho.Reply(0, destination, 1),
                    (ifIndex, ip) -> new Iphlp.NeighborResolution(ifIndex == 42, "1A:A9:02:F6:F4:B6", 0), pool, ICMP_TIMEOUT);

            assertEquals("2806:2f0:71c0:f527:18a9:2ff:fef6:f4b6",
                    addresses.get("1A:A9:02:F6:F4:B6")[0]);
            assertEquals(HostEvidence.Ipv6Source.EUI64_ICMP, evidence.get("1A:A9:02:F6:F4:B6"));
        }
    }

    @Test
    void eui64CandidateWithAnotherResolvedMacIsNotAttributed() {
        IphlpAdapter adapter = ipv6Adapter();
        Map<String, String[]> addresses = new java.util.LinkedHashMap<>();
        addresses.put("1A:A9:02:F6:F4:B6", new String[]{"", "fe80::18a9:2ff:fef6:f4b6"});
        try (var pool = Executors.newSingleThreadExecutor()) {
            Map<String, HostEvidence.Ipv6Source> evidence = Topology.validateEui64(adapter, addresses,
                    (source, destination, ttl, timeout) -> new IcmpEcho.Reply(0, destination, 1),
                    (ifIndex, ip) -> new Iphlp.NeighborResolution(true, "AA:BB:CC:DD:EE:FF", 0), pool, ICMP_TIMEOUT);

            assertEquals("", addresses.get("1A:A9:02:F6:F4:B6")[0]);
            assertFalse(evidence.containsKey("1A:A9:02:F6:F4:B6"));
        }
    }

    @Test
    void localAdapterIpv6IsNotLabeledAsAnNdpDiscovery() {
        IphlpAdapter adapter = ipv6Adapter();
        Map<String, String[]> addresses = new java.util.LinkedHashMap<>();
        addresses.put(adapter.mac(), new String[]{"2806:2f0:71c0:f527::1234", "fe80::1234"});

        Map<String, HostEvidence.Ipv6Source> evidence = Topology.validateEui64(adapter, addresses,
                null, null, null, ICMP_TIMEOUT);

        assertEquals(HostEvidence.Ipv6Source.ADAPTER, evidence.get(adapter.mac()));
        assertEquals("IPv6 leída del adaptador local",
                HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.ADAPTER).label());
    }

    @Test
    void adbMdnsEvidenceEnrichesOnlyTheMatchingHostAndKeepsIpv6Proof() {
        HostEvidence v6 = HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.EUI64_ICMP);
        List<TopologyHost> hosts = List.of(
                new TopologyHost("192.168.1.42", "1A:A9:02:F6:F4:B6", false,
                        "2806:2f0:71c0:f527:18a9:2ff:fef6:f4b6", "fe80::18a9:2ff:fef6:f4b6", v6),
                new TopologyHost("192.168.1.43", "AA:BB:CC:DD:EE:FF", false, "", "", HostEvidence.NONE));
        AdbDiscovery.Evidence adb = new AdbDiscovery.Evidence(List.of("192.168.1.42"), "Pixel 8", "Jorge Pixel",
                true, false, false);

        List<TopologyHost> enriched = Topology.applyAdb(hosts, List.of(adb), ipv6Adapter(), List.of());

        assertTrue(enriched.getFirst().evidence().android());
        assertEquals("Pixel 8", enriched.getFirst().evidence().model());
        assertEquals(HostEvidence.Ipv6Source.EUI64_ICMP, enriched.getFirst().evidence().ipv6Source());
        assertFalse(enriched.get(1).evidence().android());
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
        assertEquals(List.of("lan:12:192.168.0.0/24", "lan:13:192.168.0.0/24"),
                Topology.networkIds(networks));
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
        List<Topology.OnLink> links = List.of(new Topology.OnLink(12, "192.168.1.20", 24));
        List<TopologySubnet> nodes = Topology.planUpstream("192.168.1.1",
                List.of("192.168.0.1", "192.168.2.1", "10.0.0.1", "192.168.3.1"), links).visible();
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream("192.168.1.20", "192.168.1.1", nodes, links,
                    (source, destination, ttl, timeout) -> {
                        assertEquals("192.168.1.20", source.getHostAddress());
                        calls.add(destination.getHostAddress());
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, (source, destination, timeout) -> destination.getHostAddress().equals("192.168.0.1")
                            ? new IcmpEcho.RouteReply(new IcmpEcho.Reply(0, destination, 1),
                            List.of(IpTools.parseIp("192.168.0.2"), destination, IpTools.parseIp("192.168.1.1")))
                            : noRoute(), (source, destination, port, timeout) -> false, pool, ICMP_TIMEOUT, TCP_TIMEOUT);
            assertEquals(508, calls.size());
            assertEquals(List.of("192.168.0.1", "192.168.2.1"), scanned.stream().map(TopologySubnet::cidr).toList());
            assertTrue(scanned.stream().allMatch(node -> node.coverage().contains("Ventana de sondeo /24 inferida")));
            assertTrue(scanned.stream().flatMap(node -> node.hosts().stream()).allMatch(host -> host.mac().isEmpty()));
            assertTrue(scanned.getFirst().hosts().stream().anyMatch(host -> host.ip().equals("192.168.0.2") && host.router()));
            assertFalse(calls.stream().anyMatch(ip -> ip.startsWith("10.") || ip.startsWith("192.168.3.")));
        }
    }

    @Test
    void emptyUpstreamRoundDoesNotRequireConnectedSource() {
        assertEquals(List.of(), Topology.scanUpstream("", "", List.of(), List.of(), null, null, null, null,
                ICMP_TIMEOUT, TCP_TIMEOUT));
        TopologySubnet branch = new TopologySubnet("secondary", "", "192.168.1.0/24", "Secondary", Topology.Kind.SECONDARY_ROUTER,
                Topology.Layout.BRANCH, 1, List.of(), "", "");
        assertEquals(List.of(), Topology.scanUpstream("", "", List.of(branch), List.of(), null, null, null, null,
                ICMP_TIMEOUT, TCP_TIMEOUT));
        TopologySubnet router = new TopologySubnet("router", "", "192.168.0.1", "ONT", Topology.Kind.ONT,
                Topology.Layout.CHAIN, 1, List.of(), "", "");
        assertThrows(IllegalArgumentException.class,
                () -> Topology.scanUpstream("", "", List.of(router), List.of(), null, null, null, null,
                        ICMP_TIMEOUT, TCP_TIMEOUT));
    }

    @Test
    void malformedTraceAddressesCannotBecomeVisibleWindowsOrEgress() {
        Topology.UpstreamPlan plan = Topology.planUpstream("192.168.1.1",
                List.of("192.168.999.1", "192.168.invalid.1", "192.168.0.1.", "192.168.0.1", "198.51.100.1"),
                List.of(new Topology.OnLink(12, "192.168.1.20", 24)));
        assertEquals(List.of("192.168.0.1"), plan.visible().stream().map(TopologySubnet::cidr).toList());
        assertEquals("198.51.100.1", plan.egress());
    }

    @Test
    void windowsDiscoveryPortsRevealAnIcmpSilentOntClient() {
        List<Topology.OnLink> links = List.of(new Topology.OnLink(12, "192.168.1.20", 24));
        List<TopologySubnet> nodes = Topology.planUpstream("192.168.1.1", List.of("192.168.0.1"), links).visible();
        Set<Integer> ports = Collections.synchronizedSet(new HashSet<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream("192.168.1.20", "192.168.1.1", nodes, links,
                    (source, destination, ttl, timeout) -> new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1),
                    (source, destination, timeout) -> destination.getHostAddress().equals("192.168.0.1")
                            ? new IcmpEcho.RouteReply(new IcmpEcho.Reply(0, destination, 1),
                            List.of(IpTools.parseIp("192.168.0.2"), destination)) : noRoute(),
                    (source, destination, port, timeout) -> {
                        for (int service: port) ports.add(service);
                        return destination.getHostAddress().equals("192.168.0.100");
                    }, pool, ICMP_TIMEOUT, TCP_TIMEOUT);

            assertEquals(List.of("192.168.0.1", "192.168.0.2", "192.168.0.100"),
                    scanned.getFirst().hosts().stream().map(TopologyHost::ip).toList());
            assertEquals(List.of(true, true, false),
                    scanned.getFirst().hosts().stream().map(TopologyHost::router).toList());
            assertEquals(Set.of(80, 443, 631, 5357, 5985, 8006, 5001), ports);
        }
    }

    @Test
    void sharedAndLocalWindowsKeepRouterRowsWithoutDuplicatingEndpoints() {
        List<Topology.OnLink> links = List.of(new Topology.OnLink(12, "192.168.1.20", 24));
        List<TopologySubnet> nodes = Topology.planUpstream("192.168.1.1",
                List.of("192.168.1.2", "192.168.0.1", "192.168.0.2"), links).visible();
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream("192.168.1.20", "192.168.1.1", nodes, links,
                    (source, destination, ttl, timeout) -> {
                        calls.add(destination.getHostAddress());
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, (source, destination, timeout) -> noRoute(),
                    (source, destination, port, timeout) -> false, pool, ICMP_TIMEOUT, TCP_TIMEOUT);
            assertEquals(254, calls.size());
            assertEquals(List.of(1, 253, 1), scanned.stream().map(node -> node.hosts().size()).toList());
            assertTrue(scanned.getLast().coverage().contains("no se repite la lista de hosts"));
        }
    }

    @Test
    void narrowConnectedPrefixesAndOtherNicOverlapsAreNotSweptAgain() {
        List<Topology.OnLink> links = List.of(new Topology.OnLink(12, "192.168.1.129", 25),
                new Topology.OnLink(13, "192.168.0.129", 25));
        List<TopologySubnet> nodes = Topology.planUpstream("192.168.1.130",
                List.of("192.168.1.131", "192.168.0.1"), links.subList(0, 1)).visible();
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<TopologySubnet> scanned = Topology.scanUpstream("192.168.1.129", "192.168.1.130", nodes, links,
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
        assertEquals(254, Topology.scanIps(new Topology.OnLink(12, "192.168.1.20", 16)).size());
        List<String> narrow = Topology.scanIps(new Topology.OnLink(12, "192.168.1.130", 25));
        assertEquals(126, narrow.size());
        assertEquals("192.168.1.129", narrow.getFirst());
        assertEquals("192.168.1.254", narrow.getLast());
        assertEquals(List.of("192.168.1.130", "192.168.1.131"),
                Topology.scanIps(new Topology.OnLink(12, "192.168.1.130", 31)));
        assertEquals(List.of("192.168.1.130"), Topology.scanIps(new Topology.OnLink(12, "192.168.1.130", 32)));
    }

    @Test
    void staleAndInvalidNeighborsDoNotEstablishPresenceOrIpv6Correlation() {
        List<Iphlp.Neighbor> neighbors = List.of(
                new Iphlp.Neighbor(12, "192.168.1.2", "AA:BB:CC:DD:EE:FF", 4),
                new Iphlp.Neighbor(12, "192.168.1.3", "", 5),
                new Iphlp.Neighbor(12, "192.168.1.4", "01:00:00:00:00:01", 5),
                new Iphlp.Neighbor(12, "fe80::2", "AA:BB:CC:DD:EE:FF", 4));
        assertTrue(Topology.observedIps(List.of(), neighbors, new Topology.OnLink(12, "192.168.1.20", 24)).isEmpty());
        assertTrue(Topology.v6ByMac(12, neighbors).isEmpty());
    }

    @Test
    void onlySuccessfulMatchingDestinationRepliesCount() {
        try (var pool = Executors.newFixedThreadPool(2)) {
            assertTrue(Topology.pingAll("192.168.1.20", List.of("192.168.0.2", "192.168.0.3"),
                    (source, destination, ttl, timeout) -> destination.getHostAddress().endsWith(".2")
                            ? new IcmpEcho.Reply(0, source, 1) : new IcmpEcho.Reply(11013, destination, 1), pool,
                    ICMP_TIMEOUT).isEmpty());
        }
    }

    @Test
    void queuedPingWorkersKeepTheRoundTimeoutAfterSettingsAreReplaced() {
        Settings live = Settings.get();
        Settings round = live.copy();
        round.timing(DEVICE_ICMP_TIMEOUT, 321);
        Settings replacement = live.copy();
        replacement.timing(DEVICE_ICMP_TIMEOUT, 999);
        List<Integer> received = Collections.synchronizedList(new ArrayList<>());
        try (var pool = Executors.newFixedThreadPool(2)) {
            Topology.pingAll("192.168.1.20", List.of("192.168.0.2", "192.168.0.3"),
                    (source, destination, ttl, timeout) -> {
                        received.add(timeout);
                        Settings.install(replacement);
                        return new IcmpEcho.Reply(0, destination, 1);
                    }, pool, round.timing(DEVICE_ICMP_TIMEOUT));
        } finally {
            Settings.install(live);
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
                    assertThrows(CancellationException.class, () -> Topology.pingAll("192.168.1.20",
                            List.of("192.168.0.1", "192.168.0.2"), (source, destination, ttl, timeout) -> {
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

    private static IphlpAdapter adapter(int ifIndex, int ifType, String name, String ip, String gateway) {
        return new IphlpAdapter(name, name, "AA:BB:CC:DD:EE:FF", "{" + ifIndex + "}", ifIndex, ifIndex, 1500,
                ifType, 1, 1_000_000_000L, 1_000_000_000L, 10, 10,
                List.of(new IphlpUnicast(ip, 24, 4, 3, 3)), List.of(),
                List.of(), List.of(), gateway, "", true, gateway, "");
    }

    private static IphlpAdapter ipv6Adapter() {
        return new IphlpAdapter("Wi-Fi", "Wi-Fi", "AA:BB:CC:DD:EE:FF", "{12}", 12, 42, 1500,
                71, 1, 1_000_000_000L, 1_000_000_000L, 10, 10,
                List.of(new IphlpUnicast("192.168.1.20", 24, 4, 3, 3)),
                List.of(new IphlpUnicast("2806:2f0:71c0:f527::1234", 64, 4, 4, 5)),
                List.of(), List.of(), "192.168.1.1", "fe80::1", true, "192.168.1.1", "");
    }

}
