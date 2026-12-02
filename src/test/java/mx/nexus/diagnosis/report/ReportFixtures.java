package mx.nexus.diagnosis.report;


import mx.nexus.diagnosis.orchestrator.ReportInput;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.ProbeFixtures;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.component.DeviceInventory;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.BandwidthResult;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.PingStats;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiScan;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.nativebridge.RootStore;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;

import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Wfp;
import mx.nexus.diagnosis.data.Adapter;

// ENTRADAS SINTÉTICAS COMPARTIDAS POR PRUEBAS DEL MODELO Y PDF, SIN CONSTRUIR LA INTERFAZ.
// INCLUYE UN REPORTE COMPLETO Y OTRO CON TRAZA MEDIDA SIN RESULTADOS Y LAS DEMÁS SECCIONES AUSENTES.
final class ReportFixtures {
    static final long NOW = 1_700_000_000_000L;

    private ReportFixtures() {}

    // REPORTE SINTETICO CON MUCHAS SECCIONES POBLADAS (SIN CONSTRUIR DiagnosisController)
    static ReportInput fullInput() {
        long now = NOW;
        Asn asn = new Asn(64500, "Example ISP", Prefix.parse("203.0.113.0/24"), "MX");

        AssignedIp u4 = new AssignedIp(Ip.parse("192.168.1.10"), 24, 4, 3, 3);
        AssignedIp u6 = new AssignedIp(Ip.parse("2001:db8::10"), 64, 4, 4, 5);
        Adapter nic = new Adapter("Ethernet", "Marvell AQtion 10Gbit", Mac.parse("AA:BB:CC:DD:EE:FF"),
                "{846EE342-7039-11DE-9D20-806E6F6E6963}", Adapter.Category.ETHERNET, true, 6, 12, 12, 10_000_000_000L, 10_000_000_000L, 1500, 1492, 25, 25,
                true, Ip.parse("192.168.1.1"), "lan", List.of(u4), List.of(u6), List.of(Ip.parse("192.168.1.1")), List.of(),
                Ip.parse("192.168.1.1"), null, false, false);
        Route route = new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 12, 25, false);
        Adapter.Snapshot snap = new Adapter.Snapshot(List.of(nic), nic, List.of(route));

        Pmtu.PathMtu pmtu = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        BufferbloatResult bloat = new BufferbloatResult(20, 5, 8, "A", 30, 40, true);

        Eyeballs.Leg leg = new Eyeballs.Leg(true, Ip.parse("142.250.1.1"), true, 20, true, 8, false);
        Eyeballs.Race race = new Eyeballs.Race("google.com", leg, leg);
        Eyeballs.Report eye = new Eyeballs.Report(List.of(race), Eyeballs.Verdict.V6_OK, 20, 25, 1, 1, 1, true);
        DualStack.Assessment ds = new DualStack.Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true,
                Eyeballs.Verdict.V6_OK);

        Wan.Connection wanConnection = new Wan.Connection("Ethernet", "{846EE342-7039-11DE-9D20-806E6F6E6963}", 12,
                Ip.parse("192.168.1.10"), Ip.parse("192.168.1.1"));
        WanPath wanPath = new WanPath(wanConnection, List.of(
                new Wan(wanConnection, null, "", Ip.parse("198.51.100.40"), 8, 1, now),
                new Wan(wanConnection, Ip.parse("192.168.0.1"), "path:12:192.168.0.1", Ip.parse("203.0.113.20"), 14, 3, now)),
                24, 22, 3);

        PingStats ping = new PingStats(12, 10, 14, 20, 5, 0, new double[]{10, 12, 14, 20});
        List<Hop> trace = List.of(new Hop(1, Ip.parse("192.168.1.1"), "router.lan", List.of(1.0, 1.0, 1.0)),
                new Hop(2, null, "", List.of(-1.0, -1.0, -1.0)),
                new Hop(3, null, "", List.of(-1.0, -1.0, -1.0)).recalled(Ip.parse("10.0.0.1"), now - 60_000),
                new Hop(4, Ip.parse("1.1.1.1"), "one.one.one.one", List.of(9.0, 9.0, 9.0)));
        BandwidthResult bw = new BandwidthResult(95.5, 40.2, 3.1, true, "");

        Iphlp.IfStats stats = new Iphlp.IfStats(12, "Ethernet", "Marvell AQtion 10Gbit", 0, 0, 1, 1, 1,
                0, 10_000_000_000L, 10_000_000_000L,
                100, 100, 0, 0, 0, 0, 0, 0,
                100, 100, 0, 0, 0, 0, 0);
        NicHardware.NicDevice dev = new NicHardware.NicDevice("Marvell AQtion 10Gbit", "Marvell", "PCI",
                "3.1.8.0", "4-17-2019", "Marvell", 0, "OK");
        SystemInfo.NicHealth nh = new SystemInfo.NicHealth(nic, stats, dev, 7, 8, 9, 10);
        WifiLink wifiLink = new WifiLink("Nexus-Lab", Mac.parse("AA:11:22:33:44:55"), "802.11be", 80,
                2_400_000, 1_800_000, "WPA3", "GCMP-256", 36, "5 GHz");
        WifiState wifi = new WifiState(true, true, wifiLink, List.of(
                new WifiScan("Nexus-Lab", Mac.parse("AA:11:22:33:44:55"), -48, 36, "5 GHz"),
                new WifiScan("Nexus-Lab", Mac.parse("AB:11:22:33:44:66"), -52, 5, "6 GHz"),
                new WifiScan("Vecino", Mac.parse("CC:77:88:99:AA:BB"), -63, 36, "5 GHz")));
        SystemInfo.Hardware hw = new SystemInfo.Hardware(nh, wifi);

        LanAnomalies.DhcpServer dhcpA = new LanAnomalies.DhcpServer(Ip.parse("192.168.1.1"), Ip.parse("192.168.1.1"),
                Ip.parse("192.168.1.120"), Ip.parse("255.255.255.0"), Ip.parse("192.168.1.1"), List.of(Ip.parse("1.1.1.1"), Ip.parse("1.0.0.1")),
                "lan", "", "", List.of("18c0a80101"), 86_400);
        LanAnomalies.DhcpServer dhcpB = new LanAnomalies.DhcpServer(Ip.parse("192.168.1.254"), Ip.parse("192.168.1.254"),
                Ip.parse("192.168.1.121"), Ip.parse("255.255.255.0"), Ip.parse("192.168.1.254"), List.of(Ip.parse("8.8.8.8"), Ip.parse("8.8.4.4")),
                "rogue", "", "http://wpad/", List.of("18c0a801fe"), 43_200);
        LanAnomalies.Traffic storm = new LanAnomalies.Traffic(12, "Ethernet", 1_000,
                950_000_000, 100_000_000, 100_000, 10_000,
                1, 0, 100, 0, 0, 95.0, 10.0, false, false, false,
                8_500_000, 350_000, 120_000, 80_000, 6_200, 240,
                62.5, 37.0, 91.0, LanAnomalies.Level.DANGER, LanAnomalies.Level.DANGER,
                "Tormenta broadcast entrante sostenida (4/5 intervalos severos)");
        LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(12, "Ethernet", Ip.parse("192.168.1.50"),
                List.of(Mac.parse("00:11:22:33:44:55"), Mac.parse("66:77:88:99:AA:BB")),
                LanAnomalies.Level.DANGER,
                "DAD de Windows y múltiples MAC observadas por ARP");
        LanAnomalies.Access access = new LanAnomalies.Access(12, "Ethernet", "ETHERNET", true, true,
                Ip.parse("192.168.1.10"), Ip.parse("192.168.1.1"), Ip.parse("192.168.1.1"), now, LanAnomalies.Level.GOOD,
                "Concesión DHCP activa proporcionada por 192.168.1.1", LanAnomalies.Level.GOOD,
                "Puerta de enlace alcanzable en capa 2 · AA:BB:CC:DD:EE:01");
        LanAnomalies lan = new LanAnomalies(now, List.of(access),
                new LanAnomalies.DhcpScan(now, true, "", false, List.of(dhcpA, dhcpB)), List.of(storm),
                LanAnomalies.Level.DANGER, conflict.evidence(), List.of(conflict));

        List<DnsHealth> health = List.of(
                new DnsHealth("Cloudflare", Ip.parse("1.1.1.1"), false, false, false, false, true, true, true, DnsHealth.Probe.SUPPORTED,
                        DnsHealth.Probe.SUPPORTED, false, now),
                new DnsHealth("Secuestrador", Ip.parse("9.9.9.9"), true, false, true, true, false, false, true, DnsHealth.Probe.REFUSED,
                        DnsHealth.Probe.UNKNOWN, false, now));
        Map<Ip, DnsAggregate> dnsAggregates = Map.of(
                Ip.parse("1.1.1.1"), new DnsAggregate(3, 3, 36.0, 13.5, true, false),
                Ip.parse("8.8.8.8"), new DnsAggregate(2, 3, 50.0, -1, false, true));
        Map<Ip, Long> dnsAt = Map.of(Ip.parse("1.1.1.1"), now - 100, Ip.parse("8.8.8.8"), now);

        TlsInspect.Chain chain = new TlsInspect.Chain("google.com", TlsInspect.State.CLEAN, "valid", "CN=google",
                "CN=GTS", "Google", 3, "CN=GTS Root", "CN=GTS Root", null, null, "TLSv1.3",
                "TLS_AES_128_GCM_SHA256", "GTS Root");
        TlsInspect.Verdict tls = new TlsInspect.Verdict(List.of(chain), TlsInspect.State.CLEAN, List.of());
        RootStore.Audit roots = new RootStore.Audit(120, 5, List.of(), List.of(), List.of(), List.of(), 0);
        ProxyConfig.ProxyState proxy = new ProxyConfig.ProxyState(
                List.of(new ProxyConfig.Proxy("WinINET", true, "proxy.example:8080", "localhost;*.lan",
                        "http://pac.example/proxy.pac", true)), true, "wpad.example/proxy.pac");
        List<NetServices.Service> services = List.of(new NetServices.Service("BFE", "Base Filtering Engine", 4, 2));
        Etw.EtwCapability etw = new Etw.EtwCapability(false, "sin elevación ni pertenencia a Usuarios del registro de rendimiento");
        Interference interference = new Interference(tls, roots, proxy, services, etw);
        Wfp.FilterSummary filters = new Wfp.FilterSummary(true, 55, 18, 4, true,
                List.of(new Wfp.ProviderBlock("Proveedor VPN de prueba", 4)), 7);
        Etw.Sample etwSample = new Etw.Sample(true, true, 71, 2_500, 17, 16, 3, 1);
        Etw.Events etwEvents = new Etw.Events(true, 72, 3_000, 99,
                List.of(new Etw.IdCount(1300, 20)), true, 11, 12, 13, 14);
        DeepDiagnosis.DeepResult deep = new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 54,
                filters, etwSample, etwEvents, null, new BridgeAudit.Audit(BridgeAudit.Verdict.DUAL_NO_RELAY,
                true, true, true, true, false, true, false, true, false,
                List.of("Ethernet [if=12]"), List.of("Wi-Fi [if=13]"), List.of(), List.of(), List.of(),
                "Ethernet y Wi-Fi activos en la misma subred, sin puente ni reenvío detectados"));

        List<EventLog.Entry> events = List.of(
                new EventLog.Entry(77, now - 5_000, now - 1_000, State.BAD, "Caída correlacionada",
                        "Puerta de enlace inaccesible.\nInternet sin respuesta.", true, 0, 4_000, 3),
                new EventLog.Entry(78, now - 1_000, now - 1_000, State.GOOD, "Conectividad restablecida",
                        "Incidente #77 finalizado.", false, 77, 4_000, 3));

        DeviceInventory inventory = new DeviceInventory();
        List<Segment> topologyNodes = List.of(new Segment("lan:12:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"),
                "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(
                new Device(Ip.parse("192.168.1.1"), Mac.parse("AA:BB:CC:DD:EE:FF"), true, null, Ip.parse("fe80::1")),
                new Device(Ip.parse("192.168.1.10"), Mac.parse("CC:DD:EE:FF:00:11"), false, Ip.parse("2806:2f0:71c0::10"), Ip.parse("fe80::10"),
                        HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.EUI64_ICMP).withMobile(true, false, false, false, false,
                                HostEvidence.Form.UNKNOWN, "Pixel 8", "my-laptop"))), "", ""),
                new Segment("path:12:192.168.0.1", "lan:12:192.168.1.0/24", Ip.parse("192.168.0.1"), "ONT", Segment.Kind.ONT,
                        Segment.Layout.CHAIN, 1, List.of(new Device(Ip.parse("192.168.0.1"), null, true, null, null),
                        new Device(Ip.parse("192.168.0.42"), null, false, null, null)),
                        "Ventana de sondeo inferida 192.168.0.0/24. Solo hosts alcanzables.", ""));
        long observedAt = System.currentTimeMillis();
        for (Segment node: topologyNodes) inventory.update(node.id(), node.devices(), true, observedAt);
        inventory.enrich("lan:12:192.168.1.0/24", Ip.parse("192.168.1.10"), Mac.parse("CC:DD:EE:FF:00:11"), "my-laptop", DeviceKind.LAPTOP,
                "Dell", "MY-LAPTOP", ServiceInfo.NONE, observedAt);
        Computer topo = new Computer(1, observedAt, List.of(new Computer.Link(nic, topologyNodes.stream().map(node -> new Segment(node.id(),
                node.parentId(), node.anchor(), node.label(), node.kind(), node.layout(), node.order(), inventory.snapshot(node.id()),
                wanPath.wans().stream().filter(wan -> wan.branchId().equals(node.id())).toList(), node.coverage(), node.detail())).toList(),
                List.of(wanPath))));

        // IDENTIDAD PUBLICA SINTETICA CON ISP DE RDAP; LA CADENA ASCENDENTE APORTA DOS CAPAS PRIVADAS Y EL AS DE SALIDA
        PublicIdentity pubId = new PublicIdentity(Ip.parse("187.191.7.29"), Ip.parse("2806:2f0:71c0::1"),
                asn, asn, "TOTAL PLAY TELECOMUNICACIONES", "cymru+rdap");
        Draft settings = Draft.current();
        settings.dns().resolvers = List.of(Dns.of("Cloudflare", List.of(Ip.parse("1.1.1.1"))), Dns.of("Google", List.of(Ip.parse("8.8.8.8"))));
        settings.dns().records = List.of("A", "AAAA", "NS");
        PortScanner.Summary ports = new PortScanner.Summary(Ip.parse("192.168.1.10"), 1, 65_535, 65_535, 65_535,
                2, 65_500, 33, false);
        return new ReportInput(now, "nexus-pc", pubId,
                new TopologyUpstream(Ip.parse("187.191.0.1"), true, 2, asn, EnumSet.of(TopologyUpstream.CgnatCriterion.PRIVATE_LAYERS)),
                Ip.parse("100.64.1.5"), Ip.parse("192.168.1.1"), now,
                snap, now,
                pmtu, now, bloat, now, eye, ds, now, ping, now, trace, List.of(), now, bw, now, hw, now, lan,
                dnsAggregates, dnsAt, health, interference, now, deep, now,
                ProbeFixtures.link(now), ProbeFixtures.tcp(now), ProbeFixtures.events(now), ProbeFixtures.nat(), ProbeFixtures.sipAlg(), now,
                ProbeFixtures.upnp(), ProbeFixtures.tr064(), ProbeFixtures.router(), now, ports, List.of(22, 443), now,
                events, topo, settings);
    }

    // TRAZA MEDIDA PERO VACIA (LISTA NO NULA, SIN SALTOS); TODO LO DEMAS AUSENTE
    static ReportInput emptyTraceInput() {
        return new ReportInput(NOW, null, null, null, null, null, 0,
                null, 0, null, 0, null, 0, null, null, 0, null, 0, List.of(), List.of(), NOW, null, 0,
                null, 0, null, Map.of(), Map.of(), List.of(), null, 0, null, 0, null, null, null, null, null, 0, null, null, null, 0,
                null, List.of(), 0,
                null, new Computer(0, 0, List.of()), Draft.current());
    }
}
