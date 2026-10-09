package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.backend.result.ServiceInfo;

import java.util.List;
import java.util.Map;
import java.util.Set;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.*;
import mx.nexus.diagnosis.backend.*;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.model.Wan;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wfp;

// ENTRADAS SINTÉTICAS COMPARTIDAS POR PRUEBAS DEL MODELO Y PDF, SIN CONSTRUIR LA INTERFAZ.
// INCLUYE UN REPORTE COMPLETO Y OTRO CON TRAZA MEDIDA SIN RESULTADOS Y LAS DEMÁS SECCIONES AUSENTES.
final class ReportFixtures {
    static final long NOW = 1_700_000_000_000L;

    private ReportFixtures() {}

    // REPORTE SINTETICO CON MUCHAS SECCIONES POBLADAS (SIN CONSTRUIR DiagnosisController)
    static ReportInput fullInput() {
        long now = NOW;
        Asn asn = new Asn(64500, "Example ISP", "203.0.113.0/24", "MX");

        IphlpUnicast u4 = new IphlpUnicast("192.168.1.10", 24, 4, 3, 3);
        IphlpUnicast u6 = new IphlpUnicast("2001:db8::10", 64, 4, 4, 5);
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Marvell AQtion 10Gbit", "AA:BB:CC:DD:EE:FF",
                "{846EE342-7039-11DE-9D20-806E6F6E6963}", AdapterFacts.Category.ETHERNET, true, 6, 12, 12, 10_000_000_000L, 10_000_000_000L, 1500, 1492, 25, 25,
                true, "192.168.1.1", "lan", List.of(u4), List.of(u6), List.of("192.168.1.1"), List.of(),
                "192.168.1.1", "", false, false);
        IphlpRoute route = new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 12, 25, false);
        AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(nic), nic, List.of(route));

        Pmtu.PathMtu pmtu = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        BufferbloatResult bloat = new BufferbloatResult(20, 5, 8, "A", 30, 40, true);

        Eyeballs.Leg leg = new Eyeballs.Leg(true, "142.250.1.1", true, 20, true, 8, false);
        Eyeballs.Race race = new Eyeballs.Race("google.com", leg, leg);
        Eyeballs.Report eye = new Eyeballs.Report(List.of(race), Eyeballs.Verdict.V6_OK, 20, 25, 1, 1, 1, true);
        Assessment ds = new Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true,
                Eyeballs.Verdict.V6_OK);

        MultiWan.Candidate wanCandidate = new MultiWan.Candidate("Ethernet",
                "{846EE342-7039-11DE-9D20-806E6F6E6963}", 12, "192.168.1.10", "192.168.1.1");
        MultiWan.Result multiWan = new MultiWan.Result(List.of(new MultiWan.Path(wanCandidate,
                List.of(new MultiWan.Exit("203.0.113.20", 14, 1, true), new MultiWan.Exit("198.51.100.40", 8, 1, true)),
                24, 22, 3)));

        PingStats ping = new PingStats(12, 10, 14, 20, 5, 0, new double[]{10, 12, 14, 20});
        List<Traceroute.Hop> trace = List.of(new Traceroute.Hop(1, "192.168.1.1", "router.lan", true, "1 ms"),
                new Traceroute.Hop(2, "", "", false, ""));
        BandwidthResult bw = new BandwidthResult(95.5, 40.2, 3.1, true, "");

        Iphlp.IfStats stats = new Iphlp.IfStats(12, "Ethernet", "Marvell AQtion 10Gbit", 0, 0, 1, 1, 1,
                0, 10_000_000_000L, 10_000_000_000L,
                100, 100, 0, 0, 0, 0, 0, 0,
                100, 100, 0, 0, 0, 0, 0);
        NicHardware.NicDevice dev = new NicHardware.NicDevice("Marvell AQtion 10Gbit", "Marvell", "PCI",
                "3.1.8.0", "4-17-2019", "Marvell", 0, "OK");
        SystemInfo.NicHealth nh = new SystemInfo.NicHealth(nic, stats, dev, 7, 8, 9, 10);
        WifiLink wifiLink = new WifiLink("Nexus-Lab", "AA:11:22:33:44:55", "802.11be", 80,
                2_400_000, 1_800_000, "WPA3", "GCMP-256", 36, "5 GHz");
        WifiState wifi = new WifiState(true, true, wifiLink, List.of(
                new WifiScan("Nexus-Lab", "AA:11:22:33:44:55", -48, 36, "5 GHz"),
                new WifiScan("Nexus-Lab", "AB:11:22:33:44:66", -52, 5, "6 GHz"),
                new WifiScan("Vecino", "CC:77:88:99:AA:BB", -63, 36, "5 GHz")));
        SystemInfo.Hardware hw = new SystemInfo.Hardware(nh, wifi);

        LanAnomalies.DhcpServer dhcpA = new LanAnomalies.DhcpServer("192.168.1.1", "192.168.1.1",
                "192.168.1.120", "255.255.255.0", "192.168.1.1", List.of("1.1.1.1", "1.0.0.1"),
                "lan", "", "", List.of("18c0a80101"), 86_400);
        LanAnomalies.DhcpServer dhcpB = new LanAnomalies.DhcpServer("192.168.1.254", "192.168.1.254",
                "192.168.1.121", "255.255.255.0", "192.168.1.254", List.of("8.8.8.8", "8.8.4.4"),
                "rogue", "", "http://wpad/", List.of("18c0a801fe"), 43_200);
        LanAnomalies.Traffic storm = new LanAnomalies.Traffic(12, "Ethernet", 1_000,
                950_000_000, 100_000_000, 100_000, 10_000,
                1, 0, 100, 0, 0, 95.0, 10.0, false, false, false,
                8_500_000, 350_000, 120_000, 80_000, 6_200, 240,
                62.5, 37.0, 91.0, LanAnomalies.Level.DANGER,
                "Tormenta broadcast entrante sostenida (4/5 intervalos severos)");
        LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(12, "Ethernet", "192.168.1.50",
                List.of("00:11:22:33:44:55", "66:77:88:99:AA:BB"),
                LanAnomalies.Level.DANGER,
                "DAD de Windows y múltiples MAC observadas por ARP");
        LanAnomalies.Access access = new LanAnomalies.Access(12, "Ethernet", "ETHERNET", true, true,
                "192.168.1.10", "192.168.1.1", "192.168.1.1", now, LanAnomalies.Level.GOOD,
                "Concesión DHCP activa proporcionada por 192.168.1.1", LanAnomalies.Level.GOOD,
                "Puerta de enlace alcanzable en capa 2 · AA:BB:CC:DD:EE:01");
        LanAnomalies lan = new LanAnomalies(now, List.of(access),
                new LanAnomalies.DhcpScan(now, true, "", false, List.of(dhcpA, dhcpB)), List.of(storm),
                LanAnomalies.Level.DANGER, conflict.evidence(), List.of(conflict));

        List<DnsHealth> health = List.of(
                new DnsHealth("Cloudflare", "1.1.1.1", false, false, false, false, true, true, true, DnsHealth.Probe.SUPPORTED,
                        DnsHealth.Probe.SUPPORTED, false, now),
                new DnsHealth("Secuestrador", "9.9.9.9", true, false, true, true, false, false, true, DnsHealth.Probe.REFUSED,
                        DnsHealth.Probe.UNKNOWN, false, now));
        Map<String, DnsAggregate> dnsAggregates = Map.of(
                "1.1.1.1", new DnsAggregate(3, 3, 36.0, 13.5, true, false),
                "8.8.8.8", new DnsAggregate(2, 3, 50.0, -1, false, true));
        Map<String, Long> dnsAt = Map.of("1.1.1.1", now - 100, "8.8.8.8", now);

        TlsChain chain = new TlsChain("google.com", TlsInspect.State.CLEAN, "valid", "CN=google",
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
        Computer computer = new Computer();
        List<TopologySubnet> topologyNodes = List.of(new TopologySubnet("lan:12:192.168.1.0/24", "", "192.168.1.0/24",
                "Router", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(
                new TopologyHost("192.168.1.1", "AA:BB:CC:DD:EE:FF", true, "", "fe80::1"),
                new TopologyHost("192.168.1.10", "CC:DD:EE:FF:00:11", false, "2806:2f0:71c0::10", "fe80::10",
                        new HostEvidence(HostEvidence.Ipv6Source.EUI64_ICMP, true, false, false, "Pixel 8", "my-laptop"))), "", ""),
                new TopologySubnet("path:12:192.168.0.1", "lan:12:192.168.1.0/24", "192.168.0.1", "ONT", Topology.Kind.ONT,
                        Topology.Layout.CHAIN, 1, List.of(new TopologyHost("192.168.0.1", "", true, "", ""),
                        new TopologyHost("192.168.0.42", "", false, "", "")),
                        "Ventana de sondeo inferida 192.168.0.0/24. Solo hosts alcanzables.", ""));
        long observedAt = System.currentTimeMillis();
        for (TopologySubnet node: topologyNodes) inventory.update(node.id(), node.hosts().stream().map(host ->
                new DeviceInventory.Seed(host.ip(), host.mac(), host.router(), "Dispositivo", host.v6(), host.v6Local(), host.evidence())).toList(), true, observedAt);
        inventory.enrich("lan:12:192.168.1.0/24", "192.168.1.10", "CC:DD:EE:FF:00:11", "my-laptop", "Portátil",
                "Dell", "MY-LAPTOP", ServiceInfo.NONE, observedAt);
        List<Wan> observedWans;
        try (MultiWan.Session session = new MultiWan.Session()) { observedWans = session.ingest(multiWan, 1); }
        Computer.Snapshot topo = computer.update(snap, new NetworkMap.Frame(topologyNodes,
                Set.of("lan:12:192.168.1.0/24", "path:12:192.168.0.1")), multiWan, inventory, observedWans);

        // IDENTIDAD PUBLICA SINTETICA: EL ISP DE RDAP DEBE GANARLE AL NOMBRE DE AS AL ARMAR LA SECCION
        IdentityProbe.Identity pubId = new IdentityProbe.Identity("187.191.7.29", "2806:2f0:71c0::1",
                asn, asn, "TOTAL PLAY TELECOMUNICACIONES", "cymru+rdap");
        Settings settings = Settings.get().copy();
        settings.resolvers.clear();
        settings.resolvers.addAll(List.of(new Settings.Resolver("Cloudflare", "1.1.1.1"),
                new Settings.Resolver("Google", "8.8.8.8")));
        settings.dnsRecords.clear();
        settings.dnsRecords.addAll(List.of("A", "AAAA", "NS"));
        PortScanner.Summary ports = new PortScanner.Summary("192.168.1.10", 1, 65_535, 65_535, 65_535,
                2, 65_500, 33, false);
        return new ReportInput(now, "nexus-pc", pubId, asn, asn, 2, "100.64.1.5", "192.168.1.1", now,
                multiWan, now, snap, now,
                pmtu, now, bloat, now, eye, ds, now, ping, now, trace, List.of(), now, bw, now, hw, now, lan,
                dnsAggregates, dnsAt, health, interference, now, deep, now, ports, List.of(22, 443), now,
                events, topo, settings);
    }

    // TRAZA MEDIDA PERO VACIA (LISTA NO NULA, SIN SALTOS); TODO LO DEMAS AUSENTE
    static ReportInput emptyTraceInput() {
        return new ReportInput(NOW, null, null, null, null, 0, null, null, 0,
                null, 0, null, 0, null, 0, null, 0, null, null, 0, null, 0, List.of(), List.of(), NOW, null, 0,
                null, 0, null, Map.of(), Map.of(), List.of(), null, 0, null, 0, null, List.of(), 0,
                null, new Computer.Snapshot(0, 0, List.of()), Settings.get());
    }
}
