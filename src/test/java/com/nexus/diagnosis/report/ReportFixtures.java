package com.nexus.diagnosis.report;

import java.util.List;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.LiveTopology.TopoSeed;
import com.nexus.diagnosis.win.Etw;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NetServices;
import com.nexus.diagnosis.win.NicHardware;
import com.nexus.diagnosis.win.RootStore;

/**
 * Entradas sinteticas compartidas por las pruebas del modelo y del renderizador PDF: un reporte lleno con
 * muchas secciones pobladas y otro con una traza medida-pero-vacia y el resto ausente. Se centraliza aqui
 * para no duplicar el armado de records en cada prueba y para que el modelo se ejercite sin construir la GUI.
 */
final class ReportFixtures {
    static final long NOW = 1_700_000_000_000L;

    private ReportFixtures() {}

    // REPORTE SINTETICO CON MUCHAS SECCIONES POBLADAS (SIN CONSTRUIR MainController)
    static ReportInput fullInput() {
        long now = NOW;
        Asn asn = new Asn(64500, "Example ISP", "203.0.113.0/24", "MX");

        IphlpUnicast u4 = new IphlpUnicast("192.168.1.10", 24, 4, 3, 3);
        IphlpUnicast u6 = new IphlpUnicast("2001:db8::10", 64, 4, 4, 5);
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Marvell AQtion 10Gbit", "AA:BB:CC:DD:EE:FF",
                "{846EE342-7039-11DE-9D20-806E6F6E6963}", AdapterFacts.Category.ETHERNET, true, 6, 12, 12, 10_000_000_000L, 10_000_000_000L, 1500, 1492, 25, 25,
                true, "192.168.1.1", "lan", List.of(u4), List.of(u6), List.of("192.168.1.1"), List.of(),
                "192.168.1.1", "");
        IphlpRoute route = new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 12, 25, false);
        AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(nic), nic, List.of(route));

        Pmtu.PathMtu pmtu = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        BufferbloatResult bloat = new BufferbloatResult(20, 5, 8, "A", 30, 40, true);

        Eyeballs.Leg leg = new Eyeballs.Leg(true, "142.250.1.1", true, 20, true, 8, false);
        Eyeballs.Race race = new Eyeballs.Race("google.com", leg, leg);
        Eyeballs.Report eye = new Eyeballs.Report(List.of(race), Eyeballs.Verdict.V6_OK, 20, 25, 1, 1, 1, true);
        Assessment ds = new Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true,
                Eyeballs.Verdict.V6_OK);

        PingStats ping = new PingStats(12, 10, 14, 20, 5, 0, new double[]{10, 12, 14, 20});
        List<Traceroute.Hop> trace = List.of(new Traceroute.Hop(1, "192.168.1.1", "router.lan", true, "1 ms"),
                new Traceroute.Hop(2, "", "", false, ""));
        BandwidthResult bw = new BandwidthResult(95.5, 40.2, 3.1, true, "");

        Iphlp.IfStats stats = new Iphlp.IfStats(12, "Ethernet", "Marvell AQtion 10Gbit", 0, 0, 1, 1, 1,
                10_000_000_000L, 10_000_000_000L,
                100, 100, 0, 0, 0, 0, 0,
                100, 100, 0, 0, 0, 0, 0);
        NicHardware.NicDevice dev = new NicHardware.NicDevice("Marvell AQtion 10Gbit", "Marvell", "PCI",
                "3.1.8.0", "4-17-2019", "Marvell", 0, "OK");
        SystemInfo.NicHealth nh = new SystemInfo.NicHealth(nic, stats, dev, 0, 0, 0, 0);
        WifiState wifi = new WifiState(false, false, null, List.of());
        SystemInfo.Hardware hw = new SystemInfo.Hardware(nh, wifi);

        LanAnomalies.DhcpServer dhcpA = new LanAnomalies.DhcpServer("192.168.1.1", "192.168.1.1",
                "192.168.1.120", "255.255.255.0", "192.168.1.1", List.of("1.1.1.1", "1.0.0.1"),
                "lan", "", "", List.of("18c0a80101"), 86_400);
        LanAnomalies.DhcpServer dhcpB = new LanAnomalies.DhcpServer("192.168.1.254", "192.168.1.254",
                "192.168.1.121", "255.255.255.0", "192.168.1.254", List.of("8.8.8.8", "8.8.4.4"),
                "rogue", "", "http://wpad/", List.of("18c0a801fe"), 43_200);
        LanAnomalies.Traffic storm = new LanAnomalies.Traffic(12, "Ethernet", 1_000,
                8_500_000, 350_000, 120_000, 80_000, 6_200, 240,
                62.5, 37.0, 91.0, LanAnomalies.Level.DANGER,
                "Tormenta broadcast entrante sostenida (4/5 intervalos severos)");
        LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(12, "Ethernet", "192.168.1.50",
                List.of("00:11:22:33:44:55", "66:77:88:99:AA:BB"),
                LanAnomalies.Level.DANGER,
                "DAD de Windows y múltiples MAC observadas por ARP");
        LanAnomalies.Access access = new LanAnomalies.Access(12, "Ethernet", "ETHERNET", true, true,
                "192.168.1.10", "192.168.1.1", "192.168.1.1", now, LanAnomalies.Level.GOOD,
                "Lease DHCP activo provisto por 192.168.1.1", LanAnomalies.Level.GOOD,
                "Puerta de enlace alcanzable en capa 2 · AA:BB:CC:DD:EE:01");
        LanAnomalies lan = new LanAnomalies(now, List.of(access),
                new LanAnomalies.DhcpScan(now, true, "", false, List.of(dhcpA, dhcpB)), List.of(storm),
                LanAnomalies.Level.DANGER, conflict.evidence(), List.of(conflict));

        List<DnsHealth> health = List.of(
                new DnsHealth("Cloudflare", "1.1.1.1", false, false, false, false, true, true, true, DnsHealth.Probe.SUPPORTED,
                        DnsHealth.Probe.SUPPORTED, false, now),
                new DnsHealth("Secuestrador", "9.9.9.9", true, false, true, true, false, false, true, DnsHealth.Probe.REFUSED,
                        DnsHealth.Probe.UNKNOWN, false, now));

        TlsChain chain = new TlsChain("google.com", TlsInspect.State.CLEAN, "valid", "CN=google",
                "CN=GTS", "Google", 3, "CN=GTS Root", "CN=GTS Root", null, null, "TLSv1.3",
                "TLS_AES_128_GCM_SHA256", "GTS Root");
        TlsInspect.Verdict tls = new TlsInspect.Verdict(List.of(chain), TlsInspect.State.CLEAN, List.of());
        RootStore.Audit roots = new RootStore.Audit(120, 5, List.of(), List.of(), List.of(), List.of(), 0);
        ProxyConfig.ProxyState proxy = new ProxyConfig.ProxyState(
                List.of(new ProxyConfig.Proxy("WinINET", false, "", "", null, false)), false, "");
        List<NetServices.Service> services = List.of(new NetServices.Service("BFE", "Base Filtering Engine", 4, 2));
        Etw.EtwCapability etw = new Etw.EtwCapability(false, "not elevated and not in Performance Log Users");
        Interference interference = new Interference(tls, roots, proxy, services, etw);
        DeepDiagnosis.DeepResult deep = new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0);

        LiveTopology topo = new LiveTopology();
        topo.upsert("192.168.1.0/24", "Router", "glyph", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(
                new TopoSeed("192.168.1.1", "AA:BB:CC:DD:EE:FF", true, "Router", "", "fe80::1"),
                new TopoSeed("192.168.1.10", "CC:DD:EE:FF:00:11", false, "Dispositivo", "2806:2f0:71c0::10", "fe80::10")));
        topo.enrich("192.168.1.0/24", "192.168.1.10", "CC:DD:EE:FF:00:11",
                "my-laptop", "Portátil", "Dell", "MY-LAPTOP");

        // IDENTIDAD PUBLICA SINTETICA: EL ISP DE RDAP DEBE GANARLE AL NOMBRE DE AS AL ARMAR LA SECCION
        IdentityProbe.Identity pubId = new IdentityProbe.Identity("187.191.7.29", "2806:2f0:71c0::1",
                asn, asn, "TOTAL PLAY TELECOMUNICACIONES", "cymru+rdap");
        return new ReportInput(now, "nexus-pc", pubId, asn, asn, 2, "100.64.1.5", "192.168.1.1", now, snap, now,
                pmtu, now, bloat, now, eye, ds, now, ping, now, trace, now, bw, now, hw, now, lan, health,
                interference, now, deep, now, topo, Settings.get());
    }

    // TRAZA MEDIDA PERO VACIA (LISTA NO NULA, SIN SALTOS); TODO LO DEMAS AUSENTE
    static ReportInput emptyTraceInput() {
        return new ReportInput(NOW, null, null, null, null, 0, null, null, 0,
                null, 0, null, 0, null, 0, null, null, 0, null, 0, List.of(), NOW, null, 0,
                null, 0, null, List.of(), null, 0, null, 0, new LiveTopology(), Settings.get());
    }
}
