package com.nexus.diagnosis.report;

import java.util.List;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Asn;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.DnsGuard;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.IdentityProbe;
import com.nexus.diagnosis.net.Interference;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.NicHardware;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.net.Traceroute;
import com.nexus.diagnosis.net.Wifi;
import com.nexus.diagnosis.report.LiveTopology.TopoSeed;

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

        Iphlp.Unicast u4 = new Iphlp.Unicast("192.168.1.10", 24);
        Iphlp.Unicast u6 = new Iphlp.Unicast("2001:db8::10", 64);
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Marvell AQtion 10Gbit", "AA:BB:CC:DD:EE:FF",
                AdapterFacts.Category.ETHERNET, true, 6, 12, 10_000_000_000L, 10_000_000_000L, 1500, 1492, 25, 25,
                "192.168.1.1", "lan", List.of(u4), List.of(u6), List.of("192.168.1.1"), List.of(),
                "192.168.1.1", "");
        Iphlp.Route route = new Iphlp.Route("0.0.0.0", 0, "192.168.1.1", 12, 25, false);
        AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(nic), nic, List.of(route));

        Pmtu.PathMtu pmtu = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        Bufferbloat.Result bloat = new Bufferbloat.Result(20, 5, 8, "A", 30, 40, true);

        Eyeballs.Leg leg = new Eyeballs.Leg(true, "142.250.1.1", true, 20, true, 8, false);
        Eyeballs.Race race = new Eyeballs.Race("google.com", leg, leg);
        Eyeballs.Report eye = new Eyeballs.Report(List.of(race), Eyeballs.Verdict.V6_OK, 20, 25, 1, 1, 1, true);
        DualStack.Assessment ds = new DualStack.Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true,
                Eyeballs.Verdict.V6_OK);

        PingStats ping = new PingStats(12, 10, 14, 20, 5, 0, new double[]{10, 12, 14, 20});
        List<Traceroute.Hop> trace = List.of(new Traceroute.Hop(1, "192.168.1.1", "router.lan", true, "1 ms"),
                new Traceroute.Hop(2, "", "", false, ""));
        BandwidthResult bw = new BandwidthResult(95.5, 40.2, 3.1, true, "");

        Iphlp.IfStats stats = new Iphlp.IfStats(12, "Ethernet", "Marvell AQtion 10Gbit", 0, 0, 1, 1, 1,
                10_000_000_000L, 10_000_000_000L, 100, 100, 0, 0, 100, 100, 0, 0);
        NicHardware.NicDevice dev = new NicHardware.NicDevice("Marvell AQtion 10Gbit", "Marvell", "PCI",
                "3.1.8.0", "4-17-2019", "Marvell", 0, "OK");
        SystemInfo.NicHealth nh = new SystemInfo.NicHealth(nic, stats, dev, 0, 0, 0, 0);
        Wifi.WifiState wifi = new Wifi.WifiState(false, false, null, List.of());
        SystemInfo.Hardware hw = new SystemInfo.Hardware(nh, wifi);

        List<DnsGuard.Health> health = List.of(
                new DnsGuard.Health("Cloudflare", "1.1.1.1", false, false, true, true, DnsGuard.Probe.SUPPORTED,
                        DnsGuard.Probe.SUPPORTED, false, now),
                new DnsGuard.Health("Secuestrador", "9.9.9.9", true, false, false, false, DnsGuard.Probe.REFUSED,
                        DnsGuard.Probe.UNKNOWN, false, now));

        TlsInspect.Chain chain = new TlsInspect.Chain("google.com", TlsInspect.State.CLEAN, "valid", "CN=google",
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
        topo.upsert("192.168.1.0/24", "DHCP primario", "glyph", List.of(
                new TopoSeed("192.168.1.1", "AA:BB:CC:DD:EE:FF", true, "Router", "", "fe80::1"),
                new TopoSeed("192.168.1.10", "CC:DD:EE:FF:00:11", false, "Dispositivo", "2806:2f0:71c0::10", "fe80::10")));
        topo.enrich("192.168.1.0/24", "192.168.1.10", "my-laptop", "Portátil", "Dell");

        // IDENTIDAD PUBLICA SINTETICA: EL ISP DE RDAP DEBE GANARLE AL NOMBRE DE AS AL ARMAR LA SECCION
        IdentityProbe.Identity pubId = new IdentityProbe.Identity("187.191.7.29", "2806:2f0:71c0::1",
                asn, asn, "TOTAL PLAY TELECOMUNICACIONES", "cymru+rdap");
        return new ReportInput(now, "nexus-pc", pubId, asn, asn, 2, "100.64.1.5", "192.168.1.1", now, snap, now,
                pmtu, now, bloat, now, eye, ds, now, ping, now, trace, now, bw, now, hw, now, health,
                interference, now, deep, now, topo, Settings.get());
    }

    // TRAZA MEDIDA PERO VACIA (LISTA NO NULA, SIN SALTOS); TODO LO DEMAS AUSENTE
    static ReportInput emptyTraceInput() {
        return new ReportInput(NOW, null, null, null, null, 0, null, null, 0,
                null, 0, null, 0, null, 0, null, null, 0, null, 0, List.of(), NOW, null, 0,
                null, 0, List.of(), null, 0, null, 0, new LiveTopology(), Settings.get());
    }
}
