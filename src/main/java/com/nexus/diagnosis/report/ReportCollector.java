package com.nexus.diagnosis.report;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Year;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;

import com.nexus.diagnosis.NexusDiagnosis;
import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Asn;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.DnsGuard;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.Interference;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.IpTool;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.NetTool;
import com.nexus.diagnosis.net.NicHardware;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.net.Traceroute;
import com.nexus.diagnosis.net.Wfp;
import com.nexus.diagnosis.net.Wifi;
import com.nexus.diagnosis.report.DiagnosisReport.Adapter;
import com.nexus.diagnosis.report.DiagnosisReport.Bandwidth;
import com.nexus.diagnosis.report.DiagnosisReport.CgnatReason;
import com.nexus.diagnosis.report.DiagnosisReport.Deep;
import com.nexus.diagnosis.report.DiagnosisReport.DeepProvider;
import com.nexus.diagnosis.report.DiagnosisReport.Dns;
import com.nexus.diagnosis.report.DiagnosisReport.DnsResolver;
import com.nexus.diagnosis.report.DiagnosisReport.EyeLeg;
import com.nexus.diagnosis.report.DiagnosisReport.EyeRace;
import com.nexus.diagnosis.report.DiagnosisReport.Hardware;
import com.nexus.diagnosis.report.DiagnosisReport.Identity;
import com.nexus.diagnosis.report.DiagnosisReport.LocalConfig;
import com.nexus.diagnosis.report.DiagnosisReport.LogExcerpt;
import com.nexus.diagnosis.report.DiagnosisReport.Nic;
import com.nexus.diagnosis.report.DiagnosisReport.Ping;
import com.nexus.diagnosis.report.DiagnosisReport.Proxy;
import com.nexus.diagnosis.report.DiagnosisReport.ReportMeta;
import com.nexus.diagnosis.report.DiagnosisReport.RootCert;
import com.nexus.diagnosis.report.DiagnosisReport.Roots;
import com.nexus.diagnosis.report.DiagnosisReport.Route;
import com.nexus.diagnosis.report.DiagnosisReport.Service;
import com.nexus.diagnosis.report.DiagnosisReport.TlsChain;
import com.nexus.diagnosis.report.DiagnosisReport.TopologySubnet;
import com.nexus.diagnosis.report.DiagnosisReport.Trace;
import com.nexus.diagnosis.report.DiagnosisReport.TraceHop;
import com.nexus.diagnosis.report.DiagnosisReport.WifiScan;
import com.nexus.diagnosis.ui.DnsPills;
import com.nexus.diagnosis.ui.InterferencePills;
import com.nexus.diagnosis.ui.PathPills;

/**
 * Arma un {@link DiagnosisReport} a partir del estado actual de la aplicacion (los handoffs ya copiados en un
 * {@link ReportInput}), fuera del hilo de JavaFX. Describe lo que YA se midio; nunca sondea ni bloquea. Cada
 * seccion ausente se marca como {@code null}. El texto humano sale de los mapeadores GUI-free (DnsPills,
 * PathPills, InterferencePills), los mismos que usa la UI, para que el PDF y la pantalla digan lo mismo.
 */
public final class ReportCollector {
    // TOPE DEL EXTRACTO DE LOG: EL ULTIMO 64 KB DA CONTEXTO RECIENTE Y ACOTA EL TAMAÑO DEL REPORTE
    static final int MAX_LOG_BYTES = 64 * 1024;

    private ReportCollector() {}

    public static DiagnosisReport collect(ReportInput in) {
        ReportMeta meta = new ReportMeta(in.now(), NexusDiagnosis.NAME, null, blankToNull(in.host()),
                System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version().toString());

        // FOTO DE TOPOLOGIA: SE USA PARA LA SECCION Y PARA EL BARRIDO CGNAT DE LA IDENTIDAD
        List<TopologySubnet> topoSubnets = in.topology() != null ? in.topology().snapshot() : List.of();

        Identity identity = in.identityAt() > 0 ? identity(in, topoSubnets) : null;
        LocalConfig localConfig = in.adapters() != null ? localConfig(in) : null;
        Ping ping = in.ping() != null ? ping(in) : null;
        Trace trace = in.trace() != null ? trace(in) : null;
        DiagnosisReport.Bufferbloat bufferbloat = in.bloat() != null ? bufferbloat(in) : null;
        Bandwidth bandwidth = in.bandwidth() != null ? bandwidth(in) : null;
        DiagnosisReport.Pmtu pmtu = in.pmtu() != null ? pmtu(in) : null;
        DiagnosisReport.DualStack dualStack = in.dualStack() != null ? dualStack(in) : null;
        Hardware hardware = in.hardware() != null ? hardware(in) : null;
        Dns dns = in.dnsHealth() != null && !in.dnsHealth().isEmpty() ? dns(in) : null;
        DiagnosisReport.Interference interference = in.interference() != null ? interference(in) : null;
        DiagnosisReport.Topology topology = !topoSubnets.isEmpty()
                ? new DiagnosisReport.Topology(in.topology().updatedAt(), topoSubnets) : null;

        String dir = System.getProperty("nexus.logdir", "logs");
        String file = System.getProperty("nexus.logfile", "nexus-diagnosis");
        LogExcerpt log = logExcerpt(Path.of(dir, file + ".log"), in.now(), MAX_LOG_BYTES);

        return new DiagnosisReport(meta, identity, localConfig, ping, trace, bufferbloat, bandwidth, pmtu,
                dualStack, hardware, dns, interference, topology, log);
    }

    // ===================== IDENTIDAD =====================

    private static Identity identity(ReportInput in, List<TopologySubnet> topo) {
        Asn pub = in.publicAsn(), egr = in.egressAsn();
        Integer asn = pub != null && pub.number() > 0 ? pub.number() : null;
        Integer egressAsn = egr != null && egr.number() > 0 ? egr.number() : null;

        // CRITERIOS CGNAT RECONSTRUIDOS DE LOS HECHOS RETENIDOS (LOS MISMOS PREDICADOS PUROS QUE USA LA APP)
        EnumSet<Topology.CgnatCriterion> reasons = EnumSet.noneOf(Topology.CgnatCriterion.class);
        if (IpTool.isCgnat(in.localV4())) reasons.add(Topology.CgnatCriterion.SHARED_RANGE);
        for (TopologySubnet sub: topo) for (DiagnosisReport.TopologyDevice d: sub.devices()) {
            if (IpTool.isCgnat(d.ip())) reasons.add(Topology.CgnatCriterion.SHARED_RANGE);
        }
        if (in.privateLevels() >= 2) reasons.add(Topology.CgnatCriterion.PRIVATE_LAYERS);
        if (Topology.cgnatByAsn(in.privateLevels(), egr, pub)) reasons.add(Topology.CgnatCriterion.SAME_ASN);

        List<CgnatReason> cgnatReasons = new ArrayList<>();
        for (Topology.CgnatCriterion c: Topology.CgnatCriterion.values()) {
            if (reasons.contains(c)) cgnatReasons.add(new CgnatReason(c.name(), PathPills.cgnatCriterionText(c)));
        }
        // LA IP PUBLICA ES EL DATO QUE PIDE UNA MESA DE SOPORTE; EL ISP DE RDAP GANA AL NOMBRE DE AS DE CYMRU
        var id = in.publicIdentity();
        String isp = id != null && !id.isp().isBlank() ? id.isp() : (pub != null ? blankToNull(pub.name()) : null);
        return new Identity(in.identityAt(), id != null ? blankToNull(id.publicV4()) : null,
                id != null ? blankToNull(id.publicV6()) : null, asn, isp,
                pub != null ? blankToNull(pub.prefix()) : null, pub != null ? blankToNull(pub.country()) : null,
                egressAsn, egr != null ? blankToNull(egr.name()) : null, in.privateLevels(),
                blankToNull(in.localV4()), blankToNull(in.gatewayV4()), !cgnatReasons.isEmpty(), cgnatReasons);
    }

    // ===================== CONFIGURACION LOCAL =====================

    private static LocalConfig localConfig(ReportInput in) {
        AdapterFacts.Snapshot snap = in.adapters();
        AdapterFacts.Nic primary = snap.primary();
        List<String> dnsServers = new ArrayList<>();
        if (primary != null) {
            dnsServers.addAll(primary.dnsV4());
            dnsServers.addAll(primary.dnsV6());
        }
        List<Adapter> adapters = new ArrayList<>(snap.nics().size());
        for (AdapterFacts.Nic n: snap.nics()) adapters.add(adapter(n));
        List<Route> routes = new ArrayList<>(snap.routes().size());
        for (Iphlp.Route r: snap.routes()) {
            routes.add(new Route(r.destPrefix(), r.prefixLen(), r.nextHop(), r.ifIndex(), r.metric(),
                    r.loopback(), r.isDefault()));
        }
        return new LocalConfig(in.adaptersAt(), primary != null ? primary.friendly() : null,
                primary != null ? blankToNull(primary.gatewayV4()) : null,
                primary != null ? blankToNull(primary.gatewayV6()) : null,
                primary != null ? primary.mtuV4() : 0, primary != null ? primary.mtuV6() : 0,
                dnsServers, snap.defaultRouteConflictV4(), adapters, routes);
    }

    private static Adapter adapter(AdapterFacts.Nic n) {
        List<String> ipv4 = new ArrayList<>();
        for (Iphlp.Unicast u: n.unicastV4()) ipv4.add(u.ip() + "/" + u.prefix());
        List<String> ipv6 = new ArrayList<>();
        for (Iphlp.Unicast u: n.unicastV6()) ipv6.add(u.ip() + "/" + u.prefix());
        return new Adapter(n.friendly(), n.description(), n.mac(), n.category().name(), n.up(), n.txSpeed(),
                n.rxSpeed(), n.mtuV4(), n.mtuV6(), n.ipv4Metric(), n.ipv6Metric(), blankToNull(n.dhcpV4()),
                blankToNull(n.dnsSuffix()), ipv4, ipv6, n.dnsV4(), n.dnsV6(), blankToNull(n.gatewayV4()),
                blankToNull(n.gatewayV6()));
    }

    // ===================== RUTA Y ENLACE =====================

    private static Ping ping(ReportInput in) {
        PingStats p = in.ping();
        List<Double> series = new ArrayList<>(p.series().length);
        for (double v: p.series()) series.add(v);
        Settings st = in.settings();
        return new Ping(in.pingAt(), st.pingHost, st.pingFamily, p.last(), p.min(), p.avg(), p.max(),
                p.jitter(), p.loss(), series);
    }

    private static Trace trace(ReportInput in) {
        List<TraceHop> hops = new ArrayList<>(in.trace().size());
        for (Traceroute.Hop h: in.trace()) hops.add(new TraceHop(h.n(), h.ip(), h.host(), h.ok(), h.ms()));
        Settings st = in.settings();
        return new Trace(in.traceAt(), st.traceHost, st.traceFamily, hops);
    }

    private static DiagnosisReport.Bufferbloat bufferbloat(ReportInput in) {
        Bufferbloat.Result r = in.bloat();
        return new DiagnosisReport.Bufferbloat(in.bloatAt(), r.grade(), PathPills.gradeState(r.grade()).name(),
                r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
    }

    private static Bandwidth bandwidth(ReportInput in) {
        BandwidthResult r = in.bandwidth();
        Settings st = in.settings();
        String server = Settings.BW_CUSTOM.equals(st.bwServer) ? st.bwCustomHost : st.bwServer;
        Double dl = r.ok() ? r.dlMbps() : null, ul = r.ok() ? r.ulMbps() : null, jit = r.ok() ? r.jitterMs() : null;
        String dlRate = r.ok() ? NetTool.rateLine(r.dlMbps()) : null;
        String ulRate = r.ok() ? NetTool.rateLine(r.ulMbps()) : null;
        return new Bandwidth(in.bandwidthAt(), server, st.bwFamily, r.ok(), blankToNull(r.reason()),
                dl, ul, jit, dlRate, ulRate);
    }

    private static DiagnosisReport.Pmtu pmtu(ReportInput in) {
        Pmtu.PathMtu pm = in.pmtu();
        AdapterFacts.Nic primary = in.adapters() != null ? in.adapters().primary() : null;
        int mtuV4 = primary != null ? primary.mtuV4() : 0, mtuV6 = primary != null ? primary.mtuV6() : 0;
        return new DiagnosisReport.Pmtu(in.pmtuAt(), pm.target(), pm.mtu(), pm.verdict(),
                PathPills.pmtuText(pm.verdict()), PathPills.pmtuState(pm.verdict()).name(),
                PathPills.pppoeHint(mtuV4, mtuV6, pm), mtuV4, mtuV6);
    }

    private static DiagnosisReport.DualStack dualStack(ReportInput in) {
        DualStack.Assessment ds = in.dualStack();
        Eyeballs.Report eye = in.eyeballs();
        Eyeballs.Verdict ev = ds.eye();
        List<EyeRace> races = new ArrayList<>();
        if (eye != null) for (Eyeballs.Race r: eye.races()) {
            races.add(new EyeRace(r.host(), leg(r.v4()), leg(r.v6())));
        }
        return new DiagnosisReport.DualStack(in.eyeAt(), ds.verdict().name(),
                PathPills.dualStackText(ds.verdict()), PathPills.dualStackState(ds.verdict()).name(),
                ds.hasGlobalV6(), ds.hasV6Gateway(), ds.hasV6Dns(), ds.v6Egress(),
                ev != null ? ev.name() : null, PathPills.eyeText(ev), PathPills.eyeState(ev).name(),
                eye != null ? eye.v4AvgMs() : -1, eye != null ? eye.v6AvgMs() : -1,
                eye != null ? eye.v4Ok() : 0, eye != null ? eye.v6Ok() : 0, eye != null ? eye.v6Resolved() : 0,
                races);
    }

    private static EyeLeg leg(Eyeballs.Leg l) {
        if (l == null) return null;
        return new EyeLeg(l.resolved(), l.addr(), l.connected(), l.connectMs(), l.tls(), l.tlsMs(), l.tlsStall(),
                PathPills.legText(l), PathPills.legState(l).name());
    }

    // ===================== HARDWARE =====================

    private static Hardware hardware(ReportInput in) {
        SystemInfo.Hardware hw = in.hardware();
        Nic nic = hw.primary() != null ? nic(hw.primary()) : null;
        Wifi.WifiState w = hw.wifi();
        DiagnosisReport.Wifi wifi = w != null ? wifi(w) : null;
        return new Hardware(in.hardwareAt(), nic, wifi);
    }

    private static Nic nic(SystemInfo.NicHealth nh) {
        AdapterFacts.Nic n = nh.nic();
        Iphlp.IfStats s = nh.stats();
        NicHardware.NicDevice d = nh.device();
        int media = s != null ? s.mediaConnectState() : -1;
        String date = d != null ? d.driverDate() : null;
        int year = Year.now().getValue();
        String driverState = PathPills.driverState(date, year).name();
        long inErr = s != null ? s.inErrors() : -1, outErr = s != null ? s.outErrors() : -1;
        long inDisc = s != null ? s.inDiscards() : -1, outDisc = s != null ? s.outDiscards() : -1;
        String counterState = PathPills.counterState(nh.inErrorsPerSec(), nh.outErrorsPerSec(),
                nh.inDiscardsPerSec(), nh.outDiscardsPerSec(),
                Math.max(0, inErr), Math.max(0, outErr), Math.max(0, inDisc), Math.max(0, outDisc)).name();
        return new Nic(n.description(), n.friendly(), n.category().name(), n.up(), n.txSpeed(), media,
                PathPills.mediaState(media).name(), d != null ? d.driverProvider() : null,
                d != null ? d.driverVersion() : null, date, PathPills.driverYear(date),
                "AMBER".equals(driverState), driverState, d != null ? d.problemCode() : -1,
                d != null ? d.problemText() : null, inErr, outErr, inDisc, outDisc, nh.inErrorsPerSec(),
                nh.outErrorsPerSec(), nh.inDiscardsPerSec(), nh.outDiscardsPerSec(), counterState);
    }

    private static DiagnosisReport.Wifi wifi(Wifi.WifiState w) {
        Wifi.WifiLink l = w.link();
        int channel = l != null ? l.channel() : 0;
        List<WifiScan> scan = new ArrayList<>(w.scan().size());
        for (Wifi.WifiScan sc: w.scan()) scan.add(new WifiScan(sc.ssid(), sc.bssid(), sc.rssiDbm(), sc.channel(), sc.band()));
        return new DiagnosisReport.Wifi(w.present(), w.connected(), l != null ? l.ssid() : null,
                l != null ? l.bssid() : null, l != null ? l.phy() : null, l != null ? l.signalPct() : 0,
                l != null ? l.rxKbps() : 0, l != null ? l.txKbps() : 0, l != null ? l.auth() : null,
                l != null ? l.cipher() : null, channel, l != null ? l.band() : null, w.overlap24(),
                PathPills.congestionState(w.overlap24()).name(), l != null ? w.coChannel(channel) : 0, scan);
    }

    // ===================== DNS =====================

    private static Dns dns(ReportInput in) {
        List<DnsGuard.Health> hs = in.dnsHealth();
        long at = 0;
        for (DnsGuard.Health h: hs) if (h.stamp() > at) at = h.stamp();
        List<DnsResolver> resolvers = new ArrayList<>(hs.size());
        for (DnsGuard.Health h: hs) {
            resolvers.add(new DnsResolver(h.stamp(), h.name(), h.ip(), h.hijack(), h.divergent(),
                    h.dnssecValidates(), h.dnssecEnforces(), h.dot().name(), h.doh().name(), h.hostsShadowed(),
                    DnsPills.doh(h).name(), DnsPills.dot(h).name(), DnsPills.dnssec(h).name(), DnsPills.leaks(h).name()));
        }
        return new Dns(at, in.settings().dnsHostname, manipulation(hs),
                DnsPills.aggregate(hs, DnsPills::doh).name(), DnsPills.aggregate(hs, DnsPills::dot).name(),
                DnsPills.aggregate(hs, DnsPills::dnssec).name(), DnsPills.aggregate(hs, DnsPills::leaks).name(),
                resolvers);
    }

    // null SI NO HAY NI UN RESOLVER MEDIDO: EL REPORTE NO PUEDE AFIRMAR "SIN MANIPULACION" SOBRE UNA MUESTRA VACIA
    private static Boolean manipulation(List<DnsGuard.Health> hs) {
        if (hs == null || hs.isEmpty()) return null;
        for (DnsGuard.Health h: hs) if (h.hijack() || h.divergent()) return Boolean.TRUE;
        return Boolean.FALSE;
    }

    // ===================== INTERFERENCIA =====================

    private static DiagnosisReport.Interference interference(ReportInput in) {
        Interference it = in.interference();
        TlsInspect.Verdict tls = it.tls();
        RootStore.Audit rootAudit = it.roots();
        ProxyConfig.ProxyState px = it.proxy();
        List<NetServices.Service> svcs = it.services();
        Etw.EtwCapability etw = it.etw();
        // LA MUESTRA DEL HELPER (SI ARRANCO) DEMUESTRA LA CAPACIDAD: EL REPORTE PINTA LO MISMO QUE LA UI
        Etw.Sample proven = in.deep() != null ? in.deep().etw() : null;
        TlsInspect.State overall = tls != null ? tls.overall() : null;
        Boolean dnsManip = manipulation(in.dnsHealth());
        boolean wifiPresent = in.hardware() != null && in.hardware().wifi() != null && in.hardware().wifi().present();

        List<TlsChain> chains = new ArrayList<>();
        if (tls != null) for (TlsInspect.Chain c: tls.chains()) {
            chains.add(new TlsChain(c.host(), c.state().name(), InterferencePills.chainStateText(c), c.detail(),
                    c.leafSubject(), c.leafIssuer(), c.leafIssuerOrg(), c.chainLen(), c.topSubject(),
                    c.topIssuer(), c.protocol(), c.cipher(), c.anchor()));
        }
        Roots roots = rootAudit != null ? roots(rootAudit) : null;
        List<Proxy> proxies = new ArrayList<>();
        if (px != null) for (ProxyConfig.Proxy p: px.configs()) {
            proxies.add(new Proxy(p.source(), p.enabled(), p.server(), p.bypass(), p.pacUrl(), p.autoDetect()));
        }
        List<Service> services = new ArrayList<>();
        if (svcs != null) for (NetServices.Service s: svcs) {
            services.add(new Service(s.name(), s.display(), InterferencePills.serviceStateText(s), s.running(),
                    s.stopped(), s.automatic(), InterferencePills.serviceState(s).name()));
        }
        Deep deep = in.deep() != null ? deep(in) : null;

        return new DiagnosisReport.Interference(in.interferenceAt(),
                InterferencePills.headlineText(overall, dnsManip), InterferencePills.headlineState(overall, dnsManip).name(),
                overall != null ? overall.name() : null, InterferencePills.tlsText(overall),
                InterferencePills.tlsSeverityLabel(overall), tls != null ? tls.flaggedHosts() : List.of(), chains, roots,
                InterferencePills.proxyState(px).name(), InterferencePills.proxyText(px),
                InterferencePills.wpadState(px).name(), InterferencePills.wpadText(px),
                px != null && px.wpadResolves(), px != null ? blankToNull(px.pacProbe()) : null, proxies,
                InterferencePills.serviceOverallState(svcs, wifiPresent).name(),
                InterferencePills.serviceOverallText(svcs, wifiPresent), services,
                InterferencePills.etwState(etw, proven).name(), InterferencePills.etwText(etw, proven),
                etw != null && etw.available(), etw != null ? etw.reason() : null, deep);
    }

    // DIAGNOSTICO PROFUNDO: MOTOR WFP + RESUMEN DE FILTROS ALE + MUESTRA ETW, TODO DESDE LOS MISMOS MAPEADORES QUE LA UI
    private static Deep deep(ReportInput in) {
        DeepDiagnosis.DeepResult d = in.deep();
        Wfp.FilterSummary fs = d.filters();
        Etw.Sample es = d.etw();
        Etw.Events ev = d.etwEvents();
        List<DeepProvider> providers = new ArrayList<>();
        if (fs != null) for (Wfp.ProviderBlock p: fs.providers()) providers.add(new DeepProvider(p.name(), p.blocking()));
        return new Deep(in.deepAt(), d.state().name(), InterferencePills.deepText(d), d.wfpEngineOpened(), d.wfpCode(),
                InterferencePills.filtersText(fs), InterferencePills.filtersState(fs).name(),
                fs != null && fs.opened(), fs != null ? fs.total() : 0, fs != null ? fs.blocking() : 0,
                fs != null && fs.capped(), providers,
                InterferencePills.etwSampleText(es), InterferencePills.etwSampleState(es).name(),
                es != null && es.started(), es != null && es.providerEnabled(),
                es != null ? es.elapsedMs() : 0, es != null ? es.buffersWritten() : 0,
                es != null ? es.eventsLost() : 0, es != null ? es.code() : 0,
                InterferencePills.etwEventsText(ev), InterferencePills.etwEventsState(ev).name(),
                ev != null && ev.started(), ev != null && ev.mapped(),
                ev != null ? ev.eventsSeen() : 0, ev != null ? ev.retrans() : 0,
                ev != null ? ev.rstIn() : 0, ev != null ? ev.rstOut() : 0, ev != null ? ev.connFail() : 0,
                ev != null ? ev.code() : 0);
    }

    private static Roots roots(RootStore.Audit a) {
        List<RootCert> suspicious = new ArrayList<>(a.suspicious().size());
        for (RootStore.RootCert c: a.suspicious()) {
            suspicious.add(new RootCert(c.store(), c.subject(), c.issuer(), c.thumbprint(), c.selfSigned(), c.expired()));
        }
        return new Roots(InterferencePills.rootsOverall(a).name(), InterferencePills.rootsText(a), a.lmTotal(),
                a.cuTotal(), a.userInstalled().size(), a.outsideBaseline().size(), a.suspicious().size(),
                a.expired(), suspicious);
    }

    // ===================== EXTRACTO DE LOG =====================

    // LEE EL ULTIMO TROZO DEL LOG ACTIVO SIN LANZAR PROCESOS; TOLERA QUE log4j LO TENGA ABIERTO O QUE FALTE
    static LogExcerpt logExcerpt(Path path, long fallbackAt, int maxBytes) {
        if (path == null) return null;
        try {
            if (!Files.isReadable(path)) return null;
            long size = Files.size(path);
            long at = fallbackAt;
            try {
                at = Files.getLastModifiedTime(path).toMillis();
            } catch (IOException ignored) {
                // SIN mtime SE USA EL INSTANTE DE GENERACION
            }
            long start = Math.max(0, size - maxBytes);
            boolean truncated = start > 0;
            int cap = (int) Math.min(size, (long) maxBytes);
            byte[] buf = new byte[cap];
            try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
                ch.position(start);
                ByteBuffer bb = ByteBuffer.wrap(buf);
                while (bb.hasRemaining() && ch.read(bb) >= 0) { /* LEE HASTA LLENAR O EOF */ }
                if (bb.hasRemaining()) buf = Arrays.copyOf(buf, buf.length - bb.remaining());
            }
            // SI EMPEZAMOS A MITAD DE FICHERO, SALTA HASTA EL PRIMER SALTO DE LINEA PARA NO CORTAR UTF-8/LINEA
            int off = 0;
            if (truncated) {
                for (int i = 0; i < buf.length; i++) if (buf[i] == '\n') { off = i + 1; break; }
            }
            String text = new String(buf, off, buf.length - off, StandardCharsets.UTF_8);
            return new LogExcerpt(at, path.toString(), size, buf.length - off, truncated, text);
        } catch (IOException e) {
            return null;
        }
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
