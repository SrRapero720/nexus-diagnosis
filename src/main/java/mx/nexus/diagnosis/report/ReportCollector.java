package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.orchestrator.ReportInput;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.component.DhcpProbe;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.component.Topology;
import mx.nexus.diagnosis.data.BandwidthResult;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.PingStats;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.NexusDiagnosis;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Entry;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Holder;
import mx.nexus.diagnosis.config.NexusConfig.Ipv6;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.report.DiagnosisReport.*;
import mx.nexus.diagnosis.report.DiagnosisReport.Bandwidth;
import mx.nexus.diagnosis.nativebridge.*;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Segment;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Year;
import java.util.*;

import static mx.nexus.diagnosis.config.NexusConfig.GROUPS;

/** Arma el reporte fuera del hilo de JavaFX a partir de las mediciones retenidas, sin ejecutar sondas. */
public final class ReportCollector {
    // TOPE DEL EXTRACTO DE LOG: EL ULTIMO 64 KB DA CONTEXTO RECIENTE Y ACOTA EL TAMAÑO DEL REPORTE
    static final int MAX_LOG_BYTES = 64 * 1024;

    private ReportCollector() {}

    /** Arma el reporte con las mediciones recibidas, dejando nulas las secciones ausentes. */
    public static DiagnosisReport collect(ReportInput in) {
        ReportMeta meta = new ReportMeta(in.now(), NexusDiagnosis.NAME, NexusDiagnosis.VERSION, blankToNull(in.host()),
                System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version().toString());

        // FOTO DE TOPOLOGIA: SE USA PARA LA SECCION Y PARA EL BARRIDO CGNAT DE LA IDENTIDAD
        List<Segment> topoSubnets = in.topology() == null ? List.of() : in.topology().adapters().stream()
                .flatMap(link -> link.networks().stream()).sorted(Comparator.comparingInt(Segment::order).thenComparing(Segment::id)).toList();

        Identity identity = in.identityAt() > 0 ? identity(in, topoSubnets) : null;
        WanAnalysis wans = wans(in);
        LocalConfig localConfig = in.adapters() != null ? new LocalConfig(in.adaptersAt(), in.adapters(), in.adapters().defaultRouteConflictV4()) : null;
        Ping ping = in.ping() != null ? ping(in) : null;
        Trace trace = in.trace() == null ? null : new Trace(in.traceAt(), in.settings().trace().host,
                in.settings().trace().family.name(), in.trace(), in.traceLegs());
        DiagnosisReport.Bufferbloat bufferbloat = in.bloat() != null ? bufferbloat(in) : null;
        Bandwidth bandwidth = in.bandwidth() != null ? bandwidth(in) : null;
        DiagnosisReport.Pmtu pmtu = in.pmtu() != null ? pmtu(in) : null;
        DiagnosisReport.DualStack dualStack = in.dualStack() != null ? dualStack(in) : null;
        Hardware hardware = in.hardware() != null ? hardware(in) : null;
        Lan lan = in.lan() != null ? lan(in.lan()) : null;
        boolean dnsMeasured = in.dnsAggregates() != null && in.dnsAt() != null && in.dnsAggregates().entrySet().stream()
                .anyMatch(entry -> entry.getValue() != null && in.dnsAt().getOrDefault(entry.getKey(), 0L) > 0);
        DnsChecks dnsChecks = dnsMeasured ? dnsChecks(in) : null;
        DiagnosisReport.Dns dns = in.dnsHealth() != null && !in.dnsHealth().isEmpty() ? dns(in) : null;
        DiagnosisReport.Interference interference = in.interference() != null ? interference(in) : null;
        DiagnosisReport.Topology topology = !topoSubnets.isEmpty()
                ? new DiagnosisReport.Topology(in.topology().observedAt(), topoSubnets) : null;
        PortScan portScan = in.portScan() != null && in.portScanAt() > 0 ? portScan(in) : null;
        EffectiveSettings settings = in.settings() != null ? settings(in) : null;
        EventHistory events = in.events() != null ? new EventHistory(in.now(), in.events()) : null;
        // EQUIPO Y ENLACE VIAJAN COMO LOS MIDIO SU COMPONENTE, ROUTER Y NAT SOLO CON SU SELLO DE RONDA
        Router router = in.routerAt() > 0 ? new Router(in.routerAt(), in.router(), in.upnp(), in.tr064()) : null;
        Nat nat = in.natAt() > 0 ? new Nat(in.natAt(), in.nat(), in.sipAlg()) : null;
        EventReport log = in.windowsEvents();
        WindowsLog windowsLog = log == null ? null
                : new WindowsLog(log.at(), log.windowMs(), log.state(), log.verdict(), log.channels(), log.counts(), log.events());

        String dir = System.getProperty("nexus.logdir", "logs");
        String file = System.getProperty("nexus.logfile", "nexus-diagnosis");
        // SIN CARPETA SEGURA nexus.logdir ES UNA RUTA INVALIDA A PROPOSITO (NO HAY ARCHIVO DE LOG): EL REPORTE VA SIN EXTRACTO
        LogExcerpt excerpt;
        try { excerpt = logExcerpt(Path.of(dir, file + ".log"), in.now(), MAX_LOG_BYTES); }
        catch (InvalidPathException unavailable) { excerpt = null; }

        return new DiagnosisReport(meta, identity, wans, localConfig, ping, trace, bufferbloat, bandwidth, pmtu,
                dualStack, in.tcp(), hardware, in.link(), lan, router, nat, dnsChecks, dns, interference, windowsLog, topology,
                portScan, settings, events, excerpt);
    }

    private static WanAnalysis wans(ReportInput in) {
        if (in.topology() == null) return null;
        List<WanPath> paths = in.topology().adapters().stream().flatMap(adapter -> adapter.wanPaths().stream()).toList();
        return paths.isEmpty() ? null : new WanAnalysis(in.topology().observedAt(), paths);
    }

    // ===================== IDENTIDAD =====================

    private static Identity identity(ReportInput in, List<Segment> topo) {
        TopologyUpstream up = in.upstream();
        int levels = up == null ? 0 : up.privateLevels();

        // CRITERIOS CGNAT RECONSTRUIDOS DE LOS HECHOS RETENIDOS (LOS MISMOS PREDICADOS PUROS QUE USA LA APP)
        EnumSet<TopologyUpstream.CgnatCriterion> reasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
        if (in.localV4() != null && in.localV4().scope() == Ip.Scope.SHARED) reasons.add(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
        for (Segment sub: topo)
            for (Device d: sub.devices()) if (d.ip().scope() == Ip.Scope.SHARED) reasons.add(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
        if (levels >= 2) reasons.add(TopologyUpstream.CgnatCriterion.PRIVATE_LAYERS);
        if (up != null && in.publicIdentity() != null && Topology.cgnatByAsn(levels, up.egressAsn(), in.publicIdentity().asnV4()))
            reasons.add(TopologyUpstream.CgnatCriterion.SAME_ASN);

        List<CgnatReason> cgnatReasons = new ArrayList<>();
        for (TopologyUpstream.CgnatCriterion c: TopologyUpstream.CgnatCriterion.values()) {
            if (reasons.contains(c)) cgnatReasons.add(new CgnatReason(c.name(), PathVerdict.cgnatCriterionText(c)));
        }
        return new Identity(in.identityAt(), in.publicIdentity(), up, in.localV4(), in.gatewayV4(), !cgnatReasons.isEmpty(), cgnatReasons);
    }

    // ===================== CONFIGURACION LOCAL =====================

    // ===================== RUTA Y ENLACE =====================

    private static Ping ping(ReportInput in) {
        PingStats p = in.ping();
        double[] samples = p.series();
        List<Double> series = new ArrayList<>(samples.length);
        for (double v: samples) series.add(v);
        var st = in.settings().ping();
        return new Ping(in.pingAt(), st.host, st.family.name(), p.last(), p.min(), p.avg(), p.max(),
                p.jitter(), p.loss(), series);
    }

    private static DiagnosisReport.Bufferbloat bufferbloat(ReportInput in) {
        BufferbloatResult r = in.bloat();
        return new DiagnosisReport.Bufferbloat(in.bloatAt(), r.grade(), PathVerdict.gradeState(r.grade()),
                r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
    }

    private static Bandwidth bandwidth(ReportInput in) {
        BandwidthResult r = in.bandwidth();
        var st = in.settings().bandwidth();
        String server = st.label();
        Double dl = Double.isFinite(r.dlMbps()) ? r.dlMbps() : null;
        Double ul = Double.isFinite(r.ulMbps()) ? r.ulMbps() : null;
        Double jit = Double.isFinite(r.jitterMs()) ? r.jitterMs() : null;
        String dlRate = dl != null ? Text.rateLine(dl) : null;
        String ulRate = ul != null ? Text.rateLine(ul) : null;
        return new Bandwidth(in.bandwidthAt(), server, st.family.name(), r.ok(), blankToNull(r.reason()),
                dl, ul, jit, dlRate, ulRate);
    }

    private static DiagnosisReport.Pmtu pmtu(ReportInput in) {
        Pmtu.PathMtu pm = in.pmtu();
        Adapter primary = AdapterFacts.effective(in.adapters(), List.of(), false);
        int mtuV4 = primary != null ? primary.mtuV4() : 0, mtuV6 = primary != null ? primary.mtuV6() : 0;
        return new DiagnosisReport.Pmtu(in.pmtuAt(), pm.target(), pm.mtu(), pm.verdict(),
                PathVerdict.pmtuText(pm, mtuV4), pm.reason(), PathVerdict.pmtuState(pm, mtuV4),
                PathVerdict.pppoeHint(mtuV4, mtuV6, pm), mtuV4, mtuV6);
    }

    private static DiagnosisReport.DualStack dualStack(ReportInput in) {
        DualStack.Assessment ds = in.dualStack();
        Eyeballs.Report eye = in.eyeballs();
        Eyeballs.Verdict ev = ds.eye();
        List<EyeRace> races = new ArrayList<>();
        if (eye != null) for (Eyeballs.Race r: eye.races())
            races.add(new EyeRace(r, r.v4() == null ? null : PathVerdict.legText(r.v4()), r.v4() == null ? null : PathVerdict.legState(r.v4()),
                    r.v6() == null ? null : PathVerdict.legText(r.v6()), r.v6() == null ? null : PathVerdict.legState(r.v6())));
        return new DiagnosisReport.DualStack(in.eyeAt(), ds.verdict().name(),
                PathVerdict.dualStackText(ds.verdict()), PathVerdict.dualStackState(ds.verdict()),
                ds.hasGlobalV6(), ds.hasV6Gateway(), ds.hasV6Dns(), ds.v6Egress(),
                ev != null ? ev.name() : null, PathVerdict.eyeText(ev), PathVerdict.eyeState(ev),
                eye != null ? eye.v4AvgMs() : -1, eye != null ? eye.v6AvgMs() : -1,
                eye != null ? eye.v4Ok() : 0, eye != null ? eye.v6Ok() : 0, eye != null ? eye.v6Resolved() : 0,
                races);
    }

    // ===================== HARDWARE =====================

    private static Hardware hardware(ReportInput in) {
        SystemInfo.Hardware hw = in.hardware();
        SystemInfo.NicHealth health = hw.primary();
        Nic nic = null;
        if (health != null) {
            Iphlp.IfStats s = health.stats();
            String date = health.device() != null ? health.device().driverDate() : null;
            // SIN CONTADORES EL VEREDICTO SOLO PONDERA LAS TASAS; LOS TOTALES AUSENTES CUENTAN COMO CERO
            State counters = PathVerdict.counterState(health.inErrorsPerSec(), health.outErrorsPerSec(),
                    health.inDiscardsPerSec(), health.outDiscardsPerSec(), s == null ? 0 : Math.max(0, s.inErrors()),
                    s == null ? 0 : Math.max(0, s.outErrors()), s == null ? 0 : Math.max(0, s.inDiscards()),
                    s == null ? 0 : Math.max(0, s.outDiscards()));
            nic = new Nic(health, PathVerdict.mediaState(s != null ? s.mediaConnectState() : -1), PathVerdict.driverYear(date),
                    PathVerdict.driverState(date, Year.now().getValue()), counters);
        }
        WifiState w = hw.wifi();
        DiagnosisReport.Wifi wifi = null;
        if (w != null) {
            WifiLink l = w.link();
            Integer rssi = l == null ? null : w.rssi(l.bssid());
            int contention = w.currentContention();
            wifi = new DiagnosisReport.Wifi(w, rssi != null ? WifiState.signalPercent(rssi) : l != null ? l.signalPct() : 0, contention,
                    w.connected() ? PathVerdict.congestionState(contention) : State.NEUTRAL, w.accessPoints());
        }
        return new Hardware(in.hardwareAt(), nic, wifi);
    }

    // ===================== ANOMALIAS DE LA LAN =====================

    // EL NIVEL AGREGADO ES EL PEOR DE DHCP, ACCESO, TRAFICO Y CONFLICTOS; DHCP SOLO CONCLUYE CON UNA CAPTURA SIN ERROR
    private static Lan lan(LanAnomalies source) {
        LanAnomalies.DhcpScan scan = source.dhcp();
        boolean configurationsDiffer = false;
        LanAnomalies.Level dhcpLevel = LanAnomalies.Level.UNKNOWN;
        if (scan != null && scan.attempted() && scan.error().isBlank()) {
            if (scan.identityConflict()) {
                configurationsDiffer = true;
                dhcpLevel = LanAnomalies.Level.DANGER;
            } else if (scan.servers().size() == 1) {
                dhcpLevel = LanAnomalies.Level.GOOD;
            } else if (scan.servers().size() > 1) {
                configurationsDiffer = DhcpProbe.divergent(scan);
                dhcpLevel = configurationsDiffer ? LanAnomalies.Level.DANGER : LanAnomalies.Level.WARNING;
            }
        }
        LanAnomalies.Level overall = worse(dhcpLevel, source.conflictLevel());
        for (LanAnomalies.Access measured: source.access())
            overall = worse(worse(overall, measured.dhcpLevel()), measured.gatewayLevel());
        for (LanAnomalies.Traffic measured: source.traffic()) overall = worse(overall, measured.level());
        return new Lan(source, overall, dhcpLevel, configurationsDiffer);
    }

    private static LanAnomalies.Level worse(LanAnomalies.Level first, LanAnomalies.Level second) {
        if (first == LanAnomalies.Level.DANGER || second == LanAnomalies.Level.DANGER) return LanAnomalies.Level.DANGER;
        if (first == LanAnomalies.Level.WARNING || second == LanAnomalies.Level.WARNING)
            return LanAnomalies.Level.WARNING;
        if (first == LanAnomalies.Level.UNKNOWN || second == LanAnomalies.Level.UNKNOWN)
            return LanAnomalies.Level.UNKNOWN;
        return LanAnomalies.Level.GOOD;
    }

    // ===================== DNS =====================

    private static DnsChecks dnsChecks(ReportInput in) {
        Map<Ip, DnsAggregate> aggregates = in.dnsAggregates();
        Map<Ip, Long> stamps = in.dnsAt() == null ? Map.of() : in.dnsAt();
        Map<Ip, String> names = new LinkedHashMap<>();
        List<Ip> ips = new ArrayList<>();
        Set<Ip> seen = new HashSet<>();
        for (Dns resolver: in.settings().dns().resolvers) for (Ip server: resolver.servers()) {
            names.put(server, resolver.name());
            if (aggregates.containsKey(server) && seen.add(server)) ips.add(server);
        }
        aggregates.keySet().stream().filter(seen::add).sorted().forEach(ips::add);

        long latest = 0;
        List<DnsMeasurement> resolvers = new ArrayList<>(ips.size());
        for (Ip ip: ips) {
            DnsAggregate measured = aggregates.get(ip);
            long at = stamps.getOrDefault(ip, 0L);
            if (measured == null || at <= 0) continue;
            latest = Math.max(latest, at);
            Double average = measured.ok() > 0 ? measured.sumMs() / measured.ok() : null;
            resolvers.add(new DnsMeasurement(at, names.get(ip), ip, measured.ok(), measured.total(), average,
                    measured.dnssecMs(), measured.ad(), measured.dnssecFail()));
        }
        return new DnsChecks(latest, in.settings().dns().hostname, List.copyOf(resolvers));
    }

    private static DiagnosisReport.Dns dns(ReportInput in) {
        List<DnsHealth> hs = in.dnsHealth();
        long at = 0;
        for (DnsHealth h: hs) if (h.stamp() > at) at = h.stamp();
        List<DnsResolver> resolvers = new ArrayList<>(hs.size());
        for (DnsHealth h: hs) {
            resolvers.add(new DnsResolver(h, DnsVerdict.doh(h), DnsVerdict.dot(h), DnsVerdict.dnssec(h), DnsVerdict.leaks(h)));
        }
        return new DiagnosisReport.Dns(at, in.settings().dns().hostname, manipulation(hs),
                DnsVerdict.aggregate(hs, DnsVerdict::doh), DnsVerdict.aggregate(hs, DnsVerdict::dot),
                DnsVerdict.aggregate(hs, DnsVerdict::dnssec), DnsVerdict.aggregate(hs, DnsVerdict::leaks),
                resolvers);
    }

    // null SI NO HAY NI UN RESOLVER MEDIDO: EL REPORTE NO PUEDE AFIRMAR "SIN MANIPULACION" SOBRE UNA MUESTRA VACIA
    private static Boolean manipulation(List<DnsHealth> hs) {
        if (hs == null || hs.isEmpty()) return null;
        for (DnsHealth h: hs) if (h.hijack() || h.divergent()) return Boolean.TRUE;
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
        boolean wifiPresent = in.hardware() != null && in.hardware().wifi() != null && in.hardware().wifi().present();

        List<TlsChainRow> chains = new ArrayList<>();
        if (tls != null) for (TlsInspect.Chain c: tls.chains()) chains.add(new TlsChainRow(c, InterferenceVerdict.chainStateText(c)));
        Roots roots = rootAudit != null ? roots(rootAudit) : null;
        List<Service> services = new ArrayList<>();
        if (svcs != null) for (NetServices.Service s: svcs)
            services.add(new Service(s, InterferenceVerdict.serviceStateText(s), InterferenceVerdict.serviceState(s)));
        Deep deep = in.deep() != null ? deep(in) : null;
        return new DiagnosisReport.Interference(in.interferenceAt(),
                overall, InterferenceVerdict.tlsText(overall),
                InterferenceVerdict.tlsSeverityLabel(overall), tls != null ? tls.flaggedHosts() : List.of(), chains, roots,
                InterferenceVerdict.proxyState(px), InterferenceVerdict.proxyText(px),
                InterferenceVerdict.wpadState(px), InterferenceVerdict.wpadText(px),
                px != null && px.wpadResolves(), px != null ? blankToNull(px.pacProbe()) : null, px != null ? px.configs() : List.of(),
                InterferenceVerdict.serviceOverallState(svcs, wifiPresent),
                InterferenceVerdict.serviceOverallText(svcs, wifiPresent), services,
                InterferenceVerdict.etwState(etw, proven), InterferenceVerdict.etwText(etw, proven),
                etw != null && etw.available(), etw != null ? etw.reason() : null, deep);
    }

    // DIAGNOSTICO PROFUNDO: MOTOR WFP + RESUMEN DE FILTROS ALE + MUESTRA ETW, TODO DESDE LOS MISMOS MAPEADORES QUE LA UI
    private static Deep deep(ReportInput in) {
        DeepDiagnosis.DeepResult d = in.deep();
        Wfp.FilterSummary fs = d.filters();
        Etw.Sample es = d.etw();
        Etw.Events ev = d.etwEvents();
        BridgeAudit.Audit ba = d.bridgeAudit();
        List<DeepProvider> providers = new ArrayList<>();
        if (fs != null)
            for (Wfp.ProviderBlock p: fs.providers()) providers.add(new DeepProvider(p.name(), p.blocking()));
        return new Deep(in.deepAt(), d.state(), InterferenceVerdict.deepText(d), d.wfpEngineOpened(), d.wfpCode(),
                InterferenceVerdict.filtersText(fs), InterferenceVerdict.filtersState(fs),
                fs != null && fs.opened(), fs != null ? fs.total() : 0, fs != null ? fs.blocking() : 0,
                fs != null && fs.capped(), providers,
                InterferenceVerdict.etwSampleText(es), InterferenceVerdict.etwSampleState(es),
                es != null && es.started(), es != null && es.providerEnabled(),
                es != null ? es.elapsedMs() : 0, es != null ? es.buffersWritten() : 0,
                es != null ? es.eventsLost() : 0, es != null ? es.code() : 0,
                InterferenceVerdict.etwEventsText(ev), InterferenceVerdict.etwEventsState(ev),
                ev != null && ev.started(), ev != null && ev.mapped(),
                ev != null ? ev.eventsSeen() : 0, ev != null ? ev.retrans() : 0,
                ev != null ? ev.rstIn() : 0, ev != null ? ev.rstOut() : 0, ev != null ? ev.connFail() : 0,
                ev != null ? ev.code() : 0, bridge(ba));
    }

    private static BridgeRisk bridge(BridgeAudit.Audit audit) {
        if (audit == null) return null;
        return new BridgeRisk(InterferenceVerdict.bridgeState(audit), InterferenceVerdict.bridgeText(audit),
                audit.verdict(), audit.reason(), audit.ethernetActive(), audit.wifiActive(), audit.sameSubnet(),
                audit.bridgeMeasured(), audit.bridgePresent(), audit.sharingMeasured(), audit.sharingEnabled(),
                audit.forwardingMeasured(), audit.forwardingEnabled(), audit.ethernet(), audit.wifi(), audit.bridges(),
                audit.sharedConnections(), audit.forwardingInterfaces());
    }

    private static Roots roots(RootStore.Audit a) {
        List<RootCert> suspicious = new ArrayList<>(a.suspicious().size());
        for (RootStore.RootCert c: a.suspicious()) {
            suspicious.add(new RootCert(c, c.expired()));
        }
        return new Roots(InterferenceVerdict.rootsOverall(a), InterferenceVerdict.rootsText(a), a.lmTotal(),
                a.cuTotal(), a.userInstalled().size(), a.outsideBaseline().size(), a.suspicious().size(),
                a.expired(), suspicious);
    }

    // ===================== ESCANEO DE PUERTOS Y AJUSTES =====================

    private static PortScan portScan(ReportInput in) {
        PortScanner.Summary scan = in.portScan();
        List<Integer> ports = in.openPorts() == null ? List.of() : List.copyOf(in.openPorts());
        return new PortScan(in.portScanAt(), scan.address(), scan.firstPort(), scan.lastPort(), scan.started(),
                scan.tested(), scan.open(), scan.closed(), scan.errors(), scan.cancelled(), ports);
    }

    // CADA GRUPO DE settings.toml ES UNA SECCION; LA CLAVE ES EL IDENTIFICADOR DE waterconfig
    private static EffectiveSettings settings(ReportInput in) {
        List<SettingGroup> groups = new ArrayList<>();
        for (Group group: GROUPS) {
            Holder holder = in.settings().holder(group);
            List<SettingValue> values = new ArrayList<>();
            // LAS ANCLAS FIJAS NO SON CAMPOS DEL ARCHIVO, PERO EL REPORTE DEBE MOSTRAR TODOS LOS DESTINOS SONDEADOS
            if (holder instanceof Ipv6 ipv6)
                values.add(new SettingValue("ipv6.targets", "Destinos efectivos", text(ipv6.targets()), ""));
            // EL NOMBRE DEL SERVIDOR PREDEFINIDO SE DERIVA DE HOST, PUERTO Y PROTOCOLO; NO ES UN CAMPO DEL ARCHIVO
            if (holder instanceof NexusConfig.Bandwidth bandwidth)
                values.add(new SettingValue("bandwidth.server", "Servidor de prueba", bandwidth.label(), ""));
            for (Entry entry: group.entries())
                values.add(new SettingValue(entry.id(), entry.label(), text(entry.value(holder)), entry.unit()));
            groups.add(new SettingGroup(group.label(), values));
        }
        return new EffectiveSettings(in.now(), List.copyOf(groups));
    }

    // TEXTO LEGIBLE DE UN AJUSTE: SI/NO, ETIQUETAS DE SERVIDOR Y PROTOCOLO, LISTAS SEPARADAS POR COMAS
    private static String text(Object value) {
        return switch (value) {
            case null -> "";
            case Boolean flag -> flag ? "sí" : "no";
            case Protocol protocol -> protocol.label();
            case Dns resolver -> resolver.name() + " (" + String.join(", ", resolver.servers().stream().map(Ip::text).toList()) + ")";
            case List<?> list -> String.join(", ", list.stream().map(ReportCollector::text).toList());
            default -> String.valueOf(value);
        };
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
            int cap = (int) Math.min(size, maxBytes);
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
                for (int i = 0; i < buf.length; i++)
                    if (buf[i] == '\n') {
                        off = i + 1;
                        break;
                    }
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
