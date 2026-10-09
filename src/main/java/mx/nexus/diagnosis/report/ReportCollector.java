package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.NexusDiagnosis;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.config.Timing;
import mx.nexus.diagnosis.backend.result.*;
import mx.nexus.diagnosis.backend.result.Interference;
import mx.nexus.diagnosis.backend.*;
import mx.nexus.diagnosis.backend.Pmtu;
import mx.nexus.diagnosis.backend.Topology;
import mx.nexus.diagnosis.report.DiagnosisReport.*;
import mx.nexus.diagnosis.report.DiagnosisReport.Bandwidth;
import mx.nexus.diagnosis.nativebridge.*;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.model.Network;
import mx.nexus.diagnosis.model.NetworkDevice;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Year;
import java.util.*;

// ARMA EL REPORTE FUERA DEL HILO DE JAVAFX A PARTIR DE MEDICIONES RETENIDAS; NO EJECUTA SONDAS.
// LAS SECCIONES AUSENTES SON NULAS Y LOS TEXTOS USAN LOS MISMOS MAPEADORES QUE LA INTERFAZ.
public final class ReportCollector {
    // TOPE DEL EXTRACTO DE LOG: EL ULTIMO 64 KB DA CONTEXTO RECIENTE Y ACOTA EL TAMAÑO DEL REPORTE
    static final int MAX_LOG_BYTES = 64 * 1024;

    private ReportCollector() {}

    public static DiagnosisReport collect(ReportInput in) {
        ReportMeta meta = new ReportMeta(in.now(), NexusDiagnosis.NAME, NexusDiagnosis.VERSION, blankToNull(in.host()),
                System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version().toString());

        // FOTO DE TOPOLOGIA: SE USA PARA LA SECCION Y PARA EL BARRIDO CGNAT DE LA IDENTIDAD
        List<SubnetNode> topoSubnets = in.topology() != null ? topology(in.topology()) : List.of();

        Identity identity = in.identityAt() > 0 ? identity(in, topoSubnets) : null;
        MultiWanAnalysis multiWan = hasCanonicalWan(in) ? multiWan(in) : null;
        LocalConfig localConfig = in.adapters() != null ? localConfig(in) : null;
        Ping ping = in.ping() != null ? ping(in) : null;
        Trace trace = in.trace() != null ? trace(in) : null;
        DiagnosisReport.Bufferbloat bufferbloat = in.bloat() != null ? bufferbloat(in) : null;
        Bandwidth bandwidth = in.bandwidth() != null ? bandwidth(in) : null;
        DiagnosisReport.Pmtu pmtu = in.pmtu() != null ? pmtu(in) : null;
        DiagnosisReport.DualStack dualStack = in.dualStack() != null ? dualStack(in) : null;
        Hardware hardware = in.hardware() != null ? hardware(in) : null;
        Lan lan = in.lan() != null ? lan(in.lan()) : null;
        DnsChecks dnsChecks = hasDnsChecks(in) ? dnsChecks(in) : null;
        Dns dns = in.dnsHealth() != null && !in.dnsHealth().isEmpty() ? dns(in) : null;
        DiagnosisReport.Interference interference = in.interference() != null ? interference(in) : null;
        DiagnosisReport.Topology topology = !topoSubnets.isEmpty()
                ? new DiagnosisReport.Topology(in.topology().observedAt(), topoSubnets) : null;
        PortScan portScan = in.portScan() != null && in.portScanAt() > 0 ? portScan(in) : null;
        EffectiveSettings settings = in.settings() != null ? settings(in) : null;
        EventHistory events = in.events() != null ? events(in) : null;

        String dir = System.getProperty("nexus.logdir", "logs");
        String file = System.getProperty("nexus.logfile", "nexus-diagnosis");
        LogExcerpt log = logExcerpt(Path.of(dir, file + ".log"), in.now(), MAX_LOG_BYTES);

        return new DiagnosisReport(meta, identity, multiWan, localConfig, ping, trace, bufferbloat, bandwidth, pmtu,
                dualStack, hardware, lan, dnsChecks, dns, interference, topology, portScan, settings, events, log);
    }

    private static MultiWanAnalysis multiWan(ReportInput in) {
        if (in.topology() != null && in.topology().revision() > 0) {
            List<WanPath> paths = new ArrayList<>();
            for (var adapter: in.topology().adapters()) for (var path: adapter.wanPaths()) {
                List<WanExit> exits = path.exits().stream().map(exit -> new WanExit(exit.localIp(), exit.branchId(),
                        exit.publicIp(), exit.knowledge().name(), exit.freshness().name(), exit.flows(),
                        exit.lastObservedAt(), exit.lastConfirmedAt())).toList();
                paths.add(new WanPath(adapter.name(), adapter.id(), adapter.index(), path.source(), path.gateway(),
                        path.attempted(), path.answered(), path.destinations(), path.confirmedCount(),
                        path.answered() >= 8 && path.destinations() >= 2, path.confirmedCount() > 1, exits));
            }
            return paths.isEmpty() ? null : new MultiWanAnalysis(in.topology().observedAt(), paths);
        }
        List<WanPath> paths = new ArrayList<>(in.multiWan().paths().size());
        for (MultiWan.Path path: in.multiWan().paths()) {
            MultiWan.Candidate candidate = path.candidate();
            List<WanExit> exits = new ArrayList<>(path.exits().size());
            for (MultiWan.Exit exit: path.exits()) exits.add(new WanExit("", "", exit.publicIp(), "UNKNOWN",
                    exit.revalidated() ? "RECENT" : "HISTORICAL", exit.flows(), exit.seenAt(), exit.flows() >= 2 ? exit.seenAt() : 0));
            paths.add(new WanPath(candidate.interfaceName(), candidate.guid(), candidate.ifIndex(),
                    candidate.localIp(), candidate.gateway(), path.attempted(), path.answered(), path.destinations(),
                    path.confirmedCount(), path.sufficient(), path.multipleEgress(), List.copyOf(exits)));
        }
        return new MultiWanAnalysis(in.multiWanAt(), List.copyOf(paths));
    }

    private static boolean hasCanonicalWan(ReportInput in) {
        if (in.topology() != null && in.topology().revision() > 0)
            return in.topology().adapters().stream().anyMatch(adapter -> !adapter.wanPaths().isEmpty());
        return in.multiWan() != null && in.multiWanAt() > 0;
    }

    static List<SubnetNode> topology(Computer.Snapshot snapshot) {
        List<SubnetNode> out = new ArrayList<>();
        for (var adapter: snapshot.adapters()) for (Network network: adapter.networks()) {
            List<TopologyDevice> devices = new ArrayList<>();
            for (NetworkDevice device: network.devices()) {
                String ip = device.primaryIp();
                String v6 = device.addresses().stream().map(address -> address.value()).filter(IpTools::isGlobalV6).findFirst().orElse(null);
                String local = device.addresses().stream().map(address -> address.value())
                        .filter(value -> value.regionMatches(true, 0, "fe80:", 0, 5)).findFirst().orElse(null);
                devices.add(new TopologyDevice(ip, device.mac(), device.router(), device.presence() != NetworkDevice.Presence.UNRESPONSIVE,
                        device.name().isBlank() ? ip : device.name(), device.kind(), device.vendor(), v6, local,
                        device.hostname().isBlank() ? null : device.hostname(), device.evidence()));
            }
            out.add(new SubnetNode(network.id(), network.parentId(), network.cidr(), network.label(), network.glyph(),
                    network.kind(), network.layout(), network.order(), devices, network.coverage()));
        }
        out.sort(Comparator.comparingInt(SubnetNode::order).thenComparing(SubnetNode::id));
        return List.copyOf(out);
    }

    private static EventHistory events(ReportInput in) {
        List<EventEntry> entries = new ArrayList<>(in.events().size());
        for (EventLog.Entry entry: in.events()) {
            entries.add(new EventEntry(entry.id(), entry.at(), entry.updatedAt(),
                    entry.state() != null ? entry.state().name() : null, entry.title(), entry.detail(),
                    entry.active(), entry.incidentId(), entry.durationMs(), entry.symptoms()));
        }
        return new EventHistory(in.now(), List.copyOf(entries));
    }

    // ===================== IDENTIDAD =====================

    private static Identity identity(ReportInput in, List<SubnetNode> topo) {
        Asn pub = in.publicAsn(), egr = in.egressAsn();
        Integer asn = pub != null && pub.number() > 0 ? pub.number() : null;
        Integer egressAsn = egr != null && egr.number() > 0 ? egr.number() : null;

        // CRITERIOS CGNAT RECONSTRUIDOS DE LOS HECHOS RETENIDOS (LOS MISMOS PREDICADOS PUROS QUE USA LA APP)
        EnumSet<TopologyUpstream.CgnatCriterion> reasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
        if (IpTools.isCgnat(in.localV4())) reasons.add(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
        for (SubnetNode sub: topo)
            for (DiagnosisReport.TopologyDevice d: sub.devices()) {
                if (IpTools.isCgnat(d.ip())) reasons.add(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
            }
        if (in.privateLevels() >= 2) reasons.add(TopologyUpstream.CgnatCriterion.PRIVATE_LAYERS);
        if (Topology.cgnatByAsn(in.privateLevels(), egr, pub)) reasons.add(TopologyUpstream.CgnatCriterion.SAME_ASN);

        List<CgnatReason> cgnatReasons = new ArrayList<>();
        for (TopologyUpstream.CgnatCriterion c: TopologyUpstream.CgnatCriterion.values()) {
            if (reasons.contains(c)) cgnatReasons.add(new CgnatReason(c.name(), PathVerdict.cgnatCriterionText(c)));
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
        for (IphlpRoute r: snap.routes()) {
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
        for (IphlpUnicast u: n.unicastV4()) ipv4.add(u.ip() + "/" + u.prefix());
        List<String> ipv6 = new ArrayList<>();
        for (IphlpUnicast u: n.unicastV6()) ipv6.add(u.ip() + "/" + u.prefix());
        return new Adapter(n.friendly(), n.description(), n.mac(), n.category().name(), n.up(), n.txSpeed(),
                n.rxSpeed(), n.mtuV4(), n.mtuV6(), n.ipv4Metric(), n.ipv6Metric(), blankToNull(n.dhcpV4()),
                blankToNull(n.dnsSuffix()), ipv4, ipv6, n.dnsV4(), n.dnsV6(), blankToNull(n.gatewayV4()),
                blankToNull(n.gatewayV6()), n.defaultV4Disabled(), n.defaultV6Disabled());
    }

    // ===================== RUTA Y ENLACE =====================

    private static Ping ping(ReportInput in) {
        PingStats p = in.ping();
        double[] samples = p.series();
        List<Double> series = new ArrayList<>(samples.length);
        for (double v: samples) series.add(v);
        Settings st = in.settings();
        return new Ping(in.pingAt(), st.pingHost, st.pingFamily, p.last(), p.min(), p.avg(), p.max(),
                p.jitter(), p.loss(), series);
    }

    private static Trace trace(ReportInput in) {
        List<TraceHop> hops = new ArrayList<>(in.trace().size());
        for (Traceroute.Hop h: in.trace()) hops.add(new TraceHop(h.n(), h.ip(), h.host(), h.ok(), h.ms()));
        Settings st = in.settings();
        return new Trace(in.traceAt(), st.traceHost, st.traceFamily, hops, in.traceLegs());
    }

    private static DiagnosisReport.Bufferbloat bufferbloat(ReportInput in) {
        BufferbloatResult r = in.bloat();
        return new DiagnosisReport.Bufferbloat(in.bloatAt(), r.grade(), PathVerdict.gradeState(r.grade()).name(),
                r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
    }

    private static Bandwidth bandwidth(ReportInput in) {
        BandwidthResult r = in.bandwidth();
        Settings st = in.settings();
        String server = Settings.BW_CUSTOM.equals(st.bwServer) ? st.bwCustomHost : Settings.bwLabel(st.bwServer);
        Double dl = Double.isFinite(r.dlMbps()) ? r.dlMbps() : null;
        Double ul = Double.isFinite(r.ulMbps()) ? r.ulMbps() : null;
        Double jit = Double.isFinite(r.jitterMs()) ? r.jitterMs() : null;
        String dlRate = dl != null ? Text.rateLine(dl) : null;
        String ulRate = ul != null ? Text.rateLine(ul) : null;
        return new Bandwidth(in.bandwidthAt(), server, st.bwFamily, r.ok(), blankToNull(r.reason()),
                dl, ul, jit, dlRate, ulRate);
    }

    private static DiagnosisReport.Pmtu pmtu(ReportInput in) {
        Pmtu.PathMtu pm = in.pmtu();
        AdapterFacts.Nic primary = PathVerdict.defaultPathNic(in.adapters());
        int mtuV4 = primary != null ? primary.mtuV4() : 0, mtuV6 = primary != null ? primary.mtuV6() : 0;
        return new DiagnosisReport.Pmtu(in.pmtuAt(), pm.target(), pm.mtu(), pm.verdict(),
                PathVerdict.pmtuText(pm, mtuV4), pm.reason(), PathVerdict.pmtuState(pm, mtuV4).name(),
                PathVerdict.pppoeHint(mtuV4, mtuV6, pm), mtuV4, mtuV6);
    }

    private static DiagnosisReport.DualStack dualStack(ReportInput in) {
        Assessment ds = in.dualStack();
        Eyeballs.Report eye = in.eyeballs();
        Eyeballs.Verdict ev = ds.eye();
        List<EyeRace> races = new ArrayList<>();
        if (eye != null) for (Eyeballs.Race r : eye.races()) {
            races.add(new EyeRace(r.host(), leg(r.v4()), leg(r.v6())));
        }
        return new DiagnosisReport.DualStack(in.eyeAt(), ds.verdict().name(),
                PathVerdict.dualStackText(ds.verdict()), PathVerdict.dualStackState(ds.verdict()).name(),
                ds.hasGlobalV6(), ds.hasV6Gateway(), ds.hasV6Dns(), ds.v6Egress(),
                ev != null ? ev.name() : null, PathVerdict.eyeText(ev), PathVerdict.eyeState(ev).name(),
                eye != null ? eye.v4AvgMs() : -1, eye != null ? eye.v6AvgMs() : -1,
                eye != null ? eye.v4Ok() : 0, eye != null ? eye.v6Ok() : 0, eye != null ? eye.v6Resolved() : 0,
                races);
    }

    private static EyeLeg leg(Eyeballs.Leg l) {
        if (l == null) return null;
        return new EyeLeg(l.resolved(), l.addr(), l.connected(), l.connectMs(), l.tls(), l.tlsMs(), l.tlsStall(),
                PathVerdict.legText(l), PathVerdict.legState(l).name());
    }

    // ===================== HARDWARE =====================

    private static Hardware hardware(ReportInput in) {
        SystemInfo.Hardware hw = in.hardware();
        Nic nic = hw.primary() != null ? nic(hw.primary()) : null;
        WifiState w = hw.wifi();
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
        String driverState = PathVerdict.driverState(date, year).name();
        long inErr = s != null ? s.inErrors() : -1, outErr = s != null ? s.outErrors() : -1;
        long inDisc = s != null ? s.inDiscards() : -1, outDisc = s != null ? s.outDiscards() : -1;
        String counterState = PathVerdict.counterState(nh.inErrorsPerSec(), nh.outErrorsPerSec(),
                nh.inDiscardsPerSec(), nh.outDiscardsPerSec(),
                Math.max(0, inErr), Math.max(0, outErr), Math.max(0, inDisc), Math.max(0, outDisc)).name();
        return new Nic(n.description(), n.friendly(), n.category().name(), n.up(), n.txSpeed(), n.rxSpeed(), media,
                PathVerdict.mediaState(media).name(), d != null ? d.driverProvider() : null,
                d != null ? d.driverVersion() : null, date, PathVerdict.driverYear(date),
                "AMBER".equals(driverState), driverState, d != null ? d.problemCode() : -1,
                d != null ? d.problemText() : null, inErr, outErr, inDisc, outDisc, nh.inErrorsPerSec(),
                nh.outErrorsPerSec(), nh.inDiscardsPerSec(), nh.outDiscardsPerSec(), counterState);
    }

    private static DiagnosisReport.Wifi wifi(WifiState w) {
        WifiLink l = w.link();
        int channel = l != null ? l.channel() : 0;
        List<WifiAp> scan = new ArrayList<>();
        for (WifiState.AccessPoint point: w.accessPoints()) {
            List<WifiBand> bands = new ArrayList<>(point.bands().size());
            for (WifiState.BandSignal band: point.bands())
                bands.add(new WifiBand(band.band(), band.rssiDbm(), band.channels()));
            scan.add(new WifiAp(point.ssids(), point.bssids(), point.rssiDbm(), bands));
        }
        Integer currentRssi = l == null ? null : w.rssi(l.bssid());
        int contention = w.currentContention();
        return new DiagnosisReport.Wifi(w.present(), w.connected(), l != null ? l.ssid() : null,
                l != null ? l.bssid() : null, l != null ? l.phy() : null,
                currentRssi != null ? WifiState.signalPercent(currentRssi) : l != null ? l.signalPct() : 0,
                l != null ? l.rxKbps() : 0, l != null ? l.txKbps() : 0, l != null ? l.auth() : null,
                l != null ? l.cipher() : null, channel, l != null ? l.band() : null, contention,
                (w.connected() ? PathVerdict.congestionState(contention) : State.NEUTRAL).name(), scan);
    }

    // ===================== ANOMALIAS DE LA LAN =====================

    private static Lan lan(LanAnomalies source) {
        LanAnomalies.DhcpScan scan = source.dhcp();
        List<DhcpResponder> responders = new ArrayList<>();
        boolean configurationsDiffer = false;
        LanAnomalies.Level dhcpLevel = LanAnomalies.Level.UNKNOWN;
        if (scan != null) {
            for (LanAnomalies.DhcpServer server: scan.servers()) {
                responders.add(new DhcpResponder(server.serverId(), server.source(), server.offeredIp(),
                        server.subnetMask(), server.gateway(), server.dns(), server.domain(), server.search(),
                        server.wpad(), server.routes(), server.leaseSeconds()));
            }
            if (scan.attempted() && scan.error().isBlank()) {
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
        }
        Dhcp dhcp = new Dhcp(scan == null ? 0 : scan.at(), scan != null && scan.attempted(),
                scan == null ? "" : scan.error(), dhcpLevel.name(), configurationsDiffer,
                scan != null && scan.identityConflict(), responders);

        LanAnomalies.Level overall = dhcpLevel;
        List<LanAccess> access = new ArrayList<>(source.access().size());
        for (LanAnomalies.Access measured: source.access()) {
            overall = worse(overall, measured.dhcpLevel());
            overall = worse(overall, measured.gatewayLevel());
            access.add(new LanAccess(measured.ifIndex(), measured.adapter(), measured.category(), measured.primary(),
                    measured.dhcpEnabled(), measured.ipv4(), measured.dhcpServer(), measured.gateway(),
                    measured.gatewayCheckedAt(), measured.dhcpLevel().name(), measured.dhcpReason(),
                    measured.gatewayLevel().name(), measured.gatewayReason()));
        }
        List<LanTraffic> traffic = new ArrayList<>(source.traffic().size());
        for (LanAnomalies.Traffic measured: source.traffic()) {
            LanAnomalies.Level level = measured.level() == null ? LanAnomalies.Level.UNKNOWN : measured.level();
            overall = worse(overall, level);
            traffic.add(new LanTraffic(measured.ifIndex(), measured.adapter(), measured.sampleMs(),
                    measured.inBps(), measured.outBps(), measured.inPps(), measured.outPps(),
                    measured.inErrorPps(), measured.outErrorPps(), measured.inDiscardPps(), measured.outDiscardPps(),
                    measured.inUnknownPps(), measured.inUtilizationPct(), measured.outUtilizationPct(),
                    measured.paused(), measured.notAuthenticated(), measured.lowPower(),
                    measured.inBroadcastBps(), measured.outBroadcastBps(), measured.inMulticastBps(),
                    measured.outMulticastBps(), measured.inNonUnicastPps(), measured.outNonUnicastPps(),
                    measured.nonUnicastPct(), measured.broadcastPct(), measured.broadcastPartPct(),
                    level.name(), measured.reason()));
        }
        List<LanConflict> conflicts = new ArrayList<>(source.conflicts().size());
        for (LanAnomalies.IpConflict conflict: source.conflicts()) {
            conflicts.add(new LanConflict(conflict.ifIndex(), conflict.adapter(), conflict.ip(), conflict.macs(),
                    conflict.level().name(), conflict.evidence()));
        }
        overall = worse(overall, source.conflictLevel());
        return new Lan(source.at(), overall.name(), access, dhcp, traffic, source.conflictLevel().name(),
                source.conflictReason(), conflicts);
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
        Map<String, DnsAggregate> aggregates = in.dnsAggregates();
        Map<String, Long> stamps = in.dnsAt() == null ? Map.of() : in.dnsAt();
        Map<String, String> names = new LinkedHashMap<>();
        List<String> ips = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Settings.Resolver resolver: in.settings().resolvers) {
            names.put(resolver.ip(), resolver.name());
            if (aggregates.containsKey(resolver.ip()) && seen.add(resolver.ip())) ips.add(resolver.ip());
        }
        aggregates.keySet().stream().filter(seen::add).sorted().forEach(ips::add);

        long latest = 0;
        List<DnsMeasurement> resolvers = new ArrayList<>(ips.size());
        for (String ip: ips) {
            DnsAggregate measured = aggregates.get(ip);
            long at = stamps.getOrDefault(ip, 0L);
            if (measured == null || at <= 0) continue;
            latest = Math.max(latest, at);
            Double average = measured.ok() > 0 ? measured.sumMs() / measured.ok() : null;
            resolvers.add(new DnsMeasurement(at, names.get(ip), ip, measured.ok(), measured.total(), average,
                    measured.dnssecMs(), measured.ad(), measured.dnssecFail()));
        }
        return new DnsChecks(latest, in.settings().dnsHostname, List.copyOf(resolvers));
    }

    private static boolean hasDnsChecks(ReportInput in) {
        if (in.dnsAggregates() == null || in.dnsAggregates().isEmpty() || in.dnsAt() == null) return false;
        for (Map.Entry<String, DnsAggregate> entry: in.dnsAggregates().entrySet())
            if (entry.getValue() != null && in.dnsAt().getOrDefault(entry.getKey(), 0L) > 0) return true;
        return false;
    }

    private static Dns dns(ReportInput in) {
        List<DnsHealth> hs = in.dnsHealth();
        long at = 0;
        for (DnsHealth h: hs) if (h.stamp() > at) at = h.stamp();
        List<DnsResolver> resolvers = new ArrayList<>(hs.size());
        for (DnsHealth h: hs) {
            resolvers.add(new DnsResolver(h.stamp(), h.name(), h.ip(), h.hijack(), h.divergent(),
                    h.dns53Intercepted(), h.dns53Untrusted(),
                    h.dnssecValidates(), h.dnssecEnforces(), h.dot().name(), h.doh().name(), h.hostsShadowed(),
                    DnsVerdict.doh(h).name(), DnsVerdict.dot(h).name(), DnsVerdict.dnssec(h).name(), DnsVerdict.leaks(h).name()));
        }
        return new Dns(at, in.settings().dnsHostname, manipulation(hs),
                DnsVerdict.aggregate(hs, DnsVerdict::doh).name(), DnsVerdict.aggregate(hs, DnsVerdict::dot).name(),
                DnsVerdict.aggregate(hs, DnsVerdict::dnssec).name(), DnsVerdict.aggregate(hs, DnsVerdict::leaks).name(),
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
        if (tls != null) for (TlsChain c : tls.chains()) {
            chains.add(new TlsChainRow(c.host(), c.state().name(), InterferenceVerdict.chainStateText(c), c.detail(),
                    c.leafSubject(), c.leafIssuer(), c.leafIssuerOrg(), c.chainLen(), c.topSubject(),
                    c.topIssuer(), c.protocol(), c.cipher(), c.anchor()));
        }
        Roots roots = rootAudit != null ? roots(rootAudit) : null;
        List<Proxy> proxies = new ArrayList<>();
        if (px != null) for (ProxyConfig.Proxy p : px.configs()) {
            proxies.add(new Proxy(p.source(), p.enabled(), p.server(), p.bypass(), p.pacUrl(), p.autoDetect()));
        }
        List<Service> services = new ArrayList<>();
        if (svcs != null) for (NetServices.Service s : svcs) {
            services.add(new Service(s.name(), s.display(), InterferenceVerdict.serviceStateText(s), s.running(),
                    s.stopped(), s.automatic(), InterferenceVerdict.serviceState(s).name()));
        }
        Deep deep = in.deep() != null ? deep(in) : null;
        return new DiagnosisReport.Interference(in.interferenceAt(),
                overall != null ? overall.name() : null, InterferenceVerdict.tlsText(overall),
                InterferenceVerdict.tlsSeverityLabel(overall), tls != null ? tls.flaggedHosts() : List.of(), chains, roots,
                InterferenceVerdict.proxyState(px).name(), InterferenceVerdict.proxyText(px),
                InterferenceVerdict.wpadState(px).name(), InterferenceVerdict.wpadText(px),
                px != null && px.wpadResolves(), px != null ? blankToNull(px.pacProbe()) : null, proxies,
                InterferenceVerdict.serviceOverallState(svcs, wifiPresent).name(),
                InterferenceVerdict.serviceOverallText(svcs, wifiPresent), services,
                InterferenceVerdict.etwState(etw, proven).name(), InterferenceVerdict.etwText(etw, proven),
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
        return new Deep(in.deepAt(), d.state().name(), InterferenceVerdict.deepText(d), d.wfpEngineOpened(), d.wfpCode(),
                InterferenceVerdict.filtersText(fs), InterferenceVerdict.filtersState(fs).name(),
                fs != null && fs.opened(), fs != null ? fs.total() : 0, fs != null ? fs.blocking() : 0,
                fs != null && fs.capped(), providers,
                InterferenceVerdict.etwSampleText(es), InterferenceVerdict.etwSampleState(es).name(),
                es != null && es.started(), es != null && es.providerEnabled(),
                es != null ? es.elapsedMs() : 0, es != null ? es.buffersWritten() : 0,
                es != null ? es.eventsLost() : 0, es != null ? es.code() : 0,
                InterferenceVerdict.etwEventsText(ev), InterferenceVerdict.etwEventsState(ev).name(),
                ev != null && ev.started(), ev != null && ev.mapped(),
                ev != null ? ev.eventsSeen() : 0, ev != null ? ev.retrans() : 0,
                ev != null ? ev.rstIn() : 0, ev != null ? ev.rstOut() : 0, ev != null ? ev.connFail() : 0,
                ev != null ? ev.code() : 0, bridge(ba));
    }

    private static BridgeRisk bridge(BridgeAudit.Audit audit) {
        if (audit == null) return null;
        return new BridgeRisk(InterferenceVerdict.bridgeState(audit).name(), InterferenceVerdict.bridgeText(audit),
                audit.verdict().name(), audit.reason(), audit.ethernetActive(), audit.wifiActive(), audit.sameSubnet(),
                audit.bridgeMeasured(), audit.bridgePresent(), audit.sharingMeasured(), audit.sharingEnabled(),
                audit.forwardingMeasured(), audit.forwardingEnabled(), audit.ethernet(), audit.wifi(), audit.bridges(),
                audit.sharedConnections(), audit.forwardingInterfaces());
    }

    private static Roots roots(RootStore.Audit a) {
        List<RootCert> suspicious = new ArrayList<>(a.suspicious().size());
        for (RootStore.RootCert c: a.suspicious()) {
            suspicious.add(new RootCert(c.store(), c.subject(), c.issuer(), c.thumbprint(), c.selfSigned(), c.expired()));
        }
        return new Roots(InterferenceVerdict.rootsOverall(a).name(), InterferenceVerdict.rootsText(a), a.lmTotal(),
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

    private static EffectiveSettings settings(ReportInput in) {
        Settings settings = in.settings();
        List<SettingGroup> groups = new ArrayList<>();
        groups.add(new SettingGroup("Ping", List.of(
                setting("ping.host", "Destino", settings.pingHost, ""),
                setting("ping.count", "Cantidad", settings.pingCount, "sondas"),
                setting("ping.interval.ms", "Intervalo", settings.pingIntervalMs, "ms"),
                setting("ping.timeout.ms", "Tiempo de espera", settings.pingTimeoutMs, "ms"),
                setting("ping.family", "Familia IP", settings.pingFamily, ""))));
        groups.add(new SettingGroup("Traceroute", List.of(
                setting("traceroute.host", "Destino", settings.traceHost, ""),
                setting("traceroute.maxhops", "Máximo de saltos", settings.traceMaxHops, "saltos"),
                setting("traceroute.resolve", "Resolver nombres", yesNo(settings.traceResolve), ""),
                setting("traceroute.family", "Familia IP", settings.traceFamily, ""))));
        groups.add(new SettingGroup("Descubrimiento VPN", List.of(
                setting("topology.vpn.networks", "Redes remotas adicionales", settings.vpnNetworks, ""))));

        String server = Settings.bwLabel(settings.bwServer) + " [" + settings.bwServer + "]";
        groups.add(new SettingGroup("Ancho de banda", List.of(
                setting("bandwidth.server", "Servidor", server, ""),
                setting("bandwidth.duration.s", "Duración", settings.bwDurationSec, "s"),
                setting("bandwidth.retries", "Reintentos máximos", settings.bwRetries, "adicionales"),
                setting("bandwidth.family", "Familia IP", settings.bwFamily, ""),
                setting("bandwidth.custom.host", "Host personalizado", settings.bwCustomHost, ""),
                setting("bandwidth.custom.protocol", "Protocolo personalizado", settings.bwCustomProtocol, ""),
                setting("bandwidth.consent", "Pruebas automáticas autorizadas", yesNo(settings.bwConsent), ""),
                setting("bandwidth.lastrun.epoch.ms", "Última prueba automática", settings.bwLastRunAt, "epoch-ms"))));
        groups.add(new SettingGroup("Wi-Fi", List.of(
                setting("wifi.refresh.interval.s", "Intervalo de actualización", settings.wifiRefreshSeconds, "s"))));

        List<SettingValue> dns = new ArrayList<>();
        dns.add(setting("dns.hostname", "Nombre de host", settings.dnsHostname, ""));
        dns.add(setting("dns.records", "Registros", String.join(", ", settings.dnsRecords), ""));
        int resolverIndex = 1;
        for (Settings.Resolver resolver: settings.resolvers) {
            dns.add(setting("dns.resolver." + resolverIndex, "Resolver " + resolverIndex + " · " + resolver.name(),
                    resolver.ip(), ""));
            resolverIndex++;
        }
        groups.add(new SettingGroup("DNS", List.copyOf(dns)));
        groups.add(new SettingGroup("Doble pila / IPv6", List.of(
                setting("ipv6.targets", "Destinos efectivos", String.join(", ", settings.ipv6Targets()), ""),
                setting("ipv6.hosts", "Destinos adicionales", String.join(", ", settings.ipv6Hosts), ""))));

        Map<String, List<SettingValue>> timingGroups = new LinkedHashMap<>();
        for (Timing timing: Timing.values()) {
            timingGroups.computeIfAbsent(timing.group(), ignored -> new ArrayList<>()).add(
                    setting(timing.key(), timing.label(), settings.timing(timing), timing.unit()));
        }
        for (Map.Entry<String, List<SettingValue>> group: timingGroups.entrySet())
            groups.add(new SettingGroup(group.getKey(), List.copyOf(group.getValue())));
        return new EffectiveSettings(in.now(), List.copyOf(groups));
    }

    private static SettingValue setting(String key, String label, Object value, String unit) {
        return new SettingValue(key, label, value == null ? "" : String.valueOf(value), unit);
    }

    private static String yesNo(boolean value) {
        return value ? "sí" : "no";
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
