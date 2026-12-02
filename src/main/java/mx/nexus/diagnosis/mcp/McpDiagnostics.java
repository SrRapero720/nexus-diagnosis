package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.component.DnsCheck;
import mx.nexus.diagnosis.component.DnsGuard;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.IdentityProbe;
import mx.nexus.diagnosis.component.LanActions;
import mx.nexus.diagnosis.component.LanMonitor;
import mx.nexus.diagnosis.component.LinkLayer;
import mx.nexus.diagnosis.component.NatBehavior;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.PrinterDiagnosis;
import mx.nexus.diagnosis.component.RouterFingerprint;
import mx.nexus.diagnosis.component.SipAlg;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.TcpHealth;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.component.Tr064;
import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.component.Upnp;
import mx.nexus.diagnosis.component.WindowsEvents;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Family;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.mcp.McpTools.Args;
import mx.nexus.diagnosis.mcp.McpTools.Hints;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wifi;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.report.DiagnosisReport;
import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.config.NexusConfig.VPN;
import static mx.nexus.diagnosis.mcp.McpTools.ADAPTER;
import static mx.nexus.diagnosis.mcp.McpTools.CURSOR;
import static mx.nexus.diagnosis.mcp.McpTools.DETAIL;
import static mx.nexus.diagnosis.mcp.McpTools.LIMIT;
import static mx.nexus.diagnosis.mcp.McpTools.WAIT;
import static mx.nexus.diagnosis.mcp.McpTools.bool;
import static mx.nexus.diagnosis.mcp.McpTools.choice;
import static mx.nexus.diagnosis.mcp.McpTools.integer;
import static mx.nexus.diagnosis.mcp.McpTools.page;
import static mx.nexus.diagnosis.mcp.McpTools.params;
import static mx.nexus.diagnosis.mcp.McpTools.text;
import static mx.nexus.diagnosis.mcp.McpTools.time;

// DIAGNOSTICOS: ULTIMO RESULTADO DE CADA PRUEBA (O MEDICION BAJO DEMANDA SI NO HAY), CORRIDAS EXPLICITAS, PING, TRAZA,
// PUERTOS, WAKE-ON-LAN, ANCHO DE BANDA, IMPRESORAS, IDENTIFICACION DE EQUIPOS Y EVENTOS DE WINDOWS
final class McpDiagnostics {
    // RESUMEN CONCISO GENERICO: LISTAS RECORTADAS Y PROFUNDIDAD MAXIMA
    private static final int LIST_CAP = 8, DEPTH_CAP = 5;
    // PRUEBAS QUE ACEPTAN UN host DISTINTO DEL CONFIGURADO
    private static final Set<String> HOSTED = Set.of("dns", "dns-security", "pmtu", "ping", "trace");
    static final String FROZEN = "Monitoring runs in background mode: this result was measured earlier. Pass maxAgeS or run nexus_test_run to refresh it.";
    private static final List<Test> TESTS = tests();

    private McpDiagnostics() {}

    // ULTIMO RESULTADO RETENIDO Y CUANDO SE MIDIO (0 = SIN SELLO)
    record Cached(Object value, long at) {}

    // MEDICION BAJO DEMANDA DE UNA PRUEBA
    @FunctionalInterface
    interface Runner { Object run(McpTools tools, McpJobs.Job job, String host) throws Exception; }

    // PRUEBA: ID (EL DEL ARBOL CUANDO EXISTE), SI SE MIDE SOLA CUANDO FALTA, SU ULTIMO RESULTADO, SU MEDICION, CAMPOS QUE EL
    // RESUMEN CONCISO OMITE Y TOPE DE LISTAS (LA TRAZA CONSERVA TODOS SUS SALTOS)
    record Test(String id, boolean auto, Function<McpTools, Cached> cached, Runner run, Set<String> omit, int cap) {}

    static void register(McpTools tools) {
        List<String> ids = TESTS.stream().map(Test::id).toList();
        tools.read("nexus_result", "Last result of a test, measured on a job when missing or old.",
                Hints.READ_OPEN, params("test", choice("", ids), "maxAgeS", integer("", 0, 86_400), "detail", DETAIL), List.of("test"),
                args -> {
                    Test test = test(args.text("test", ""));
                    Cached cached = null;
                    try { cached = test.cached().apply(tools); }
                    catch (RuntimeException unavailable) {
                        // SIN DATO RETENIDO LEGIBLE LA PRUEBA SE MIDE BAJO DEMANDA
                    }
                    return answer(tools, test, cached, tools.controller.monitoring().mode() != Monitoring.Mode.FULL, args);
                });
        tools.read("nexus_test_run", "Measures a nexus_result test now on a job, host as target.",
                Hints.READ_OPEN, params("test", text(""), "host", text("")), List.of("test"),
                args -> {
                    Test test = test(args.text("test", ""));
                    if (test.run() == null) throw new IllegalArgumentException("Test " + test.id() + " has its own tool. Use nexus_bandwidth.");
                    if (args.has("host") && !HOSTED.contains(test.id())) throw new IllegalArgumentException("'host' does not apply to test " + test.id()
                            + ". It applies to " + String.join(", ", HOSTED) + ".");
                    return tools.reply(run(tools, test, args.text("host", "")), args.waitMs(0), false);
                });
        tools.read("nexus_windows_events", "Windows network event log entries newest first.",
                Hints.READ, params("category", text(""),
                        "level", choice("", "errors", "warnings", "all"), "detail", DETAIL, "limit", LIMIT, "cursor", CURSOR), List.of(),
                args -> windowsEvents(tools, args));
        tools.read("nexus_ping", "ICMP echoes on a job with loss, latency and jitter.",
                Hints.READ_OPEN, params("host", text(""), "adapter", ADAPTER, "family", choice("", "ipv4", "ipv6"), "count", integer("", 1, 100),
                        "intervalMs", integer("", 200, 10_000), "timeoutMs", integer("", 100, 10_000), "detail", DETAIL), List.of("host"),
                args -> ping(tools, args));
        tools.read("nexus_traceroute", "Traceroute on a job with per-hop RTT and loss.",
                Hints.READ_OPEN, params("host", text(""), "adapter", ADAPTER, "family", choice("", "ipv4", "ipv6"), "maxHops", integer("", 1, 64),
                        "resolveNames", bool(""), "detail", DETAIL), List.of(), args -> traceroute(tools, args));
        tools.read("nexus_port_scan", "TCP scan of an inventory or on-link address on a job.",
                Hints.ACTION, params("address", text(""), "adapter", ADAPTER, "firstPort", integer("", 1, 65_535), "lastPort", integer("", 1, 65_535)), List.of("address"), args -> portScan(tools, args));
        tools.read("nexus_wol", "Sends a Wake-on-LAN packet to an inventory device.",
                Hints.ACTION, params("device", text(""), "network", text(""), "mac", text("")), List.of("device"), args -> wol(tools, args));
        tools.read("nexus_bandwidth", "Bandwidth and bufferbloat test on a job (gigabytes).",
                Hints.ACTION_OPEN, params(), List.of(), args -> bandwidth(tools, args));
        tools.read("nexus_printers", "Inventory devices most likely to be printers first.",
                Hints.READ, params("network", text(""), "limit", LIMIT), List.of(), args -> printers(tools, args));
        tools.read("nexus_printer_diagnose", "Diagnoses an inventory printer on a job with advice.",
                Hints.READ, params("address", text(""), "adapter", ADAPTER, "detail", DETAIL), List.of("address"),
                args -> printer(tools, args));
        tools.read("nexus_device_identify", "Identifies an inventory device again on a job.",
                Hints.READ, params("device", text(""), "network", text("")), List.of("device"), args -> identify(tools, args));
    }

    // POLITICA DE nexus_result: RESULTADO RETENIDO SI EXISTE Y ES RECIENTE, SI NO SE MIDE BAJO DEMANDA (O SE EXPLICA COMO)
    static McpServer.Reply answer(McpTools tools, Test test, Cached cached, boolean frozen, Args args) throws InterruptedException {
        int maxAge = args.number("maxAgeS", -1);
        Long age = cached == null ? null : McpTools.ageS(cached.at());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("test", test.id());
        if (cached != null && cached.value() != null && (maxAge < 0 || age == null || age <= maxAge)) {
            out.put("at", time(cached.at())); out.put("ageS", age);
            out.put("result", shape(cached.value(), args.full(), test.omit(), test.cap(), 0));
            if (frozen) out.put("hint", FROZEN);
            return new McpServer.Reply(test.id() + " result" + (age == null ? "." : ", " + age + " s old."), out);
        }
        out.put("available", false);
        if (test.run() == null || !test.auto()) {
            out.put("hint", "No result yet. " + (test.run() == null ? "Run nexus_bandwidth to measure it." : "Run nexus_test_run {test:\"" + test.id() + "\"}."));
            return new McpServer.Reply("No " + test.id() + " result yet.", out);
        }
        McpServer.Reply job = tools.reply(run(tools, test, ""), args.waitMs(0), args.full());
        out.put("job", job.data());
        out.put("hint", (frozen ? "Monitoring runs in background mode, so " : "No recent result, so ") + "NeXus is measuring it now. Poll nexus_job {\"id\":\"" + job.data().get("id") + "\"}.");
        return new McpServer.Reply("Measuring " + test.id() + " on job " + job.data().get("id") + ".", out);
    }

    // CORRE LA PRUEBA EN UN TRABAJO CANCELABLE. SI YA HAY UNA CORRIDA DE ESA PRUEBA SE REUTILIZA
    static McpJobs.Job run(McpTools tools, Test test, String host) {
        McpJobs.Job running = tools.jobs.running(test.id());
        if (running != null && host.isEmpty()) return running;
        return tools.probe(test.id(), job -> test.run().run(tools, job, host), (raw, full) -> shape(raw, full, test.omit(), test.cap(), 0));
    }

    private static Test test(String id) {
        for (Test test: TESTS) if (test.id().equals(id)) return test;
        throw new IllegalArgumentException("Unknown test '" + McpJson.clean(id, 64) + "'. Tests: " + String.join(", ", TESTS.stream().map(Test::id).toList()) + ".");
    }

    // CATALOGO DE PRUEBAS CON SU RESULTADO RETENIDO Y SU MEDICION BAJO DEMANDA
    private static List<Test> tests() {
        List<Test> out = new ArrayList<>();
        out.add(new Test("nic", true, tools -> {
            DiagnosisReport.Hardware hardware = tools.controller.buildReport().hardware();
            return hardware == null || hardware.nic() == null ? null : new Cached(hardware.nic(), hardware.at());
        }, (tools, job, host) -> SystemInfo.hardware().primary(), Set.of("stats"), LIST_CAP));
        out.add(new Test("link", true, tools -> cached(tools.controller.monitoring().lastLink(), report -> report.at()),
                (tools, job, host) -> LinkLayer.capture(LinkLayer.DEFAULT_SAMPLE_MS), Set.of(), LIST_CAP));
        out.add(new Test("wifi", true, tools -> {
            DiagnosisReport.Hardware hardware = tools.controller.buildReport().hardware();
            return hardware == null || hardware.wifi() == null ? null : new Cached(hardware.wifi(), hardware.at());
        }, (tools, job, host) -> Wifi.capture(), Set.of("scan", "accessPoints"), LIST_CAP));
        out.add(new Test("lan", true, tools -> {
            DiagnosisReport.Lan lan = tools.controller.buildReport().lan();
            return lan == null ? null : new Cached(lan, lan.anomalies() == null ? 0 : lan.anomalies().at());
        }, (tools, job, host) -> {
            LanMonitor monitor = new LanMonitor();
            monitor.sample(AdapterFacts.capture(), Iphlp.ifStats(), Iphlp.interfaces(), Iphlp.neighbors(), System.nanoTime(), System.currentTimeMillis());
            Thread.sleep(LAN.nicSampleMs);
            return monitor.sample(AdapterFacts.capture(), Iphlp.ifStats(), Iphlp.interfaces(), Iphlp.neighbors(), System.nanoTime(), System.currentTimeMillis());
        }, Set.of(), LIST_CAP));
        out.add(new Test("router", true, tools -> cached(tools.controller.monitoring().lastRouter(), report -> report.at()), (tools, job, host) -> {
            Lan lan = lan();
            Monitoring monitoring = tools.controller.monitoring();
            return RouterFingerprint.inspect(lan.source(), lan.ifIndex(), lan.gateway(), null, monitoring.lastUpnp(), monitoring.lastTr064(), LAN.serviceMs);
        }, Set.of(), LIST_CAP));
        out.add(new Test("upnp", true, tools -> cached(tools.controller.monitoring().lastUpnp(), report -> report.at()), (tools, job, host) -> {
            Lan lan = lan();
            return Upnp.inspect(lan.source(), lan.gateway(), LAN.upnpMs);
        }, Set.of(), LIST_CAP));
        out.add(new Test("tr064", true, tools -> cached(tools.controller.monitoring().lastTr064(), report -> report.at()), (tools, job, host) -> {
            Lan lan = lan();
            return Tr064.inspect(lan.source(), lan.gateway(), LAN.serviceMs);
        }, Set.of(), LIST_CAP));
        out.add(new Test("identity", true, tools -> {
            DiagnosisReport.Identity identity = tools.controller.buildReport().identity();
            return identity == null ? null : new Cached(McpNetwork.identity(identity), identity.at());
        }, (tools, job, host) -> IdentityProbe.identity(), Set.of(), LIST_CAP));
        out.add(new Test("wan", true, tools -> {
            DiagnosisReport.WanAnalysis wans = tools.controller.buildReport().wans();
            return wans == null ? null : new Cached(Map.of("paths", wans.paths()), wans.at());
        }, (tools, job, host) -> Map.of("paths", tools.controller.diagnosis().validateWans(job::current)), Set.of(), LIST_CAP));
        out.add(new Test("dns", true, tools -> {
            DiagnosisReport.DnsChecks dns = tools.controller.buildReport().dnsChecks();
            return dns == null ? null : new Cached(dns, dns.at());
        }, (tools, job, host) -> {
            Draft config = Draft.current();
            String name = host.isEmpty() ? config.dns().hostname : host;
            Map<String, Object> results = new LinkedHashMap<>();
            for (Dns resolver: config.dns().resolvers) for (Ip server: resolver.servers()) {
                if (!job.current()) throw new InterruptedException();
                results.put(server.text(), DnsCheck.check(server, name, config.dns().records, TIMEOUTS.dnsMs));
                job.progress(Map.of("resolvers", results.size()));
            }
            return Map.of("hostname", name, "resolvers", results);
        }, Set.of(), LIST_CAP));
        out.add(new Test("dns-security", true, tools -> {
            DiagnosisReport.Dns dns = tools.controller.buildReport().dns();
            return dns == null ? null : new Cached(dns, dns.at());
        }, (tools, job, host) -> {
            Draft config = Draft.current();
            return Map.of("resolvers", DnsGuard.sweep(config.dns().resolvers, host.isEmpty() ? config.dns().hostname : host, true, TIMEOUTS.dnsMs));
        }, Set.of("stamp"), LIST_CAP));
        out.add(new Test("tls", true, tools -> {
            DiagnosisReport.Interference interference = tools.controller.buildReport().interference();
            if (interference == null) return null;
            Map<String, Object> tls = new LinkedHashMap<>();
            tls.put("overall", interference.tlsOverall()); tls.put("text", interference.tlsText()); tls.put("severity", interference.tlsSeverity());
            tls.put("flaggedHosts", interference.flaggedHosts()); tls.put("chains", interference.chains());
            return new Cached(tls, interference.at());
        }, (tools, job, host) -> TlsInspect.inspect(RootStore.audit()), Set.of("leafIssuerOrg", "topSubject", "topIssuer", "notBefore", "cipher"), LIST_CAP));
        out.add(new Test("roots", true, tools -> {
            DiagnosisReport.Interference interference = tools.controller.buildReport().interference();
            return interference == null || interference.roots() == null ? null : new Cached(interference.roots(), interference.at());
        }, (tools, job, host) -> RootStore.audit(), Set.of("all", "outsideBaseline", "spki", "thumbprint"), LIST_CAP));
        out.add(new Test("deep", true, tools -> {
            DiagnosisReport.Interference interference = tools.controller.buildReport().interference();
            return interference == null || interference.deep() == null ? null : new Cached(interference.deep(), interference.deep().at());
        }, (tools, job, host) -> DeepDiagnosis.run(Draft.current().deep()), Set.of("dhcp"), LIST_CAP));
        out.add(new Test("ping", true, tools -> {
            DiagnosisReport.Ping ping = tools.controller.buildReport().ping();
            return ping == null ? null : new Cached(ping, ping.at());
        }, (tools, job, host) -> {
            Draft config = Draft.current();
            return echoes(job, host.isEmpty() ? config.ping().host : host, null, config.ping().family == Family.IPv6, 10, 1_000, config.ping().timeoutMs);
        }, Set.of("series", "samples"), LIST_CAP));
        out.add(new Test("trace", true, tools -> {
            DiagnosisReport.Trace trace = tools.controller.buildReport().trace();
            return trace == null ? null : new Cached(Map.of("host", trace.host(), "family", String.valueOf(trace.family()), "legs", legs(trace.legs(), false)), trace.at());
        }, (tools, job, host) -> {
            Draft config = Draft.current();
            String target = host.isEmpty() ? config.trace().host : host;
            return Map.of("host", target, "legs", legs(Traceroute.path(target, config.trace().maxHops, config.trace().resolve, false, -1,
                    legs -> job.progress(Map.of("hops", legs.stream().mapToInt(leg -> leg.hops().size()).sum()))), false));
        }, Set.of(), 64));
        out.add(new Test("pmtu", true, tools -> {
            DiagnosisReport.Pmtu pmtu = tools.controller.buildReport().pmtu();
            return pmtu == null ? null : new Cached(pmtu, pmtu.at());
        }, (tools, job, host) -> Pmtu.discover(host.isEmpty() ? Draft.current().trace().host : host), Set.of(), LIST_CAP));
        out.add(new Test("nat", true, tools -> cached(tools.controller.monitoring().lastNat(), report -> report.at()),
                (tools, job, host) -> NatBehavior.measure(TIMEOUTS.natMs), Set.of(), LIST_CAP));
        out.add(new Test("sip-alg", true, tools -> cached(tools.controller.monitoring().lastSipAlg(), report -> report.at()),
                (tools, job, host) -> SipAlg.measure(TIMEOUTS.sipMs), Set.of(), LIST_CAP));
        out.add(new Test("tcp", true, tools -> cached(tools.controller.monitoring().lastTcp(), report -> report.at()),
                (tools, job, host) -> TcpHealth.sample(TcpHealth.DEFAULT_WINDOW_MS, TcpHealth.DEFAULT_FLOWS), Set.of(), 5));
        out.add(new Test("bandwidth", false, tools -> {
            DiagnosisReport report = tools.controller.buildReport();
            if (report.bandwidth() == null && report.bufferbloat() == null) return null;
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("bandwidth", report.bandwidth()); value.put("bufferbloat", report.bufferbloat());
            return new Cached(value, report.bandwidth() != null ? report.bandwidth().at() : report.bufferbloat().at());
        }, null, Set.of(), LIST_CAP));
        out.add(new Test("dual-stack", true, tools -> {
            DiagnosisReport.DualStack dual = tools.controller.buildReport().dualStack();
            return dual == null ? null : new Cached(dual, dual.at());
        }, (tools, job, host) -> {
            Adapter selected = Diagnostics.selected(AdapterFacts.capture());
            Eyeballs.Report eyes = Eyeballs.run(selected != null && selected.hasGlobalV6());
            return Map.of("assessment", DualStack.assess(selected, eyes), "eyeballs", eyes);
        }, Set.of(), LIST_CAP));
        out.add(new Test("events", true, tools -> cached(tools.controller.monitoring().lastEvents(), report -> report.at()),
                (tools, job, host) -> WindowsEvents.read(WindowsEvents.DEFAULT_WINDOW_MS, WindowsEvents.DEFAULT_PER_CHANNEL), Set.of("message"), 5));
        out.add(new Test("topology", true, tools -> {
            Computer computer = tools.controller.computerSnapshot();
            return computer.observedAt() <= 0 ? null : new Cached(topology(computer), computer.observedAt());
        }, (tools, job, host) -> {
            NetworkDiagnosis diagnosis = tools.controller.diagnosis();
            for (boolean local: new boolean[]{true, false}) {
                NetworkDiagnosis.Discovery discovery = diagnosis.discover(local, job::current);
                if (discovery == null || !job.current()) throw new IllegalStateException("The network changed during discovery. Retry.");
                diagnosis.publish(discovery.subnets(), discovery.adapters(), Ras.connections(), SystemInfo.hostName());
            }
            return topology(diagnosis.snapshot());
        }, Set.of(), LIST_CAP));
        return List.copyOf(out);
    }

    private static <T> Cached cached(T value, Function<T, Long> at) {
        return value == null ? null : new Cached(value, at.apply(value));
    }

    // RESUMEN DE LA TOPOLOGIA: REVISION, TRAMOS POR CLASE Y DISPOSITIVOS
    private static Map<String, Object> topology(Computer computer) {
        Map<String, Integer> kinds = new LinkedHashMap<>();
        int devices = 0;
        for (Computer.Link link: computer.adapters()) for (Segment segment: link.networks()) {
            kinds.merge(McpTools.name(segment.kind()), 1, Integer::sum);
            devices += segment.devices().size();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revision", computer.revision()); out.put("segments", kinds); out.put("devices", devices);
        out.put("hint", "Read the segments with nexus_networks and the devices with nexus_devices.");
        return out;
    }

    // ENTRADAS LAN DEL ADAPTADOR DE PRUEBAS: ORIGEN IPV4, PUERTA DE ENLACE E INTERFAZ
    private record Lan(Ip source, Ip gateway, int ifIndex) {}

    private static Lan lan() {
        Adapter nic = Diagnostics.selected(AdapterFacts.capture());
        Ip gateway = nic == null ? null : nic.gatewayV4();
        Ip source = gateway == null ? null : nic.localV4(gateway);
        if (source == null) throw new IllegalStateException("The test adapter has no IPv4 gateway, so the router cannot be probed.");
        return new Lan(source, gateway, nic.ifIndex());
    }

    private static McpServer.Reply windowsEvents(McpTools tools, Args args) {
        EventReport report = tools.controller.monitoring().lastEvents();
        // SIN LECTURA DEL MONITOREO (MODO INACTIVO) SE LEEN LOS CANALES AHORA: DE 0.2 A 2 s
        if (report == null) report = WindowsEvents.read(WindowsEvents.DEFAULT_WINDOW_MS, WindowsEvents.DEFAULT_PER_CHANNEL);
        String category = args.text("category", ""), level = args.text("level", "all");
        List<String> categories = Arrays.stream(EventReport.Category.values()).map(McpTools::name).toList();
        if (!category.isEmpty() && !categories.contains(category))
            throw new IllegalArgumentException("Unknown category. Use one of: " + String.join(", ", categories) + ".");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (EventReport.Event event: report.events()) {
            if (!category.isEmpty() && !category.equals(McpTools.name(event.category()))) continue;
            if (level.equals("errors") && !event.error() || level.equals("warnings") && event.level() > 3) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("at", time(event.at()));
            row.put("level", switch (event.level()) { case 1 -> "critical"; case 2 -> "error"; case 3 -> "warning"; default -> "info"; });
            row.put("category", McpTools.name(event.category())); row.put("provider", event.provider()); row.put("id", event.id());
            if (event.incident()) row.put("incident", true);
            row.put("explanation", event.explanation());
            if (args.full()) row.put("message", event.message());
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("state", McpTools.state(report.state())); out.put("verdict", report.verdict());
        List<Map<String, Object>> counts = new ArrayList<>();
        for (EventReport.Count count: report.counts()) if (count.total() > 0)
            counts.add(Map.of("category", McpTools.name(count.category()), "total", count.total(), "errors", count.errors(), "lastHour", count.lastHour()));
        out.put("counts", counts);
        out.putAll(page(rows, args));
        return new McpServer.Reply(rows.size() + " Windows network events.", out);
    }

    private static McpServer.Reply ping(McpTools tools, Args args) throws Exception {
        Draft config = Draft.current();
        String host = args.text("host", "");
        Adapter nic = args.has("adapter") ? McpTools.adapter(AdapterFacts.capture(), args.text("adapter", "")) : null;
        boolean v6 = args.text("family", "ipv4").equals("ipv6");
        int count = args.number("count", 4), interval = args.number("intervalMs", 1_000), timeout = args.number("timeoutMs", config.ping().timeoutMs);
        McpJobs.Job job = tools.probe("ping", running -> echoes(running, host, nic, v6, count, interval, timeout),
                (raw, full) -> shape(raw, full, Set.of("samples"), LIST_CAP, 0));
        return tools.reply(job, args.waitMs(Math.min(McpTools.WAIT_MAX_S, (count * interval + timeout) / 1_000 + 1)), args.full());
    }

    // SERIE DE ECOS CON SUS ESTADISTICAS. UN ADAPTADOR FIJADO QUE CAMBIA DE INDICE CORTA LA SERIE EN LUGAR DE USAR OTRO
    static Map<String, Object> echoes(McpJobs.Job job, String host, Adapter nic, boolean v6, int count, int interval, int timeout) throws Exception {
        List<Double> samples = new ArrayList<>();
        double jitter = 0, prior = -1, min = Double.NaN, max = Double.NaN, sum = 0;
        int sent = 0, received = 0;
        Ip address = null;
        for (int i = 0; i < count; i++) {
            if (!job.current()) throw new InterruptedException();
            if (nic != null && AdapterFacts.capture().nics().stream().noneMatch(item -> item.guid().equals(nic.guid()) && item.ifIndex() == nic.ifIndex()))
                throw new IllegalStateException("The selected adapter changed during the ping. Retry.");
            PingProbe.Result result = nic == null ? PingProbe.measure(host, v6, timeout, false) : PingProbe.measure(host, v6, nic.ifIndex(), timeout);
            if (result.address() != null) address = result.address();
            if (result.sent()) sent++;
            samples.add(result.rtt() >= 0 ? McpTools.round(result.rtt(), 2) : -1);
            if (result.rtt() >= 0) {
                received++;
                sum += result.rtt();
                min = Double.isNaN(min) ? result.rtt() : Math.min(min, result.rtt());
                max = Double.isNaN(max) ? result.rtt() : Math.max(max, result.rtt());
                if (prior >= 0) jitter += Math.abs(result.rtt() - prior);
                prior = result.rtt();
            }
            job.progress(Map.of("sent", i + 1, "of", count));
            if (i + 1 < count) Thread.sleep(interval);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("host", host); out.put("address", address);
        if (nic != null) out.put("adapter", nic.friendly());
        out.put("sent", sent); out.put("received", received);
        out.put("lossPct", sent == 0 ? null : McpTools.round(100.0 * (sent - received) / sent, 1));
        out.put("minMs", McpTools.round(min, 2)); out.put("avgMs", received == 0 ? null : McpTools.round(sum / received, 2));
        out.put("maxMs", McpTools.round(max, 2)); out.put("jitterMs", received < 2 ? null : McpTools.round(jitter / (received - 1), 2));
        out.put("samples", samples);
        return out;
    }

    private static McpServer.Reply traceroute(McpTools tools, Args args) throws Exception {
        Draft config = Draft.current();
        String host = args.text("host", config.trace().host);
        Adapter nic = args.has("adapter") ? McpTools.adapter(AdapterFacts.capture(), args.text("adapter", "")) : null;
        boolean v6 = args.text("family", "ipv4").equals("ipv6");
        int hops = args.number("maxHops", config.trace().maxHops);
        boolean resolve = args.flag("resolveNames", config.trace().resolve);
        McpJobs.Job job = tools.probe("traceroute", running -> Map.of("host", host, "legs", Traceroute.path(host, hops, resolve, v6, nic == null ? -1 : nic.ifIndex(),
                legs -> running.progress(Map.of("hops", legs.stream().mapToInt(leg -> leg.hops().size()).sum())))),
                (raw, full) -> {
                    Map<String, Object> value = McpServer.object(raw);
                    @SuppressWarnings("unchecked") List<Traceroute.Leg> legs = (List<Traceroute.Leg>) value.get("legs");
                    return Map.of("host", value.get("host"), "legs", legs(legs, full));
                });
        return tools.reply(job, args.waitMs(McpTools.WAIT_MAX_S), args.full());
    }

    // TRAMOS DE UNA TRAZA: CADA SALTO CON SU IP, NOMBRE, MEDIA Y PERDIDA. COMPLETO AÑADE CADA RTT
    static List<Map<String, Object>> legs(List<Traceroute.Leg> legs, boolean full) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Traceroute.Leg leg: legs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", leg.kind()); row.put("label", leg.label()); row.put("target", leg.target()); row.put("source", leg.source());
            if (leg.detail() != null && !leg.detail().isEmpty()) row.put("detail", leg.detail());
            List<Map<String, Object>> hops = new ArrayList<>();
            for (Hop hop: leg.hops()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("n", hop.n()); item.put("ip", hop.ip());
                if (hop.host() != null && !hop.host().isEmpty()) item.put("host", hop.host());
                if (hop.ok()) item.put("avgMs", McpTools.round(hop.mean(), 1));
                if (hop.lost() > 0) item.put("lost", hop.lost());
                if (full) item.put("rtts", hop.rtts());
                hops.add(item);
            }
            row.put("hops", hops);
            out.add(row);
        }
        return out;
    }

    private static McpServer.Reply portScan(McpTools tools, Args args) throws Exception {
        Computer computer = tools.controller.computerSnapshot();
        Adapter.Snapshot facts = AdapterFacts.capture();
        Adapter nic = args.has("adapter") ? McpTools.adapter(facts, args.text("adapter", "")) : null;
        Ip address = McpNetwork.ip(args.text("address", ""));
        target(computer, facts, nic, address);
        int first = args.number("firstPort", 1), last = args.number("lastPort", 1_024);
        if (first > last) throw new IllegalArgumentException("'firstPort' must not be greater than 'lastPort'.");
        int index = nic == null ? -1 : nic.ifIndex();
        List<Ip> observed = new ArrayList<>();
        for (Computer.Link link: computer.adapters()) if (index < 0 || link.adapter().ifIndex() == index)
            for (Segment segment: link.networks()) for (Device device: segment.devices()) observed.add(device.ip());
        List<Prefix> networks = new ArrayList<>();
        for (Adapter adapter: facts.nics()) if (adapter.up() && (index < 0 || adapter.ifIndex() == index))
            for (AssignedIp assigned: adapter.unicastV4()) networks.add(assigned.network());
        PortScanner.Scope scope = new PortScanner.Scope(observed, networks, index);
        String invalid = PortScanner.validate(address, scope, first, last);
        if (invalid != null) throw new IllegalArgumentException(invalid);
        tools.throttle(args);
        McpJobs.Job job = tools.probe("port_scan", running -> {
            List<Integer> open = Collections.synchronizedList(new ArrayList<>());
            try (PortScanner scanner = new PortScanner(); PortScanner.Handle handle = scanner.scan(address, scope, first, last, LAN.portMs, result -> {
                if (result.status() == PortScanner.Status.OPEN) open.add(result.port());
                running.progress(Map.of("open", open.size()));
            })) {
                PortScanner.Summary summary = handle.completion().get();
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("address", address); result.put("tested", summary.tested()); result.put("closed", summary.closed());
                result.put("errors", summary.errors()); result.put("cancelled", summary.cancelled());
                synchronized (open) { result.put("open", open.stream().sorted().toList()); }
                return result;
            }
        }, (raw, full) -> raw);
        return tools.reply(job, args.waitMs(5), false);
    }

    private static McpServer.Reply wol(McpTools tools, Args args) {
        McpNetwork.Found found = McpNetwork.find(tools.controller.computerSnapshot(), args.text("device", ""), args.text("network", ""));
        Mac mac = args.has("mac") ? Mac.parse(args.text("mac", "")) : found.device().mac();
        if (mac == null || !mac.unicast()) throw new IllegalArgumentException("The device has no known unicast MAC. Pass mac with its address (AA:BB:CC:DD:EE:FF).");
        LanActions.WakeResult result = LanActions.wakeOnLan(mac, LanActions.wakeRoute(AdapterFacts.capture(), found.segment().interfaceIndex(),
                found.device().ip(), VPN.cidrs()));
        return new McpServer.Reply(result.sent() ? "Magic packet sent." : "Magic packet not sent: " + result.reason(), Map.of("sent", result.sent(), "reason", result.reason()));
    }

    private static McpServer.Reply bandwidth(McpTools tools, Args args) throws Exception {
        McpJobs.Job job = tools.probe("bandwidth", running -> {
            McpTools.fx(() -> {
                if (tools.controller.busy()) throw new IllegalStateException(McpTools.BUSY);
                tools.controller.runBandwidth();
                if (!tools.controller.bandwidthRunning()) throw new IllegalStateException("The bandwidth test did not start. Finish adapter changes first.");
                return true;
            });
            boolean completed = false;
            try {
                while (tools.controller.bandwidthRunning()) {
                    if (!running.current()) throw new InterruptedException();
                    Thread.sleep(250);
                }
                completed = true;
            } finally {
                // CANCELAR EL TRABAJO TAMBIEN CIERRA LA PRUEBA REAL ANTES DE TERMINAR
                if (!completed) {
                    boolean interrupted = Thread.interrupted();
                    try {
                        McpTools.fx(() -> { tools.controller.cancelBandwidth(); return true; });
                        while (tools.controller.bandwidthRunning()) Thread.sleep(25);
                    } finally { if (interrupted) Thread.currentThread().interrupt(); }
                }
            }
            DiagnosisReport report = tools.controller.buildReport();
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("bandwidth", report.bandwidth()); result.put("bufferbloat", report.bufferbloat());
            return result;
        }, (raw, full) -> raw);
        return tools.reply(job, args.waitMs(0), false);
    }

    private static McpServer.Reply printers(McpTools tools, Args args) {
        Computer computer = tools.controller.computerSnapshot();
        String network = args.text("network", "");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Ip ip: PrinterDiagnosis.candidates(computer, network.isEmpty() ? null : network)) {
            if (rows.size() >= args.limit()) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ip", ip);
            for (Computer.Link link: computer.adapters()) for (Segment segment: link.networks()) for (Device device: segment.devices())
                if (device.addresses().stream().anyMatch(ip::same)) {
                    row.put("network", segment.id());
                    if (!device.name().isEmpty()) row.put("name", device.name());
                    row.put("kind", McpTools.name(device.kind()));
                    if (!device.vendor().isEmpty()) row.put("vendor", device.vendor());
                }
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("items", rows);
        if (rows.isEmpty()) out.put("hint", "No devices in the inventory. Run nexus_test_run {test:\"topology\"} first.");
        return new McpServer.Reply(rows.size() + " printer candidates.", out);
    }

    private static McpServer.Reply printer(McpTools tools, Args args) throws Exception {
        Computer computer = tools.controller.computerSnapshot();
        Adapter.Snapshot facts = AdapterFacts.capture();
        Adapter nic = args.has("adapter") ? McpTools.adapter(facts, args.text("adapter", "")) : null;
        Ip address = McpNetwork.ip(args.text("address", ""));
        // SOLO EQUIPOS DEL INVENTARIO (LOS MISMOS QUE OFRECE nexus_printers): NUNCA UNA DIRECCION ELEGIDA POR EL AGENTE
        if (PrinterDiagnosis.candidates(computer, null).stream().noneMatch(address::same))
            throw new IllegalArgumentException("Target " + address + " is not a device of the NeXus inventory. List targets with nexus_printers.");
        tools.throttle(args);
        McpJobs.Job job = tools.probe("printer_diagnose", running -> {
            Diagnostics.Source source = Diagnostics.source(AdapterFacts.capture(), address.inet(), nic == null ? -1 : nic.ifIndex());
            return PrinterDiagnosis.run(address, Ip.of(source.address()), source.interfaceIndex(), running::current);
        }, (raw, full) -> full ? raw : printer((PrinterReport) raw));
        return tools.reply(job, args.waitMs(McpTools.WAIT_MAX_S), args.full());
    }

    // RESUMEN DE UNA IMPRESORA: IDENTIDAD, ESTADO, CONSUMIBLES, PROTOCOLOS Y LAS CINCO RECOMENDACIONES MAS GRAVES
    static Map<String, Object> printer(PrinterReport report) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("target", report.target()); out.put("vendor", report.vendor()); out.put("model", report.model()); out.put("name", report.name());
        out.put("state", McpTools.state(report.state())); out.put("status", report.status());
        if (!report.alerts().isEmpty()) out.put("alerts", report.alerts().subList(0, Math.min(8, report.alerts().size())));
        out.put("supplies", report.supplies().stream().map(supply -> Map.of("name", supply.name(), "level", supply.level())).toList());
        out.put("probes", report.probes().stream().map(probe -> Map.of("protocol", probe.protocol(), "port", probe.port(), "state", McpTools.state(probe.state()))).toList());
        out.put("advice", report.advice().stream().limit(5).map(advice -> Map.of("severity", McpTools.state(advice.severity()), "text", advice.text())).toList());
        return out;
    }

    private static McpServer.Reply identify(McpTools tools, Args args) throws Exception {
        McpNetwork.Found found = McpNetwork.find(tools.controller.computerSnapshot(), args.text("device", ""), args.text("network", ""));
        if (found.device().ip().v6() && found.device().ip().scope() == Ip.Scope.GLOBAL)
            throw new IllegalArgumentException("Global IPv6 devices cannot be probed. Use its IPv4 or link-local address.");
        tools.throttle(args);
        McpJobs.Job job = tools.probe("device_identify", running -> tools.controller.diagnosis().inspect(found.segment(), found.device(), AdapterFacts.capture()),
                (raw, full) -> shape(raw, full, Set.of(), LIST_CAP, 0));
        return tools.reply(job, args.waitMs(McpTools.WAIT_MAX_S), false);
    }

    // OBJETIVO DE UN SONDEO INTRUSIVO: DISPOSITIVO DEL INVENTARIO O DIRECCION DE UNA RED DEL ADAPTADOR, NUNCA IPV6 GLOBAL
    // NI UNA DIRECCION PUBLICA, DE MULTIDIFUSION O DEL PROPIO EQUIPO
    static void target(Computer computer, Adapter.Snapshot facts, Adapter nic, Ip address) {
        Ip.Scope scope = address.scope();
        if (address.v6() && scope == Ip.Scope.GLOBAL || scope == Ip.Scope.MULTICAST || scope == Ip.Scope.LOOPBACK || scope == Ip.Scope.UNSPECIFIED)
            throw new IllegalArgumentException("Probes only accept LAN devices: global IPv6, multicast, loopback and unspecified addresses are refused.");
        boolean inventory = false;
        for (Computer.Link link: computer.adapters()) {
            if (nic != null && !link.adapter().guid().equals(nic.guid())) continue;
            for (Segment segment: link.networks()) for (Device device: segment.devices()) inventory |= device.addresses().stream().anyMatch(address::same);
        }
        boolean onLink = false;
        if (facts != null) for (Adapter adapter: facts.nics()) {
            if (!adapter.up() || nic != null && !adapter.guid().equals(nic.guid())) continue;
            for (AssignedIp assigned: adapter.addresses()) onLink |= assigned.network().contains(address);
        }
        if (!inventory && !onLink) throw new IllegalArgumentException("Target " + address + " is neither a device of the NeXus inventory nor an address on a "
                + "network of " + (nic == null ? "an active adapter" : nic.friendly()) + ". List targets with nexus_devices.");
        if (!inventory && scope == Ip.Scope.GLOBAL)
            throw new IllegalArgumentException("Public addresses are only probed when they belong to a device of the NeXus inventory.");
    }

    // UTILITY

    // FORMA CONCISA GENERICA DE UN RESULTADO: RECORDS COMO MAPAS SIN NULOS NI CAMPOS OMITIDOS, LISTAS RECORTADAS CON SU TOTAL
    // Y PROFUNDIDAD ACOTADA. CON full EL RESULTADO VIAJA COMPLETO
    static Object shape(Object value, boolean full, Set<String> omit, int cap, int depth) {
        if (full || value == null) return value;
        if (value instanceof Instant instant) return instant.toString();
        if (value.getClass().isRecord()) {
            Map<String, Object> fields = new LinkedHashMap<>();
            for (RecordComponent component: value.getClass().getRecordComponents()) {
                if (omit.contains(component.getName())) continue;
                try { fields.put(component.getName(), component.getAccessor().invoke(value)); }
                catch (ReflectiveOperationException failure) { throw new IllegalStateException("Cannot read " + component, failure); }
            }
            return shape(fields, false, omit, cap, depth);
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (var entry: map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                Object item = entry.getValue();
                if (item == null || omit.contains(key)) continue;
                if (depth >= DEPTH_CAP && (item instanceof Map<?, ?> || item instanceof Collection<?> || item.getClass().isRecord())) continue;
                if (item instanceof Collection<?> list && list.size() > cap) out.put(key + "Total", list.size());
                out.put(key, shape(item, false, omit, cap, depth + 1));
            }
            return out;
        }
        if (value instanceof Collection<?> list) {
            List<Object> out = new ArrayList<>();
            for (Object item: list) {
                if (out.size() >= cap) break;
                out.add(shape(item, false, omit, cap, depth + 1));
            }
            return out;
        }
        return value;
    }
}
