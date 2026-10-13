package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.DnsCheck;
import mx.nexus.diagnosis.component.DnsGuard;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.IdentityProbe;
import mx.nexus.diagnosis.component.LanActions;
import mx.nexus.diagnosis.component.LanMonitor;
import mx.nexus.diagnosis.component.LocalLoad;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.ServiceProbe;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import javafx.application.Platform;
import javafx.stage.Stage;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Entry;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Holder;
import mx.nexus.diagnosis.config.NexusConfig.Ping;
import mx.nexus.diagnosis.nativebridge.*;
import mx.nexus.diagnosis.ui.DiagnosisController;
import mx.nexus.diagnosis.ui.dialogs.IpConfigDialog;
import mx.nexus.diagnosis.ui.screens.LoadTestScreen;
import mx.nexus.diagnosis.data.Adapter;
import java.lang.reflect.ParameterizedType;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static mx.nexus.diagnosis.config.NexusConfig.GROUPS;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.mcp.McpServer.object;

public final class McpTools implements McpServer.Toolset {
    private final DiagnosisController controller;
    private final McpJobs jobs = new McpJobs();
    private final Map<String, Map<String, Object>> definitions = new LinkedHashMap<>();
    private final LanMonitor lan = new LanMonitor();
    private boolean mutation;

    public McpTools(DiagnosisController controller) {
        this.controller = controller;
        define("nexus_status", "Read compact window/network/job status. detail=true includes the full adapter and canonical inventory. Prefer nexus_network for filtered evidence.", true,
                Map.of("detail", bool()), List.of());
        define("nexus_network", "Read network evidence without probing. Filter by adapter GUID, networkId, exact address or IP family. Defaults to 50 items; use nextOffset until null. detail includes adapter facts/device evidence. Adapter addresses carry scope, origin, duplicate, preferred and interfaceMtu; IPs, MACs and prefixes are canonical strings (route destination is \"network/length\"). Wans pair a private route hop (null when unobserved) with the public IP the WAN validator confirmed on the same flow and its validatedAt; public IPs are not physical port counts. Revisions can change between pages.", true,
                Map.of("view", choice("summary", "adapters", "routes", "neighbors", "tunnels", "networks", "devices", "wans", "paths", "interfaces", "counters"),
                        "guid", text(), "networkId", text(), "address", text(), "family", choice("any", "ipv4", "ipv6"),
                        "upOnly", bool(), "detail", bool(), "offset", integer(0, 1000000), "limit", integer(1, 200)), List.of());
        define("nexus_results", "Read one diagnostic report section (default meta). section=all returns the full report. Network inventory is available through nexus_network; jobs through nexus_job.", true,
                Map.of("section", choice("all", "meta", "identity", "wans", "localConfig", "ping", "trace", "bufferbloat", "bandwidth", "pmtu",
                        "dualStack", "hardware", "lan", "dnsChecks", "dns", "interference", "topology", "portScan", "settings", "events", "log")), List.of());
        define("nexus_settings", "Read Nexus settings grouped like settings.toml. Each id (group.field) has label, value, unit and limits (min/max for integers, minItems/maxItems for lists, choices for enums). Filter by section (group) and optional ids. Diagnostic resolvers are distinct from adapter DNS.", true,
                Map.of("section", choice(Stream.concat(Stream.of("all"), GROUPS.stream().map(Group::name)).toArray(String[]::new)),
                        "keys", Map.of("type", "array", "items", text(), "maxItems", 128)), List.of());
        define("nexus_configure", "Validate and change Nexus settings in the running window. values maps ids returned by nexus_settings (group.field) to new values of the same JSON type; dns.resolvers takes [{name, servers: [IP literal, ...]}] (tls and description are derived and ignored). persist=true saves settings.toml and waits for the write; the result reports persisted. Defaults to false.", false,
                Map.of("values", Map.of("type", "object"), "persist", bool()), List.of("values"));
        define("nexus_ping", "Start IPv4/IPv6 ICMP samples with latency/loss/jitter. Optional guid selects a stable source adapter; omitted uses Auto. A vanished/missing family never falls back to another adapter. Poll nexus_job.", true,
                Map.of("host", text(), "guid", text(), "ipv6", bool(), "count", integer(1, 10000), "timeoutMs", integer(100, 60000), "intervalMs", integer(200, 3600000)), List.of("host"));
        define("nexus_traceroute", "Trace by optional adapter guid (omitted=Auto). VPN results contain separate carrier and tunnel legs, each with its own source/TTL; unknown outer endpoints remain explicit. Poll nexus_job.", true,
                Map.of("host", text(), "guid", text(), "ipv6", bool(), "maxHops", integer(1, 255), "resolveNames", bool()), List.of("host"));
        define("nexus_device", "Identify one device via its adapter (PTR/NBNS, reported MAC, vendor, IPP/SNMP/HTTP), or send Wake-on-LAN. Wake requires an observed or supplied unicast MAC and confirms submission only. Poll nexus_job.", false,
                Map.of("action", choice("identify", "wake"), "guid", text(), "address", text(), "mac", text()), List.of("action", "guid", "address"));
        define("nexus_evaluate", "Run a diagnostic job. host applies to DNS/PMTU; guid applies to ports/service. Other kinds use saved settings; irrelevant parameters are rejected. ports requires an observed/private on-link address; service requires guid/address; asn requires address. bandwidth/bufferbloat runs the dashboard test once with the saved server settings.", false,
                Map.of("kind", choice("dns", "dns_security", "dual_stack", "pmtu", "hardware", "wifi", "identity", "wan", "lan", "interference", "tls", "roots", "proxy", "services", "deep", "topology_local", "topology_upstream", "ports", "service", "asn", "bandwidth", "bufferbloat"),
                        "host", text(), "address", text(), "guid", text(), "firstPort", integer(1, 65535), "lastPort", integer(1, 65535)), List.of("kind"));
        define("nexus_job", "Read retained jobs or poll/cancel one. Cancellation is complete only when state becomes cancelled. Failed jobs include the real error.", false,
                Map.of("id", text(), "cancel", bool()), List.of());
        define("nexus_mode", "Read or switch the actual window: diagnosis or load. Entering a tool pauses normal diagnostics; returning resumes them.", false,
                Map.of("mode", choice("diagnosis", "load")), List.of());
        define("nexus_load", "List eligible local adapters, start/stop or change the actual window's bounded broadcast load. Levels LOW/MEDIUM/HIGH/MAX. Continuous until stop/window close/link loss. Not a maximum bandwidth test.", false,
                Map.of("action", choice("status", "plans", "start", "level", "stop"), "guid", text(), "level", choice("LOW", "MEDIUM", "HIGH", "MAX")), List.of("action"));
        define("nexus_adapter", "Inspect an adapter, read driver properties, apply validated IP/DNS changes, edit advanced driver settings with expected values, or revert the last signed IP snapshot. Writes run in the elevated helper and can interrupt connectivity. configure accepts ipv4={dhcp,address,prefix,gateway}, dns=[IP...] (empty means automatic), ipv6={observed,prefix,suffix,gateway,metric}, temporaryAddresses=boolean. driver_set accepts deviceId, changes=[{key,expected:[text],values:[text]}], restart.", false,
                Map.of("action", choice("inspect", "driver", "configure", "driver_set", "revert"), "guid", text(), "changes", Map.of("type", "object")), List.of("action", "guid"));
        define("nexus_window", "Show, focus or minimize the Nexus window, switch the diagnosis view (network or security), or read its title, view and dimensions.", false,
                Map.of("action", choice("status", "show", "minimize"), "view", choice("network", "security")), List.of());
    }

    private void define(String name, String description, boolean readOnly, Map<String, Object> properties, List<String> required) {
        definitions.put(name, Map.of("name", name, "description", description,
                "inputSchema", Map.of("type", "object", "properties", properties, "required", required, "additionalProperties", false),
                "annotations", Map.of("readOnlyHint", readOnly, "destructiveHint", !readOnly, "idempotentHint", false, "openWorldHint", true)));
    }

    private static Map<String, Object> text() { return Map.of("type", "string", "maxLength", 2048); }
    private static Map<String, Object> bool() { return Map.of("type", "boolean"); }
    private static Map<String, Object> integer(int min, int max) { return Map.of("type", "integer", "minimum", min, "maximum", max); }
    private static Map<String, Object> choice(String... values) { return Map.of("type", "string", "enum", List.of(values)); }

    @Override public List<Map<String, Object>> list() { return List.copyOf(definitions.values()); }

    @Override public synchronized Object call(String name, Map<String, Object> args) throws Exception {
        Map<String, Object> definition = definitions.get(name);
        if (definition == null) throw new IllegalArgumentException("Unknown tool: " + name);
        validate(args, object(definition.get("inputSchema")));
        return switch (name) {
            case "nexus_status" -> flag(args, "detail", false)
                    ? Map.of("pid", ProcessHandle.current().pid(), "mode", fx(controller::mode), "adapters", AdapterFacts.capture(),
                    "network", controller.computerSnapshot(), "jobs", jobs.summaries())
                    : Map.of("pid", ProcessHandle.current().pid(), "mode", fx(controller::mode), "network",
                    McpNetwork.read(controller.computerSnapshot(), AdapterFacts.capture(), "summary", "", "", "", "any", false, false, 0, 200), "jobs", jobs.summaries());
            case "nexus_network" -> McpNetwork.read(controller.computerSnapshot(), AdapterFacts.capture(), string(args, "view", "summary"),
                    string(args, "guid", ""), string(args, "networkId", ""), string(args, "address", ""), string(args, "family", "any"),
                    flag(args, "upOnly", false), flag(args, "detail", false), number(args, "offset", 0, 0, 1000000), number(args, "limit", 50, 1, 200));
            case "nexus_results" -> {
                var report = controller.buildReport();
                String section = string(args, "section", "meta");
                if (section.equals("all")) yield report;
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("section", section); result.put("value", report.getClass().getMethod(section).invoke(report));
                yield result;
            }
            case "nexus_settings" -> {
                Map<String, Object> settings = settings(Draft.current());
                String section = string(args, "section", "all");
                List<?> keys = (List<?>) args.getOrDefault("keys", List.of());
                Map<String, Object> out = new LinkedHashMap<>();
                for (var entry: settings.entrySet()) if (section.equals("all") || section.equals(entry.getKey())) {
                    Map<String, Object> values = new LinkedHashMap<>(object(entry.getValue()));
                    if (!keys.isEmpty()) values.keySet().retainAll(keys);
                    out.put(entry.getKey(), values);
                }
                for (Object key: keys) if (out.values().stream().noneMatch(value -> object(value).containsKey(key)))
                    throw new IllegalArgumentException("Unknown setting in selected section: " + key);
                yield out;
            }
            case "nexus_configure" -> configure(args);
            case "nexus_job" -> args.containsKey("id") ? jobs.inspect(string(args, "id", ""), flag(args, "cancel", false)) : jobs.summaries();
            case "nexus_ping", "nexus_traceroute", "nexus_evaluate", "nexus_device" -> {
                if (mutation || fx(controller::busy)) throw new IllegalStateException("A configuration or bandwidth operation is active");
                Draft config = Draft.current();
                yield jobs.start(name.equals("nexus_evaluate") ? string(args, "kind", "") : name,
                        job -> evaluate(name, args, config, job));
            }
            case "nexus_mode" -> {
                if (args.containsKey("mode")) {
                    if (mutation || jobs.active()) throw new IllegalStateException("Finish/cancel active MCP jobs before switching mode");
                    fx(() -> { controller.mode(string(args, "mode", "diagnosis")); return true; });
                }
                yield fx(() -> Map.of("mode", controller.mode(),
                        "state", controller.modeController() instanceof LoadTestScreen load ? load.state() : Map.of()));
            }
            case "nexus_load" -> load(args);
            case "nexus_adapter" -> adapter(args);
            case "nexus_window" -> fx(() -> {
                Stage window = (Stage) controller.node().getScene().getWindow();
                switch (string(args, "action", "status")) {
                    case "show" -> { window.show(); window.setIconified(false); window.toFront(); window.requestFocus(); }
                    case "minimize" -> window.setIconified(true);
                    default -> {}
                }
                if (args.containsKey("view")) controller.view(string(args, "view", "network"));
                return Map.of("title", window.getTitle(), "showing", window.isShowing(), "minimized", window.isIconified(),
                        "view", controller.view(), "width", window.getWidth(), "height", window.getHeight());
            });
            default -> throw new IllegalArgumentException("Unknown tool");
        };
    }

    public static void validate(Map<String, Object> args, Map<String, Object> schema) {
        Map<String, Object> properties = object(schema.get("properties"));
        for (Object required: (List<?>) schema.getOrDefault("required", List.of()))
            if (!args.containsKey(required)) throw new IllegalArgumentException("Missing argument: " + required);
        for (var entry: args.entrySet()) {
            if (!properties.containsKey(entry.getKey())) throw new IllegalArgumentException("Unknown argument: " + entry.getKey());
            Map<String, Object> rule = object(properties.get(entry.getKey()));
            Object value = entry.getValue();
            boolean valid = switch (String.valueOf(rule.get("type"))) {
                case "string" -> value instanceof String;
                case "boolean" -> value instanceof Boolean;
                case "integer" -> value instanceof Integer || value instanceof Long;
                case "object" -> value instanceof Map<?, ?>;
                case "array" -> value instanceof List<?> list && list.size() <= ((Number) rule.getOrDefault("maxItems", 256)).intValue()
                        && list.stream().allMatch(item -> item instanceof String);
                default -> false;
            };
            if (!valid) throw new IllegalArgumentException("Invalid type: " + entry.getKey());
            if (value instanceof String text && text.length() > ((Number) rule.getOrDefault("maxLength", 2048)).intValue()) throw new IllegalArgumentException("Text is too long: " + entry.getKey());
            if (rule.containsKey("enum") && !((List<?>) rule.get("enum")).contains(value)) throw new IllegalArgumentException("Invalid value: " + entry.getKey());
            if (value instanceof Number number && (number.longValue() < ((Number) rule.get("minimum")).longValue()
                    || number.longValue() > ((Number) rule.get("maximum")).longValue())) throw new IllegalArgumentException("Out of range: " + entry.getKey());
        }
    }

    // DESCRIBE CADA CAMPO DECLARADO CON SU VALOR, ETIQUETA, UNIDAD Y LIMITES, AGRUPADO COMO EN settings.toml
    static Map<String, Object> settings(Draft draft) {
        Map<String, Object> groups = new LinkedHashMap<>();
        for (Group group: GROUPS) {
            Holder holder = draft.holder(group);
            Map<String, Object> values = new LinkedHashMap<>();
            for (Entry entry: group.entries()) {
                Map<String, Object> field = new LinkedHashMap<>();
                field.put("label", entry.label());
                field.put("value", entry.value(holder));
                if (!entry.unit().isEmpty()) field.put("unit", entry.unit());
                Class<?> type = entry.field().getType();
                if (type == int.class) { field.put("min", entry.min()); field.put("max", entry.max()); }
                if (type == List.class) { field.put("minItems", entry.min()); field.put("maxItems", entry.max()); }
                if (type.isEnum()) field.put("choices", Arrays.stream(type.getEnumConstants()).map(String::valueOf).toList());
                values.put(entry.id(), field);
            }
            groups.put(group.name(), values);
        }
        return groups;
    }

    private Object configure(Map<String, Object> args) throws Exception {
        if (mutation || jobs.active() || fx(controller::busy)) throw new IllegalStateException("Finish active work before changing settings");
        Draft previous = Draft.current();
        Draft draft = patch(previous, object(args.get("values")));
        boolean persist = flag(args, "persist", false);
        Map<String, Object> applied = fx(() -> {
            if (!previous.equals(Draft.current())) throw new IllegalStateException("Settings changed; read and retry");
            controller.configure(draft, persist);
            return settings(Draft.current());
        });
        // waterconfig ESCRIBE EN SU HILO: SE ESPERA SU VENTANA PARA INFORMAR SI settings.toml QUEDO GUARDADO
        long deadline = System.nanoTime() + NexusConfig.SAVE_WINDOW_MS * 1_000_000L;
        while (persist && !NexusConfig.saved() && System.nanoTime() < deadline) Thread.sleep(250);
        return Map.of("settings", applied, "persisted", persist && NexusConfig.saved());
    }

    // COPIA EL BORRADOR Y APLICA CADA ID CON SU TIPO JSON EXACTO; NUNCA CONVIERTE TIPOS NI PUBLICA UN BORRADOR INVALIDO
    static Draft patch(Draft previous, Map<String, Object> values) {
        Draft draft = previous.copy();
        for (var change: values.entrySet()) {
            String id = change.getKey();
            Group group = GROUPS.stream().filter(candidate -> id.startsWith(candidate.name() + ".")).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown setting: " + id));
            Entry entry = group.entries().stream().filter(candidate -> candidate.id().equals(id)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown setting: " + id));
            Object value = change.getValue();
            Class<?> type = entry.field().getType();
            Object converted;
            if (type == int.class) converted = number(values, id, 0, Integer.MIN_VALUE, Integer.MAX_VALUE);
            else if (type == boolean.class && value instanceof Boolean) converted = value;
            else if (type == String.class && value instanceof String) converted = value;
            else if (type.isEnum() && value instanceof String text) converted = Arrays.stream(type.getEnumConstants())
                    .filter(constant -> ((Enum<?>) constant).name().equals(text)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Invalid value for " + id + ": " + text));
            else if (type == List.class && value instanceof List<?> items) {
                boolean resolvers = ((ParameterizedType) entry.field().getGenericType()).getActualTypeArguments()[0] == Dns.class;
                List<Object> list = new ArrayList<>();
                for (Object item: items) {
                    if (resolvers) {
                        // MISMA FORMA QUE LA LECTURA; tls Y description SE DERIVAN DE LOS SERVIDORES Y SE IGNORAN
                        if (!(item instanceof Map<?, ?> map) || !Set.of("name", "servers", "tls", "description").containsAll(map.keySet())
                                || !(map.get("name") instanceof String name) || !(map.get("servers") instanceof List<?> texts))
                            throw new IllegalArgumentException("Resolvers require a name and a servers list");
                        List<Ip> servers = new ArrayList<>();
                        for (Object text: texts) {
                            Ip server = text instanceof String literal ? Ip.parse(literal) : null;
                            if (server == null) throw new IllegalArgumentException("Resolver servers must be IP literals");
                            servers.add(server);
                        }
                        if (name.isBlank() || servers.isEmpty()) throw new IllegalArgumentException("Resolvers require a name and a servers list");
                        list.add(Dns.of(name, servers));
                    } else if (item instanceof String text) list.add(text);
                    else throw new IllegalArgumentException("List items must be text");
                }
                converted = list;
            } else throw new IllegalArgumentException("Invalid setting type: " + id);
            entry.value(draft.holder(group), converted);
        }
        String problem = draft.error();
        if (!problem.isEmpty()) throw new IllegalArgumentException(problem);
        return draft;
    }

    private Object evaluate(String tool, Map<String, Object> args, Draft config, McpJobs.Job job) throws Exception {
        if (tool.equals("nexus_ping")) {
            Ping ping = config.ping();
            ping.host = string(args, "host", ping.host);
            String error = ping.error();
            if (!error.isEmpty()) throw new IllegalArgumentException(error);
            int count = number(args, "count", 4, 1, 10000), sent = 0;
            List<PingProbe.Result> samples = new ArrayList<>();
            List<Double> good = new ArrayList<>();
            String guid = string(args, "guid", "");
            Adapter selected = guid.isBlank() ? null : nic(guid);
            double jitter = 0, prior = -1;
            for (int i = 0; i < count; i++) {
                if (!job.current()) throw new InterruptedException();
                if (selected != null && nic(guid).ifIndex() != selected.ifIndex()) throw new IllegalStateException("Selected adapter changed; retry");
                PingProbe.Result result = selected == null
                        ? PingProbe.measure(ping.host, flag(args, "ipv6", false), number(args, "timeoutMs", ping.timeoutMs, 100, 60000), false)
                        : PingProbe.measure(ping.host, flag(args, "ipv6", false), selected.ifIndex(), number(args, "timeoutMs", ping.timeoutMs, 100, 60000));
                samples.add(result);
                if (result.sent()) sent++;
                if (result.rtt() >= 0) { good.add(result.rtt()); if (prior >= 0) jitter += Math.abs(result.rtt() - prior); prior = result.rtt(); }
                job.progress(Map.of("completed", i + 1, "total", count, "last", result));
                if (i + 1 < count) Thread.sleep(number(args, "intervalMs", ping.intervalMs, 200, 3600000));
            }
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("guid", guid); result.put("interfaceIndex", selected == null ? null : selected.ifIndex());
            result.put("samples", samples); result.put("sent", sent); result.put("received", good.size());
            result.put("lossPercent", sent == 0 ? null : (sent - good.size()) * 100d / sent);
            result.put("minMs", good.stream().mapToDouble(Double::doubleValue).min().orElse(Double.NaN));
            result.put("averageMs", good.stream().mapToDouble(Double::doubleValue).average().orElse(Double.NaN));
            result.put("maxMs", good.stream().mapToDouble(Double::doubleValue).max().orElse(Double.NaN));
            result.put("jitterMs", good.size() < 2 ? null : jitter / (good.size() - 1));
            return result;
        }
        if (tool.equals("nexus_traceroute")) {
            NexusConfig.Trace trace = config.trace();
            trace.host = string(args, "host", trace.host);
            String error = trace.error();
            if (!error.isEmpty()) throw new IllegalArgumentException(error);
            String guid = string(args, "guid", "");
            List<Traceroute.Leg> legs = Traceroute.path(trace.host, number(args, "maxHops", trace.maxHops, 1, 255),
                    flag(args, "resolveNames", trace.resolve), flag(args, "ipv6", false), guid.isBlank() ? -1 : nic(guid).ifIndex(), job::progress);
            return Map.of("host", trace.host, "legs", legs);
        }
        String kind = string(args, "kind", "");
        Adapter.Snapshot adapters = AdapterFacts.capture();
        if (tool.equals("nexus_device")) {
            Adapter owner = nic(string(args, "guid", ""));
            Ip address = Ip.parse(string(args, "address", ""));
            if (address == null || !address.v6() && !address.scope().internal()) throw new IllegalArgumentException("A private IPv4 or IPv6 device address is required");
            var device = controller.computerSnapshot().adapters().stream().filter(link -> link.adapter().guid().equalsIgnoreCase(owner.guid()))
                    .flatMap(link -> link.networks().stream()).flatMap(network -> network.devices().stream())
                    .filter(host -> host.addresses().stream().anyMatch(address::same)).findFirst().orElse(null);
            Mac mac = args.containsKey("mac") ? Mac.parse(string(args, "mac", "")) : device == null ? null : device.mac();
            if (string(args, "action", "identify").equals("wake"))
                return LanActions.wakeOnLan(mac, LanActions.wakeRoute(adapters, owner.ifIndex(), address, config.vpn().cidrs()));
            var scope = controller.diagnosis().frame().nodes().stream().filter(node -> node.interfaceIndex() == owner.ifIndex()
                    && node.devices().stream().anyMatch(host -> address.same(host.ip()))).findFirst().orElse(
                    new Segment("vpn:" + owner.ifIndex() + ':' + owner.guid(), "", null, "", Segment.Kind.LAN, Segment.Layout.BRANCH, 0, List.of(), "", ""));
            return controller.diagnosis().inspect(scope, new Device(address, mac, false, null, null), adapters);
        }
        Set<String> inputs = switch (kind) {
            case "dns", "dns_security", "pmtu" -> Set.of("host");
            case "ports" -> Set.of("guid", "address", "firstPort", "lastPort");
            case "service" -> Set.of("guid", "address");
            case "asn" -> Set.of("address");
            default -> Set.of();
        };
        for (String key: args.keySet()) if (!key.equals("kind") && !inputs.contains(key))
            throw new IllegalArgumentException("Argument " + key + " does not apply to " + kind);
        if ((kind.equals("dns") || kind.equals("dns_security")) && args.containsKey("host")) {
            config.dns().hostname = string(args, "host", "");
            String error = config.dns().error();
            if (!error.isEmpty()) throw new IllegalArgumentException(error);
        }
        return switch (kind) {
            case "dns" -> {
                Map<String, Object> results = new LinkedHashMap<>();
                for (Dns resolver: config.dns().resolvers) for (Ip server: resolver.servers()) {
                    if (!job.current()) throw new InterruptedException();
                    results.put(server.text(), DnsCheck.check(server, config.dns().hostname, config.dns().records, TIMEOUTS.dnsMs));
                    job.progress(new LinkedHashMap<>(results));
                }
                yield results;
            }
            case "dns_security" -> DnsGuard.sweep(config.dns().resolvers, config.dns().hostname, true, TIMEOUTS.dnsMs);
            case "dual_stack" -> {
                Adapter selected = Diagnostics.selected(adapters);
                Eyeballs.Report eyes = Eyeballs.run(selected != null && selected.hasGlobalV6());
                yield Map.of("eyeballs", eyes, "assessment", DualStack.assess(selected, eyes));
            }
            case "pmtu" -> {
                config.trace().host = string(args, "host", config.trace().host);
                String error = config.trace().error();
                if (!error.isEmpty()) throw new IllegalArgumentException(error);
                yield Pmtu.discover(config.trace().host);
            }
            case "hardware" -> SystemInfo.hardware();
            case "wifi" -> Wifi.capture();
            case "identity" -> IdentityProbe.identity();
            case "asn" -> {
                Ip address = Ip.parse(string(args, "address", ""));
                if (address == null) throw new IllegalArgumentException("A literal address is required");
                var asn = IdentityProbe.asnOf(address);
                yield asn == null ? Map.of("available", false) : asn;
            }
            case "wan" -> controller.diagnosis().validateWans(job::current);
            case "lan" -> {
                lan.sample(adapters, Iphlp.ifStats(), Iphlp.interfaces(), Iphlp.neighbors(), System.nanoTime(), System.currentTimeMillis());
                Thread.sleep(LAN.nicSampleMs);
                yield lan.sample(AdapterFacts.capture(), Iphlp.ifStats(), Iphlp.interfaces(), Iphlp.neighbors(), System.nanoTime(), System.currentTimeMillis());
            }
            case "interference" -> Interference.capture();
            case "tls" -> TlsInspect.inspect(RootStore.audit());
            case "roots" -> RootStore.audit();
            case "proxy" -> ProxyConfig.capture();
            case "services" -> NetServices.services();
            case "deep" -> DeepDiagnosis.run(config.deep());
            case "topology_local", "topology_upstream" -> {
                NetworkDiagnosis.Discovery discovery = controller.diagnosis().discover(kind.equals("topology_local"), job::current);
                if (discovery == null || !job.current()) throw new IllegalStateException("Network context changed during discovery; retry");
                yield controller.diagnosis().publish(discovery.subnets(), discovery.adapters(), Ras.connections(), SystemInfo.hostName());
            }
            case "ports" -> {
                String guid = string(args, "guid", "");
                int index = guid.isBlank() ? -1 : nic(guid).ifIndex();
                List<Ip> observed = controller.computerSnapshot().adapters().stream().filter(link -> index < 0 || link.adapter().ifIndex() == index).flatMap(link -> link.networks().stream())
                        .flatMap(network -> network.devices().stream()).map(Device::ip).distinct().toList();
                List<Prefix> networks = adapters.nics().stream().filter(Adapter::up).filter(adapter -> index < 0 || adapter.ifIndex() == index)
                        .flatMap(nic -> nic.unicastV4().stream()).map(AssignedIp::network).toList();
                List<PortScanner.Result> open = Collections.synchronizedList(new ArrayList<>());
                try (PortScanner scanner = new PortScanner(); PortScanner.Handle handle = scanner.scan(Ip.parse(string(args, "address", "")), new PortScanner.Scope(observed, networks, index),
                        number(args, "firstPort", 1, 1, 65535), number(args, "lastPort", 1024, 1, 65535), LAN.portMs,
                        result -> { if (result.status() == PortScanner.Status.OPEN) open.add(result); job.progress(result); })) {
                    var summary = handle.completion().get();
                    yield Map.of("summary", summary, "open", List.copyOf(open));
                }
            }
            case "service" -> {
                Adapter nic = nic(string(args, "guid", ""));
                Ip address = Ip.parse(string(args, "address", ""));
                if (address == null || !address.v6() && !address.scope().internal()) throw new IllegalArgumentException("A private IPv4 or IPv6 device address is required");
                Diagnostics.Source source = Diagnostics.source(adapters, address.inet(), nic.ifIndex());
                yield ServiceProbe.inspect(address, Ip.of(source.address()), source.interfaceIndex());
            }
            case "bandwidth", "bufferbloat" -> {
                fx(() -> {
                    if (controller.bandwidthRunning()) throw new IllegalStateException("Bandwidth is already running");
                    controller.runBandwidth();
                    if (!controller.bandwidthRunning()) throw new IllegalStateException("Return to diagnosis mode and finish adapter changes first");
                    return true;
                });
                boolean completed = false;
                try {
                    while (fx(controller::bandwidthRunning)) { if (!job.current()) throw new InterruptedException(); Thread.sleep(250); }
                    completed = true;
                } finally {
                    if (!completed) {
                        // CANCELAR EL TRABAJO TAMBIÉN CIERRA LA CARGA REAL ANTES DE PUBLICAR SU FIN.
                        boolean interrupted = Thread.interrupted();
                        try {
                            fx(() -> { controller.cancelBandwidth(); return true; });
                            while (fx(controller::bandwidthRunning)) Thread.sleep(25);
                        } finally { if (interrupted) Thread.currentThread().interrupt(); }
                    }
                }
                var report = controller.buildReport();
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("bandwidth", report.bandwidth()); result.put("bufferbloat", report.bufferbloat());
                yield result;
            }
            default -> throw new IllegalArgumentException("Unknown evaluation");
        };
    }

    private Object load(Map<String, Object> args) throws Exception {
        String action = string(args, "action", "status");
        if (action.equals("plans")) return LocalLoad.plans(LocalLoad.capture());
        if (!action.equals("status") && !action.equals("stop") && (mutation || jobs.active() || fx(controller::busy)))
            throw new IllegalStateException("Finish active jobs before starting/changing load");
        return fx(() -> {
            if (action.equals("start") && !controller.mode().equals("load")) controller.mode("load");
            if (!(controller.modeController() instanceof LoadTestScreen screen)) {
                if (action.equals("status") || action.equals("stop")) return Map.of("running", false, "mode", controller.mode());
                throw new IllegalStateException("Open load mode first");
            }
            if (!action.equals("status")) screen.control(action, string(args, "guid", ""), LocalLoad.Level.valueOf(string(args, "level", "LOW")));
            return screen.state();
        });
    }

    private Object adapter(Map<String, Object> args) throws Exception {
        Adapter nic = nic(string(args, "guid", ""));
        Adapter.Target target = new Adapter.Target(nic.ifIndex(), nic.guid());
        String action = string(args, "action", "inspect");
        if (action.equals("inspect")) return Map.of("adapter", nic, "temporaryAddresses", NetConfig.temporaryAddressState());
        if (action.equals("driver")) return jobs.start("adapter_driver", job -> AdapterDriver.capture(target));
        if (mutation || jobs.active() || fx(controller::busy) || !fx(controller::mode).equals("diagnosis"))
            throw new IllegalStateException("Return to diagnosis mode and finish active work before adapter changes");
        Map<String, Object> changes = object(args.getOrDefault("changes", Map.of()));
        // EL GATE COMPARTIDO IMPIDE QUE LA GUI O UN SEGUNDO CLIENTE INICIEN OTRA ESCRITURA.
        fx(() -> { if (controller.busy()) throw new IllegalStateException("Nexus is busy"); controller.configurationBusy(true); return true; });
        mutation = true;
        try {
            return jobs.start("adapter_" + action, job -> {
                try {
                    if (action.equals("revert")) return NetConfig.revertViaHelper(target);
                    if (action.equals("driver_set")) {
                        if (!Set.of("deviceId", "changes", "restart").containsAll(changes.keySet())) throw new IllegalArgumentException("Unknown driver edit field");
                        Map<String, Object> editFields = new LinkedHashMap<>(changes);
                        editFields.put("ifIndex", target.ifIndex()); editFields.put("ifGuid", target.ifGuid());
                        editFields.put("operation", "apply");
                        editFields.putIfAbsent("restart", false);
                        AdapterDriver.Edit edit = AdapterDriver.decodeEdit(McpJson.write(editFields).getBytes(StandardCharsets.UTF_8));
                        if (edit == null) throw new IllegalArgumentException("Invalid driver edit; use deviceId and changes with expected/values arrays from driver inventory");
                        AdapterDriver.Snapshot current = AdapterDriver.capture(target);
                        String invalid = AdapterDriver.validate(edit, current);
                        if (!invalid.isEmpty()) throw new IllegalArgumentException(invalid);
                        return DiagnosisController.applyAdapterSettings(edit);
                    }
                    return configureAdapter(target, changes);
                } finally {
                    AdapterFacts.invalidate();
                    try { fx(() -> { controller.configurationBusy(false); return true; }); }
                    finally { synchronized (McpTools.this) { mutation = false; } }
                }
            }, false);
        } catch (Exception failure) {
            mutation = false;
            fx(() -> { controller.configurationBusy(false); return true; });
            throw failure;
        }
    }

    static NetConfig.BatchResult configureAdapter(Adapter.Target target, Map<String, Object> changes) throws Exception {
        if (!Set.of("ipv4", "dns", "ipv6", "temporaryAddresses").containsAll(changes.keySet()) || changes.isEmpty())
            throw new IllegalArgumentException("Unknown or empty adapter changes");
        Map<String, Object> v4 = nested(changes, "ipv4"), v6 = nested(changes, "ipv6");
        if (!Set.of("dhcp", "address", "prefix", "gateway").containsAll(v4.keySet())
                || !Set.of("observed", "prefix", "suffix", "gateway", "metric").containsAll(v6.keySet())) throw new IllegalArgumentException("Unknown IP setting");
        if (changes.containsKey("ipv4") && (flag(v4, "dhcp", false) ? !v4.keySet().equals(Set.of("dhcp"))
                : !v4.keySet().containsAll(Set.of("address", "prefix", "gateway")))) throw new IllegalArgumentException("Use dhcp=true alone, or address/prefix/gateway for static IPv4");
        if (changes.containsKey("ipv6") && (!v6.containsKey("suffix") && !v6.containsKey("gateway")
                || v6.containsKey("suffix") && !v6.keySet().containsAll(Set.of("observed", "prefix", "suffix"))
                || !v6.containsKey("suffix") && (v6.containsKey("observed") || v6.containsKey("prefix"))
                || v6.containsKey("metric") && !v6.containsKey("gateway"))) throw new IllegalArgumentException("IPv6 needs observed/prefix/suffix and/or gateway/metric");
        List<Ip> dns = new ArrayList<>();
        if (changes.containsKey("dns")) {
            if (!(changes.get("dns") instanceof List<?> list)) throw new IllegalArgumentException("dns must be an array");
            for (Object value: list) {
                Ip server = value instanceof String text ? Ip.parse(text) : null;
                if (server == null) throw new IllegalArgumentException("DNS servers must be IP literals");
                dns.add(server);
            }
        }
        // UN LITERAL INVALIDO QUEDA null Y LA VALIDACION DEL PLAN RECHAZA LA PETICION ANTES DE PEDIR ELEVACION
        Ip address = Ip.parse(string(v4, "address", "")), observed = Ip.parse(string(v6, "observed", ""));
        int prefix = number(v4, "prefix", 24, 1, 32), prefixV6 = number(v6, "prefix", 64, 1, 128);
        IpConfigDialog.Request request = new IpConfigDialog.Request(changes.containsKey("ipv4"), flag(v4, "dhcp", false),
                address == null || prefix > address.bits() ? null : AssignedIp.of(address, prefix), Ip.parse(string(v4, "gateway", "")),
                changes.containsKey("dns"), dns.isEmpty(), dns,
                v6.containsKey("gateway"), Ip.parse(string(v6, "gateway", "")), number(v6, "metric", 0, 0, 9999),
                v6.containsKey("suffix"), observed == null || prefixV6 > observed.bits() ? null : AssignedIp.of(observed, prefixV6),
                string(v6, "suffix", ""), changes.containsKey("temporaryAddresses"), flag(changes, "temporaryAddresses", false));
        List<NetConfig.Apply> plan = request.plan(target);
        if (plan.isEmpty() || plan.stream().anyMatch(item -> item == null || NetConfig.validate(item) != null)) throw new IllegalArgumentException("Invalid adapter configuration");
        CountDownLatch rehomed = new CountDownLatch(1);
        return NetConfig.applyViaHelper(plan, DiagnosisController.rehome(target, request, rehomed), rehomed);
    }

    private static Map<String, Object> nested(Map<String, Object> map, String key) {
        if (!map.containsKey(key)) return Map.of();
        if (!(map.get(key) instanceof Map<?, ?>)) throw new IllegalArgumentException(key + " must be an object");
        return object(map.get(key));
    }

    private static Adapter nic(String guid) {
        return AdapterFacts.capture().nics().stream().filter(nic -> nic.guid().equalsIgnoreCase(guid)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown adapter GUID; read nexus_status first"));
    }

    private static String string(Map<String, Object> values, String key, String fallback) {
        if (!values.containsKey(key)) return fallback;
        if (!(values.get(key) instanceof String value)) throw new IllegalArgumentException(key + " must be text");
        return value;
    }

    private static boolean flag(Map<String, Object> values, String key, boolean fallback) {
        if (!values.containsKey(key)) return fallback;
        if (!(values.get(key) instanceof Boolean value)) throw new IllegalArgumentException(key + " must be boolean");
        return value;
    }

    private static int number(Map<String, Object> values, String key, int fallback, int min, int max) {
        if (!values.containsKey(key)) return fallback;
        Object value = values.get(key);
        if (!(value instanceof Integer || value instanceof Long)) throw new IllegalArgumentException(key + " must be an integer");
        long number = ((Number) value).longValue();
        if (number < min || number > max) throw new IllegalArgumentException(key + " must be between " + min + " and " + max);
        return (int) number;
    }

    static <T> T fx(Callable<T> work) throws Exception {
        if (Platform.isFxApplicationThread()) return work.call();
        FutureTask<T> task = new FutureTask<>(work);
        Platform.runLater(task);
        try { return task.get(30, TimeUnit.SECONDS); }
        catch (Exception failure) { task.cancel(false); if (failure.getCause() instanceof Exception cause) throw cause; throw failure; }
    }

    @Override public void close() { jobs.close(); }
}
