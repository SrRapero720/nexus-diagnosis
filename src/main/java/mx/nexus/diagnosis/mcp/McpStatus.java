package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.NexusDiagnosis;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Entry;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.data.History;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.mcp.McpTools.Args;
import mx.nexus.diagnosis.mcp.McpTools.Hints;
import mx.nexus.diagnosis.mcp.McpTools.Plan;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.report.DiagnosisReport;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.stage.Stage;
import java.lang.reflect.ParameterizedType;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static mx.nexus.diagnosis.config.NexusConfig.BACKGROUND;
import static mx.nexus.diagnosis.config.NexusConfig.GROUPS;
import static mx.nexus.diagnosis.mcp.McpTools.CURSOR;
import static mx.nexus.diagnosis.mcp.McpTools.DETAIL;
import static mx.nexus.diagnosis.mcp.McpTools.LIMIT;
import static mx.nexus.diagnosis.mcp.McpTools.WAIT;
import static mx.nexus.diagnosis.mcp.McpTools.bool;
import static mx.nexus.diagnosis.mcp.McpTools.choice;
import static mx.nexus.diagnosis.mcp.McpTools.integer;
import static mx.nexus.diagnosis.mcp.McpTools.page;
import static mx.nexus.diagnosis.mcp.McpTools.params;
import static mx.nexus.diagnosis.mcp.McpTools.state;
import static mx.nexus.diagnosis.mcp.McpTools.strings;
import static mx.nexus.diagnosis.mcp.McpTools.text;
import static mx.nexus.diagnosis.mcp.McpTools.time;

// ESTADO DE NEXUS: RESUMEN, ARBOL DE PRUEBAS, AVISOS, EQUIPO, AJUSTES, VENTANA, TRABAJOS E HISTORIAL EN SEGUNDO PLANO
final class McpStatus {
    // HISTORIAL: VENTANA POR DEFECTO, RETENCION MAXIMA Y PUNTOS DEL RESUMEN
    private static final int HISTORY_HOURS = 24, HISTORY_HOURS_MAX = 336, POINTS = 24, POINTS_MAX = 96;
    // VENTANA DEL HISTORIAL: LAS ULTIMAS hours O DESDE from HASTA to
    private static final Map<String, Object> HOURS = integer("", 1, HISTORY_HOURS_MAX), ISO = text("");
    static final String BACKGROUND_READ_ONLY = "Settings background.* are read-only over MCP: they enable the elevated logon task and the background MCP, "
            + "so only the user can change them in the NeXus settings dialog.";
    static final String STALE = "The window is hidden (background mode): the test tree stopped updating at stale.since. nexus_result measures a "
            + "test on demand and nexus_window {action:\"show\"} resumes full monitoring.";

    private McpStatus() {}

    static void register(McpTools tools) {
        tools.read("nexus_overview", "PC and NeXus state, problems, incidents and jobs.",
                Hints.READ, params(), List.of(), args -> overview(tools));
        tools.read("nexus_checks", "Test tree checks with state, cause and their test.",
                Hints.READ, params("state", choice("problems = bad and amber", "problems", "good", "amber", "bad", "neutral", "disabled")),
                List.of(), args -> checks(tools, args));
        tools.read("nexus_warnings", "Failing checks and active incidents, worst first.",
                Hints.READ, params("limit", LIMIT), List.of(), args -> warnings(tools, args));
        tools.read("nexus_incidents", "Incident history newest first with durations.",
                Hints.READ, params("active", bool(""), "limit", LIMIT, "cursor", CURSOR), List.of(), args -> incidents(tools, args));
        tools.read("nexus_computer", "Host, Windows, NeXus version, elevation and adapters.",
                Hints.READ, params(), List.of(), args -> computer());
        tools.read("nexus_services", "Stopped network services of Windows, or all of them.",
                Hints.READ, params("all", bool("")), List.of(), args -> services(args));
        tools.read("nexus_settings", "Settings groups, or the ids of a group or keys.",
                Hints.READ, params("group", text(""), "keys", strings("", 64)),
                List.of(), args -> settings(args));
        tools.change("nexus_settings_set", "Previews setting changes, applied again with confirm:true.", Hints.CHANGE,
                params("values", McpTools.fields("id -> value", null), "persist", bool("Also save settings.toml")),
                List.of("values"), args -> settingsSet(tools, args));
        tools.read("nexus_window", "Reads, shows, hides or minimizes the window and its view.",
                Hints.ACTION_IDEMPOTENT, params("action", choice("", "status", "show", "hide", "minimize"), "view",
                        choice("", Arrays.stream(DashboardScreen.View.values()).map(view -> view.name().toLowerCase(Locale.ROOT)).toList())),
                List.of(), args -> {
                    String action = args.text("action", "status");
                    if (action.equals("hide") || action.equals("minimize")) args.control();
                    Map<String, Object> state = window(tools, args);
                    return new McpServer.Reply("Window " + (Boolean.TRUE.equals(state.get("showing")) ? "shown" : "hidden") + ", view " + state.get("view") + ".", state);
                });
        tools.read("nexus_job", "Job state, progress and result, waiting up to waitS.",
                Hints.READ, params("id", text(""), "detail", DETAIL, "waitS", WAIT), List.of("id"),
                args -> tools.reply(tools.jobs.find(args.text("id", "")), args.waitMs(0), args.full()));
        tools.read("nexus_jobs", "Recent jobs newest first with state and error.",
                Hints.READ, params("state", choice("", "running", "completed", "failed", "cancelled"), "limit", LIMIT), List.of(), args -> {
                    List<Map<String, Object>> rows = tools.jobs.summaries(args.text("state", ""), args.limit());
                    return new McpServer.Reply(rows.size() + " jobs.", Map.of("items", rows));
                });
        tools.read("nexus_job_cancel", "Cancels a running measurement job by its id.",
                Hints.ACTION_IDEMPOTENT, params("id", text("")), List.of("id"), args -> {
                    Map<String, Object> snapshot = tools.jobs.cancel(args.text("id", ""));
                    return new McpServer.Reply("Job " + snapshot.get("id") + " " + snapshot.get("state") + ".", snapshot);
                });
        tools.read("nexus_history", "Background ping latency and loss, events and route changes.",
                Hints.READ, params("hours", HOURS, "from", ISO, "to", ISO, "points", integer("", 1, POINTS_MAX)), List.of(), args -> history(tools, args));
        tools.read("nexus_history_events", "Background scanner events newest first.",
                Hints.READ, params("kind", text("such as internet-lost"), "hours", HOURS, "from", ISO, "to", ISO, "limit", LIMIT, "cursor", CURSOR),
                List.of(), args -> historyEvents(tools, args));
        tools.read("nexus_history_routes", "Background traceroutes newest first, by default only changes.",
                Hints.READ, params("changesOnly", bool(""), "hours", HOURS, "from", ISO, "to", ISO, "detail", DETAIL, "limit", LIMIT, "cursor", CURSOR),
                List.of(), args -> historyRoutes(tools, args));
    }

    private static McpServer.Reply overview(McpTools tools) throws Exception {
        Monitoring monitoring = tools.controller.monitoring();
        Map<String, Object> window = window(tools, null);
        Map<String, Object> out = new LinkedHashMap<>();
        boolean shown = Boolean.TRUE.equals(window.get("showing"));
        out.put("mode", shown ? "window" : "background");
        out.put("monitoring", McpTools.name(monitoring.mode()));
        out.put("window", window);
        List<Map<String, Object>> adapters = new ArrayList<>();
        Adapter.Snapshot facts = AdapterFacts.capture();
        if (facts != null) for (Adapter nic: facts.nics()) {
            if (!nic.up() || nic.category() == Adapter.Category.LOOPBACK || adapters.size() >= 6) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", nic.guid()); row.put("index", nic.ifIndex()); row.put("name", nic.friendly()); row.put("type", McpTools.name(nic.category()));
            row.put("ipv4", nic.unicastV4().isEmpty() ? null : nic.unicastV4().getFirst().text());
            row.put("gateway", nic.gatewayV4());
            if (facts.primary() != null && facts.primary().guid().equals(nic.guid())) row.put("primary", true);
            adapters.add(row);
        }
        out.put("adapters", adapters);
        DiagnosisReport.Identity identity = tools.controller.buildReport().identity();
        if (identity != null && identity.external() != null) {
            Map<String, Object> internet = new LinkedHashMap<>();
            internet.put("publicV4", identity.external().publicV4()); internet.put("publicV6", identity.external().publicV6());
            internet.put("isp", identity.external().isp()); internet.put("cgnat", identity.cgnat());
            internet.put("ageS", McpTools.ageS(identity.at()));
            out.put("internet", internet);
        }
        Map<Check, CheckStatus> checks = tools.controller.checks();
        Map<String, Integer> counts = new LinkedHashMap<>();
        List<String> problems = new ArrayList<>();
        for (CheckStatus status: checks.values()) {
            if (status.check().group()) continue;
            String state = status.measured() || status.state() == State.DISABLED ? state(status.state()) : "pending";
            counts.merge(state, 1, Integer::sum);
            if (status.state() == State.BAD || status.state() == State.AMBER) problems.add(status.check().id());
        }
        out.put("checks", counts);
        out.put("problems", problems);
        out.put("incidents", monitoring.events().log().entries().stream().filter(EventLog.Entry::active).count());
        out.put("jobs", tools.jobs.summaries("running", 4));
        out.put("change", tools.changing());
        Map<String, Object> background = new LinkedHashMap<>();
        background.put("scanner", BACKGROUND.scanner); background.put("mcp", BACKGROUND.mcp); background.put("recording", tools.controller.history().recording());
        out.put("background", background);
        if (!problems.isEmpty()) out.put("hint", "Read nexus_warnings or nexus_result {test} for the failing checks.");
        stale(tools, out);
        return new McpServer.Reply((shown ? "Window" : "Background") + " mode, monitoring " + monitoring.mode().name().toLowerCase(Locale.ROOT) + ", "
                + adapters.size() + " active adapters, " + problems.size() + " problems.", out);
    }

    private static McpServer.Reply checks(McpTools tools, Args args) {
        String filter = args.text("state", "");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CheckStatus status: tools.controller.checks().values()) {
            State state = status.state();
            if (filter.equals("problems") ? state != State.BAD && state != State.AMBER : !filter.isEmpty() && !filter.equals(state(state))) continue;
            rows.add(check(status));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", rows.size());
        out.put("items", rows);
        stale(tools, out);
        return new McpServer.Reply(rows.size() + " checks" + (filter.isEmpty() ? "." : " in state " + filter + "."), out);
    }

    // FUERA DEL MODO COMPLETO EL ARBOL QUEDA COMO ESTABA AL OCULTAR LA VENTANA: SE DICE DESDE CUANDO Y COMO MEDIR DE NUEVO
    static void stale(McpTools tools, Map<String, Object> out) {
        long since = tools.controller.monitoring().frozenAt();
        if (since <= 0) return;
        out.put("stale", Map.of("since", String.valueOf(time(since)), "ageS", McpTools.ageS(since)));
        out.put("hint", STALE);
    }

    // FILA DEL ARBOL: PADRE, ESTADO, SI SE MIDIO, RESUMEN Y LA PRUEBA QUE LO MIDE
    static Map<String, Object> check(CheckStatus status) {
        Check check = status.check();
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", check.id()); row.put("label", check.label());
        row.put("parent", check.parent() == null ? null : check.parent().id());
        if (!check.requires().isEmpty()) row.put("requires", check.requires().stream().map(Check::id).toList());
        row.put("state", state(status.state()));
        if (!status.measured()) row.put("measured", false);
        if (!status.summary().isEmpty()) row.put("summary", status.summary());
        if (status.cause() != null) row.put("cause", status.cause().id());
        row.put("test", test(check));
        return row;
    }

    // PRUEBA DE nexus_result QUE MIDE CADA COMPROBACION DEL ARBOL, null SI NO HAY UNA
    static String test(Check check) {
        return switch (check) {
            case NIC -> "nic";
            case LINK -> "link";
            case WIFI -> "wifi";
            case IPV4, DHCP, CONFLICTS, TRAFFIC, GATEWAY -> "lan";
            case ROUTER -> "router";
            case UPNP -> "upnp";
            case TR064 -> "tr064";
            case INTERNET, PING -> "ping";
            case DNS -> "dns";
            case DNS_SECURITY -> "dns-security";
            case TLS -> "tls";
            case TRACE -> "trace";
            case PMTU -> "pmtu";
            case NAT -> "nat";
            case SIP_ALG -> "sip-alg";
            case TCP -> "tcp";
            case BANDWIDTH, BUFFERBLOAT -> "bandwidth";
            case IPV6, DUAL_STACK, EYEBALLS -> "dual-stack";
            case EVENTS -> "events";
            case DEEP -> "deep";
            case ROOTS -> "roots";
            case ROUTES, SYSTEM, SERVICES -> null;
        };
    }

    private static McpServer.Reply warnings(McpTools tools, Args args) {
        List<CheckStatus> failing = new ArrayList<>();
        for (CheckStatus status: tools.controller.checks().values())
            if (status.state() == State.BAD || status.state() == State.AMBER) failing.add(status);
        // LO GRAVE PRIMERO. DENTRO DE LA MISMA GRAVEDAD SE CONSERVA EL ORDEN DEL ARBOL
        failing.sort((a, b) -> Integer.compare(b.state().severity(false), a.state().severity(false)));
        List<Map<String, Object>> checks = new ArrayList<>();
        for (CheckStatus status: failing) if (checks.size() < args.limit()) checks.add(check(status));
        List<Map<String, Object>> incidents = new ArrayList<>();
        for (EventLog.Entry entry: tools.controller.monitoring().events().log().entries())
            if (entry.active() && incidents.size() < args.limit()) incidents.add(incident(entry));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("checks", checks);
        out.put("incidents", incidents);
        if (checks.isEmpty() && incidents.isEmpty()) out.put("hint", "No warnings. Every measured check is good or neutral.");
        stale(tools, out);
        return new McpServer.Reply(checks.size() + " failing checks, " + incidents.size() + " active incidents.", out);
    }

    private static McpServer.Reply incidents(McpTools tools, Args args) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (EventLog.Entry entry: tools.controller.monitoring().events().log().entries())
            if (!args.flag("active", false) || entry.active()) rows.add(incident(entry));
        Map<String, Object> out = page(rows, args);
        return new McpServer.Reply(rows.size() + " incidents.", out);
    }

    static Map<String, Object> incident(EventLog.Entry entry) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", entry.id()); row.put("at", time(entry.at())); row.put("state", state(entry.state()));
        row.put("title", entry.title());
        if (!entry.detail().isEmpty()) row.put("detail", entry.detail());
        if (entry.active()) row.put("active", true);
        if (entry.durationMs() > 0) row.put("durationS", entry.durationMs() / 1_000);
        if (entry.symptoms() > 1) row.put("symptoms", entry.symptoms());
        return row;
    }

    private static McpServer.Reply computer() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("host", SystemInfo.hostName());
        out.put("os", System.getProperty("os.name") + " " + System.getProperty("os.version"));
        out.put("arch", System.getProperty("os.arch"));
        out.put("app", NexusDiagnosis.NAME + " " + NexusDiagnosis.VERSION);
        out.put("java", Runtime.version().toString());
        out.put("elevated", Privilege.elevated());
        ProcessHandle.current().info().startInstant().ifPresent(start -> out.put("uptimeS", (System.currentTimeMillis() - start.toEpochMilli()) / 1_000));
        Adapter.Snapshot facts = AdapterFacts.capture();
        if (facts != null && facts.primary() != null)
            out.put("primaryAdapter", Map.of("id", facts.primary().guid(), "name", facts.primary().friendly(), "index", facts.primary().ifIndex()));
        out.put("testAdapter", Diagnostics.selectedGuid().isEmpty() ? "auto" : Diagnostics.selectedGuid());
        return new McpServer.Reply(out.get("host") + ", " + out.get("os") + ".", out);
    }

    private static McpServer.Reply services(Args args) {
        List<NetServices.Service> services = NetServices.services();
        Adapter.Snapshot facts = AdapterFacts.capture();
        boolean wifi = facts != null && facts.nics().stream().anyMatch(nic -> nic.category() == Adapter.Category.WIFI);
        List<NetServices.Service> stopped = NetServices.stoppedButShouldRun(services, wifi);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (NetServices.Service service: args.flag("all", false) ? services : stopped) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", service.name()); row.put("display", service.display());
            row.put("state", service.running() ? "running" : service.stopped() ? "stopped" : "pending");
            row.put("startType", switch (service.startType()) {
                case 0, 1 -> "system";
                case 2 -> "automatic";
                case 3 -> "manual";
                case 4 -> "disabled";
                default -> "unknown";
            });
            rows.add(row);
        }
        return new McpServer.Reply(stopped.size() + " of " + services.size() + " network services need attention.",
                Map.of("checked", services.size(), "stopped", stopped.size(), "items", rows));
    }

    private static McpServer.Reply settings(Args args) {
        Draft draft = Draft.current();
        Map<String, Object> out = new LinkedHashMap<>();
        if (!args.has("group") && !args.has("keys")) {
            List<Map<String, Object>> groups = new ArrayList<>();
            for (Group group: GROUPS) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("name", group.name()); row.put("label", group.label()); row.put("settings", group.entries().size());
                if (group.live() == BACKGROUND) row.put("readOnly", true);
                groups.add(row);
            }
            out.put("groups", groups);
            return new McpServer.Reply(groups.size() + " settings groups. Pass group to read one.", out);
        }
        List<?> keys = args.list("keys");
        String wanted = args.text("group", "");
        if (!wanted.isEmpty() && GROUPS.stream().noneMatch(group -> group.name().equals(wanted)))
            throw new IllegalArgumentException("Unknown group. Use one of: " + String.join(", ", GROUPS.stream().map(Group::name).toList()) + ".");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Group group: GROUPS) for (Entry entry: group.entries())
            if (group.name().equals(wanted) || keys.contains(entry.id())) rows.add(setting(draft, group, entry));
        for (Object key: keys) if (NexusConfig.entry(String.valueOf(key)) == null)
            throw new IllegalArgumentException("Unknown setting '" + key + "'. Call nexus_settings without arguments to list the groups.");
        out.put("settings", rows);
        return new McpServer.Reply(rows.size() + " settings.", out);
    }

    // CAMPO CON SU VALOR, ETIQUETA, UNIDAD Y LIMITES. LOS DEL GRUPO background SON DE SOLO LECTURA
    static Map<String, Object> setting(Draft draft, Group group, Entry entry) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", entry.id());
        row.put("label", entry.label());
        row.put("value", entry.value(draft.holder(group)));
        if (!entry.unit().isEmpty()) row.put("unit", entry.unit());
        Class<?> type = entry.field().getType();
        if (type == int.class) { row.put("min", entry.min()); row.put("max", entry.max()); }
        if (type == List.class) { row.put("minItems", entry.min()); row.put("maxItems", entry.max()); }
        if (type.isEnum()) row.put("choices", Arrays.stream(type.getEnumConstants()).map(String::valueOf).toList());
        if (group.live() == BACKGROUND) row.put("readOnly", true);
        return row;
    }

    private static Plan settingsSet(McpTools tools, Args args) {
        Map<String, Object> values = args.map("values");
        if (values.isEmpty()) throw new IllegalArgumentException("values must map at least one setting id to its new value, for example {\"ping.count\":20}.");
        for (String id: values.keySet()) if (id.startsWith(NexusConfig.group(NexusConfig.Background.class).name() + "."))
            throw new IllegalArgumentException(BACKGROUND_READ_ONLY);
        Draft before = Draft.current();
        Draft draft = patch(before, values);
        boolean persist = args.flag("persist", false);
        List<Map<String, Object>> changes = new ArrayList<>();
        for (String id: values.keySet()) {
            Entry entry = NexusConfig.entry(id);
            Group group = GROUPS.stream().filter(candidate -> candidate.entries().contains(entry)).findFirst().orElseThrow();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id); row.put("label", entry.label());
            row.put("from", entry.value(before.holder(group))); row.put("to", entry.value(draft.holder(group)));
            changes.add(row);
        }
        Map<String, Object> preview = new LinkedHashMap<>();
        preview.put("changes", changes);
        preview.put("persist", persist);
        preview.put("effect", "Monitoring restarts the affected probes immediately" + (persist ? " and settings.toml is saved." : ". The change lasts until NeXus closes."));
        return Plan.settings(changes.size() + " settings", preview, before, (job, context, confirmation) -> {
            // COMPARAR Y FIJAR: SI OTRO CLIENTE O LA VENTANA CAMBIO LOS AJUSTES DESDE LA VISTA PREVIA, NO SE PISAN
            Draft previous = (Draft) context;
            Draft applied = patch(previous, values);
            McpTools.fx(() -> {
                if (!previous.equals(Draft.current())) throw new IllegalStateException("Settings changed after the preview. Call nexus_settings_set again for a new preview.");
                tools.controller.configure(applied, persist);
                return true;
            });
            // waterconfig ESCRIBE EN SU HILO: SE ESPERA SU VENTANA PARA INFORMAR SI settings.toml QUEDO GUARDADO
            long deadline = System.nanoTime() + NexusConfig.SAVE_WINDOW_MS * 1_000_000L;
            while (persist && !NexusConfig.saved() && System.nanoTime() < deadline) Thread.sleep(250);
            return Map.of("applied", List.copyOf(values.keySet()), "persisted", persist && NexusConfig.saved());
        });
    }

    // COPIA EL BORRADOR Y APLICA CADA ID CON SU TIPO JSON EXACTO. NUNCA CONVIERTE TIPOS NI DEVUELVE UN BORRADOR INVALIDO
    static Draft patch(Draft previous, Map<String, Object> values) {
        Draft draft = previous.copy();
        for (var change: values.entrySet()) {
            String id = change.getKey();
            Group group = GROUPS.stream().filter(candidate -> id.startsWith(candidate.name() + ".")).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown setting '" + id + "'. Read the ids with nexus_settings {group}."));
            Entry entry = group.entries().stream().filter(candidate -> candidate.id().equals(id)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown setting '" + id + "'. Read the ids with nexus_settings {group:\"" + group.name() + "\"}."));
            Object value = change.getValue();
            Class<?> type = entry.field().getType();
            Object converted;
            if (type == int.class && (value instanceof Integer || value instanceof Long)) {
                long number = ((Number) value).longValue();
                if (number < Integer.MIN_VALUE || number > Integer.MAX_VALUE) throw new IllegalArgumentException(id + " is out of range.");
                converted = (int) number;
            } else if (type == boolean.class && value instanceof Boolean) converted = value;
            else if (type == String.class && value instanceof String) converted = value;
            else if (type.isEnum() && value instanceof String text) converted = Arrays.stream(type.getEnumConstants())
                    .filter(constant -> ((Enum<?>) constant).name().equals(text)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(id + " must be one of " + Arrays.toString(type.getEnumConstants()) + "."));
            else if (type == List.class && value instanceof List<?> items) {
                boolean resolvers = ((ParameterizedType) entry.field().getGenericType()).getActualTypeArguments()[0] == Dns.class;
                List<Object> list = new ArrayList<>();
                for (Object item: items) {
                    if (resolvers) {
                        // MISMA FORMA QUE LA LECTURA. tls Y description SE DERIVAN DE LOS SERVIDORES Y SE IGNORAN
                        if (!(item instanceof Map<?, ?> map) || !Set.of("name", "servers", "tls", "description").containsAll(map.keySet())
                                || !(map.get("name") instanceof String name) || !(map.get("servers") instanceof List<?> texts))
                            throw new IllegalArgumentException("dns.resolvers items need a name and a servers list of IP literals.");
                        List<Ip> servers = new ArrayList<>();
                        for (Object text: texts) {
                            Ip server = text instanceof String literal ? Ip.parse(literal) : null;
                            if (server == null) throw new IllegalArgumentException("dns.resolvers servers must be IP literals.");
                            servers.add(server);
                        }
                        if (name.isBlank() || servers.isEmpty()) throw new IllegalArgumentException("dns.resolvers items need a name and a servers list of IP literals.");
                        list.add(Dns.of(name, servers));
                    } else if (item instanceof String text) list.add(text);
                    else throw new IllegalArgumentException(id + " items must be strings.");
                }
                converted = list;
            } else throw new IllegalArgumentException(id + " expects a " + (type == int.class ? "JSON integer" : type == boolean.class ? "JSON boolean"
                    : type == List.class ? "JSON array" : "JSON string") + ".");
            entry.value(draft.holder(group), converted);
        }
        String problem = draft.error();
        if (!problem.isEmpty()) throw new IllegalArgumentException("Invalid settings: " + problem);
        return draft;
    }

    // VENTANA PRINCIPAL. args null SOLO LEE EL ESTADO (RESUMEN)
    private static Map<String, Object> window(McpTools tools, Args args) throws Exception {
        String action = args == null ? "status" : args.text("action", "status");
        String view = args == null ? "" : args.text("view", "");
        return McpTools.fx(() -> {
            Stage stage = tools.controller.node().getScene() != null && tools.controller.node().getScene().getWindow() instanceof Stage window ? window : null;
            if (stage == null) throw new IllegalStateException("The NeXus window is not available.");
            switch (action) {
                case "show" -> { stage.show(); stage.setIconified(false); stage.toFront(); stage.requestFocus(); }
                case "hide" -> {
                    // SIN OPCIONES DE SEGUNDO PLANO, OCULTAR LA ULTIMA VENTANA TERMINARIA LA APLICACION
                    if (!BACKGROUND.enabled()) throw new IllegalStateException("Hiding would close NeXus because no background option is enabled. Use action minimize.");
                    stage.hide();
                }
                case "minimize" -> stage.setIconified(true);
                default -> {}
            }
            if (!view.isEmpty()) tools.controller.view(view);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("showing", stage.isShowing()); out.put("minimized", stage.isIconified());
            out.put("view", tools.controller.view()); out.put("monitoring", McpTools.name(tools.controller.monitoring().mode()));
            return out;
        });
    }

    private static McpServer.Reply history(McpTools tools, Args args) {
        long[] range = range(args);
        History history = tools.controller.history().window(range[0], range[1]);
        History.Span span = tools.controller.history().span();
        Map<String, Object> out = summary(history, args.number("points", POINTS));
        out.put("span", Map.of("from", String.valueOf(time(span.from())), "to", String.valueOf(time(span.to()))));
        out.put("recording", tools.controller.history().recording());
        if (history.buckets().isEmpty())
            out.put("hint", BACKGROUND.scanner ? "No samples in this window. The span field shows when history exists."
                    : "History is recorded only while the background scanner (background.scanner) is enabled by the user.");
        return new McpServer.Reply(history.buckets().size() + " minutes, " + history.events().size() + " events, " + out.get("routeChanges") + " route changes.", out);
    }

    // RESUMEN DEL HISTORIAL: TOTALES DE PING, PUNTOS AGREGADOS POR TRAMOS IGUALES DE TIEMPO, EVENTOS POR CLASE Y CAMBIOS DE RUTA
    static Map<String, Object> summary(History history, int points) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("from", time(history.from())); out.put("to", time(history.to()));
        int sent = 0, lost = 0;
        double min = Double.NaN, max = Double.NaN, weighted = 0;
        long received = 0;
        for (History.Bucket bucket: history.buckets()) {
            sent += bucket.sent();
            lost += bucket.lost();
            if (bucket.avg() >= 0) {
                min = Double.isNaN(min) ? bucket.min() : Math.min(min, bucket.min());
                max = Double.isNaN(max) ? bucket.max() : Math.max(max, bucket.max());
                weighted += bucket.avg() * (bucket.sent() - bucket.lost());
                received += bucket.sent() - bucket.lost();
            }
        }
        Map<String, Object> ping = new LinkedHashMap<>();
        ping.put("minutes", history.buckets().size()); ping.put("sent", sent); ping.put("lost", lost);
        ping.put("lossPct", sent == 0 ? null : McpTools.round(100.0 * lost / sent, 2));
        ping.put("minMs", McpTools.round(min, 1)); ping.put("avgMs", received == 0 ? null : McpTools.round(weighted / received, 1));
        ping.put("maxMs", McpTools.round(max, 1));
        out.put("ping", ping);
        // CADA PUNTO CUBRE (to - from) / points Y LOS TRAMOS SIN MUESTRAS NO SE EMITEN
        List<Map<String, Object>> series = new ArrayList<>();
        long width = Math.max(60_000, (history.to() - history.from()) / Math.max(1, points));
        Map<Long, long[]> counts = new TreeMap<>();
        Map<Long, double[]> latency = new TreeMap<>();
        for (History.Bucket bucket: history.buckets()) {
            long slot = history.from() + (bucket.minute() - history.from()) / width * width;
            long[] count = counts.computeIfAbsent(slot, key -> new long[2]);
            count[0] += bucket.sent();
            count[1] += bucket.lost();
            if (bucket.avg() < 0) continue;
            double[] values = latency.computeIfAbsent(slot, key -> new double[]{0, 0, Double.MAX_VALUE, 0});
            long ok = bucket.sent() - bucket.lost();
            values[0] += bucket.avg() * ok;
            values[1] += ok;
            values[2] = Math.min(values[2], bucket.min());
            values[3] = Math.max(values[3], bucket.max());
        }
        for (var slot: counts.entrySet()) {
            Map<String, Object> point = new LinkedHashMap<>();
            long[] count = slot.getValue();
            double[] values = latency.get(slot.getKey());
            point.put("at", time(slot.getKey())); point.put("sent", count[0]);
            point.put("lossPct", count[0] == 0 ? null : McpTools.round(100.0 * count[1] / count[0], 1));
            if (values != null && values[1] > 0) {
                point.put("avgMs", McpTools.round(values[0] / values[1], 1));
                point.put("maxMs", McpTools.round(values[3], 1));
            }
            series.add(point);
        }
        out.put("points", series);
        Map<String, Integer> events = new LinkedHashMap<>();
        for (History.Event event: history.events()) events.merge(McpTools.name(event.kind()), 1, Integer::sum);
        out.put("events", events);
        out.put("routeChanges", history.traces().stream().filter(trace -> !trace.change().isEmpty()).count());
        return out;
    }

    private static McpServer.Reply historyEvents(McpTools tools, Args args) {
        long[] range = range(args);
        String kind = args.text("kind", "");
        List<String> kinds = Arrays.stream(History.Kind.values()).map(McpTools::name).toList();
        if (!kind.isEmpty() && !kinds.contains(kind)) throw new IllegalArgumentException("Unknown kind. Use one of: " + String.join(", ", kinds) + ".");
        List<History.Event> events = new ArrayList<>(tools.controller.history().window(range[0], range[1]).events());
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = events.size() - 1; i >= 0; i--) {
            History.Event event = events.get(i);
            if (!kind.isEmpty() && !kind.equals(McpTools.name(event.kind()))) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("at", time(event.at())); row.put("kind", McpTools.name(event.kind())); row.put("state", state(event.state()));
            row.put("text", event.text());
            rows.add(row);
        }
        return new McpServer.Reply(rows.size() + " background events.", page(rows, args));
    }

    private static McpServer.Reply historyRoutes(McpTools tools, Args args) {
        long[] range = range(args);
        boolean changes = args.flag("changesOnly", true);
        List<History.Trace> traces = tools.controller.history().window(range[0], range[1]).traces();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = traces.size() - 1; i >= 0; i--) {
            History.Trace trace = traces.get(i);
            if (changes && trace.change().isEmpty()) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("at", time(trace.at())); row.put("target", trace.target());
            if (!trace.change().isEmpty()) row.put("change", trace.change());
            if (args.full()) row.put("hops", trace.hops().stream().map(hop -> hop.isEmpty() ? "*" : hop).toList());
            else row.put("hopCount", trace.hops().size());
            rows.add(row);
        }
        return new McpServer.Reply(rows.size() + (changes ? " route changes." : " saved traces."), page(rows, args));
    }

    // VENTANA DE TIEMPO DEL HISTORIAL: from/to ISO-8601 O LAS ULTIMAS hours HORAS
    private static long[] range(Args args) {
        long to = args.has("to") ? instant(args.text("to", ""), "to") : System.currentTimeMillis();
        long from = args.has("from") ? instant(args.text("from", ""), "from") : to - args.number("hours", HISTORY_HOURS) * 3_600_000L;
        if (from >= to) throw new IllegalArgumentException("'from' must be earlier than 'to'.");
        return new long[]{from, to};
    }

    private static long instant(String text, String key) {
        try { return Instant.parse(text).toEpochMilli(); }
        catch (DateTimeParseException invalid) { throw new IllegalArgumentException("'" + key + "' must be an ISO-8601 UTC time such as 2026-12-01T10:00:00Z."); }
    }

}
