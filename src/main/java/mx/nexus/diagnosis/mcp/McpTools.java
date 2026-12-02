package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.ui.DiagnosisController;
import mx.nexus.diagnosis.ui.DiagnosisController.Confirmation;
import mx.nexus.diagnosis.ui.DiagnosisController.Secret;
import javafx.application.Platform;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.mcp.McpServer.object;

/**
 * Registro de herramientas del MCP: esquemas, validación de argumentos, alcance del acceso, confirmación de los cambios
 * (en dos pasos para los ajustes de NeXus y en un diálogo de escritorio para el sistema), candado de cambios y trabajos.
 * Las herramientas viven por dominio en McpStatus, McpNetwork, McpDiagnostics y McpSystem.
 */
public final class McpTools implements McpServer.Toolset {
    private static final Marker IT = MarkerManager.getMarker(McpTools.class.getSimpleName());

    // LISTAS, TEXTOS Y ESPERAS
    static final int PAGE = 20, PAGE_MAX = 100, WAIT_MAX_S = 25, TEXT_MAX = 2_048, FX_WAIT_S = 30;
    // CONFIRMACION: VIGENCIA DE UNA VISTA PREVIA, TOPE DE VISTAS RETENIDAS Y ESPERA POR EL USUARIO EN EL ESCRITORIO
    private static final long PREVIEW_TTL_MS = 300_000, CONFIRM_WAIT_MS = 120_000;
    private static final int PREVIEWS_MAX = 256;
    private static final Set<String> CONTROL_ARGS = Set.of("confirm", "waitS");
    // SONDEOS INTRUSIVOS (PUERTOS, IMPRESORAS, IDENTIDAD): COMO MUCHO SEIS POR AGENTE CADA CINCO MINUTOS
    private static final int PROBES_MAX = 6;
    private static final long PROBES_WINDOW_MS = 300_000;
    static final String BUSY = "NeXus is busy with a bandwidth test or an adapter edit in its window. Retry when it finishes.";
    static final String READ_ONLY = "Your grant is read-only (diagnosis and tests). Call nexus_connect with access:\"control\" to ask the user for control.";
    // PARAMETROS COMUNES. LAS INSTRUCCIONES DEL SERVIDOR EXPLICAN UNA VEZ adapter, limit/cursor, detail Y waitS CON SUS TOPES, Y
    // Args LLEVA limit A 1..100 Y waitS A 0..25
    static final Map<String, Object> ADAPTER = text("");
    static final Map<String, Object> LIMIT = rule("integer", "");
    static final Map<String, Object> CURSOR = text("");
    static final Map<String, Object> DETAIL = choice("", "concise", "full");
    static final Map<String, Object> WAIT = rule("integer", "");

    final DiagnosisController controller;
    final McpJobs jobs = new McpJobs();
    private final Confirmer confirmer;
    private final Map<String, Tool> tools = new LinkedHashMap<>();
    private final Map<String, Preview> previews = new ConcurrentHashMap<>();
    private final Map<String, Deque<Long>> probes = new ConcurrentHashMap<>();
    // CAMBIO EN CURSO (NOMBRE DE LA HERRAMIENTA). COMPARAR Y FIJAR GARANTIZA UNO SOLO A LA VEZ
    private final AtomicReference<String> change = new AtomicReference<>();

    // ANOTACIONES MCP EXPLICITAS DE UNA HERRAMIENTA
    record Hints(boolean readOnly, boolean destructive, boolean idempotent, boolean openWorld) {
        static final Hints READ = new Hints(true, false, true, false);
        static final Hints READ_OPEN = new Hints(true, false, true, true);
        static final Hints ACTION = new Hints(false, false, false, false);
        static final Hints ACTION_IDEMPOTENT = new Hints(false, false, true, false);
        static final Hints ACTION_OPEN = new Hints(false, false, false, true);
        static final Hints CHANGE = new Hints(false, true, true, false);
        static final Hints CHANGE_OPEN = new Hints(false, true, true, true);
        static final Hints CHANGE_REPEATS = new Hints(false, true, false, false);
    }

    // ATIENDE UNA HERRAMIENTA SIN CONFIRMACION
    @FunctionalInterface
    interface Handler { McpServer.Reply handle(Args args) throws Exception; }

    // PLANEA UN CAMBIO: LO QUE CAMBIARA Y EL TRABAJO QUE LO APLICA
    @FunctionalInterface
    interface Planner { Plan plan(Args args) throws Exception; }

    // APLICA UN CAMBIO CONFIRMADO CON EL CONTEXTO DE LA VISTA PREVIA Y LA RESPUESTA DEL USUARIO (null EN LOS AJUSTES)
    @FunctionalInterface
    interface Apply { Object run(McpJobs.Job job, Object context, Confirmation confirmation) throws Exception; }

    // MUESTRA LA CONFIRMACION DE ESCRITORIO Y DEVUELVE COMO RETIRARLA. EN LA APLICACION ES DiagnosisController.confirmChange
    @FunctionalInterface
    interface Confirmer {
        Runnable ask(String agent, String title, List<String> lines, List<Secret> secrets, String option, Consumer<Confirmation> decision);
    }

    // CAMBIO PLANEADO: TITULO Y LINEAS DEL DIALOGO (ESPAÑOL, PARA EL USUARIO), RESUMEN Y VISTA PREVIA (INGLES, PARA EL
    // AGENTE), SECRETOS QUE ESCRIBE EL USUARIO, TEXTO DE LA CASILLA DE OPCION, CONTEXTO, SI TOCA LA RED Y SU APLICACION
    record Plan(String title, String summary, Map<String, Object> preview, List<String> lines, List<Secret> secrets, String option,
                Object context, boolean network, Apply apply) {
        // PLAN DE UN AJUSTE DE NEXUS: SIN DIALOGO DE ESCRITORIO NI SECRETOS
        static Plan settings(String summary, Map<String, Object> preview, Object context, Apply apply) {
            return new Plan("", summary, preview, List.of(), List.of(), null, context, false, apply);
        }
    }

    // ALCANCE DE UNA HERRAMIENTA: LECTURA, CAMBIO EN DOS PASOS POR MCP O CAMBIO DEL SISTEMA CONFIRMADO EN EL ESCRITORIO
    private enum Kind { READ, CHANGE, SYSTEM }

    // HERRAMIENTA REGISTRADA: DEFINICION MCP, ALCANCE Y QUIEN LA ATIENDE (handler O planner)
    private record Tool(Map<String, Object> definition, Kind kind, Handler handler, Planner planner) {}

    // VISTA PREVIA MOSTRADA: VENCE A LOS CINCO MINUTOS Y CONSERVA EL CONTEXTO PARA LA CONFIRMACION
    private record Preview(long expiresAt, Object context) {}

    /** Arma el catálogo completo sobre el controlador de la aplicación. */
    public McpTools(DiagnosisController controller) {
        this(controller, controller == null ? null : controller::confirmChange);
    }

    McpTools(DiagnosisController controller, Confirmer confirmer) {
        this.controller = controller;
        this.confirmer = confirmer;
        McpStatus.register(this);
        McpNetwork.register(this);
        McpDiagnostics.register(this);
        McpSystem.register(this);
    }

    @Override public List<Map<String, Object>> list() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Tool tool: this.tools.values()) out.add(tool.definition());
        return out;
    }

    @Override public boolean has(String name) { return this.tools.containsKey(name); }

    @Override public McpServer.Reply call(McpServer.Caller caller, String name, Map<String, Object> arguments) throws Exception {
        Tool tool = this.tools.get(name);
        if (tool == null) throw new IllegalArgumentException("Unknown tool: " + name);
        validate(arguments, object(tool.definition().get("inputSchema")));
        Args args = new Args(caller, arguments);
        return switch (tool.kind()) {
            case READ -> tool.handler().handle(args);
            case CHANGE -> { args.control(); yield this.confirm(name, tool.planner(), args); }
            case SYSTEM -> { args.control(); yield this.system(name, tool.planner(), args); }
        };
    }

    // REGISTRA UNA HERRAMIENTA SIN CONFIRMACION (LAS QUE ACTUAN COMPRUEBAN EL ALCANCE CON args.control())
    void read(String name, String description, Hints hints, Map<String, Object> properties, List<String> required, Handler handler) {
        this.tools.put(name, new Tool(definition(name, description, properties, required, null, hints), Kind.READ, handler, null));
    }

    // REGISTRA UN CAMBIO DE NEXUS EN DOS PASOS POR MCP: AÑADE confirm. SU SALIDA (preview, confirmWith) GUIA EL SEGUNDO PASO
    void change(String name, String description, Hints hints, Map<String, Object> properties, List<String> required,
                Planner planner) {
        Map<String, Object> input = new LinkedHashMap<>(properties);
        input.put("confirm", bool(""));
        Map<String, Object> output = rule("object", "", "properties", params("preview", rule("object", ""), "confirmWith", rule("object", ""),
                "id", text(""), "state", text(""), "result", rule("object", "")));
        this.tools.put(name, new Tool(definition(name, description, input, required, output, hints), Kind.CHANGE, null, planner));
    }

    // REGISTRA UN CAMBIO DEL SISTEMA: EL USUARIO LO CONFIRMA EN UN DIALOGO DE NEXUS Y AHI ESCRIBE LOS SECRETOS. DEVUELVE EL TRABAJO
    // AL INSTANTE Y EL AGENTE ESPERA LA DECISION CON nexus_job {id, waitS}
    void system(String name, String description, Hints hints, Map<String, Object> properties, List<String> required,
                Planner planner) {
        this.tools.put(name, new Tool(definition(name, description, properties, required, null, hints), Kind.SYSTEM, null, planner));
    }

    // INDICA SI LA HERRAMIENTA ES UN CAMBIO DEL SISTEMA QUE EL USUARIO CONFIRMA EN EL ESCRITORIO
    boolean confirmed(String name) {
        Tool tool = this.tools.get(name);
        return tool != null && tool.kind() == Kind.SYSTEM;
    }

    // PRIMERA LLAMADA: VISTA PREVIA SIN CAMBIOS. LA REPETICION IDENTICA CON confirm:true DENTRO DE CINCO MINUTOS APLICA EL
    // CAMBIO EN UN TRABAJO NO CANCELABLE BAJO EL CANDADO DE CAMBIOS
    private McpServer.Reply confirm(String name, Planner planner, Args args) throws Exception {
        Plan plan = planner.plan(args);
        long now = System.currentTimeMillis();
        this.previews.values().removeIf(preview -> preview.expiresAt() < now);
        String key = args.caller.session() + ':' + digest(name, args.values);
        Preview seen = args.flag("confirm", false) ? this.previews.get(key) : null;
        if (seen == null) {
            if (this.previews.size() >= PREVIEWS_MAX) this.previews.clear();
            this.previews.put(key, new Preview(now + PREVIEW_TTL_MS, plan.context()));
            Map<String, Object> repeat = new LinkedHashMap<>();
            for (var entry: args.values.entrySet()) if (!CONTROL_ARGS.contains(entry.getKey())) repeat.put(entry.getKey(), entry.getValue());
            repeat.put("confirm", true);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("preview", plan.preview());
            out.put("confirmWith", Map.of("name", name, "arguments", repeat));
            out.put("expiresInS", PREVIEW_TTL_MS / 1_000);
            out.put("hint", "Nothing changed yet. Repeat the same call with confirm:true within 5 minutes to apply it.");
            return new McpServer.Reply("Preview only, nothing changed: " + plan.summary() + ". Repeat with confirm:true to apply.", out);
        }
        McpServer.Reply reply = this.locked(name, plan, 15_000, null, job -> plan.apply().run(job, seen.context(), null));
        this.previews.remove(key, seen);
        return reply;
    }

    // CAMBIO DEL SISTEMA: EL TRABAJO ABRE LA CONFIRMACION DE ESCRITORIO, ESPERA AL USUARIO Y SOLO ENTONCES APLICA
    private McpServer.Reply system(String name, Planner planner, Args args) throws Exception {
        Plan plan = planner.plan(args);
        if (this.confirmer == null) throw new IllegalStateException("The NeXus confirmation dialog is not available.");
        String agent = args.caller.agent();
        McpServer.Reply reply = this.locked(name, plan, 0, Map.of("stage", "awaiting-user", "preview", plan.preview()), job -> {
            CompletableFuture<Confirmation> answer = new CompletableFuture<>();
            // LAS LINEAS LLEVAN SSID, NOMBRES Y SERVIDORES AJENOS: SIN CONTROLES NI BIDI PARA QUE NO FALSEEN EL DIALOGO
            List<String> lines = plan.lines().stream().map(line -> McpJson.clean(line, 400)).toList();
            List<Secret> secrets = plan.secrets().stream().map(secret -> new Secret(secret.key(), McpJson.clean(secret.label(), 200), secret.required())).toList();
            Runnable withdraw = this.confirmer.ask(agent, plan.title(), lines, secrets, plan.option(), answer::complete);
            Confirmation confirmation;
            try { confirmation = answer.get(CONFIRM_WAIT_MS, TimeUnit.MILLISECONDS); }
            catch (TimeoutException late) {
                withdraw.run();
                return Map.of("confirmed", false, "message", "The user did not answer within 2 minutes. Nothing changed.");
            } catch (InterruptedException stopped) {
                withdraw.run();
                throw stopped;
            }
            if (confirmation == null) return Map.of("confirmed", false, "message", "The user rejected the change in NeXus. Nothing changed.");
            job.progress(Map.of("stage", "applying"));
            LOGGER.info(IT, "MCP change {} confirmed by the user: {}", name, plan.summary());
            // EN EL HILO UNICO nexus-control: LOS CAMBIOS DEL MCP Y LOS DE LA VENTANA NUNCA SE CRUZAN
            Future<Object> applied = Threads.control().submit(() -> plan.apply().run(job, plan.context(), confirmation));
            try { return applied.get(); }
            catch (ExecutionException failure) { if (failure.getCause() instanceof Exception cause) throw cause; throw failure; }
        });
        if ("running".equals(reply.data().get("state")))
            reply.data().put("hint", "Waiting for the user to confirm in NeXus. Poll nexus_job {\"id\":\"" + reply.data().get("id") + "\",\"waitS\":25}.");
        return reply;
    }

    // UN CAMBIO A LA VEZ: CANDADO, VENTANA LIBRE Y MARCADA COMO OCUPADA, Y UN TRABAJO NO CANCELABLE QUE LO LIBERA AL TERMINAR.
    // stage ES EL PROGRESO INICIAL QUE YA VE LA PRIMERA RESPUESTA (null SIN PROGRESO)
    private McpServer.Reply locked(String name, Plan plan, long waitMs, Object stage, McpJobs.Work work) throws Exception {
        if (!this.change.compareAndSet(null, name))
            throw new IllegalStateException("Another change is running (" + this.change.get() + "). Poll nexus_jobs and retry when it finishes.");
        boolean started = false;
        try {
            if (this.controller != null) fx(() -> {
                if (this.controller.busy()) throw new IllegalStateException(BUSY);
                this.controller.configurationBusy(true);
                return true;
            });
            McpJobs.Job job = this.jobs.start(name, running -> {
                try { return work.run(running); }
                finally { this.release(plan.network()); }
            }, false, (raw, full) -> raw);
            started = true;
            if (stage != null) job.progress(stage);
            return this.reply(job, waitMs, false);
        } finally {
            if (!started) this.release(false);
        }
    }

    // LIBERA EL CANDADO, DEVUELVE LA EDICION A LA VENTANA Y, TRAS UN CAMBIO DE RED, REFRESCA LOS HECHOS Y EL MONITOREO
    private void release(boolean network) {
        try {
            if (network) this.refresh();
            if (this.controller != null) fx(() -> { this.controller.configurationBusy(false); return true; });
        } catch (Exception failure) {
            LOGGER.warn(IT, "MCP change cleanup failed", failure);
        } finally {
            this.change.set(null);
        }
    }

    // TRAS UN CAMBIO DE RED: HECHOS NUEVOS, RUTAS Y LAS TAREAS QUE DEPENDEN DEL ADAPTADOR (INCLUIDO EL WI-FI)
    void refresh() {
        AdapterFacts.invalidate();
        if (this.controller == null) return;
        Monitoring monitoring = this.controller.monitoring();
        monitoring.networkChanged();
        monitoring.adapterChanged();
    }

    // ARRANCA UNA MEDICION CANCELABLE: NUNCA DURANTE UN CAMBIO NI DURANTE EL ANCHO DE BANDA
    McpJobs.Job probe(String name, McpJobs.Work work, McpJobs.View view) {
        String running = this.change.get();
        if (running != null) throw new IllegalStateException("A change (" + running + ") is running. Wait for it before starting measurements.");
        if (this.controller != null && this.controller.bandwidthRunning())
            throw new IllegalStateException("The bandwidth test is running and would distort measurements. Wait for it to finish.");
        return this.jobs.start(name, work, true, view);
    }

    // CUPO DE SONDEOS INTRUSIVOS POR AGENTE: SEIS CADA CINCO MINUTOS
    void throttle(Args args) {
        Deque<Long> recent = this.probes.computeIfAbsent(args.caller.session(), session -> new ArrayDeque<>());
        synchronized (recent) {
            long now = System.currentTimeMillis();
            while (!recent.isEmpty() && recent.peekFirst() < now - PROBES_WINDOW_MS) recent.pollFirst();
            if (recent.size() >= PROBES_MAX) throw new IllegalStateException("Too many device probes: at most " + PROBES_MAX
                    + " port scans, printer diagnoses or identifications every 5 minutes. Retry in " + Math.max(1, (recent.peekFirst() + PROBES_WINDOW_MS - now) / 1_000) + " s.");
            recent.addLast(now);
        }
    }

    // RESPUESTA DE UN TRABAJO: ESPERA HASTA waitMs Y, SI SIGUE EN CURSO, DICE COMO CONSULTARLO
    McpServer.Reply reply(McpJobs.Job job, long waitMs, boolean full) throws InterruptedException {
        Map<String, Object> snapshot = new LinkedHashMap<>(this.jobs.await(job.id(), waitMs, full));
        String state = (String) snapshot.get("state");
        if (state.equals("running") || state.equals("cancelling"))
            snapshot.put("hint", "Poll nexus_job {\"id\":\"" + job.id() + "\"} (optionally with waitS) until it completes.");
        return new McpServer.Reply(job.name() + " job " + job.id() + " " + state + (snapshot.containsKey("error") ? ": " + snapshot.get("error") : "."), snapshot);
    }

    // CAMBIO EN CURSO O null
    String changing() { return this.change.get(); }

    /** Valida los argumentos contra el esquema de entrada y explica qué falta o qué valores se admiten. */
    public static void validate(Map<String, Object> args, Map<String, Object> schema) {
        check("", args, schema);
    }

    private static void check(String path, Map<String, Object> args, Map<String, Object> schema) {
        Map<String, Object> properties = object(schema.getOrDefault("properties", Map.of()));
        for (Object required: (List<?>) schema.getOrDefault("required", List.of()))
            if (args.get(required) == null) throw new IllegalArgumentException("Missing required argument '" + path + required + "'.");
        for (var entry: args.entrySet()) {
            if (!properties.containsKey(entry.getKey())) throw new IllegalArgumentException("Unknown argument '" + McpJson.clean(path + entry.getKey(), 64)
                    + "'. Valid arguments: " + String.join(", ", properties.keySet()) + ".");
            value(path + entry.getKey(), entry.getValue(), object(properties.get(entry.getKey())));
        }
    }

    // VALIDA UN VALOR POR SU TIPO Y LIMITES. LOS VALORES RECIBIDOS SOLO SE CITAN EN LOS NUMEROS Y LAS OPCIONES
    private static void value(String key, Object value, Map<String, Object> rule) {
        if (value == null) throw new IllegalArgumentException("'" + key + "' must not be null. Omit it to use the default.");
        switch (String.valueOf(rule.get("type"))) {
            case "string" -> {
                if (!(value instanceof String text)) throw new IllegalArgumentException("'" + key + "' must be a string.");
                int max = ((Number) rule.getOrDefault("maxLength", TEXT_MAX)).intValue();
                if (text.length() > max) throw new IllegalArgumentException("'" + key + "' is longer than " + max + " characters.");
                if (rule.get("enum") instanceof List<?> choices && !choices.contains(text)) throw new IllegalArgumentException("'" + key
                        + "' must be one of: " + String.join(", ", choices.stream().map(String::valueOf).toList()) + " (got '" + McpJson.clean(text, 64) + "').");
            }
            case "boolean" -> { if (!(value instanceof Boolean)) throw new IllegalArgumentException("'" + key + "' must be true or false."); }
            case "integer" -> {
                long min = ((Number) rule.getOrDefault("minimum", Long.MIN_VALUE)).longValue(), max = ((Number) rule.getOrDefault("maximum", Long.MAX_VALUE)).longValue();
                if (!(value instanceof Integer || value instanceof Long))
                    throw new IllegalArgumentException("'" + key + "' must be an integer between " + min + " and " + max + ".");
                long number = ((Number) value).longValue();
                if (number < min || number > max) throw new IllegalArgumentException("'" + key + "' must be between " + min + " and " + max + " (got " + number + ").");
            }
            case "object" -> {
                if (!(value instanceof Map<?, ?>)) throw new IllegalArgumentException("'" + key + "' must be an object.");
                if (rule.containsKey("properties")) check(key + ".", object(value), rule);
            }
            case "array" -> {
                if (!(value instanceof List<?> list)) throw new IllegalArgumentException("'" + key + "' must be an array.");
                int max = ((Number) rule.getOrDefault("maxItems", 256)).intValue();
                if (list.size() > max) throw new IllegalArgumentException("'" + key + "' accepts at most " + max + " items.");
                Map<String, Object> items = object(rule.getOrDefault("items", Map.of("type", "string")));
                for (int i = 0; i < list.size(); i++) value(key + "[" + i + "]", list.get(i), items);
            }
            default -> {}
        }
    }

    // DEFINICION MCP COMPACTA PORQUE tools/list SE PAGA EN TOKENS: SIN title, maxLength NI additionalProperties (call RECHAZA LO DESCONOCIDO)
    // Y ANOTACIONES SIN LOS VALORES POR DEFECTO DE LA ESPECIFICACION (readOnly false, destructive true, idempotent false, openWorld true)
    // EN UNA HERRAMIENTA DE SOLO LECTURA destructive E idempotent NO SIGNIFICAN NADA. LA SALIDA SOLO SE DECLARA SI GUIA AL AGENTE
    static Map<String, Object> definition(String name, String description, Map<String, Object> properties, List<String> required,
                                          Map<String, Object> output, Hints hints) {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("type", "object");
        if (!properties.isEmpty()) input.put("properties", properties);
        if (!required.isEmpty()) input.put("required", required);
        Map<String, Object> annotations = new LinkedHashMap<>();
        if (hints.readOnly()) annotations.put("readOnlyHint", true);
        else {
            if (!hints.destructive()) annotations.put("destructiveHint", false);
            if (hints.idempotent()) annotations.put("idempotentHint", true);
        }
        if (!hints.openWorld()) annotations.put("openWorldHint", false);
        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", name); tool.put("description", description);
        tool.put("inputSchema", input);
        if (output != null) tool.put("outputSchema", output);
        tool.put("annotations", annotations);
        return tool;
    }

    // PROPIEDADES EN ORDEN DE DECLARACION: PARES NOMBRE, REGLA
    static Map<String, Object> params(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) out.put((String) pairs[i], pairs[i + 1]);
        return out;
    }

    static Map<String, Object> text(String description) { return rule("string", description); }
    static Map<String, Object> bool(String description) { return rule("boolean", description); }
    static Map<String, Object> integer(String description, long min, long max) { return rule("integer", description, "minimum", min, "maximum", max); }
    static Map<String, Object> choice(String description, String... values) { return rule("string", description, "enum", List.of(values)); }
    static Map<String, Object> choice(String description, List<String> values) { return rule("string", description, "enum", values); }
    static Map<String, Object> strings(String description, int maxItems) { return rule("array", description, "items", Map.of("type", "string"), "maxItems", maxItems); }
    static Map<String, Object> fields(String description, Map<String, Object> properties) {
        return properties == null ? rule("object", description) : rule("object", description, "properties", properties);
    }
    static Map<String, Object> objects(String description, int maxItems, Map<String, Object> properties, List<String> required) {
        return rule("array", description, "items", rule("object", "", "properties", properties, "required", required), "maxItems", maxItems);
    }

    static Map<String, Object> rule(String type, String description, Object... extra) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("type", type);
        if (description != null && !description.isEmpty()) out.put("description", description);
        for (int i = 0; i < extra.length; i += 2) out.put((String) extra[i], extra[i + 1]);
        return out;
    }

    // PAGINA DE UNA LISTA: {total, next, items}. EL CURSOR ES EL DESPLAZAMIENTO DE LA PAGINA SIGUIENTE
    static Map<String, Object> page(List<?> rows, Args args) {
        int offset = args.offset(), end = Math.min(rows.size(), offset + args.limit());
        if (offset > rows.size()) throw new IllegalArgumentException("The cursor is past the end of the list (" + rows.size() + " items). Start again without cursor.");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", rows.size());
        if (end < rows.size()) out.put("next", Integer.toString(end));
        out.put("items", List.copyOf(rows.subList(offset, end)));
        return out;
    }

    // ADAPTADOR POR GUID (CON O SIN LLAVES), ifIndex, ALIAS O DESCRIPCION. UNO DESCONOCIDO O AMBIGUO LISTA LOS CANDIDATOS
    static Adapter adapter(Adapter.Snapshot snapshot, String query) {
        String wanted = query.strip();
        String guid = wanted.startsWith("{") ? wanted : "{" + wanted + "}";
        List<Adapter> nics = snapshot == null ? List.of() : snapshot.nics().stream().filter(nic -> nic.category() != Adapter.Category.LOOPBACK).toList();
        List<Adapter> found = new ArrayList<>();
        for (Adapter nic: nics) if (nic.guid().equalsIgnoreCase(wanted) || nic.guid().equalsIgnoreCase(guid)
                || Integer.toString(nic.ifIndex()).equals(wanted) || Integer.toString(nic.ipv6IfIndex()).equals(wanted)) found.add(nic);
        if (found.isEmpty()) for (Adapter nic: nics) if (nic.friendly().equalsIgnoreCase(wanted) || nic.description().equalsIgnoreCase(wanted)) found.add(nic);
        if (found.isEmpty()) for (Adapter nic: nics)
            if (!wanted.isEmpty() && nic.friendly().toLowerCase(Locale.ROOT).contains(wanted.toLowerCase(Locale.ROOT))) found.add(nic);
        if (found.size() == 1) return found.getFirst();
        List<String> known = (found.isEmpty() ? nics : found).stream().map(nic -> nic.friendly() + " (ifIndex " + nic.ifIndex() + ")").toList();
        throw new IllegalArgumentException((found.isEmpty() ? "Unknown adapter '" : "Ambiguous adapter '") + McpJson.clean(wanted, 64) + "'. "
                + (found.isEmpty() ? "Known adapters: " : "Candidates: ") + String.join(", ", known) + ".");
    }

    static <T> T fx(Callable<T> work) throws Exception {
        if (Platform.isFxApplicationThread()) return work.call();
        FutureTask<T> task = new FutureTask<>(work);
        Platform.runLater(task);
        try { return task.get(FX_WAIT_S, TimeUnit.SECONDS); }
        catch (Exception failure) { task.cancel(false); if (failure.getCause() instanceof Exception cause) throw cause; throw failure; }
    }

    @Override public void close() { this.jobs.close(); }

    // UTILITY

    // ARGUMENTOS YA VALIDADOS DE UNA LLAMADA, CON EL AGENTE QUE LLAMA Y LECTORES TIPADOS
    static final class Args {
        final McpServer.Caller caller;
        final Map<String, Object> values;

        Args(McpServer.Caller caller, Map<String, Object> values) {
            this.caller = caller;
            this.values = values;
        }

        String text(String key, String fallback) { return this.values.get(key) instanceof String value ? value : fallback; }
        boolean flag(String key, boolean fallback) { return this.values.get(key) instanceof Boolean value ? value : fallback; }
        int number(String key, int fallback) { return this.values.get(key) instanceof Number value ? (int) value.longValue() : fallback; }
        boolean has(String key) { return this.values.containsKey(key); }
        List<?> list(String key) { return this.values.get(key) instanceof List<?> value ? value : List.of(); }
        Map<String, Object> map(String key) { return this.values.get(key) instanceof Map<?, ?> value ? object(value) : Map.of(); }
        boolean full() { return this.text("detail", "concise").equals("full"); }
        int limit() { return Math.clamp(this.number("limit", PAGE), 1, PAGE_MAX); }
        long waitMs(int fallbackS) { return Math.clamp(this.number("waitS", fallbackS), 0, WAIT_MAX_S) * 1_000L; }

        // EXIGE EL ALCANCE DE CONTROL QUE EL USUARIO CONCEDIO EN EL CONSENTIMIENTO
        void control() {
            if (!this.caller.control()) throw new IllegalStateException(READ_ONLY);
        }

        int offset() {
            String cursor = this.text("cursor", "");
            if (cursor.isEmpty()) return 0;
            try {
                int offset = Integer.parseInt(cursor);
                if (offset >= 0) return offset;
            } catch (NumberFormatException invalid) {
                // UN CURSOR AJENO SE EXPLICA ABAJO
            }
            throw new IllegalArgumentException("Invalid cursor. Pass the next value returned by the previous page.");
        }
    }

    // HUELLA DE UNA LLAMADA SIN SUS ARGUMENTOS DE CONTROL: CLAVES ORDENADAS Y SHA-256
    static String digest(String name, Map<String, Object> args) {
        Map<String, Object> canonical = new TreeMap<>();
        for (var entry: args.entrySet()) if (!CONTROL_ARGS.contains(entry.getKey())) canonical.put(entry.getKey(), sorted(entry.getValue()));
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest((name + '\n' + McpJson.write(canonical)).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException unreachable) {
            throw new IllegalStateException(unreachable);
        }
    }

    private static Object sorted(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new TreeMap<>();
            for (var entry: map.entrySet()) out.put(String.valueOf(entry.getKey()), sorted(entry.getValue()));
            return out;
        }
        if (value instanceof List<?> list) return list.stream().map(McpTools::sorted).toList();
        return value;
    }

    // INSTANTE UTC ISO-8601 AL SEGUNDO, null SIN INSTANTE (EL MODO LIGERO LO OMITE)
    static String time(long epochMs) {
        return epochMs <= 0 ? null : Instant.ofEpochMilli(epochMs).truncatedTo(ChronoUnit.SECONDS).toString();
    }

    // EDAD EN SEGUNDOS DE UN INSTANTE, null SIN INSTANTE
    static Long ageS(long epochMs) {
        return epochMs <= 0 ? null : Math.max(0, (System.currentTimeMillis() - epochMs) / 1_000);
    }

    // DECIMAL REDONDEADO, null SI NO ES FINITO
    static Double round(double value, int digits) {
        if (!Double.isFinite(value)) return null;
        double scale = Math.pow(10, digits);
        return Math.round(value * scale) / scale;
    }

    // ESTADO EN MINUSCULAS: good, amber, bad, neutral, disabled
    static String state(State state) {
        return state == null ? null : state.name().toLowerCase(Locale.ROOT);
    }

    // NOMBRE DE ENUM EN MINUSCULAS CON GUIONES PARA EL AGENTE
    static String name(Enum<?> value) {
        return value == null ? null : value.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }
}
