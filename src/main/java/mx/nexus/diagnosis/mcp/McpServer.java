package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.support.Threads;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.ui.DiagnosisController;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;

/**
 * Endpoint MCP (Streamable HTTP) de la ventana en ejecución. Cada cliente abre una sesión; antes de usar las
 * herramientas se identifica con nexus_connect y el usuario acepta o rechaza en la interfaz. Un acceso aceptado
 * recibe un token que vive solo hasta que Nexus cierra.
 */
public final class McpServer implements AutoCloseable {
    public static final int PORT = 1032;
    public static final String CONNECT = "nexus_connect";
    public static final String DENIED = "El usuario denegó tu acceso. Si te pidió conectarte explícitamente, reintenta como máximo una segunda vez.";
    public static final long DECISION_WAIT_MS = 30_000;
    private static final Marker IT = MarkerManager.getMarker(McpServer.class.getSimpleName());
    private static final String PROTOCOL = "2025-11-25";
    private static final Set<String> VERSIONS = Set.of(PROTOCOL, "2025-06-18", "2025-03-26");
    private static final String SESSION_HEADER = "Mcp-Session-Id";
    private static final int MAX_BODY = 65_536, MAX_SESSIONS = 256, MAX_DENIALS = 2;
    private static final String UNAUTHORIZED = "Not authorized: call " + CONNECT + " with harness, model and workspace and wait for the user's decision.";
    private static final String PENDING = "Authorization pending: the user has not answered the Nexus dialog yet. Call " + CONNECT
            + " again with the same identity to keep waiting.";
    private static final String EXHAUSTED = "The user denied this session's access twice; stop retrying.";
    private static final String INSTRUCTIONS = "Controls the running Nexus window. Nexus asks the user before an agent can use it: call "
            + CONNECT + " first with your harness (client application), model (name and version) and workspace (project or folder); "
            + "the user accepts or denies in the Nexus window and the call waits for the decision. The returned token is valid until Nexus closes: "
            + "pass it as " + CONNECT + " token or as an Authorization: Bearer header to reconnect without a new dialog. "
            + "Use nexus_job to poll/cancel evaluations. Adapter writes run elevated without a UAC prompt and can disrupt connectivity. "
            + "Local load is bounded, not a capacity measurement.";
    private static final Map<String, Object> CONNECT_TOOL = Map.of("name", CONNECT,
            "description", "Request the user's authorization before any other tool. Declare harness (the client application, e.g. Claude Code or Codex), "
                    + "model (name and version) and workspace (the project or folder you are working in). The user sees a dialog and accepts or denies; "
                    + "this call waits for the decision and returns a token valid until Nexus closes. Pass that token (or send it as an Authorization: Bearer header) "
                    + "to reconnect without a new dialog; an unknown token just asks the user again.",
            "inputSchema", Map.of("type", "object", "properties", Map.of("harness", text(120), "model", text(120), "workspace", text(400), "token", text(64)),
                    "required", List.of("harness", "model", "workspace"), "additionalProperties", false),
            "annotations", Map.of("readOnlyHint", false, "destructiveHint", false, "idempotentHint", true, "openWorldHint", false));
    private static final SecureRandom RANDOM = new SecureRandom();
    private final HttpServer server;
    // POOL DEDICADO DE PLATAFORMA: UNA PETICION PUEDE LEER IPHLP O ESPERAR AL HILO FX, Y UNA LLAMADA NATIVA FIJARIA EL
    // PORTADOR DE UN HILO VIRTUAL; LOS HILOS EXPIRAN AL QUEDAR OCIOSOS
    private final ExecutorService requests = Threads.pool("nexus-mcp", 16);
    private final Semaphore slots = new Semaphore(16);
    private final Toolset tools;
    private final Consent consent;
    private final long decisionWaitMs;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    // ACCESOS CONCEDIDOS POR TOKEN: SOLO VIVEN EN MEMORIA Y MUEREN CON EL PROCESO
    private final Map<String, Grant> grants = new ConcurrentHashMap<>();

    public interface Toolset extends AutoCloseable {
        List<Map<String, Object>> list();
        Object call(String name, Map<String, Object> arguments) throws Exception;
        @Override void close();
    }

    /** Pide al usuario autorizar a un agente; la decisión se entrega una sola vez, desde cualquier hilo. */
    public interface Consent {
        void ask(String harness, String model, String workspace, String client, Consumer<Boolean> decision);
    }

    // ACCESO CONCEDIDO: LA IDENTIDAD QUE DECLARO EL AGENTE Y EL CLIENTE MCP QUE LA TRAJO
    private record Grant(String token, String harness, String model, String workspace, String client, long grantedAt) {}

    // SESION DE UN CLIENTE: SU ACCESO, LA DECISION EN CURSO Y LOS RECHAZOS ACUMULADOS
    private static final class Session {
        final String id, client;
        volatile long seen = System.nanoTime();
        volatile Grant grant;
        // LAS LLAMADAS REPETIDAS DE LA MISMA SESION ESPERAN EL MISMO DIALOGO; GUARDADO POR this
        CompletableFuture<Grant> pending;
        int denials;

        Session(String id, String client) {
            this.id = id;
            this.client = client;
        }
    }

    public static McpServer open(DiagnosisController controller) throws IOException {
        Path directory = CrashReporter.own(CrashReporter.configDir(), ".nexus-mcp");
        // EL ACCESO YA NO VIVE EN DISCO: CADA AGENTE LO PIDE AL USUARIO Y SU TOKEN MUERE CON NEXUS
        Files.deleteIfExists(directory.resolve("token"));
        McpTools tools = new McpTools(controller);
        McpServer server;
        try { server = new McpServer(PORT, tools, controller::authorizeAgent, DECISION_WAIT_MS); }
        catch (IOException failure) { tools.close(); throw failure; }
        try {
            Files.writeString(directory.resolve("connection.json"), McpJson.write(Map.of("url", server.url(),
                    "pid", ProcessHandle.current().pid(), "version", VERSION)));
        } catch (IOException failure) { server.close(); throw failure; }
        return server;
    }

    public McpServer(int port, Toolset tools, Consent consent, long decisionWaitMs) throws IOException {
        this.tools = tools;
        this.consent = consent;
        this.decisionWaitMs = decisionWaitMs;
        server = HttpServer.create(new InetSocketAddress(Ip.LOOPBACK.inet(), port), 32);
        server.setExecutor(requests);
        server.createContext("/mcp", this::handle);
        server.start();
    }

    public String url() { return "http://" + Ip.LOOPBACK.text() + ":" + server.getAddress().getPort() + "/mcp"; }

    private void handle(HttpExchange exchange) throws IOException {
        boolean acquired = slots.tryAcquire();
        try (exchange) {
            if (!acquired) { respond(exchange, 429, null); return; }
            if (!exchange.getRequestURI().getPath().equals("/mcp")) { respond(exchange, 404, null); return; }
            String host = exchange.getRequestHeaders().getFirst("Host");
            Set<String> hosts = Set.of(Ip.LOOPBACK.text() + ":" + server.getAddress().getPort(), "localhost:" + server.getAddress().getPort());
            String origin = exchange.getRequestHeaders().getFirst("Origin");
            if (!hosts.contains(host == null ? "" : host) || origin != null && hosts.stream().noneMatch(item -> origin.equals("http://" + item))) {
                respond(exchange, 403, null); return;
            }
            String method = exchange.getRequestMethod();
            String sessionId = exchange.getRequestHeaders().getFirst(SESSION_HEADER);
            // DELETE CIERRA LA SESION DEL CLIENTE; GET NO OFRECE FLUJO SSE
            if (method.equals("DELETE")) {
                if (sessionId == null) { respond(exchange, 400, null); return; }
                respond(exchange, sessions.remove(sessionId) == null ? 404 : 204, null); return;
            }
            if (!method.equals("POST")) {
                exchange.getResponseHeaders().set("Allow", "POST, DELETE");
                respond(exchange, 405, null); return;
            }
            String version = exchange.getRequestHeaders().getFirst("MCP-Protocol-Version");
            if (version != null && !VERSIONS.contains(version)) { respond(exchange, 400, null); return; }
            String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
            if (contentType == null || !contentType.split(";", 2)[0].trim().equalsIgnoreCase("application/json")) {
                respond(exchange, 415, null); return;
            }
            String accept = exchange.getRequestHeaders().getFirst("Accept");
            if (accept == null || !accept.contains("application/json") || !accept.contains("text/event-stream")) {
                respond(exchange, 406, null); return;
            }
            byte[] body = exchange.getRequestBody().readNBytes(MAX_BODY + 1);
            if (body.length > MAX_BODY) { respond(exchange, 413, null); return; }
            Map<String, Object> request = Json.object(new String(body, StandardCharsets.UTF_8));
            if (request == null) { respond(exchange, 400, error(null, -32700, "Invalid JSON object")); return; }
            Object id = request.get("id");
            if (!"2.0".equals(request.get("jsonrpc")) || !(request.get("method") instanceof String rpc)
                    || request.containsKey("id") && !(id instanceof String || id instanceof Long)) {
                respond(exchange, 400, error(null, -32600, "Invalid JSON-RPC request")); return;
            }
            if (request.containsKey("params") && !(request.get("params") instanceof Map<?, ?>)) {
                // HTTP SIN FLUJO: LAS NOTIFICACIONES SE ACEPTAN SIN RESPUESTA JSON-RPC
                if (!request.containsKey("id")) { respond(exchange, 202, null); return; }
                respond(exchange, 200, error(id, -32602, "params must be an object")); return;
            }
            Map<String, Object> params = object(request.getOrDefault("params", Map.of()));
            Session session;
            if (rpc.equals("initialize")) {
                session = open(params, exchange.getRequestHeaders().getFirst("Authorization"));
                exchange.getResponseHeaders().set(SESSION_HEADER, session.id);
            } else {
                // TODA PETICION POSTERIOR TRAE LA SESION QUE initialize ENTREGO; UNA DESCONOCIDA OBLIGA A REINICIAR
                if (sessionId == null) { respond(exchange, 400, null); return; }
                session = sessions.get(sessionId);
                if (session == null) { respond(exchange, 404, null); return; }
                session.seen = System.nanoTime();
            }
            if (!request.containsKey("id")) { respond(exchange, 202, null); return; }
            Object result;
            switch (rpc) {
                case "initialize" -> {
                    String requested = String.valueOf(params.get("protocolVersion"));
                    result = Map.of("protocolVersion", VERSIONS.contains(requested) ? requested : PROTOCOL,
                            "capabilities", Map.of("tools", Map.of("listChanged", false)),
                            "serverInfo", Map.of("name", "nexus", "version", VERSION),
                            "instructions", (session.grant == null ? "" : "This session is already authorized. ") + INSTRUCTIONS);
                }
                case "ping" -> result = Map.of();
                case "tools/list" -> {
                    List<Map<String, Object>> list = new ArrayList<>();
                    list.add(CONNECT_TOOL);
                    list.addAll(tools.list());
                    result = Map.of("tools", list);
                }
                case "tools/call" -> {
                    if (!(params.get("name") instanceof String name) || params.containsKey("arguments") && !(params.get("arguments") instanceof Map<?, ?>)) {
                        respond(exchange, 200, error(id, -32602, "Tool name and object arguments are required")); return;
                    }
                    try {
                        Map<String, Object> arguments = object(params.getOrDefault("arguments", Map.of()));
                        Object value;
                        if (name.equals(CONNECT)) value = connect(session, arguments);
                        else if (session.grant == null) throw new IllegalStateException(UNAUTHORIZED);
                        else value = tools.call(name, arguments);
                        Map<String, Object> data = Map.of("data", value);
                        result = Map.of("content", List.of(Map.of("type", "text", "text", McpJson.write(data))),
                                "structuredContent", data, "isError", false);
                    } catch (Exception failure) {
                        String message = failure.getMessage() == null ? failure.getClass().getSimpleName() : failure.getMessage();
                        result = Map.of("content", List.of(Map.of("type", "text", "text", message)), "isError", true);
                    }
                }
                default -> { respond(exchange, 200, error(id, -32601, "Method not found")); return; }
            }
            respond(exchange, 200, Map.of("jsonrpc", "2.0", "id", id, "result", result));
        } finally { if (acquired) slots.release(); }
    }

    // ABRE LA SESION DE UN CLIENTE; UN TOKEN VIGENTE EN Authorization LA DEJA AUTORIZADA SIN DIALOGO
    private Session open(Map<String, Object> params, String authorization) {
        Map<String, Object> info = params.get("clientInfo") instanceof Map<?, ?> ? object(params.get("clientInfo")) : Map.of();
        Session session = new Session(hex(16), clean((info.get("name") instanceof String name ? name : "") + " "
                + (info.get("version") instanceof String version ? version : "")));
        if (authorization != null && authorization.startsWith("Bearer ")) session.grant = grants.get(authorization.substring(7).strip());
        // CUPO DE SESIONES: LA MAS INACTIVA CEDE SU LUGAR
        if (sessions.size() >= MAX_SESSIONS) sessions.entrySet().stream().min(Comparator.comparingLong(entry -> entry.getValue().seen))
                .ifPresent(oldest -> sessions.remove(oldest.getKey()));
        sessions.put(session.id, session);
        return session;
    }

    // IDENTIFICA AL AGENTE Y ESPERA LA DECISION DEL USUARIO; UN TOKEN VIGENTE EVITA EL DIALOGO Y UNO CADUCADO VUELVE A PREGUNTAR
    private Map<String, Object> connect(Session session, Map<String, Object> args) throws Exception {
        McpTools.validate(args, object(CONNECT_TOOL.get("inputSchema")));
        String harness = clean(args.get("harness")), model = clean(args.get("model")), workspace = clean(args.get("workspace"));
        if (harness.isEmpty() || model.isEmpty() || workspace.isEmpty()) throw new IllegalArgumentException("harness, model and workspace must not be blank");
        CompletableFuture<Grant> decision;
        synchronized (session) {
            if (session.grant == null && args.get("token") instanceof String token) session.grant = grants.get(token.strip());
            if (session.grant != null) return granted(session.grant);
            if (session.pending == null) {
                if (session.denials >= MAX_DENIALS) throw new IllegalStateException(EXHAUSTED);
                CompletableFuture<Grant> opened = new CompletableFuture<>();
                LOGGER.info(IT, "MCP access requested by \"{}\" from \"{}\" in \"{}\" (client: {})", model, harness, workspace, session.client);
                consent.ask(harness, model, workspace, session.client, accepted -> {
                    Grant grant = accepted ? new Grant(hex(32), harness, model, workspace, session.client, System.currentTimeMillis()) : null;
                    synchronized (session) {
                        if (accepted) { grants.put(grant.token(), grant); session.grant = grant; }
                        else session.denials++;
                    }
                    LOGGER.info(IT, "MCP access {} for \"{}\" from \"{}\" in \"{}\"", accepted ? "granted" : "denied", model, harness, workspace);
                    opened.complete(grant);
                });
                session.pending = opened;
            }
            decision = session.pending;
        }
        Grant grant;
        try { grant = decision.get(decisionWaitMs, TimeUnit.MILLISECONDS); }
        catch (TimeoutException waiting) { throw new IllegalStateException(PENDING); }
        // LA DECISION SE ENTREGA UNA VEZ; UN RECHAZO DEJA LA SESION LISTA PARA UN SEGUNDO INTENTO
        synchronized (session) { if (session.pending == decision) session.pending = null; }
        if (grant == null) throw new IllegalStateException(DENIED);
        return granted(grant);
    }

    private static Map<String, Object> granted(Grant grant) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("authorized", true); out.put("token", grant.token()); out.put("harness", grant.harness()); out.put("model", grant.model());
        out.put("workspace", grant.workspace()); out.put("client", grant.client()); out.put("grantedAt", grant.grantedAt());
        out.put("expires", "when Nexus closes");
        return out;
    }

    // TEXTO QUE SE MOSTRARA AL USUARIO: SIN CARACTERES DE CONTROL NI ESPACIOS SOBRANTES
    private static String clean(Object value) {
        return value instanceof String text ? text.replaceAll("\\p{Cntrl}+", " ").strip() : "";
    }

    private static String hex(int bytes) {
        byte[] data = new byte[bytes];
        RANDOM.nextBytes(data);
        return HexFormat.of().formatHex(data);
    }

    private static Map<String, Object> text(int maxLength) { return Map.of("type", "string", "maxLength", maxLength); }

    @SuppressWarnings("unchecked")
    static Map<String, Object> object(Object value) { return (Map<String, Object>) value; }

    private static Map<String, Object> error(Object id, int code, String message) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("jsonrpc", "2.0"); response.put("id", id);
        response.put("error", Map.of("code", code, "message", message));
        return response;
    }

    private static void respond(HttpExchange exchange, int status, Object value) throws IOException {
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        if (value == null) { exchange.sendResponseHeaders(status, -1); return; }
        byte[] data = McpJson.write(value).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, data.length);
        exchange.getResponseBody().write(data);
    }

    @Override public void close() {
        server.stop(0);
        tools.close();
        requests.shutdownNow();
        try {
            requests.awaitTermination(1, TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
