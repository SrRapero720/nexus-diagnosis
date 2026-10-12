package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.support.Threads;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.ui.DiagnosisController;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;

public final class McpServer implements AutoCloseable {
    public static final int PORT = 1032;
    private static final String PROTOCOL = "2025-11-25";
    private static final Set<String> VERSIONS = Set.of(PROTOCOL, "2025-06-18", "2025-03-26");
    private static final int MAX_BODY = 65_536;
    private final HttpServer server;
    // POOL DEDICADO DE PLATAFORMA: UNA PETICION PUEDE LEER IPHLP O ESPERAR AL HILO FX, Y UNA LLAMADA NATIVA FIJARIA EL
    // PORTADOR DE UN HILO VIRTUAL; LOS HILOS EXPIRAN AL QUEDAR OCIOSOS
    private final ExecutorService requests = Threads.pool("nexus-mcp", 16);
    private final Semaphore slots = new Semaphore(16);
    private final byte[] authorization;
    private final Toolset tools;

    public interface Toolset extends AutoCloseable {
        List<Map<String, Object>> list();
        Object call(String name, Map<String, Object> arguments) throws Exception;
        @Override void close();
    }

    public static McpServer open(DiagnosisController controller) throws IOException {
        Path directory = CrashReporter.own(CrashReporter.configDir(), ".nexus-mcp");
        Path file = directory.resolve("token");
        // SOLO SE REUTILIZA UN TOKEN DEL MISMO PRINCIPAL; UNO PLANTADO POR OTRO PROCESO SE REEMPLAZA.
        // EL TEMPORAL RECIBE SU ACL ANTES DE ESCRIBIR EL VALOR, SIN VENTANA LEGIBLE.
        Path fresh = Files.createTempFile(directory, "token", ".new");
        String token;
        try {
            UserPrincipal owner = Files.getOwner(fresh);
            AclFileAttributeView acl = Files.getFileAttributeView(fresh, AclFileAttributeView.class);
            if (acl != null) acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW)
                    .setPrincipal(owner).setPermissions(EnumSet.allOf(AclEntryPermission.class)).build()));
            String existing = Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                    && owner.equals(Files.getOwner(file, LinkOption.NOFOLLOW_LINKS)) ? Files.readString(file).trim() : "";
            if (existing.matches("[0-9a-f]{64}")) token = existing;
            else {
                byte[] bytes = new byte[32];
                new SecureRandom().nextBytes(bytes);
                token = HexFormat.of().formatHex(bytes);
                Files.writeString(fresh, token);
                Files.move(fresh, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            }
        } finally { Files.deleteIfExists(fresh); }
        McpTools tools = new McpTools(controller);
        McpServer server;
        try { server = new McpServer(PORT, token, tools); }
        catch (IOException failure) { tools.close(); throw failure; }
        try {
            Files.writeString(directory.resolve("connection.json"), McpJson.write(Map.of("url", server.url(),
                    "tokenFile", file.toString(), "pid", ProcessHandle.current().pid(), "version", VERSION)));
        } catch (IOException failure) { server.close(); throw failure; }
        return server;
    }

    public McpServer(int port, String token, Toolset tools) throws IOException {
        if (token == null || token.length() < 32) throw new IllegalArgumentException("MCP requires a strong token");
        this.tools = tools;
        authorization = ("Bearer " + token).getBytes(StandardCharsets.UTF_8);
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
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            if (auth == null || !MessageDigest.isEqual(authorization, auth.getBytes(StandardCharsets.UTF_8))) {
                exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer realm=\"Nexus\"");
                respond(exchange, 401, null); return;
            }
            if (!exchange.getRequestMethod().equals("POST")) {
                exchange.getResponseHeaders().set("Allow", "POST");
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
            if (!"2.0".equals(request.get("jsonrpc")) || !(request.get("method") instanceof String method)
                    || request.containsKey("id") && !(id instanceof String || id instanceof Long)) {
                respond(exchange, 400, error(null, -32600, "Invalid JSON-RPC request")); return;
            }
            // HTTP SIN SESIÓN: LAS NOTIFICACIONES SE ACEPTAN SIN RESPUESTA JSON-RPC.
            if (!request.containsKey("id")) { respond(exchange, 202, null); return; }
            if (request.containsKey("params") && !(request.get("params") instanceof Map<?, ?>)) {
                respond(exchange, 200, error(id, -32602, "params must be an object")); return;
            }
            Map<String, Object> params = object(request.getOrDefault("params", Map.of()));
            Object result;
            switch (method) {
                case "initialize" -> {
                    String requested = String.valueOf(params.get("protocolVersion"));
                    result = Map.of("protocolVersion", VERSIONS.contains(requested) ? requested : PROTOCOL,
                            "capabilities", Map.of("tools", Map.of("listChanged", false)),
                            "serverInfo", Map.of("name", "nexus", "version", VERSION),
                            "instructions", "Controls the running Nexus window. Use nexus_job to poll/cancel evaluations. Adapter writes run elevated without a UAC prompt and can disrupt connectivity. Local load is bounded, not a capacity measurement.");
                }
                case "ping" -> result = Map.of();
                case "tools/list" -> result = Map.of("tools", tools.list());
                case "tools/call" -> {
                    if (!(params.get("name") instanceof String name) || params.containsKey("arguments") && !(params.get("arguments") instanceof Map<?, ?>)) {
                        respond(exchange, 200, error(id, -32602, "Tool name and object arguments are required")); return;
                    }
                    try {
                        Object value = tools.call(name, object(params.getOrDefault("arguments", Map.of())));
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
