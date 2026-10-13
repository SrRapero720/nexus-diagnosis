package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.support.Json;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import static org.junit.jupiter.api.Assertions.*;

class McpServerTest {
    private static final String INIT = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\","
            + "\"clientInfo\":{\"name\":\"claude-code\",\"version\":\"2.1\"}}}";
    private static final String IDENTITY = "{\"harness\":\"Claude Code\",\"model\":\"Claude 5\",\"workspace\":\"A:\\\\dev\\\\nexus\"}";
    public record Measurement(double ms, double missing, List<String> hops) {}

    // CONSENTIMIENTO DE PRUEBA: RESPONDE EN EL ACTO SEGUN LA COLA DE DECISIONES Y GUARDA LO QUE SE LE PIDIO
    private static final class Consent implements McpServer.Consent {
        final List<String> asked = new ArrayList<>();
        final List<Boolean> answers = new ArrayList<>();
        Consumer<Boolean> last;

        @Override public void ask(String harness, String model, String workspace, String client, Consumer<Boolean> decision) {
            asked.add(harness + "|" + model + "|" + workspace + "|" + client);
            last = decision;
            if (!answers.isEmpty()) decision.accept(answers.removeFirst());
        }
    }

    private static McpServer.Toolset tools() {
        return new McpServer.Toolset() {
            public List<Map<String, Object>> list() { return List.of(Map.of("name", "echo", "inputSchema", Map.of("type", "object"))); }
            public Object call(String name, Map<String, Object> args) {
                if (!name.equals("echo")) throw new IllegalArgumentException("Unknown tool");
                return new Measurement(12.5, Double.NaN, List.of("router", "quote\"\n"));
            }
            public void close() {}
        };
    }

    @Test void agentsIdentifyThemselvesAndTheUserDecides() throws Exception {
        Consent consent = new Consent();
        consent.answers.add(true);
        try (McpServer server = new McpServer(0, tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
            var initialized = post(client, server, INIT, null, Map.of());
            assertEquals(200, initialized.statusCode());
            String session = initialized.headers().firstValue("Mcp-Session-Id").orElseThrow();
            assertTrue(initialized.body().contains("2025-11-25") && initialized.body().contains("nexus_connect"), initialized.body());
            assertFalse(initialized.body().contains("already authorized"));
            assertEquals(202, post(client, server, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", session, Map.of()).statusCode());
            String listed = post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}", session, Map.of()).body();
            assertTrue(listed.indexOf("nexus_connect") < listed.indexOf("\"echo\""), listed);
            String refused = text(post(client, server, call("x", "echo", "{}"), session, Map.of()).body());
            assertTrue(refused.startsWith("Not authorized") && refused.contains("nexus_connect"), refused);
            assertTrue(consent.asked.isEmpty());
            Map<?, ?> grant = data(post(client, server, call(3, "nexus_connect", IDENTITY), session, Map.of()).body());
            assertEquals(List.of("Claude Code|Claude 5|A:\\dev\\nexus|claude-code 2.1"), consent.asked);
            String token = (String) grant.get("token");
            assertTrue(token.matches("[0-9a-f]{64}"), token);
            assertEquals(true, grant.get("authorized"));
            var called = post(client, server, call("x", "echo", "{}"), session, Map.of());
            Map<?, ?> result = (Map<?, ?>) Json.object(called.body()).get("result");
            Map<?, ?> value = (Map<?, ?>) ((Map<?, ?>) result.get("structuredContent")).get("data");
            assertEquals(12.5, value.get("ms"));
            assertNull(value.get("missing"));
            assertEquals(false, result.get("isError"));
            assertEquals("quote\"\n", ((List<?>) value.get("hops")).get(1));
            // LA MISMA SESION VUELVE A PEDIR ACCESO: YA LO TIENE Y NO HAY OTRO DIALOGO
            assertEquals(token, data(post(client, server, call(4, "nexus_connect", IDENTITY), session, Map.of()).body()).get("token"));
            assertEquals(1, consent.asked.size());
            // UN TOKEN VIGENTE AUTORIZA SESIONES NUEVAS SIN DIALOGO: EN LA CABECERA O COMO ARGUMENTO
            var bearer = post(client, server, INIT, null, Map.of("Authorization", "Bearer " + token));
            assertTrue(bearer.body().contains("already authorized"), bearer.body());
            String second = bearer.headers().firstValue("Mcp-Session-Id").orElseThrow();
            assertNotEquals(session, second);
            assertEquals(false, ((Map<?, ?>) Json.object(post(client, server, call("x", "echo", "{}"), second, Map.of()).body()).get("result")).get("isError"));
            String third = post(client, server, INIT, null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow();
            assertEquals(token, data(post(client, server, call(5, "nexus_connect", withToken(token)), third, Map.of()).body()).get("token"));
            assertEquals(1, consent.asked.size());
            // UN TOKEN CADUCADO O INVENTADO SOLO VUELVE A PREGUNTAR AL USUARIO
            consent.answers.add(true);
            String fourth = post(client, server, INIT, null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow();
            String fresh = (String) data(post(client, server, call(6, "nexus_connect", withToken("0".repeat(64))), fourth, Map.of()).body()).get("token");
            assertNotEquals(token, fresh);
            assertEquals(2, consent.asked.size());
            String blank = text(post(client, server, call(7, "nexus_connect", "{\"harness\":\" \",\"model\":\"m\",\"workspace\":\"w\"}"),
                    post(client, server, INIT, null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow(), Map.of()).body());
            assertTrue(blank.contains("must not be blank"), blank);
            assertEquals(2, consent.asked.size());
        }
    }

    @Test void deniedAgentsGetTheUserMessageAndAtMostTwoDialogs() throws Exception {
        Consent consent = new Consent();
        consent.answers.addAll(List.of(false, false));
        try (McpServer server = new McpServer(0, tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
            String session = post(client, server, INIT, null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow();
            var denied = post(client, server, call(2, "nexus_connect", IDENTITY), session, Map.of());
            assertTrue(denied.body().contains("\"isError\":true"), denied.body());
            assertEquals(McpServer.DENIED, text(denied.body()));
            assertEquals(McpServer.DENIED, text(post(client, server, call(3, "nexus_connect", IDENTITY), session, Map.of()).body()));
            assertEquals(2, consent.asked.size());
            String exhausted = text(post(client, server, call(4, "nexus_connect", IDENTITY), session, Map.of()).body());
            assertTrue(exhausted.contains("twice"), exhausted);
            assertEquals(2, consent.asked.size());
            assertTrue(text(post(client, server, call("x", "echo", "{}"), session, Map.of()).body()).startsWith("Not authorized"));
        }
    }

    @Test void aPendingDecisionIsReportedAndHonoredOnTheNextCall() throws Exception {
        Consent consent = new Consent();
        try (McpServer server = new McpServer(0, tools(), consent, 200); HttpClient client = HttpClient.newHttpClient()) {
            String session = post(client, server, INIT, null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow();
            String pending = text(post(client, server, call(2, "nexus_connect", IDENTITY), session, Map.of()).body());
            assertTrue(pending.startsWith("Authorization pending"), pending);
            // LA SEGUNDA LLAMADA ESPERA EL MISMO DIALOGO EN VEZ DE ABRIR OTRO
            assertTrue(text(post(client, server, call(3, "nexus_connect", IDENTITY), session, Map.of()).body()).startsWith("Authorization pending"));
            assertEquals(1, consent.asked.size());
            consent.last.accept(true);
            assertEquals(true, data(post(client, server, call(4, "nexus_connect", IDENTITY), session, Map.of()).body()).get("authorized"));
            assertEquals(1, consent.asked.size());
        }
    }

    @Test void sessionsAreRequiredTerminableAndMalformedRequestsAreRejected() throws Exception {
        Consent consent = new Consent();
        consent.answers.add(true);
        try (McpServer server = new McpServer(0, tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
            String ping = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
            assertEquals(400, post(client, server, ping, null, Map.of()).statusCode());
            assertEquals(404, post(client, server, ping, "0".repeat(32), Map.of()).statusCode());
            String session = post(client, server, INIT, null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow();
            assertEquals(200, post(client, server, ping, session, Map.of()).statusCode());
            assertEquals(403, post(client, server, ping, session, Map.of("Origin", "https://attacker.invalid")).statusCode());
            assertEquals(400, post(client, server, ping, session, Map.of("MCP-Protocol-Version", "invalid")).statusCode());
            assertEquals(400, post(client, server, "[]", session, Map.of()).statusCode());
            assertEquals(413, post(client, server, " ".repeat(65537), session, Map.of()).statusCode());
            assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"absent\"}", session, Map.of()).body().contains("-32601"));
            assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":[]}", session, Map.of()).body().contains("-32602"));
            data(post(client, server, call(2, "nexus_connect", IDENTITY), session, Map.of()).body());
            assertEquals("Unknown tool", text(post(client, server, call(3, "absent", "{}"), session, Map.of()).body()));
            var get = HttpRequest.newBuilder(URI.create(server.url())).header("Mcp-Session-Id", session).GET().build();
            assertEquals(405, client.send(get, HttpResponse.BodyHandlers.ofString()).statusCode());
            var close = HttpRequest.newBuilder(URI.create(server.url())).header("Mcp-Session-Id", session).DELETE().build();
            assertEquals(204, client.send(close, HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(404, client.send(close, HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(404, post(client, server, ping, session, Map.of()).statusCode());
            assertEquals(400, client.send(HttpRequest.newBuilder(URI.create(server.url())).DELETE().build(), HttpResponse.BodyHandlers.ofString()).statusCode());
        }
    }

    private static String call(Object id, String tool, String arguments) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + (id instanceof String text ? "\"" + text + "\"" : id) + ",\"method\":\"tools/call\",\"params\":{\"name\":\""
                + tool + "\",\"arguments\":" + arguments + "}}";
    }

    private static String withToken(String token) {
        return IDENTITY.substring(0, IDENTITY.length() - 1) + ",\"token\":\"" + token + "\"}";
    }

    private static Map<?, ?> data(String body) {
        Map<?, ?> result = (Map<?, ?>) Json.object(body).get("result");
        assertEquals(false, result.get("isError"), body);
        return (Map<?, ?>) ((Map<?, ?>) result.get("structuredContent")).get("data");
    }

    private static String text(String body) {
        Map<?, ?> result = (Map<?, ?>) Json.object(body).get("result");
        return (String) ((Map<?, ?>) ((List<?>) result.get("content")).getFirst()).get("text");
    }

    private static HttpResponse<String> post(HttpClient client, McpServer server, String body, String session, Map<String, String> headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(server.url())).header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream");
        if (session != null) request.header("Mcp-Session-Id", session);
        headers.forEach(request::header);
        return client.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }
}
