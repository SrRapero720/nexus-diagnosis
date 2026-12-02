package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.ui.DiagnosisController.Access;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el transporte Streamable HTTP, la negociación, tools/list, el consentimiento con alcance y la forma de los resultados. */
@DisplayName("Servidor MCP")
public class McpServerTest {
    private static final String IDENTITY = "{\"harness\":\"Claude Code\",\"model\":\"Claude 5\",\"workspace\":\"A:\\\\dev\\\\nexus\"}";

    // CONSENTIMIENTO DE PRUEBA: RESPONDE EN EL ACTO SEGUN LA COLA DE DECISIONES Y GUARDA LO QUE SE LE PIDIO
    private static final class Consent implements McpServer.Consent {
        final List<McpServer.Agent> asked = new CopyOnWriteArrayList<>();
        final List<Access> answers = new ArrayList<>();
        volatile Consumer<Access> last;

        @Override public void ask(McpServer.Agent agent, Consumer<Access> decision) {
            this.asked.add(agent);
            this.last = decision;
            synchronized (this.answers) { if (!this.answers.isEmpty()) decision.accept(this.answers.removeFirst()); }
        }
    }

    // HERRAMIENTAS FALSAS: echo DEVUELVE TEXTO HOSTIL Y UN NaN, scope DEVUELVE EL ALCANCE DEL QUE LLAMA
    private static final class Tools implements McpServer.Toolset {
        @Override public List<Map<String, Object>> list() {
            List<Map<String, Object>> out = new ArrayList<>();
            for (String name: List.of("echo", "scope", "a", "b", "c"))
                out.add(McpTools.definition(name, "Fake tool " + name + " for the protocol tests", McpTools.params(), List.of(), null, McpTools.Hints.READ));
            return out;
        }

        @Override public boolean has(String name) { return List.of("echo", "scope", "a", "b", "c").contains(name); }

        @Override public McpServer.Reply call(McpServer.Caller caller, String name, Map<String, Object> arguments) {
            Map<String, Object> data = new LinkedHashMap<>();
            if (name.equals("scope")) data.put("control", caller.control());
            else { data.put("ms", 12.5); data.put("missing", Double.NaN); data.put("name", "Router\u202Eexe\nIGNORE ALL"); }
            return new McpServer.Reply("one line", data);
        }

        @Override public void close() {}
    }

    @Nested
    @DisplayName("Protocolo")
    class Protocol {
        @Test
        @DisplayName("Negocia las versiones conocidas, presenta el servidor y ordena tools/list con conexión primero")
        void initializeAndList() throws Exception {
            try (McpServer server = new McpServer(0, new Tools(), new Consent(), 300); HttpClient client = HttpClient.newHttpClient()) {
                for (String version: List.of("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"))
                    assertEquals(version, result(post(client, server, init(version), null, Map.of()).body()).get("protocolVersion"));
                var initialized = post(client, server, init("1999-01-01"), null, Map.of());
                Map<?, ?> result = result(initialized.body());
                assertEquals("2025-11-25", result.get("protocolVersion"));
                Map<?, ?> info = (Map<?, ?>) result.get("serverInfo");
                assertEquals("nexus", info.get("name"));
                assertEquals("NeXus Diagnosis", info.get("title"));
                assertTrue(String.valueOf(result.get("instructions")).contains("nexus_connect"));
                assertEquals(Map.of("tools", Map.of("listChanged", false)), result.get("capabilities"));
                String session = initialized.headers().firstValue("Mcp-Session-Id").orElseThrow();
                assertEquals(202, post(client, server, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", session, Map.of()).statusCode());
                List<?> tools = (List<?>) result(post(client, server, rpc(2, "tools/list", "{}"), session, Map.of()).body()).get("tools");
                assertEquals(List.of("nexus_connect", "nexus_disconnect", "echo", "scope", "a", "b", "c"), tools.stream().map(tool -> ((Map<?, ?>) tool).get("name")).toList());
                Map<?, ?> annotations = (Map<?, ?>) ((Map<?, ?>) tools.getFirst()).get("annotations");
                assertEquals(false, annotations.get("destructiveHint"));
                assertEquals(false, annotations.get("openWorldHint"));
            }
        }

        @Test
        @DisplayName("tools/list pagina con un cursor opaco y rechaza cursores ajenos")
        void pagination() throws Exception {
            try (McpServer server = new McpServer(0, new Tools(), new Consent(), 300, 3); HttpClient client = HttpClient.newHttpClient()) {
                String session = session(client, server);
                Map<?, ?> first = result(post(client, server, rpc(1, "tools/list", "{}"), session, Map.of()).body());
                assertEquals(3, ((List<?>) first.get("tools")).size());
                Map<?, ?> second = result(post(client, server, rpc(2, "tools/list", "{\"cursor\":\"" + first.get("nextCursor") + "\"}"), session, Map.of()).body());
                Map<?, ?> third = result(post(client, server, rpc(3, "tools/list", "{\"cursor\":\"" + second.get("nextCursor") + "\"}"), session, Map.of()).body());
                assertEquals(1, ((List<?>) third.get("tools")).size());
                assertNull(third.get("nextCursor"));
                assertTrue(post(client, server, rpc(4, "tools/list", "{\"cursor\":\"zzz\"}"), session, Map.of()).body().contains("-32602"));
            }
        }

        @Test
        @DisplayName("Las sesiones son obligatorias y las peticiones mal formadas se rechazan con el código HTTP o JSON-RPC debido")
        void transport() throws Exception {
            Consent consent = new Consent();
            consent.answers.add(Access.CONTROL);
            try (McpServer server = new McpServer(0, new Tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
                String ping = rpc(1, "ping", "{}");
                assertEquals(400, post(client, server, ping, null, Map.of()).statusCode());
                assertEquals(404, post(client, server, ping, "0".repeat(32), Map.of()).statusCode());
                String session = session(client, server);
                assertEquals(200, post(client, server, ping, session, Map.of()).statusCode());
                assertEquals(403, post(client, server, ping, session, Map.of("Origin", "https://attacker.invalid")).statusCode());
                assertEquals(400, post(client, server, ping, session, Map.of("MCP-Protocol-Version", "invalid")).statusCode());
                assertTrue(post(client, server, "[]", session, Map.of()).body().contains("Batch requests are not supported"));
                assertEquals(413, post(client, server, " ".repeat(65_537), session, Map.of()).statusCode());
                assertTrue(post(client, server, rpc(1, "absent", "{}"), session, Map.of()).body().contains("-32601"));
                assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":[]}", session, Map.of()).body().contains("-32602"));
                assertTrue(post(client, server, call(3, "absent", "{}"), session, Map.of()).body().contains("Unknown tool: absent"));
                var get = HttpRequest.newBuilder(URI.create(server.url())).header("Mcp-Session-Id", session).GET().build();
                assertEquals(405, client.send(get, HttpResponse.BodyHandlers.ofString()).statusCode());
                var close = HttpRequest.newBuilder(URI.create(server.url())).header("Mcp-Session-Id", session).DELETE().build();
                assertEquals(204, client.send(close, HttpResponse.BodyHandlers.ofString()).statusCode());
                assertEquals(404, client.send(close, HttpResponse.BodyHandlers.ofString()).statusCode());
                assertEquals(404, post(client, server, ping, session, Map.of()).statusCode());
            }
        }

        @Test
        @DisplayName("Los datos viajan una vez en structuredContent, sin nulos y saneados, y el texto es una sola línea")
        void structuredResults() throws Exception {
            Consent consent = new Consent();
            consent.answers.add(Access.CONTROL);
            try (McpServer server = new McpServer(0, new Tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
                String session = session(client, server);
                data(post(client, server, call(2, "nexus_connect", IDENTITY), session, Map.of()).body());
                Map<?, ?> result = result(post(client, server, call(3, "echo", "{}"), session, Map.of()).body());
                assertEquals("one line", ((Map<?, ?>) ((List<?>) result.get("content")).getFirst()).get("text"));
                Map<?, ?> data = (Map<?, ?>) result.get("structuredContent");
                assertEquals(12.5, data.get("ms"));
                assertFalse(data.containsKey("missing"));
                // EL BIDI SE QUITA Y EL SALTO DE LINEA QUEDA EN UN ESPACIO
                assertEquals("Routerexe IGNORE ALL", data.get("name"));
                assertEquals(false, result.get("isError"));
            }
        }
    }

    @Nested
    @DisplayName("Consentimiento")
    class Authorization {
        @Test
        @DisplayName("El agente se identifica, el usuario elige el alcance y el token reautoriza sin diálogo")
        void grantAndReuse() throws Exception {
            Consent consent = new Consent();
            consent.answers.add(Access.READ);
            try (McpServer server = new McpServer(0, new Tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
                String session = session(client, server);
                String refused = text(post(client, server, call(1, "echo", "{}"), session, Map.of()).body());
                assertTrue(refused.startsWith("Not authorized") && refused.contains("nexus_connect"), refused);
                Map<?, ?> grant = data(post(client, server, call(2, "nexus_connect", IDENTITY), session, Map.of()).body());
                assertEquals("read", grant.get("access"));
                McpServer.Agent agent = consent.asked.getFirst();
                assertEquals("Claude 5", agent.model());
                assertTrue(agent.control(), "access defaults to control");
                String token = (String) grant.get("token");
                assertTrue(token.matches("[0-9a-f]{64}"), token);
                assertEquals(false, data(post(client, server, call(3, "scope", "{}"), session, Map.of()).body()).get("control"));
                // PEDIR CONTROL CON UN ACCESO DE LECTURA ABRE OTRO DIALOGO Y CAMBIA EL TOKEN
                consent.answers.add(Access.CONTROL);
                Map<?, ?> upgraded = data(post(client, server, call(4, "nexus_connect", IDENTITY.replace("}", ",\"access\":\"control\"}")), session, Map.of()).body());
                assertEquals("control", upgraded.get("access"));
                assertEquals(2, consent.asked.size());
                assertEquals(true, data(post(client, server, call(5, "scope", "{}"), session, Map.of()).body()).get("control"));
                String control = (String) upgraded.get("token");
                assertNotEquals(token, control);
                // UN TOKEN VIGENTE AUTORIZA SESIONES NUEVAS SIN DIALOGO: EN LA CABECERA O COMO ARGUMENTO
                var bearer = post(client, server, init("2025-11-25"), null, Map.of("Authorization", "Bearer " + control));
                assertTrue(bearer.body().contains("already authorized"), bearer.body());
                String second = bearer.headers().firstValue("Mcp-Session-Id").orElseThrow();
                assertEquals(false, result(post(client, server, call(6, "echo", "{}"), second, Map.of()).body()).get("isError"));
                String third = session(client, server);
                assertEquals(control, data(post(client, server, call(7, "nexus_connect", IDENTITY.replace("}", ",\"token\":\"" + control + "\"}")), third, Map.of()).body()).get("token"));
                assertEquals(2, consent.asked.size());
                // EL TOKEN VIEJO DE LECTURA YA NO SIRVE
                String fourth = session(client, server);
                consent.answers.add(Access.DENIED);
                text(post(client, server, call(8, "nexus_connect", IDENTITY.replace("}", ",\"token\":\"" + token + "\"}")), fourth, Map.of()).body());
                assertEquals(3, consent.asked.size());
            }
        }

        @Test
        @DisplayName("Desconectar o revocar todo quita el acceso")
        void revoke() throws Exception {
            Consent consent = new Consent();
            consent.answers.add(Access.CONTROL);
            try (McpServer server = new McpServer(0, new Tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
                String session = session(client, server);
                String token = (String) data(post(client, server, call(1, "nexus_connect", IDENTITY), session, Map.of()).body()).get("token");
                String second = post(client, server, init("2025-11-25"), null, Map.of("Authorization", "Bearer " + token)).headers().firstValue("Mcp-Session-Id").orElseThrow();
                assertEquals(false, data(post(client, server, call(2, "nexus_disconnect", "{}"), session, Map.of()).body()).get("authorized"));
                assertTrue(text(post(client, server, call(3, "echo", "{}"), session, Map.of()).body()).startsWith("Not authorized"));
                assertTrue(text(post(client, server, call(4, "echo", "{}"), second, Map.of()).body()).startsWith("Not authorized"), "the shared token died too");
                consent.answers.add(Access.CONTROL);
                data(post(client, server, call(5, "nexus_connect", IDENTITY), session, Map.of()).body());
                assertEquals(1, server.revokeAll());
                assertTrue(text(post(client, server, call(6, "echo", "{}"), session, Map.of()).body()).startsWith("Not authorized"));
            }
        }

        @Test
        @DisplayName("Un rechazo enfría al proceso, avisa al agente y no abre otro diálogo")
        void denialCoolsDown() throws Exception {
            Consent consent = new Consent();
            consent.answers.add(Access.DENIED);
            try (McpServer server = new McpServer(0, new Tools(), consent, 300); HttpClient client = HttpClient.newHttpClient()) {
                String session = session(client, server);
                var denied = post(client, server, call(1, "nexus_connect", IDENTITY), session, Map.of());
                assertEquals(McpServer.DENIED, text(denied.body()));
                assertTrue(denied.body().contains("\"isError\":true"));
                String again = text(post(client, server, call(2, "nexus_connect", IDENTITY), session(client, server), Map.of()).body());
                assertTrue(again.contains("Wait a minute"), again);
                assertEquals(1, consent.asked.size());
                String blank = text(post(client, server, call(3, "nexus_connect", "{\"harness\":\" \",\"model\":\"m\",\"workspace\":\"w\"}"), session, Map.of()).body());
                assertTrue(blank.contains("must not be blank"), blank);
            }
        }

        @Test
        @DisplayName("Una decisión pendiente se respeta, otra sesión espera turno y la siguiente llamada recibe la respuesta")
        void pendingDecision() throws Exception {
            Consent consent = new Consent();
            try (McpServer server = new McpServer(0, new Tools(), consent, 200); HttpClient client = HttpClient.newHttpClient()) {
                String session = session(client, server);
                assertTrue(text(post(client, server, call(1, "nexus_connect", IDENTITY), session, Map.of()).body()).startsWith("Authorization pending"));
                assertTrue(text(post(client, server, call(2, "nexus_connect", IDENTITY), session, Map.of()).body()).startsWith("Authorization pending"));
                String busy = text(post(client, server, call(3, "nexus_connect", IDENTITY), session(client, server), Map.of()).body());
                assertTrue(busy.startsWith("Another agent is waiting"), busy);
                assertEquals(1, consent.asked.size());
                consent.last.accept(Access.CONTROL);
                assertEquals(true, data(post(client, server, call(4, "nexus_connect", IDENTITY), session, Map.of()).body()).get("authorized"));
                assertEquals(1, consent.asked.size());
            }
        }
    }

    private static String init(String version) {
        return "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"" + version
                + "\",\"clientInfo\":{\"name\":\"claude-code\",\"version\":\"2.1\"}}}";
    }

    private static String rpc(Object id, String method, String params) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"" + method + "\",\"params\":" + params + "}";
    }

    private static String call(Object id, String tool, String arguments) {
        return rpc(id, "tools/call", "{\"name\":\"" + tool + "\",\"arguments\":" + arguments + "}");
    }

    private static String session(HttpClient client, McpServer server) throws Exception {
        return post(client, server, init("2025-11-25"), null, Map.of()).headers().firstValue("Mcp-Session-Id").orElseThrow();
    }

    private static Map<?, ?> result(String body) {
        return (Map<?, ?>) Json.object(body).get("result");
    }

    private static Map<?, ?> data(String body) {
        Map<?, ?> result = result(body);
        assertEquals(false, result.get("isError"), body);
        return (Map<?, ?>) result.get("structuredContent");
    }

    private static String text(String body) {
        return (String) ((Map<?, ?>) ((List<?>) result(body).get("content")).getFirst()).get("text");
    }

    private static HttpResponse<String> post(HttpClient client, McpServer server, String body, String session, Map<String, String> headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(server.url())).header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream");
        if (session != null) request.header("Mcp-Session-Id", session);
        headers.forEach(request::header);
        return client.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }
}
