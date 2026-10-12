package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.support.Json;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class McpServerTest {
    private static final String TOKEN = "0123456789abcdef".repeat(4);
    public record Measurement(double ms, double missing, List<String> hops) {}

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

    @Test void realHttpNegotiatesListsAndCallsStructuredTools() throws Exception {
        try (McpServer server = new McpServer(0, TOKEN, tools()); HttpClient client = HttpClient.newHttpClient()) {
            var initialized = post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}", true, Map.of());
            assertEquals(200, initialized.statusCode());
            assertTrue(initialized.body().contains("2025-11-25"));
            assertEquals(202, post(client, server, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", true, Map.of()).statusCode());
            assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}", true, Map.of()).body().contains("echo"));
            var called = post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}", true, Map.of());
            assertEquals(200, called.statusCode());
            Map<?, ?> result = (Map<?, ?>) Json.object(called.body()).get("result");
            Map<?, ?> structured = (Map<?, ?>) result.get("structuredContent");
            Map<?, ?> data = (Map<?, ?>) structured.get("data");
            assertEquals(12.5, data.get("ms"));
            assertNull(data.get("missing"));
            assertEquals(false, result.get("isError"));
            assertEquals("quote\"\n", ((List<?>) data.get("hops")).get(1));
        }
    }

    @Test void rejectsUnauthorizedOriginsProtocolAndMalformedRequests() throws Exception {
        try (McpServer server = new McpServer(0, TOKEN, tools()); HttpClient client = HttpClient.newHttpClient()) {
            String ping = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
            assertEquals(401, post(client, server, ping, false, Map.of()).statusCode());
            assertEquals(403, post(client, server, ping, true, Map.of("Origin", "https://attacker.invalid")).statusCode());
            assertEquals(400, post(client, server, ping, true, Map.of("MCP-Protocol-Version", "invalid")).statusCode());
            assertEquals(400, post(client, server, "[]", true, Map.of()).statusCode());
            assertEquals(413, post(client, server, " ".repeat(65537), true, Map.of()).statusCode());
            assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"absent\"}", true, Map.of()).body().contains("-32601"));
            assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":[]}", true, Map.of()).body().contains("-32602"));
            assertTrue(post(client, server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"absent\"}}", true, Map.of()).body().contains("\"isError\":true"));
            var get = HttpRequest.newBuilder(URI.create(server.url())).header("Authorization", "Bearer " + TOKEN).GET().build();
            assertEquals(405, client.send(get, HttpResponse.BodyHandlers.ofString()).statusCode());
        }
    }

    private static HttpResponse<String> post(HttpClient client, McpServer server, String body, boolean authenticated, Map<String, String> headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(server.url())).header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream");
        if (authenticated) request.header("Authorization", "Bearer " + TOKEN);
        headers.forEach(request::header);
        return client.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }
}
