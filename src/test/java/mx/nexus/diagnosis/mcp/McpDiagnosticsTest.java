package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la política de resultados con el monitoreo inactivo, los objetivos permitidos de los sondeos y la forma concisa. */
@DisplayName("Diagnósticos del MCP")
public class McpDiagnosticsTest {
    private static final McpServer.Caller CALLER = new McpServer.Caller("session", "Agent (Test)", false);

    record Sample(String verdict, State state, List<Integer> values, String missing) {}

    @Nested
    @DisplayName("Monitoreo inactivo")
    class Idle {
        @Test
        @DisplayName("Sin resultado retenido la prueba se mide bajo demanda y el trabajo devuelve el resumen")
        void measuresOnDemand() throws Exception {
            AtomicInteger runs = new AtomicInteger();
            McpDiagnostics.Test test = new McpDiagnostics.Test("sample", true, tools -> null,
                    (tools, job, host) -> { runs.incrementAndGet(); return new Sample("ok", State.GOOD, List.of(1, 2, 3), null); }, Set.of(), 2);
            try (McpTools tools = new McpTools(null, null)) {
                McpServer.Reply reply = McpDiagnostics.answer(tools, test, null, true, new McpTools.Args(CALLER, Map.of("detail", "concise")));
                assertEquals(false, reply.data().get("available"));
                Map<?, ?> job = (Map<?, ?>) reply.data().get("job");
                assertTrue(String.valueOf(reply.data().get("hint")).contains("background mode"), reply.data().toString());
                Map<String, Object> done = tools.jobs.await((String) job.get("id"), 3_000, false);
                assertEquals("completed", done.get("state"));
                Map<?, ?> result = (Map<?, ?>) done.get("result");
                assertEquals(List.of(1, 2), result.get("values"));
                assertEquals(3, result.get("valuesTotal"));
                assertFalse(result.containsKey("missing"));
                assertEquals(1, runs.get());
            }
        }

        @Test
        @DisplayName("Un resultado retenido se entrega con su edad y el aviso de que el monitoreo está inactivo")
        void cachedResult() throws Exception {
            McpDiagnostics.Test test = new McpDiagnostics.Test("sample", true, tools -> null, (tools, job, host) -> { throw new AssertionError("no run"); }, Set.of(), 8);
            try (McpTools tools = new McpTools(null, null)) {
                long at = System.currentTimeMillis() - 120_000;
                McpServer.Reply reply = McpDiagnostics.answer(tools, test, new McpDiagnostics.Cached(new Sample("ok", State.GOOD, List.of(), null), at), true,
                        new McpTools.Args(CALLER, Map.of()));
                assertTrue((Long) reply.data().get("ageS") >= 119);
                assertEquals(McpDiagnostics.FROZEN, reply.data().get("hint"));
                assertNull(reply.data().get("job"));
                // UN RESULTADO MAS VIEJO QUE maxAgeS SE VUELVE A MEDIR
                McpDiagnostics.Test fresh = new McpDiagnostics.Test("fresh", true, tools2 -> null, (tools2, job, host) -> Map.of("ok", true), Set.of(), 8);
                McpServer.Reply measured = McpDiagnostics.answer(tools, fresh, new McpDiagnostics.Cached(Map.of("ok", false), at), false,
                        new McpTools.Args(CALLER, Map.of("maxAgeS", 60)));
                assertEquals(false, measured.data().get("available"));
            }
        }

        @Test
        @DisplayName("Una prueba que no se mide sola explica qué herramienta usar")
        void manualTests() throws Exception {
            McpDiagnostics.Test bandwidth = new McpDiagnostics.Test("bandwidth", false, tools -> null, null, Set.of(), 8);
            try (McpTools tools = new McpTools(null, null)) {
                McpServer.Reply reply = McpDiagnostics.answer(tools, bandwidth, null, true, new McpTools.Args(CALLER, Map.of()));
                assertTrue(String.valueOf(reply.data().get("hint")).contains("nexus_bandwidth"));
                assertFalse(tools.jobs.active());
            }
        }
    }

    @Nested
    @DisplayName("Objetivos de sondeo")
    class Targets {
        @Test
        @DisplayName("Solo dispositivos del inventario o direcciones de una red del adaptador, nunca IPv6 global ni públicas ajenas")
        void lanOnly() {
            var computer = McpNetworkTest.computer();
            var facts = new Adapter.Snapshot(List.of(McpNetworkTest.ETHERNET, McpNetworkTest.WIFI), McpNetworkTest.ETHERNET, List.of());
            assertDoesNotThrow(() -> McpDiagnostics.target(computer, facts, null, Ip.parse("192.168.1.60")));
            assertDoesNotThrow(() -> McpDiagnostics.target(computer, facts, McpNetworkTest.ETHERNET, Ip.parse("192.168.1.77")));
            assertThrows(IllegalArgumentException.class, () -> McpDiagnostics.target(computer, facts, McpNetworkTest.WIFI, Ip.parse("192.168.1.77")));
            assertThrows(IllegalArgumentException.class, () -> McpDiagnostics.target(computer, facts, null, Ip.parse("8.8.8.8")));
            assertThrows(IllegalArgumentException.class, () -> McpDiagnostics.target(computer, facts, null, Ip.parse("2001:4860:4860::8888")));
            assertThrows(IllegalArgumentException.class, () -> McpDiagnostics.target(computer, facts, null, Ip.parse("2806:2f0:71c0:f527::99")));
            assertThrows(IllegalArgumentException.class, () -> McpDiagnostics.target(computer, facts, null, Ip.parse("127.0.0.1")));
        }

        @Test
        @DisplayName("Cada agente tiene un cupo de sondeos intrusivos")
        void throttle() {
            try (McpTools tools = new McpTools(null, null)) {
                McpTools.Args args = new McpTools.Args(CALLER, Map.of());
                for (int i = 0; i < 6; i++) tools.throttle(args);
                IllegalStateException limited = assertThrows(IllegalStateException.class, () -> tools.throttle(args));
                assertTrue(limited.getMessage().contains("Retry in"), limited.getMessage());
                assertDoesNotThrow(() -> tools.throttle(new McpTools.Args(new McpServer.Caller("other", "Other", false), Map.of())));
            }
        }
    }

    @Test
    @DisplayName("La forma concisa recorta listas, omite campos y nulos, y la completa deja el valor intacto")
    void shape() {
        Sample sample = new Sample("ok", State.AMBER, List.of(1, 2, 3, 4, 5), null);
        Map<?, ?> concise = (Map<?, ?>) McpDiagnostics.shape(sample, false, Set.of("verdict"), 3, 0);
        assertEquals(List.of(1, 2, 3), concise.get("values"));
        assertEquals(5, concise.get("valuesTotal"));
        assertFalse(concise.containsKey("verdict") || concise.containsKey("missing"));
        assertEquals(sample, McpDiagnostics.shape(sample, true, Set.of("verdict"), 3, 0));
    }
}
