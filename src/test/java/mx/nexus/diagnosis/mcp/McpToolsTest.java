package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Family;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.report.DiagnosisReport;
import mx.nexus.diagnosis.ui.DiagnosisController.Confirmation;
import mx.nexus.diagnosis.ui.DiagnosisController.Secret;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el catálogo del MCP: esquemas y anotaciones, validación, alcance del acceso y las dos formas de confirmar cambios. */
@DisplayName("Herramientas del MCP")
public class McpToolsTest {
    private static final McpServer.Caller CONTROL = new McpServer.Caller("s1", "Claude 5 (Claude Code)", true);
    private static final McpServer.Caller READ = new McpServer.Caller("s2", "Codex (gpt)", false);

    @Nested
    @DisplayName("Catálogo")
    class Catalog {
        @Test
        @DisplayName("Cada herramienta declara una frase de descripción, su esquema de entrada y las anotaciones que no son el valor por defecto")
        void definitions() {
            try (McpTools tools = new McpTools(null, null)) {
                List<Map<String, Object>> list = tools.list();
                Set<String> names = new HashSet<>();
                for (Map<String, Object> tool: list) {
                    String name = (String) tool.get("name");
                    assertTrue(names.add(name), "duplicated " + name);
                    assertTrue(name.matches("nexus_[a-z0-9_]+") && name.length() <= 40, name);
                    String description = (String) tool.get("description");
                    assertTrue(description.length() >= 30 && description.length() <= 120, name + " description length " + description.length());
                    assertEquals(1, description.split("\\. ").length, name + " description is one sentence");
                    Map<String, Object> input = McpServer.object(tool.get("inputSchema"));
                    assertEquals("object", input.get("type"), name);
                    Map<String, Object> properties = McpServer.object(input.get("properties"));
                    for (Object required: (List<?>) input.getOrDefault("required", List.of())) assertTrue(properties != null && properties.containsKey(required), name + " " + required);
                    if (properties != null) for (Object rule: properties.values()) assertNotNull(McpServer.object(rule).get("type"), name);
                    // SALIDA SOLO EN EL FLUJO DE DOS PASOS DE LOS AJUSTES (preview, confirmWith)
                    assertEquals(name.equals("nexus_settings_set"), tool.containsKey("outputSchema"), name);
                    // UNA ANOTACION AUSENTE VALE SU DEFECTO DE LA ESPECIFICACION: readOnly false, destructive true, idempotent false, openWorld true
                    Map<String, Object> annotations = McpServer.object(tool.get("annotations"));
                    for (var hint: annotations.entrySet()) assertTrue(hint.getValue() instanceof Boolean, name + " " + hint.getKey());
                    if (Boolean.TRUE.equals(annotations.get("readOnlyHint")))
                        assertFalse(annotations.containsKey("destructiveHint") || annotations.containsKey("idempotentHint"), name);
                    assertFalse(Boolean.FALSE.equals(annotations.get("readOnlyHint")) || Boolean.TRUE.equals(annotations.get("destructiveHint"))
                            || Boolean.FALSE.equals(annotations.get("idempotentHint")) || Boolean.TRUE.equals(annotations.get("openWorldHint")), name + " repeats a default");
                    // NINGUN SECRETO VIAJA COMO ARGUMENTO: LO ESCRIBE EL USUARIO EN EL DIALOGO DE NEXUS
                    if (properties != null) for (String key: properties.keySet()) assertFalse(Set.of("password", "presharedKey", "token", "secret").contains(key)
                            || key.equals("passphrase") && properties.get(key) instanceof Map<?, ?> rule && "string".equals(rule.get("type")), name + " " + key);
                }
                assertTrue(names.containsAll(List.of("nexus_overview", "nexus_checks", "nexus_warnings", "nexus_result", "nexus_test_run", "nexus_adapters",
                        "nexus_driver_props", "nexus_driver_set", "nexus_wifi_set", "nexus_vpn_add", "nexus_hotspot_set", "nexus_proxy_set", "nexus_net_profile_set",
                        "nexus_binding_set", "nexus_history", "nexus_settings_set", "nexus_window", "nexus_job")), names.toString());
                assertTrue(list.size() + 2 <= 64, "nexus_connect and nexus_disconnect plus the catalog fit one tools/list page");
            }
        }

        @Test
        @DisplayName("Los cambios del sistema se anuncian destructivos y piden confirmación del usuario")
        void destructiveChanges() {
            try (McpTools tools = new McpTools(null, null)) {
                int changes = 0;
                for (Map<String, Object> tool: tools.list()) {
                    String name = (String) tool.get("name");
                    Map<String, Object> annotations = McpServer.object(tool.get("annotations"));
                    if (tools.confirmed(name) || name.equals("nexus_settings_set")) {
                        changes++;
                        // DESTRUCTIVO Y NO DE SOLO LECTURA SON LOS VALORES POR DEFECTO: AMBOS SE OMITEN
                        assertFalse(annotations.containsKey("destructiveHint") || annotations.containsKey("readOnlyHint"), name);
                    }
                }
                assertEquals(14, changes, "13 desktop-confirmed system changes plus nexus_settings_set");
            }
        }
    }

    @Nested
    @DisplayName("Validación")
    class Validation {
        @Test
        @DisplayName("Los errores de argumentos nombran el problema y los valores válidos")
        void helpfulErrors() {
            try (McpTools tools = new McpTools(null, null)) {
                assertEquals("Unknown argument 'colour'. Valid arguments: host, adapter, family, count, intervalMs, timeoutMs, detail.",
                        error(tools, "nexus_ping", Map.of("host", "1.1.1.1", "colour", "red")));
                assertEquals("Missing required argument 'host'.", error(tools, "nexus_ping", Map.of()));
                assertEquals("'count' must be between 1 and 100 (got 500).", error(tools, "nexus_ping", Map.of("host", "1.1.1.1", "count", 500L)));
                assertEquals("'count' must be an integer between 1 and 100.", error(tools, "nexus_ping", Map.of("host", "1.1.1.1", "count", 1.5)));
                assertTrue(error(tools, "nexus_ping", Map.of("host", "1.1.1.1", "family", "ip7")).startsWith("'family' must be one of: ipv4, ipv6"));
                assertEquals("Unknown argument 'ipv4.mask'. Valid arguments: dhcp, address, prefix, gateway.",
                        error(tools, "nexus_adapter_ip_set", Map.of("adapter", "1", "ipv4", Map.of("mask", "255.255.255.0"))));
                assertEquals("'changes[0].value' must be a string.", error(tools, "nexus_driver_set", Map.of("adapter", "1",
                        "changes", List.of(Map.of("key", "*SpeedDuplex", "value", 6L)))));
            }
        }

        @Test
        @DisplayName("Un acceso de solo lectura no puede cambiar nada y nada se ejecuta")
        void readOnlyGrant() {
            try (McpTools tools = new McpTools(null, (agent, title, lines, secrets, option, decision) -> { throw new AssertionError("no dialog"); })) {
                for (String name: List.of("nexus_proxy_set", "nexus_settings_set", "nexus_wifi_set")) {
                    Map<String, Object> args = name.equals("nexus_settings_set") ? Map.of("values", Map.of("ping.count", 20L))
                            : name.equals("nexus_wifi_set") ? Map.of("action", "disconnect") : Map.of();
                    IllegalStateException refused = assertThrows(IllegalStateException.class, () -> tools.call(READ, name, args));
                    assertEquals(McpTools.READ_ONLY, refused.getMessage());
                }
                assertThrows(IllegalStateException.class, () -> tools.call(READ, "nexus_device_kind_set", Map.of("device", "x", "kind", "auto")));
                assertFalse(tools.jobs.active());
            }
        }
    }

    @Nested
    @DisplayName("Confirmación en el escritorio")
    class DesktopConfirmation {
        @Test
        @DisplayName("Nada se aplica hasta que el usuario acepta, el rechazo no aplica y los secretos nunca vuelven al agente")
        void flow() throws Exception {
            List<Consumer<Confirmation>> pending = new CopyOnWriteArrayList<>();
            List<List<String>> shown = new CopyOnWriteArrayList<>();
            List<Confirmation> applied = new CopyOnWriteArrayList<>();
            try (McpTools tools = new McpTools(null, (agent, title, lines, secrets, option, decision) -> {
                shown.add(lines);
                assertEquals("Claude 5 (Claude Code)", agent);
                assertEquals(List.of(new Secret("passphrase", "Contraseña de Casa", true)), secrets);
                pending.add(decision);
                return () -> {};
            })) {
                tools.system("nexus_test_change", "Change a test value for the confirmation flow test.", McpTools.Hints.CHANGE,
                        McpTools.params("ssid", McpTools.text("Network")), List.of("ssid"), args -> new McpTools.Plan("Unirse", "join " + args.text("ssid", ""),
                                Map.of("ssid", args.text("ssid", "")), List.of("Unirse a " + args.text("ssid", "") + "."),
                                List.of(new Secret("passphrase", "Contraseña de Casa", true)), "Cortar la conexión", null, false, (job, context, confirmation) -> {
                            applied.add(confirmation);
                            return Map.of("confirmed", true, "ok", true);
                        }));
                McpServer.Reply first = tools.call(CONTROL, "nexus_test_change", Map.of("ssid", "Casa"));
                assertEquals("running", first.data().get("state"));
                assertEquals("awaiting-user", ((Map<?, ?>) first.data().get("progress")).get("stage"));
                // EL CAMBIO VUELVE AL INSTANTE Y EL DIALOGO SE ABRE EN SU TRABAJO
                until(() -> pending.size() == 1);
                assertEquals(List.of(List.of("Unirse a Casa.")), shown);
                assertTrue(applied.isEmpty(), "nothing runs before the user answers");
                conforms(tools, "nexus_test_change", first.data());
                // UN SEGUNDO CAMBIO ESPERA AL PRIMERO: UNO A LA VEZ
                IllegalStateException busy = assertThrows(IllegalStateException.class, () -> tools.call(CONTROL, "nexus_test_change", Map.of("ssid", "Otra")));
                assertTrue(busy.getMessage().contains("Another change is running"), busy.getMessage());
                pending.getFirst().accept(null);
                Map<String, Object> rejected = tools.jobs.await((String) first.data().get("id"), 3_000, false);
                assertEquals(Map.of("confirmed", false, "message", "The user rejected the change in NeXus. Nothing changed."), rejected.get("result"));
                assertTrue(applied.isEmpty());
                McpServer.Reply second = tools.call(CONTROL, "nexus_test_change", Map.of("ssid", "Casa"));
                until(() -> pending.size() == 2);
                pending.get(1).accept(new Confirmation(Map.of("passphrase", "hunter2-secret"), true));
                Map<String, Object> done = tools.jobs.await((String) second.data().get("id"), 3_000, false);
                assertEquals("completed", done.get("state"));
                assertEquals(1, applied.size());
                assertEquals("hunter2-secret", applied.getFirst().secrets().get("passphrase"));
                assertTrue(applied.getFirst().option());
                for (Object visible: List.of(done, second.data(), first.data(), tools.jobs.summaries("", 10)))
                    assertFalse(McpJson.data(visible).contains("hunter2"), "secret echoed in " + visible);
            }
        }
    }

    @Nested
    @DisplayName("Ajustes")
    class Settings {
        @Test
        @DisplayName("La primera llamada solo muestra la vista previa y confirm sin vista previa vuelve a mostrarla")
        void twoSteps() throws Exception {
            try (McpTools tools = new McpTools(null, null)) {
                Draft before = Draft.current();
                Map<String, Object> args = new LinkedHashMap<>(Map.of("values", Map.of("ping.count", 20L), "persist", false));
                McpServer.Reply preview = tools.call(CONTROL, "nexus_settings_set", Map.of("values", Map.of("ping.count", 20L), "confirm", true));
                assertNotNull(preview.data().get("preview"), "confirm without a previous preview only previews");
                McpServer.Reply first = tools.call(CONTROL, "nexus_settings_set", args);
                Map<?, ?> change = (Map<?, ?>) ((List<?>) ((Map<?, ?>) first.data().get("preview")).get("changes")).getFirst();
                assertEquals("ping.count", change.get("id"));
                assertEquals(20, change.get("to"));
                Map<?, ?> again = (Map<?, ?>) ((Map<?, ?>) first.data().get("confirmWith")).get("arguments");
                assertEquals(true, again.get("confirm"));
                assertEquals(before, Draft.current(), "nothing changed");
                assertFalse(tools.jobs.active());
                conforms(tools, "nexus_settings_set", first.data());
            }
        }

        @Test
        @DisplayName("background.* es de solo lectura por MCP")
        void backgroundIsReadOnly() {
            try (McpTools tools = new McpTools(null, null)) {
                for (String id: List.of("background.mcp", "background.scanner", "background.pingSec")) {
                    Object value = id.endsWith("Sec") ? 10L : true;
                    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                            () -> tools.call(CONTROL, "nexus_settings_set", Map.of("values", Map.of(id, value))));
                    assertEquals(McpStatus.BACKGROUND_READ_ONLY, refused.getMessage());
                }
                Group background = NexusConfig.group(NexusConfig.Background.class);
                assertEquals(true, McpStatus.setting(Draft.current(), background, background.entries().getFirst()).get("readOnly"));
            }
        }

        @Test
        @DisplayName("El parche es atómico, sin conversión de tipos ni temporizadores incompatibles")
        void patch() {
            Draft original = Draft.current();
            Draft changed = McpStatus.patch(original, Map.of("ping.count", 6L, "traceroute.resolve", true, "bandwidth.host", Endpoint.IPERF_DALLAS.host(),
                    "bandwidth.protocol", "IPERF", "dns.resolvers", List.of(Map.of("name", "Local", "servers", List.of("192.0.2.53")))));
            assertEquals(6, changed.ping().count);
            assertTrue(changed.trace().resolve);
            assertEquals(Protocol.IPERF, changed.bandwidth().protocol);
            assertEquals(List.of(Dns.of("Local", List.of(Ip.parse("192.0.2.53")))), changed.dns().resolvers);
            assertEquals(Draft.current(), original);
            for (Map<String, Object> invalid: List.<Map<String, Object>>of(Map.of("ping.count", 1.5), Map.of("ping.count", "6"), Map.of("ping.count", 1L),
                    Map.of("bandwidth.protocol", "iperf"), Map.of("bandwidth.port", "5201"), Map.of("ping", 1L), Map.of("fake.field", 1L), Map.of("ping.fake", 1L),
                    Map.of("deep.dhcpRetryMs", (long) original.deep().dhcpWindowMs), Map.of("dns.resolvers", List.of()),
                    Map.of("dns.resolvers", List.of(Map.of("name", "Local"))), Map.of("dns.records", List.of(1L)),
                    Map.of("dns.resolvers", List.of(Map.of("name", "Local", "servers", List.of("not-an-ip")))),
                    Map.of("monitor.gatewaySec", 0L), Map.of("traceroute.resolve", "true")))
                assertThrows(IllegalArgumentException.class, () -> McpStatus.patch(original, invalid), invalid.toString());
            assertEquals(Draft.current(), original);
        }

        @Test
        @DisplayName("Cada ajuste lleva etiqueta, unidad, límites y opciones")
        void listing() {
            Group ping = NexusConfig.GROUPS.stream().filter(group -> group.name().equals("ping")).findFirst().orElseThrow();
            Map<String, Object> count = McpStatus.setting(Draft.current(), ping, NexusConfig.entry("ping.count"));
            assertEquals("paquetes", count.get("unit"));
            assertEquals(2, count.get("min"));
            assertEquals(10_000, count.get("max"));
            Map<String, Object> family = McpStatus.setting(Draft.current(), ping, NexusConfig.entry("ping.family"));
            assertEquals(Family.IPv4, family.get("value"));
            assertEquals(List.of("IPv4", "IPv6"), family.get("choices"));
        }
    }

    @Nested
    @DisplayName("Trabajos")
    class Jobs {
        @Test
        @DisplayName("nexus_job espera con waitS y devuelve el resultado, un id desconocido explica dónde buscar")
        void poll() throws Exception {
            try (McpTools tools = new McpTools(null, null)) {
                McpJobs.Job job = tools.jobs.start("sample", running -> { Thread.sleep(150); return Map.of("ok", true); });
                McpServer.Reply reply = tools.call(READ, "nexus_job", Map.of("id", job.id(), "waitS", 3L));
                assertEquals("completed", reply.data().get("state"));
                assertEquals(Map.of("ok", true), reply.data().get("result"));
                IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class, () -> tools.call(READ, "nexus_job", Map.of("id", "j404")));
                assertTrue(unknown.getMessage().contains("nexus_jobs"));
                assertNotEquals(0, tools.call(READ, "nexus_jobs", Map.of()).data().size());
                conforms(tools, "nexus_job", reply.data());
                conforms(tools, "nexus_jobs", tools.call(READ, "nexus_jobs", Map.of()).data());
            }
        }
    }

    @Test
    @DisplayName("La huella de una llamada no depende del orden de las claves ni de los argumentos de control")
    void digest() {
        assertEquals(McpTools.digest("t", Map.of("a", 1L, "b", Map.of("x", 1L, "y", 2L))),
                McpTools.digest("t", new LinkedHashMap<>(Map.of("b", Map.of("y", 2L, "x", 1L), "a", 1L, "confirm", true, "waitS", 5L))));
        assertNotEquals(McpTools.digest("t", Map.of("a", 1L)), McpTools.digest("t", Map.of("a", 2L)));
    }

    @Test
    @DisplayName("El grafo nativo incluye los records que viajan por el MCP")
    void nativeGraph() {
        var records = McpTypes.records();
        for (Class<?> type: List.of(Computer.class, DiagnosisReport.class, AdapterDriver.Setting.class, Dns.class, PrinterReport.class, PrinterReport.Supply.class))
            assertTrue(records.contains(type), type.getName());
    }

    // LOS DATOS ESTRUCTURADOS RESPETAN EL TIPO QUE EL outputSchema DECLARA PARA CADA CLAVE DE PRIMER NIVEL (SI LO DECLARA)
    private static void conforms(McpTools tools, String name, Map<String, Object> data) {
        Map<String, Object> tool = tools.list().stream().filter(item -> item.get("name").equals(name)).findFirst().orElseThrow();
        if (!tool.containsKey("outputSchema")) return;
        Map<String, Object> properties = McpServer.object(McpServer.object(tool.get("outputSchema")).get("properties"));
        for (var entry: data.entrySet()) {
            Object value = entry.getValue();
            if (value == null || !properties.containsKey(entry.getKey())) continue;
            boolean valid = switch (String.valueOf(McpServer.object(properties.get(entry.getKey())).get("type"))) {
                case "string" -> value instanceof String;
                case "integer" -> value instanceof Integer || value instanceof Long;
                case "boolean" -> value instanceof Boolean;
                case "array" -> value instanceof List<?>;
                case "object" -> value instanceof Map<?, ?> || value.getClass().isRecord();
                default -> true;
            };
            assertTrue(valid, name + "." + entry.getKey() + " does not match its outputSchema type");
        }
    }

    // ESPERA ACOTADA A QUE EL TRABAJO DE UN CAMBIO ABRA SU DIALOGO
    private static void until(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + 3_000_000_000L;
        while (!condition.getAsBoolean() && System.nanoTime() < deadline) Thread.sleep(10);
        assertTrue(condition.getAsBoolean(), "the change job never opened its dialog");
    }

    private static String error(McpTools tools, String name, Map<String, Object> args) {
        return assertThrows(IllegalArgumentException.class, () -> tools.call(CONTROL, name, args)).getMessage();
    }
}
