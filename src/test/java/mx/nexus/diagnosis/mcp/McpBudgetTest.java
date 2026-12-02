package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.History;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.data.UpnpResult;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica que la respuesta típica de cada lectura cabe en unos 1.5 k tokens (6 KB) y que tools/list completo queda por debajo de 5 k tokens. */
@DisplayName("Presupuesto de tokens del MCP")
public class McpBudgetTest {
    // UN TOKEN RONDA LOS CUATRO BYTES DE JSON: 6 KB ~ 1.5 k TOKENS. EL CATALOGO COMPLETO (CON nexus_connect Y nexus_disconnect)
    // SE PAGA EN CADA SESION: 20 KB ~ 5 k TOKENS, ANTES 51 KB
    private static final int READ_CAP_BYTES = 6_000, CATALOG_CAP_BYTES = 20_000;
    private static final String SPANISH = "Resumen en español con la longitud habitual de un veredicto de NeXus";

    @Test
    @DisplayName("Cada respuesta típica mide menos de 6 KB y tools/list completo menos de 20 KB")
    void responsesFitTheBudget() throws Exception {
        Map<String, Object> responses = new LinkedHashMap<>();
        List<Map<String, Object>> adapters = new ArrayList<>();
        for (int i = 0; i < 8; i++) adapters.add(McpNetwork.adapterRow(McpNetworkTest.ETHERNET, McpNetworkTest.ETHERNET, false));
        responses.put("nexus_adapters (8)", Map.of("total", 8, "items", adapters));
        responses.put("nexus_adapter config", Map.of("adapter", McpNetwork.adapterRow(McpNetworkTest.ETHERNET, McpNetworkTest.ETHERNET, true)));
        List<Map<String, Object>> devices = new ArrayList<>();
        Segment lan = McpNetworkTest.segment("lan:12:ethernet", "192.168.1.0/24", List.of());
        for (int i = 0; i < 20; i++) devices.add(McpNetwork.deviceRow(lan, McpNetworkTest.device("mac:00:11:22:33:44:" + String.format("%02x", i),
                "192.168.1." + (10 + i), Mac.parse("00:11:22:33:44:" + String.format("%02x", i)), "living-room-device-" + i, DeviceKind.TV)));
        responses.put("nexus_devices (20)", Map.of("total", 60, "next", "20", "items", devices));
        List<Map<String, Object>> checks = new ArrayList<>();
        for (Check check: Check.values()) checks.add(McpStatus.check(CheckStatus.of(check, State.AMBER, true, SPANISH)));
        responses.put("nexus_checks (all)", Map.of("total", checks.size(), "items", checks));
        responses.put("nexus_history (24 h)", McpStatus.summary(history(), 24));
        Group lanGroup = NexusConfig.GROUPS.stream().max((a, b) -> Integer.compare(a.entries().size(), b.entries().size())).orElseThrow();
        responses.put("nexus_settings (largest group)", Map.of("settings", lanGroup.entries().stream().map(entry -> McpStatus.setting(Draft.current(), lanGroup, entry)).toList()));
        List<Map<String, Object>> properties = new ArrayList<>();
        for (int i = 0; i < 20; i++) properties.add(McpNetwork.property(setting(i), false));
        responses.put("nexus_driver_props (20)", Map.of("total", 42, "next", "20", "items", properties));
        responses.put("nexus_driver_props key", Map.of("property", McpNetwork.property(setting(1), true)));
        responses.put("nexus_result nat", McpDiagnostics.shape(nat(), false, Set.of(), 8, 0));
        responses.put("nexus_result upnp", McpDiagnostics.shape(upnp(), false, Set.of(), 8, 0));
        responses.put("nexus_result router", McpDiagnostics.shape(fingerprint(), false, Set.of(), 8, 0));
        responses.put("nexus_result tcp", McpDiagnostics.shape(tcp(), false, Set.of(), 5, 0));
        responses.put("nexus_result events", McpDiagnostics.shape(events(), false, Set.of("message"), 5, 0));
        responses.put("nexus_result link", McpDiagnostics.shape(link(), false, Set.of(), 8, 0));
        responses.put("nexus_traceroute (30 hops)", Map.of("host", "example.com", "legs", McpDiagnostics.legs(trace(), false)));
        responses.put("nexus_printer_diagnose", McpDiagnostics.printer(printer()));
        StringBuilder table = new StringBuilder("response,bytes,approxTokens\n");
        for (var entry: responses.entrySet()) {
            int bytes = McpJson.data(entry.getValue()).length();
            table.append(entry.getKey()).append(',').append(bytes).append(',').append(bytes / 4).append('\n');
            assertTrue(bytes <= READ_CAP_BYTES, entry.getKey() + " is " + bytes + " bytes");
        }
        String listed;
        try (McpTools tools = new McpTools(null, null); McpServer server = new McpServer(0, tools, (agent, decision) -> {}, 100);
             HttpClient client = HttpClient.newHttpClient()) {
            // tools/list REAL POR HTTP: CATALOGO, nexus_connect Y nexus_disconnect EN LA FORMA QUE RECIBE EL CLIENTE
            HttpResponse<String> opened = client.send(request(server, null, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}"),
                    HttpResponse.BodyHandlers.ofString());
            String session = opened.headers().firstValue("Mcp-Session-Id").orElseThrow();
            String body = client.send(request(server, session, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}"), HttpResponse.BodyHandlers.ofString()).body();
            listed = body.substring(body.indexOf("\"tools\":") + 8, body.lastIndexOf(']') + 1);
            int catalog = listed.length();
            table.append("tools/list (").append(tools.list().size() + 2).append(" tools),").append(catalog).append(',').append(catalog / 4).append('\n');
        }
        Path report = Path.of("build", "reports", "mcp", "token-budget.csv");
        Files.createDirectories(report.getParent());
        Files.writeString(report, table);
        Files.writeString(report.resolveSibling("tools-list.json"), listed);
        assertTrue(listed.length() <= CATALOG_CAP_BYTES, "tools/list is " + listed.length() + " bytes");
    }

    private static HttpRequest request(McpServer server, String session, String json) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(server.url())).header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream").POST(HttpRequest.BodyPublishers.ofString(json));
        if (session != null) builder.header("Mcp-Session-Id", session);
        return builder.build();
    }

    private static History history() {
        long start = 1_700_000_000_000L;
        List<History.Bucket> buckets = new ArrayList<>();
        for (int minute = 0; minute < 1_440; minute++) buckets.add(new History.Bucket(start + minute * 60_000L, 12, minute % 97 == 0 ? 2 : 0, 8.5, 12.25, 40.75));
        List<History.Event> events = new ArrayList<>();
        for (int i = 0; i < 60; i++) events.add(new History.Event(start + i * 1_000_000L, History.Kind.values()[i % History.Kind.values().length], State.AMBER, SPANISH));
        List<History.Trace> traces = new ArrayList<>();
        for (int i = 0; i < 48; i++) traces.add(new History.Trace(start + i * 1_800_000L, "1.1.1.1", List.of("192.168.1.1", "", "10.0.0.1", "1.1.1.1"), i % 6 == 0 ? "Salto 3 cambió" : ""));
        return new History(start, start + 86_400_000L, buckets, events, traces);
    }

    private static AdapterDriver.Setting setting(int i) {
        List<AdapterDriver.Choice> choices = new ArrayList<>();
        for (int c = 0; c < 8; c++) choices.add(new AdapterDriver.Choice(Integer.toString(c), "Opción de velocidad y dúplex " + c));
        return new AdapterDriver.Setting("*Property" + i, "Propiedad avanzada del controlador " + i, List.of("3"), AdapterDriver.Kind.CHOICE, choices,
                null, null, null, null, "", false, false);
    }

    private static NatResult nat() {
        return new NatResult(NatResult.Mapping.ENDPOINT_INDEPENDENT, NatResult.Filtering.ADDRESS_PORT_DEPENDENT, NatResult.Hairpin.SUPPORTED,
                NatResult.Classic.PORT_RESTRICTED_CONE, NatResult.Gaming.MODERATE, Ip.parse("192.168.1.20"), 50_000, Ip.parse("187.190.10.20"), 61_000,
                false, false, "stun.voipgate.com", State.AMBER, SPANISH, 1_700_000_000_000L);
    }

    private static UpnpResult upnp() {
        List<UpnpResult.Mapping> mappings = new ArrayList<>();
        for (int i = 0; i < 64; i++) mappings.add(new UpnpResult.Mapping("UDP", 40_000 + i, Ip.parse("192.168.1." + (20 + i)), 40_000 + i,
                "Console voice chat port " + i, true, 0, ""));
        List<Finding> findings = List.of(new Finding(State.AMBER, SPANISH, SPANISH), new Finding(State.NEUTRAL, SPANISH, SPANISH));
        return new UpnpResult(true, Ip.parse("192.168.1.1"), "HG8145V5", "Huawei", "EchoLife", "V5", "Linux UPnP/1.0", 1, Ip.parse("10.13.99.146"),
                "Connected", "IP_Routed", true, 86_400, "Ethernet", 100_000_000, 500_000_000, mappings, true, true, false, findings, State.AMBER, SPANISH, 1_700_000_000_000L);
    }

    private static FingerprintResult fingerprint() {
        List<FingerprintResult.Evidence> evidence = new ArrayList<>();
        for (int i = 0; i < 12; i++) evidence.add(new FingerprintResult.Evidence("HTTP", "Server header value " + i, "Huawei", 15));
        return new FingerprintResult(Ip.parse("192.168.1.1"), "Huawei", "EchoLife HG8145V5", "V5R020", 90, evidence, List.of(22, 23, 53, 80, 443, 1900),
                List.of(new Finding(State.BAD, SPANISH, SPANISH), new Finding(State.AMBER, SPANISH, SPANISH)), State.BAD, SPANISH, 1_700_000_000_000L);
    }

    private static TcpReport tcp() {
        List<TcpReport.Flow> flows = new ArrayList<>();
        for (int i = 0; i < 32; i++) flows.add(new TcpReport.Flow(1_000 + i, "chrome.exe", Ip.parse("192.168.1.20"), 50_000 + i, Ip.parse("142.250.0." + i), 443,
                1_000_000, 9_000_000, 800, 12, 0.015, 0, 3, 25, 20, 40, 5, 0, 100, 0));
        return new TcpReport(TcpReport.Outcome.OK, 1_700_000_000_000L, 3_000, 140, 120, 90_000, 900, 0.01, 2, 150, 25, 3, 300, 10, 200, 1_000, 50, 1,
                flows, State.GOOD, SPANISH, List.of(SPANISH, SPANISH));
    }

    private static EventReport events() {
        List<EventReport.Channel> channels = new ArrayList<>();
        for (int i = 0; i < 9; i++) channels.add(new EventReport.Channel("Microsoft-Windows-Channel-" + i + "/Operational", EventReport.Status.READ, 0, 20, false));
        List<EventReport.Event> events = new ArrayList<>();
        for (int i = 0; i < 200; i++) events.add(new EventReport.Event("System", i, 1_700_000_000_000L - i * 60_000L, 3, "Microsoft-Windows-Dhcp-Client", 1001,
                EventReport.Category.DHCP, SPANISH, i % 5 == 0, "Windows event message text that can be quite long ".repeat(6)));
        List<EventReport.Count> counts = new ArrayList<>();
        for (EventReport.Category category: EventReport.Category.values()) counts.add(new EventReport.Count(category, 20, 2, 5, 1, 1));
        return new EventReport(1_700_000_000_000L, 86_400_000L, channels, events, counts, State.AMBER, SPANISH);
    }

    private static LinkReport link() {
        List<LinkReport.Port> ports = new ArrayList<>();
        for (int i = 0; i < 4; i++) ports.add(new LinkReport.Port(10 + i, "Ethernet " + i, "Intel(R) Ethernet Controller I225-V", LinkReport.Medium.ETHERNET, true,
                1_000_000_000L, 1_000_000_000L, 2_500_000_000L, LinkReport.Duplex.FULL, "Auto Negotiation", false, 120_000, 0, 0, 0, 0, 0, 0, "e2f.sys 1.1.3.28", 0,
                -1, -1, -1, "", State.AMBER, List.of(SPANISH, SPANISH)));
        return new LinkReport(1_700_000_000_000L, 2_000, ports, State.AMBER, SPANISH);
    }

    private static List<Traceroute.Leg> trace() {
        List<Hop> hops = new ArrayList<>();
        for (int n = 1; n <= 30; n++) hops.add(new Hop(n, n % 7 == 0 ? null : Ip.parse("100.64." + n + ".1"), n % 3 == 0 ? "core" + n + ".isp.example.net" : "",
                n % 7 == 0 ? List.of(-1.0, -1.0, -1.0) : List.of(10.5 + n, 11.25 + n, 12.75 + n)));
        return List.of(new Traceroute.Leg("route", "Ruta", Ip.parse("93.184.216.34"), 12, Ip.parse("192.168.1.20"), hops, ""));
    }

    private static PrinterReport printer() {
        List<PrinterReport.Probe> probes = new ArrayList<>();
        for (String protocol: List.of("IPP", "IPPS", "LPD", "RAW", "SNMP", "HTTP", "HTTPS", "SMB", "FTP", "Telnet", "WSD", "mDNS"))
            probes.add(new PrinterReport.Probe(protocol, 631, State.AMBER, SPANISH));
        List<PrinterReport.Advice> advice = new ArrayList<>();
        for (int i = 0; i < 12; i++) advice.add(new PrinterReport.Advice(State.AMBER, SPANISH + " " + i, "https://support.example.com/printer/" + i));
        return new PrinterReport(Ip.parse("192.168.1.60"), 1_700_000_000_000L, "Brother", "Brother HL-L2350DW", "BRW0080927AFBCE", "1.12", "E12345A6N789012",
                State.AMBER, "Lista", List.of("Tóner bajo"), List.of(new PrinterReport.Supply("Black Toner", 8), new PrinterReport.Supply("Drum", 64)), probes, advice);
    }
}
