package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Family;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Neighbor;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.report.DiagnosisReport;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class McpToolsTest {
    @Test void settingsPatchIsAtomicAndRejectsTypeCoercionAndConflictingTimers() {
        Draft original = Draft.current();
        Draft changed = McpTools.patch(original, Map.of("ping.count", 6L, "traceroute.resolve", true, "bandwidth.host", Endpoint.IPERF_DALLAS.host(), "bandwidth.protocol", "IPERF",
                "dns.resolvers", List.of(Map.of("name", "Local", "servers", List.of("192.0.2.53")))));
        assertEquals(6, changed.ping().count);
        assertTrue(changed.trace().resolve);
        assertEquals(Endpoint.IPERF_DALLAS.name(), changed.bandwidth().label());
        assertEquals(Protocol.IPERF, changed.bandwidth().protocol);
        assertEquals(List.of(Dns.of("Local", List.of(Ip.parse("192.0.2.53")))), changed.dns().resolvers);
        assertEquals(Draft.current(), original);
        for (Map<String, Object> invalid: List.<Map<String, Object>>of(Map.of("ping.count", 1.5), Map.of("ping.count", "6"),
                Map.of("ping.count", 1), Map.of("bandwidth.protocol", "iperf"), Map.of("bandwidth.port", "5201"), Map.of("ping", 1), Map.of("fake.field", 1),
                Map.of("ping.fake", 1), Map.of("deep.dhcpRetryMs", original.deep().dhcpWindowMs), Map.of("dns.resolvers", List.of()),
                Map.of("dns.resolvers", List.of(Map.of("name", "Local"))), Map.of("dns.records", List.of(1)),
                Map.of("dns.resolvers", List.of(Map.of("name", "Local", "ip", "192.0.2.53"))),
                Map.of("dns.resolvers", List.of(Map.of("name", "Local", "servers", List.of("not-an-ip")))),
                Map.of("monitor.gatewaySec", 0), Map.of("traceroute.resolve", "true")))
            assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, invalid), invalid.toString());
        assertEquals(Draft.current(), original);
    }

    @Test void settingsListingDescribesEveryIdWithLabelUnitAndLimits() {
        Map<String, Object> listed = McpTools.settings(Draft.current());
        assertEquals(NexusConfig.GROUPS.stream().map(Group::name).toList(), List.copyOf(listed.keySet()));
        Map<String, Object> ping = McpServer.object(listed.get("ping"));
        Map<String, Object> count = McpServer.object(ping.get("ping.count"));
        assertEquals("Nº de paquetes", count.get("label"));
        assertEquals("paquetes", count.get("unit"));
        assertEquals(2, count.get("min"));
        assertEquals(10_000, count.get("max"));
        Map<String, Object> family = McpServer.object(ping.get("ping.family"));
        assertEquals(Family.IPv4, family.get("value"));
        assertEquals(List.of("IPv4", "IPv6"), family.get("choices"));
        Map<String, Object> resolvers = McpServer.object(McpServer.object(listed.get("dns")).get("dns.resolvers"));
        assertEquals(1, resolvers.get("minItems"));
        assertEquals(32, resolvers.get("maxItems"));
        String json = McpJson.write(listed);
        assertTrue(json.contains("\"monitor.gatewaySec\""), json);
        assertFalse(json.contains("consent") || json.contains("lastrun"), json);
    }

    @Test void everyToolRejectsUndeclaredArgumentsAndRequiredValuesAreRequired() {
        try (McpTools tools = new McpTools(null)) {
            assertEquals(12, tools.list().size());
            for (Map<String, Object> tool: tools.list()) {
                Map<String, Object> schema = McpServer.object(tool.get("inputSchema"));
                assertThrows(IllegalArgumentException.class, () -> McpTools.validate(Map.of("unrecognized", true), schema));
                if (!((List<?>) schema.get("required")).isEmpty()) assertThrows(IllegalArgumentException.class, () -> McpTools.validate(Map.of(), schema));
            }
        }
    }

    @Test void nativeGraphIncludesNestedReportNetworkAndDriverRecords() {
        var records = McpTypes.records();
        assertTrue(records.contains(Computer.class));
        assertTrue(records.contains(DiagnosisReport.class));
        assertTrue(records.contains(AdapterDriver.Setting.class));
        assertTrue(records.contains(Dns.class));
        for (Class<?> merged: List.of(Computer.Link.class, Adapter.class, Segment.class, Device.class, Route.class, Neighbor.class,
                Hop.class, PublicIdentity.class, TopologyUpstream.class, Interference.class, TlsInspect.Chain.class))
            assertTrue(records.contains(merged), merged.getName());
        assertTrue(records.size() > 80);
    }
}
