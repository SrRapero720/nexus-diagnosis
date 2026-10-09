package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.config.Timing;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.report.DiagnosisReport;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class McpToolsTest {
    @Test void settingsPatchIsAtomicAndRejectsTypeCoercionAndConflictingTimers() throws Exception {
        Settings original = Settings.get().copy();
        Settings changed = McpTools.patch(original, Map.of("pingCount", 6L, "traceResolve", true), Map.of());
        assertEquals(6, changed.pingCount);
        assertTrue(changed.traceResolve);
        assertNotSame(original, changed);
        assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, Map.of("pingCount", 1.5), Map.of()));
        assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, Map.of("PING_COUNT_MAX", 100), Map.of()));
        assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, Map.of("bwLastRunAt", 0), Map.of()));
        assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, Map.of("fake", 1), Map.of()));
        assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, Map.of(), Map.of(
                Timing.DHCP_RETRY.key(), original.timing(Timing.DHCP_WINDOW))));
        assertThrows(IllegalArgumentException.class, () -> McpTools.patch(original, Map.of("resolvers", List.of()), Map.of()));
    }

    @Test void everyToolRejectsUndeclaredArgumentsAndRequiredValuesAreRequired() {
        try (McpTools tools = new McpTools(null)) {
            assertEquals(14, tools.list().size());
            for (Map<String, Object> tool: tools.list()) {
                Map<String, Object> schema = McpServer.object(tool.get("inputSchema"));
                assertThrows(IllegalArgumentException.class, () -> McpTools.validate(Map.of("unrecognized", true), schema));
                if (!((List<?>) schema.get("required")).isEmpty()) assertThrows(IllegalArgumentException.class, () -> McpTools.validate(Map.of(), schema));
            }
        }
    }

    @Test void nativeGraphIncludesNestedReportNetworkAndDriverRecords() {
        var records = McpTypes.records();
        assertTrue(records.contains(Computer.Snapshot.class));
        assertTrue(records.contains(DiagnosisReport.class));
        assertTrue(records.contains(AdapterDriver.Setting.class));
        assertTrue(records.contains(Settings.Resolver.class));
        assertTrue(records.size() > 80);
    }
}
