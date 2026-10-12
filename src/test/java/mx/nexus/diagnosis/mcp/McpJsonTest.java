package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.nativebridge.RootStore;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class McpJsonTest {
    @Test
    void certificateInstantsPreserveUtcNanosecondsAndUnknownDatesStayNull() {
        Instant before = Instant.parse("2026-10-04T01:02:03.123456789Z");
        Instant after = Instant.parse("2027-10-04T01:02:03Z");
        var certificate = new RootStore.RootCert("LM", "CN=Root", "CN=Root", "AA", before, after, true, "key");
        var audit = new RootStore.Audit(1, 0, List.of(certificate), List.of(), List.of(), List.of(), 0);
        var chain = new TlsInspect.Chain("example.com", TlsInspect.State.CLEAN, "válida", "CN=example.com", "CN=Root",
                "Root", 2, "CN=Root", "CN=Root", before, null, "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Root");
        String serialized = McpJson.write(Map.of("roots", audit, "tls", new TlsInspect.Verdict(List.of(chain), TlsInspect.State.CLEAN, List.of())));
        assertTrue(serialized.contains("\"notBefore\":\"2026-10-04T01:02:03.123456789Z\""));
        assertTrue(serialized.contains("\"notAfter\":\"2027-10-04T01:02:03Z\""));
        assertTrue(serialized.contains("\"notAfter\":null"));
        assertEquals("\"1970-01-01T00:00:00Z\"", McpJson.write(Instant.EPOCH));
    }

    @Test
    void wanPathsSerializeTheirCoverageAndMultipleEgressIndicatorsWithTheValidatedWans() {
        var connection = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.20"), null);
        var path = new WanPath(connection, List.of(new Wan(connection, Ip.parse("192.168.2.1"), "path:a", Ip.parse("8.8.8.8"), 3, 2, 5),
                new Wan(connection, null, "", Ip.parse("9.9.9.9"), 2, 1, 5)), 24, 22, 3);
        String serialized = McpJson.write(List.of(path));
        assertTrue(serialized.contains("\"sufficient\":true"), serialized);
        assertTrue(serialized.contains("\"multipleEgress\":true"), serialized);
        assertTrue(serialized.contains("\"hop\":\"192.168.2.1\"") && serialized.contains("\"hop\":null"), serialized);
        assertTrue(serialized.contains("\"validatedAt\":5") && serialized.contains("\"gateway\":null"), serialized);
    }

    @Test
    void tlsJobCompletesWithCertificateDatesInsteadOfFailingAfterSuccessfulMeasurement() {
        assertTimeoutPreemptively(Duration.ofSeconds(3), () -> {
            var chain = new TlsInspect.Chain("example.com", TlsInspect.State.CLEAN, "válida", "CN=example.com", "CN=Root",
                    "Root", 2, "CN=Root", "CN=Root", Instant.EPOCH, Instant.parse("2030-01-01T00:00:00Z"),
                    "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Root");
            var verdict = new TlsInspect.Verdict(List.of(chain), TlsInspect.State.CLEAN, List.of());
            try (McpJobs jobs = new McpJobs()) {
                String id = (String) jobs.start("tls", job -> verdict).get("id");
                while (jobs.active()) Thread.sleep(1);
                Map<?, ?> job = (Map<?, ?>) jobs.inspect(id, false);
                assertEquals("completed", job.get("state"));
                assertSame(verdict, job.get("result"));
                assertEquals("", job.get("error"));
                assertTrue(McpJson.write(job).contains("\"notBefore\":\"1970-01-01T00:00:00Z\""));
            }
        });
    }

    @Test
    void unknownObjectTypesRemainRejectedRatherThanBeingStringified() {
        assertThrows(IllegalArgumentException.class, () -> McpJson.write(new Object()));
    }
}
