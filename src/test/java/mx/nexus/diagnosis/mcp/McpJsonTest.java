package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.backend.TlsInspect;
import mx.nexus.diagnosis.backend.result.TlsChain;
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
        var chain = new TlsChain("example.com", TlsInspect.State.CLEAN, "válida", "CN=example.com", "CN=Root",
                "Root", 2, "CN=Root", "CN=Root", before, null, "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Root");
        String serialized = McpJson.write(Map.of("roots", audit, "tls", new TlsInspect.Verdict(List.of(chain), TlsInspect.State.CLEAN, List.of())));
        assertTrue(serialized.contains("\"notBefore\":\"2026-10-04T01:02:03.123456789Z\""));
        assertTrue(serialized.contains("\"notAfter\":\"2027-10-04T01:02:03Z\""));
        assertTrue(serialized.contains("\"notAfter\":null"));
        assertEquals("\"1970-01-01T00:00:00Z\"", McpJson.write(Instant.EPOCH));
    }

    @Test
    void tlsJobCompletesWithCertificateDatesInsteadOfFailingAfterSuccessfulMeasurement() {
        assertTimeoutPreemptively(Duration.ofSeconds(3), () -> {
            var chain = new TlsChain("example.com", TlsInspect.State.CLEAN, "válida", "CN=example.com", "CN=Root",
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
