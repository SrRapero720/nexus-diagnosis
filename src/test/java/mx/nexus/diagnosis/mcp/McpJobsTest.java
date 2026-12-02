package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.Diagnostics;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el ciclo de los trabajos del MCP: vistas del resultado, espera, cancelación, límites y época de selección. */
@DisplayName("Trabajos del MCP")
public class McpJobsTest {
    @Test
    @DisplayName("Un cambio de interfaz de pruebas descarta mediciones pero deja terminar las transacciones")
    void selectionChangeDiscardsMeasurementsOnly() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            CountDownLatch entered = new CountDownLatch(2), release = new CountDownLatch(1);
            McpJobs.Job measurement = jobs.start("measurement", job -> { entered.countDown(); release.await(); return Map.of("sample", 1); });
            McpJobs.Job transaction = jobs.start("transaction", job -> { entered.countDown(); release.await(); return Map.of("committed", true); },
                    false, (raw, full) -> raw);
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { entered.await(); });
            Diagnostics.select("another-interface");
            release.countDown();
            Map<String, Object> stale = jobs.await(measurement.id(), 3_000, false);
            assertEquals("cancelled", stale.get("state"));
            assertNull(stale.get("result"));
            assertEquals("completed", jobs.await(transaction.id(), 3_000, false).get("state"));
        } finally { Diagnostics.select(""); }
    }

    @Test
    @DisplayName("La vista concisa y la completa salen del mismo resultado crudo")
    void viewsProjectTheRawResult() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            Map<String, Object> raw = Map.of("summary", "ok", "evidence", "large");
            McpJobs.Job job = jobs.start("view", running -> raw, true, (value, full) -> full ? value : Map.of("summary", "ok"));
            assertEquals(Map.of("summary", "ok"), jobs.await(job.id(), 3_000, false).get("result"));
            assertSame(raw, jobs.await(job.id(), 0, true).get("result"));
            assertTrue(job.id().matches("j\\d+"), job.id());
        }
    }

    @Test
    @DisplayName("Un error nativo o de serialización termina el trabajo en fallo")
    void failuresEndTheJob() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            McpJobs.Job broken = jobs.start("broken", job -> { throw new LinkageError("native binding unavailable"); });
            Map<String, Object> result = jobs.await(broken.id(), 3_000, false);
            assertEquals("failed", result.get("state"));
            assertEquals("native binding unavailable", result.get("error"));
            McpJobs.Job unserializable = jobs.start("unserializable", job -> new Object());
            assertEquals("failed", jobs.await(unserializable.id(), 3_000, false).get("state"));
        }
    }

    @Test
    @DisplayName("Cancelar detiene el trabajo y libera su lugar, pero un cambio del sistema no se cancela")
    void cancellation() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            CountDownLatch started = new CountDownLatch(1), finished = new CountDownLatch(1);
            McpJobs.Job waiting = jobs.start("wait", job -> {
                started.countDown();
                try { Thread.sleep(60_000); return null; }
                finally { finished.countDown(); }
            });
            started.await();
            jobs.cancel(waiting.id());
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { finished.await(); });
            assertEquals("cancelled", jobs.await(waiting.id(), 3_000, false).get("state"));
            CountDownLatch release = new CountDownLatch(1);
            McpJobs.Job change = jobs.start("change", job -> { release.await(); return Map.of("ok", true); }, false, (raw, full) -> raw);
            assertThrows(IllegalStateException.class, () -> jobs.cancel(change.id()));
            assertSame(change, jobs.running("change"));
            release.countDown();
            assertEquals("completed", jobs.await(change.id(), 3_000, false).get("state"));
            assertFalse(jobs.active());
        }
    }

    @Test
    @DisplayName("Como mucho cuatro trabajos activos y el error nombra a los que ocupan el cupo")
    void fourActiveJobs() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            CountDownLatch release = new CountDownLatch(1);
            for (int i = 0; i < 4; i++) jobs.start("blocked", job -> { release.await(); return Map.of("ok", true); });
            IllegalStateException full = assertThrows(IllegalStateException.class, () -> jobs.start("extra", job -> true));
            assertTrue(full.getMessage().contains("blocked") && full.getMessage().contains("nexus_job_cancel"), full.getMessage());
            assertEquals(4, jobs.summaries("running", 10).size());
            release.countDown();
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { while (jobs.active()) Thread.sleep(10); });
            assertEquals(4, jobs.summaries("completed", 10).size());
            IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class, () -> jobs.await("j999", 0, false));
            assertTrue(unknown.getMessage().contains("nexus_jobs"), unknown.getMessage());
        }
    }

    @Test
    @DisplayName("Cancelar en el acto nunca deja un trabajo activo para siempre")
    void immediateCancellation() {
        assertTimeoutPreemptively(Duration.ofSeconds(8), () -> {
            try (McpJobs jobs = new McpJobs()) {
                for (int i = 0; i < 80; i++) {
                    McpJobs.Job job = jobs.start("race", running -> { Thread.sleep(1_000); return true; });
                    jobs.cancel(job.id());
                    jobs.await(job.id(), 3_000, false);
                }
                assertFalse(jobs.active());
            }
        });
    }
}
