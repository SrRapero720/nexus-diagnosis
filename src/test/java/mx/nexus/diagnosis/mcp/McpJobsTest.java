package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.Diagnostics;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import static org.junit.jupiter.api.Assertions.*;

class McpJobsTest {
    @Test void changingOutputDiscardsMeasurementsButAllowsTransactionsToFinish() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            CountDownLatch entered = new CountDownLatch(2), release = new CountDownLatch(1);
            String measurement = (String) jobs.start("measurement", job -> {
                entered.countDown(); release.await(); return Map.of("sample", 1);
            }).get("id");
            String transaction = (String) jobs.start("transaction", job -> {
                entered.countDown(); release.await(); return Map.of("committed", true);
            }, false).get("id");
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { entered.await(); });
            Diagnostics.select("another-interface");
            release.countDown();
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { while (jobs.active()) Thread.sleep(1); });
            Map<?, ?> stale = (Map<?, ?>) jobs.inspect(measurement, false);
            assertEquals("cancelled", stale.get("state"));
            assertNull(stale.get("result"));
            assertEquals("completed", ((Map<?, ?>) jobs.inspect(transaction, false)).get("state"));
        } finally { Diagnostics.select(""); }
    }

    @Test void nativeOrSerializationErrorsEndTheJobInsteadOfLeavingItRunning() {
        assertTimeoutPreemptively(Duration.ofSeconds(3), () -> {
            try (McpJobs jobs = new McpJobs()) {
                String id = (String) jobs.start("broken", job -> { throw new LinkageError("native binding unavailable"); }).get("id");
                while (jobs.active()) Thread.sleep(1);
                Map<?, ?> result = (Map<?, ?>) jobs.inspect(id, true);
                assertEquals("failed", result.get("state"));
                assertEquals("native binding unavailable", result.get("error"));
            }
        });
    }

    @Test void cancellationActuallyStopsWorkAndFreesCapacity() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            CountDownLatch started = new CountDownLatch(1), finished = new CountDownLatch(1);
            String id = (String) jobs.start("wait", job -> {
                started.countDown();
                try { Thread.sleep(60000); return null; }
                finally { finished.countDown(); }
            }).get("id");
            started.await();
            jobs.inspect(id, true);
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { finished.await(); });
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { while (jobs.active()) Thread.sleep(10); });
            assertEquals("cancelled", ((Map<?, ?>) jobs.inspect(id, false)).get("state"));
        }
    }

    @Test void enforcesFourActiveJobsAndPreservesTransactionResults() throws Exception {
        try (McpJobs jobs = new McpJobs()) {
            CountDownLatch release = new CountDownLatch(1);
            for (int i = 0; i < 4; i++) jobs.start("blocked", job -> { release.await(); return Map.of("ok", true); });
            assertThrows(IllegalStateException.class, () -> jobs.start("extra", job -> true));
            release.countDown();
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { while (jobs.active()) Thread.sleep(10); });
            CountDownLatch transaction = new CountDownLatch(1);
            String id = (String) jobs.start("write", job -> { transaction.await(); return Map.of("committed", true); }, false).get("id");
            assertThrows(IllegalStateException.class, () -> jobs.inspect(id, true));
            transaction.countDown();
            assertTimeoutPreemptively(Duration.ofSeconds(3), () -> { while (jobs.active()) Thread.sleep(10); });
            assertEquals("completed", ((Map<?, ?>) jobs.inspect(id, false)).get("state"));
        }
    }

    @Test void immediateCancellationDoesNotLeaveAPermanentActiveJob() {
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            try (McpJobs jobs = new McpJobs()) {
                for (int i = 0; i < 80; i++) {
                    String id = (String) jobs.start("race", job -> { Thread.sleep(1000); return true; }).get("id");
                    jobs.inspect(id, true);
                    while (jobs.active()) Thread.sleep(1);
                }
            }
        });
    }
}
