package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.BandwidthResult;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.ProtocolException;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BandwidthRetryTest {
    @Test
    void uploadRetriesPreserveCompletedDownloadAndHaveTheirOwnBudget() {
        Recorder listener = new Recorder();
        List<Boolean> phases = new ArrayList<>();
        int[] calls = new int[2];
        Bandwidth.run(listener, 1, true, upload -> {
            phases.add(upload);
            int index = upload ? 1 : 0;
            if (++calls[index] == 1) throw new SocketException("reset");
            return upload ? 800 : 900;
        }, () -> 2);
        assertEquals(List.of(false, false, true, true), phases);
        assertEquals(List.of(1, 2, 1, 2), listener.starts);
        assertEquals(List.of(new BandwidthResult(900, 800, 2, true, "")), listener.results);
        assertTrue(listener.failures.isEmpty());
    }

    @Test
    void exhaustedUploadDoesNotRunDownloadAgain() {
        Recorder listener = new Recorder();
        List<Boolean> phases = new ArrayList<>();
        Bandwidth.run(listener, 1, true, upload -> {
            phases.add(upload);
            if (upload) throw new SocketException("upload reset");
            return 900;
        }, () -> 2);
        assertEquals(List.of(false, true, true), phases);
        assertEquals(List.of("upload reset"), listener.failures);
        assertTrue(listener.results.isEmpty());
    }

    @Test
    void twoResetsThenSuccessPublishesOnlyTheCompletedAttempt() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 2, false, upload -> {
            listener.measurements++;
            listener.phase(false);
            listener.progress(false, listener.measurements * 10);
            if (listener.measurements < 3) throw new SocketException("Connection reset");
            return 900;
        }, () -> 2);

        assertEquals(3, listener.measurements);
        assertEquals(List.of(1, 2, 3), listener.starts);
        assertEquals(List.of(3, 3, 3), listener.attemptLimits);
        assertEquals(List.of(1, 2), listener.retries);
        assertEquals(List.of(2, 2), listener.retryLimits);
        assertEquals(List.of("Connection reset", "Connection reset"), listener.retryReasons);
        assertEquals(List.of(new BandwidthResult(900, 0, 2, true, "")), listener.results);
        assertTrue(listener.failures.isEmpty());
    }

    @Test
    void exhaustedRetriesPublishOneFailureAfterExactlyThreeMeasurements() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 2, false, upload -> {
            listener.measurements++;
            throw new SocketException("Connection reset " + listener.measurements);
        }, () -> 2);

        assertEquals(3, listener.measurements);
        assertEquals(List.of(1, 2, 3), listener.starts);
        assertEquals(List.of(1, 2), listener.retries);
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("Connection reset 3"), listener.failures);
    }

    @Test
    void zeroRetriesMakesOnlyTheInitialAttempt() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 0, false, upload -> {
            listener.measurements++;
            throw new SocketException("Connection reset");
        }, () -> 2);

        assertEquals(1, listener.measurements);
        assertEquals(List.of(1), listener.attemptLimits);
        assertTrue(listener.retries.isEmpty());
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("Connection reset"), listener.failures);
    }

    @Test
    void wrappedSocketFailureIsRetried() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 1, false, upload -> {
            listener.measurements++;
            if (listener.measurements == 1)
                throw new IOException("HTTP download failed", new SocketException("Connection reset"));
            return 120;
        }, () -> 2);

        assertEquals(2, listener.measurements);
        assertEquals(List.of(1), listener.retries);
        assertEquals(List.of(new BandwidthResult(120, 0, 2, true, "")), listener.results);
        assertTrue(listener.failures.isEmpty());
    }

    @Test
    void invalidTargetsDnsFailuresAndProtocolErrorsAreNotRetried() {
        List<Bandwidth.Attempt> failures = List.of(
                upload -> { throw new IllegalArgumentException("Invalid target"); },
                upload -> { throw new UnknownHostException("Missing host"); },
                upload -> { throw new ProtocolException("Invalid response"); },
                upload -> { throw new IOException("Server refused the test"); });
        for (Bandwidth.Attempt failure: failures) {
            Recorder listener = new Recorder();
            Bandwidth.run(listener, 2, false, upload -> {
                listener.measurements++;
                return failure.measure(upload);
            }, () -> 2);
            assertEquals(1, listener.measurements);
            assertEquals(List.of(1), listener.starts);
            assertTrue(listener.retries.isEmpty());
            assertTrue(listener.results.isEmpty());
            assertEquals(1, listener.failures.size());
        }
    }

    @Test
    void interruptedThreadNeverStartsMeasuring() throws Exception {
        Recorder listener = new Recorder();
        Thread worker = Thread.ofPlatform().daemon().unstarted(() -> {
            Thread.currentThread().interrupt();
            Bandwidth.run(listener, 2, false, upload -> {
                listener.measurements++;
                return 1;
            }, () -> 2);
            listener.interrupted = Thread.currentThread().isInterrupted();
        });
        worker.start();
        worker.join(2000);

        assertFalse(worker.isAlive());
        assertEquals(0, listener.measurements);
        assertTrue(listener.starts.isEmpty());
        assertTrue(listener.retries.isEmpty());
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("interrumpido"), listener.failures);
        assertTrue(listener.interrupted);
    }

    @Test
    void cancellingDuringRetryWaitPreventsTheNextMeasurement() throws Exception {
        Recorder listener = new Recorder();
        Thread worker = Thread.ofPlatform().daemon().unstarted(() -> {
            Bandwidth.run(listener, 2, false, upload -> {
                listener.measurements++;
                throw new SocketException("Connection reset");
            }, () -> 2);
            listener.interrupted = Thread.currentThread().isInterrupted();
        });
        worker.start();
        try {
            assertTrue(listener.retryReached.await(2, TimeUnit.SECONDS));
            for (int i = 0; i < 100 && worker.getState() != Thread.State.TIMED_WAITING; i++) Thread.sleep(5);
            assertEquals(Thread.State.TIMED_WAITING, worker.getState());
        } finally {
            worker.interrupt();
            worker.join(2000);
        }

        assertFalse(worker.isAlive());
        assertEquals(1, listener.measurements);
        assertEquals(List.of(1), listener.starts);
        assertEquals(List.of(1), listener.retries);
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("interrumpido"), listener.failures);
        assertTrue(listener.interrupted);
    }

    @Test
    void interruptionBeforePublishingDropsTheResult() throws Exception {
        Recorder listener = new Recorder();
        Thread worker = Thread.ofPlatform().daemon().unstarted(() -> {
            Bandwidth.run(listener, 2, false, upload -> {
                listener.measurements++;
                Thread.currentThread().interrupt();
                return 900;
            }, () -> 2);
            listener.interrupted = Thread.currentThread().isInterrupted();
        });
        worker.start();
        worker.join(2000);

        assertFalse(worker.isAlive());
        assertEquals(1, listener.measurements);
        assertTrue(listener.retries.isEmpty());
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("interrumpido"), listener.failures);
        assertTrue(listener.interrupted);
    }

    @Test
    void invalidRetryLimitsFailBeforeStartingAnyMeasurement() {
        for (int value: new int[]{Integer.MIN_VALUE, -1, Settings.BANDWIDTH_RETRIES_MAX + 1, Integer.MAX_VALUE}) {
            Recorder listener = new Recorder();
            Bandwidth.run(listener, value, false, upload -> {
                listener.measurements++;
                return 1;
            }, () -> 2);
            assertEquals(0, listener.measurements);
            assertTrue(listener.starts.isEmpty());
            assertTrue(listener.retries.isEmpty());
            assertTrue(listener.results.isEmpty());
            assertEquals(List.of("Cantidad de reintentos fuera de rango"), listener.failures);
        }
    }

    private static final class Recorder implements Bandwidth.Listener {
        private final List<Integer> starts = new ArrayList<>(), attemptLimits = new ArrayList<>();
        private final List<Integer> retries = new ArrayList<>(), retryLimits = new ArrayList<>();
        private final List<String> retryReasons = new ArrayList<>(), failures = new ArrayList<>();
        private final List<BandwidthResult> results = new ArrayList<>();
        private final CountDownLatch retryReached = new CountDownLatch(1);
        private int measurements;
        private boolean interrupted;

        @Override
        public void starting(boolean upload, int attempt, int attempts) {
            starts.add(attempt);
            attemptLimits.add(attempts);
        }

        @Override
        public void retrying(boolean upload, int retry, int limit, String reason) {
            retries.add(retry);
            retryLimits.add(limit);
            retryReasons.add(reason);
            retryReached.countDown();
        }

        @Override public void completed(boolean upload, double mbps) {}
        @Override public void phase(boolean upload) {}
        @Override public void progress(boolean upload, double mbps) {}
        @Override public void settle(boolean upload, boolean nextPhase) {}

        @Override
        public void finished(double dlMbps, double ulMbps, double jitterMs) {
            results.add(new BandwidthResult(dlMbps, ulMbps, jitterMs, true, ""));
        }

        @Override
        public void failed(String reason) {
            failures.add(reason);
        }
    }
}
