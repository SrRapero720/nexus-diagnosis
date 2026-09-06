package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.BandwidthResult;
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
    void twoResetsThenSuccessPublishesOnlyTheCompletedAttempt() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 2, () -> {
            listener.measurements++;
            listener.phase(false);
            listener.progress(false, listener.measurements * 10);
            if (listener.measurements < 3) throw new SocketException("Connection reset");
            return new BandwidthResult(900, 800, 2, true, "");
        });

        assertEquals(3, listener.measurements);
        assertEquals(List.of(1, 2, 3), listener.starts);
        assertEquals(List.of(3, 3, 3), listener.attemptLimits);
        assertEquals(List.of(1, 2), listener.retries);
        assertEquals(List.of(2, 2), listener.retryLimits);
        assertEquals(List.of("Connection reset", "Connection reset"), listener.retryReasons);
        assertEquals(List.of(new BandwidthResult(900, 800, 2, true, "")), listener.results);
        assertTrue(listener.failures.isEmpty());
    }

    @Test
    void exhaustedRetriesPublishOneFailureAfterExactlyThreeMeasurements() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 2, () -> {
            listener.measurements++;
            throw new SocketException("Connection reset " + listener.measurements);
        });

        assertEquals(3, listener.measurements);
        assertEquals(List.of(1, 2, 3), listener.starts);
        assertEquals(List.of(1, 2), listener.retries);
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("Connection reset 3"), listener.failures);
    }

    @Test
    void zeroRetriesMakesOnlyTheInitialAttempt() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 0, () -> {
            listener.measurements++;
            throw new SocketException("Connection reset");
        });

        assertEquals(1, listener.measurements);
        assertEquals(List.of(1), listener.attemptLimits);
        assertTrue(listener.retries.isEmpty());
        assertTrue(listener.results.isEmpty());
        assertEquals(List.of("Connection reset"), listener.failures);
    }

    @Test
    void wrappedSocketFailureIsRetried() {
        Recorder listener = new Recorder();
        Bandwidth.run(listener, 1, () -> {
            listener.measurements++;
            if (listener.measurements == 1)
                throw new IOException("HTTP download failed", new SocketException("Connection reset"));
            return new BandwidthResult(120, 0, 1, true, "");
        });

        assertEquals(2, listener.measurements);
        assertEquals(List.of(1), listener.retries);
        assertEquals(List.of(new BandwidthResult(120, 0, 1, true, "")), listener.results);
        assertTrue(listener.failures.isEmpty());
    }

    @Test
    void invalidTargetsDnsFailuresAndProtocolErrorsAreNotRetried() {
        List<Bandwidth.Attempt> failures = List.of(
                () -> { throw new IllegalArgumentException("Invalid target"); },
                () -> { throw new UnknownHostException("Missing host"); },
                () -> { throw new ProtocolException("Invalid response"); },
                () -> { throw new IOException("Server refused the test"); });
        for (Bandwidth.Attempt failure: failures) {
            Recorder listener = new Recorder();
            Bandwidth.run(listener, 2, () -> {
                listener.measurements++;
                return failure.measure();
            });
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
            Bandwidth.run(listener, 2, () -> {
                listener.measurements++;
                return new BandwidthResult(1, 1, 1, true, "");
            });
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
            Bandwidth.run(listener, 2, () -> {
                listener.measurements++;
                throw new SocketException("Connection reset");
            });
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
            Bandwidth.run(listener, 2, () -> {
                listener.measurements++;
                Thread.currentThread().interrupt();
                return new BandwidthResult(900, 800, 2, true, "");
            });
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
            Bandwidth.run(listener, value, () -> {
                listener.measurements++;
                return new BandwidthResult(1, 1, 1, true, "");
            });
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
        public void starting(int attempt, int attempts) {
            starts.add(attempt);
            attemptLimits.add(attempts);
        }

        @Override
        public void retrying(int retry, int limit, String reason) {
            retries.add(retry);
            retryLimits.add(limit);
            retryReasons.add(reason);
            retryReached.countDown();
        }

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
