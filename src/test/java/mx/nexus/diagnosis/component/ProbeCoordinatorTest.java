package mx.nexus.diagnosis.component;

import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

class ProbeCoordinatorTest {
    @Test
    void concurrentConsumersShareOneMeasurementAndFreshResult() throws Exception {
        var cache = new ProbeCoordinator(16);
        var calls = new AtomicInteger();
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        try (var workers = Executors.newFixedThreadPool(8)) {
            List<CompletableFuture<Integer>> requests = new ArrayList<>();
            for (int i = 0; i < 8; i++) requests.add(CompletableFuture.supplyAsync(() -> cache.measure("ping", Duration.ofSeconds(5), () -> {
                calls.incrementAndGet();
                entered.countDown();
                await(release);
                return 12;
            }), workers));
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            release.countDown();
            for (var request: requests) assertEquals(12, request.get(2, TimeUnit.SECONDS));
            assertEquals(1, calls.get());
            assertEquals(12, cache.measure("ping", Duration.ofSeconds(5), () -> 99));
        } finally { release.countDown(); }
    }

    @Test
    void failuresExpireImmediatelyAndMonotonicTimeControlsFreshness() {
        var clock = new AtomicLong(100);
        var cache = new ProbeCoordinator(2, clock::get);
        assertThrows(IllegalStateException.class, () -> cache.measure("x", Duration.ofNanos(10), () -> { throw new IllegalStateException(); }));
        assertEquals(1, cache.measure("x", Duration.ofNanos(10), () -> 1));
        clock.addAndGet(9);
        assertEquals(1, cache.measure("x", Duration.ofNanos(10), () -> 2));
        clock.incrementAndGet();
        assertEquals(3, cache.measure("x", Duration.ofNanos(10), () -> 3));
    }

    @Test
    void oldGenerationCannotReplaceNewContext() throws Exception {
        var cache = new ProbeCoordinator(2);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var old = CompletableFuture.supplyAsync(() -> cache.measure("x", Duration.ofSeconds(10), () -> {
            entered.countDown(); await(release); return 1;
        }));
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            cache.invalidate();
            assertEquals(2, cache.measure("x", Duration.ofSeconds(10), () -> 2));
            release.countDown();
            assertEquals(1, old.get(2, TimeUnit.SECONDS));
            assertEquals(2, cache.measure("x", Duration.ofSeconds(10), () -> 3));
        } finally { release.countDown(); }
    }

    @Test
    void invalidationDuringTheOnlyCaptureNeverRejectsTheNextOne() throws Exception {
        var cache = new ProbeCoordinator(1);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var orphan = CompletableFuture.supplyAsync(() -> cache.measure("adapters", Duration.ofMillis(250), () -> {
            entered.countDown(); await(release); return 1;
        }));
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            cache.invalidate();
            assertEquals(2, cache.measure("adapters", Duration.ofMillis(250), () -> 2));
            release.countDown();
            assertEquals(1, orphan.get(2, TimeUnit.SECONDS));
            assertEquals(2, cache.measure("adapters", Duration.ofMillis(250), () -> 3), "the orphan never replaces the fresh capture");
        } finally { release.countDown(); }
    }

    @Test
    void cancellingWaiterDoesNotCancelSharedMeasurement() throws Exception {
        var cache = new ProbeCoordinator(1);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var owner = CompletableFuture.supplyAsync(() -> cache.measure("x", Duration.ofSeconds(10), () -> {
            entered.countDown(); await(release); return 8;
        }));
        var detached = new CompletableFuture<Boolean>();
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            Thread waiter = Thread.ofPlatform().start(() -> {
                try { cache.measure("x", Duration.ofSeconds(10), () -> 99); detached.complete(false); }
                catch (CancellationException expected) { detached.complete(Thread.currentThread().isInterrupted()); }
            });
            waiter.interrupt();
            assertTrue(detached.get(2, TimeUnit.SECONDS));
            assertFalse(owner.isDone());
            assertThrows(RejectedExecutionException.class, () -> cache.measure("other", Duration.ZERO, () -> 0));
            release.countDown();
            assertEquals(8, owner.get(2, TimeUnit.SECONDS));
            assertEquals(9, cache.measure("other", Duration.ZERO, () -> 9));
            assertEquals(1, cache.size());
        } finally { release.countDown(); }
    }

    private static void await(CountDownLatch latch) {
        try { if (!latch.await(3, TimeUnit.SECONDS)) throw new AssertionError("Test timed out"); }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); throw new CancellationException(); }
    }
}
