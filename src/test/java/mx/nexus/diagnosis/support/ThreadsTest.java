package mx.nexus.diagnosis.support;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ThreadsTest {
    @Test
    void controlRunsSystemActionsOneAtATimeOnItsOwnThread() throws Exception {
        AtomicInteger running = new AtomicInteger(), peak = new AtomicInteger();
        List<Future<String>> actions = new ArrayList<>();
        for (int i = 0; i < 4; i++) actions.add(Threads.control().submit(() -> {
            peak.accumulateAndGet(running.incrementAndGet(), Math::max);
            Thread.sleep(30);
            running.decrementAndGet();
            return Thread.currentThread().getName();
        }));
        for (Future<String> action: actions) assertTrue(action.get(2, TimeUnit.SECONDS).startsWith("nexus-control-"));
        assertEquals(1, peak.get(), "system changes never overlap");
    }

    @Test
    void poolReusesIdleThreadsGrowsOnlyWithConcurrencyAndQueuesAboveItsBound() throws Exception {
        ExecutorService pool = Threads.pool("nexus-test-pool", 3);
        try {
            for (int i = 0; i < 20; i++) {
                pool.submit(() -> {}).get(1, TimeUnit.SECONDS);
                Thread.sleep(5);
            }
            assertEquals(1, alive("nexus-test-pool-"), "sequential work keeps reusing the last free thread");
            CountDownLatch release = new CountDownLatch(1), running = new CountDownLatch(3);
            AtomicInteger started = new AtomicInteger(), finished = new AtomicInteger();
            List<Future<?>> blocked = new ArrayList<>();
            for (int i = 0; i < 5; i++) blocked.add(pool.submit(() -> {
                started.incrementAndGet();
                running.countDown();
                try { release.await(); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
                finished.incrementAndGet();
            }));
            assertTrue(running.await(1, TimeUnit.SECONDS), "every free or new thread takes work at once");
            Thread.sleep(50);
            assertEquals(3, alive("nexus-test-pool-"), "the pool grows to its bound before queueing");
            assertEquals(3, started.get(), "work above the bound waits instead of being rejected");
            release.countDown();
            for (Future<?> future: blocked) future.get(1, TimeUnit.SECONDS);
            assertEquals(5, finished.get());
        } finally {
            pool.shutdownNow();
        }
        assertTrue(pool.awaitTermination(1, TimeUnit.SECONDS));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
        while (alive("nexus-test-pool-") > 0 && System.nanoTime() < deadline) Thread.sleep(5);
        assertEquals(0, alive("nexus-test-pool-"), "closing ends every worker");
        assertThrows(RejectedExecutionException.class, () -> pool.execute(() -> {}));
    }

    @Test
    void shutdownStillRunsQueuedWorkWhileShutdownNowDropsIt() throws Exception {
        ExecutorService pool = Threads.pool("nexus-test-drain", 1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger ran = new AtomicInteger();
        pool.execute(() -> {
            try { release.await(); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
        });
        pool.execute(ran::incrementAndGet);
        pool.shutdown();
        release.countDown();
        assertTrue(pool.awaitTermination(1, TimeUnit.SECONDS));
        assertEquals(1, ran.get(), "an orderly shutdown completes the queued task");

        ExecutorService dropped = Threads.pool("nexus-test-drop", 1);
        CountDownLatch entered = new CountDownLatch(1);
        dropped.execute(() -> {
            entered.countDown();
            try { new CountDownLatch(1).await(); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
        });
        dropped.execute(ran::incrementAndGet);
        assertTrue(entered.await(1, TimeUnit.SECONDS));
        assertEquals(1, dropped.shutdownNow().size());
        assertTrue(dropped.awaitTermination(1, TimeUnit.SECONDS), "shutdownNow interrupts the running task");
        assertEquals(1, ran.get());
    }

    @Test
    void fanOutViewNeverRunsMoreThanItsPermits() throws Exception {
        ExecutorService view = Threads.fanout(2);
        AtomicInteger active = new AtomicInteger(), peak = new AtomicInteger();
        List<Future<?>> work = new ArrayList<>();
        for (int i = 0; i < 12; i++) work.add(view.submit(() -> {
            peak.accumulateAndGet(active.incrementAndGet(), Math::max);
            try { Thread.sleep(10); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
            active.decrementAndGet();
        }));
        for (Future<?> future: work) future.get(2, TimeUnit.SECONDS);
        assertEquals(2, peak.get());
        view.shutdown();
        assertTrue(view.awaitTermination(1, TimeUnit.SECONDS));
        assertThrows(RejectedExecutionException.class, () -> view.execute(() -> {}));
    }

    @Test
    void cancelledQueuedWorkNeverRunsAndItsInterruptDoesNotLeakIntoTheNextTask() throws Exception {
        ExecutorService view = Threads.fanout(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger ran = new AtomicInteger();
        Future<?> blocker = view.submit(() -> {
            try { release.await(); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
        });
        Future<?> cancelled = view.submit(ran::incrementAndGet);
        cancelled.cancel(true);
        blocker.cancel(true);
        Future<Boolean> next = view.submit(() -> Thread.currentThread().isInterrupted());
        assertFalse(next.get(1, TimeUnit.SECONDS), "an interrupt aimed at a cancelled task never reaches the next one");
        assertEquals(0, ran.get());
        view.shutdownNow();
    }

    @Test
    void fanOutViewShutdownNowDropsItsQueueAndInterruptsOnlyItsRunningTask() throws Exception {
        ExecutorService view = Threads.fanout(1);
        CountDownLatch entered = new CountDownLatch(1), interrupted = new CountDownLatch(1);
        view.execute(() -> {
            entered.countDown();
            try { new CountDownLatch(1).await(); } catch (InterruptedException stop) { interrupted.countDown(); }
        });
        view.execute(() -> {});
        assertTrue(entered.await(1, TimeUnit.SECONDS));
        assertEquals(1, view.shutdownNow().size(), "the queued task is returned, not run");
        assertTrue(interrupted.await(1, TimeUnit.SECONDS), "the running task of the view is interrupted");
        assertTrue(view.awaitTermination(1, TimeUnit.SECONDS));
        Future<Boolean> next = Threads.fanout().submit(() -> Thread.currentThread().isInterrupted());
        assertFalse(next.get(1, TimeUnit.SECONDS), "the shared pool thread does not keep the interrupt");
    }

    @Test
    void dedicatedThreadsAreNamedDaemonPlatformThreads() throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        Thread thread = Threads.start("nexus-dedicated-test", done::countDown);
        assertTrue(done.await(1, TimeUnit.SECONDS));
        assertEquals("nexus-dedicated-test", thread.getName());
        assertTrue(thread.isDaemon());
        assertFalse(thread.isVirtual());
        assertTrue(Threads.factory("nexus-group").newThread(() -> {}).getName().startsWith("nexus-group-"));
    }

    private static long alive(String prefix) {
        return Thread.getAllStackTraces().keySet().stream().filter(thread -> thread.isAlive() && thread.getName().startsWith(prefix)).count();
    }
}
