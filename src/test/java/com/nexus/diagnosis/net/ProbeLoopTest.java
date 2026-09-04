package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ProbeLoopTest {
    @Test
    void timeoutsDoNotCancelFutureRoundsAndRecoveryPublishes() throws Exception {
        try (ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
             ExecutorService workers = Executors.newFixedThreadPool(2);
             ProbeLoop loop = new ProbeLoop("simulated outage", scheduler, workers)) {
            AtomicInteger attempts = new AtomicInteger();
            CountDownLatch recovered = new CountDownLatch(1);
            loop.restart(0, 20, run -> {
                if (attempts.incrementAndGet() <= 2) throw new SocketTimeoutException("simulated packet loss");
                run.publish(recovered::countDown);
            });
            assertTrue(recovered.await(2, TimeUnit.SECONDS));
            assertTrue(attempts.get() >= 3);
        }
    }

    @Test
    void changingSettingsDuringSlowRoundDiscardsOldResultAndUsesNewCadence() throws Exception {
        try (ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
             ExecutorService workers = Executors.newFixedThreadPool(2);
             ProbeLoop loop = new ProbeLoop("slow server", scheduler, workers)) {
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1), refreshed = new CountDownLatch(3);
            List<String> results = new CopyOnWriteArrayList<>();
            AtomicInteger active = new AtomicInteger(), peak = new AtomicInteger();
            loop.restart(0, 1000, run -> {
                peak.accumulateAndGet(active.incrementAndGet(), Math::max);
                entered.countDown();
                release.await();
                run.publish(() -> results.add("old target"));
                active.decrementAndGet();
            });
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            loop.restart(0, 20, run -> {
                peak.accumulateAndGet(active.incrementAndGet(), Math::max);
                run.publish(() -> results.add("new target"));
                active.decrementAndGet();
                refreshed.countDown();
            });
            loop.request();
            assertEquals(1, active.get(), "new settings must not overlap the blocked round");
            release.countDown();
            assertTrue(refreshed.await(700, TimeUnit.MILLISECONDS), "new cadence must replace the one-second timer");
            assertEquals(1, peak.get());
            assertFalse(results.contains("old target"));
            assertTrue(results.size() >= 3);
        }
    }

    @Test
    void uiPublicationQueuedBeforeSettingsChangeIsRejectedAfterIt() throws Exception {
        try (ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
             ExecutorService workers = Executors.newSingleThreadExecutor();
             ProbeLoop loop = new ProbeLoop("queued UI update", scheduler, workers)) {
            CountDownLatch queued = new CountDownLatch(1);
            List<Runnable> ui = new CopyOnWriteArrayList<>();
            List<String> visible = new CopyOnWriteArrayList<>();
            loop.restart(0, 1000, run -> {
                ui.add(() -> run.publish(() -> visible.add("obsolete result")));
                queued.countDown();
            });
            assertTrue(queued.await(1, TimeUnit.SECONDS));
            loop.restart(1000, 1000, run -> {});
            ui.getFirst().run();
            assertTrue(visible.isEmpty());
            loop.close();
            ui.getFirst().run();
            assertTrue(visible.isEmpty());
        }
    }
}
