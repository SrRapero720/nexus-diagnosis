package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import java.net.SocketTimeoutException;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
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
    void stopHaltsRoundsAndRestartArmsTheLoopAgain() throws Exception {
        try (ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
             ExecutorService workers = Executors.newSingleThreadExecutor();
             ProbeLoop loop = new ProbeLoop("stoppable", scheduler, workers)) {
            AtomicInteger rounds = new AtomicInteger();
            loop.restart(0, 20, run -> rounds.incrementAndGet());
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (rounds.get() < 2 && System.nanoTime() < deadline) Thread.sleep(5);
            loop.stop();
            Thread.sleep(60);
            int stopped = rounds.get();
            Thread.sleep(100);
            assertEquals(stopped, rounds.get(), "a stopped loop must not run more rounds");
            loop.restart(0, 20, run -> rounds.incrementAndGet());
            deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (rounds.get() == stopped && System.nanoTime() < deadline) Thread.sleep(5);
            assertTrue(rounds.get() > stopped);
        }
    }

    @Test
    void concurrentPublicationsCanRequestOtherLoopsWithoutDeadlock() throws Exception {
        // LA JVM AISLADA IMPIDE QUE UN DEADLOCK DE REGRESIÓN RETENGA EL MONITOR GLOBAL DEL RESTO DE PRUEBAS.
        Process child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString(),
                "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), PublicationRace.class.getName())
                .redirectErrorStream(true).start();
        boolean finished;
        try {
            finished = child.waitFor(10, TimeUnit.SECONDS);
        } finally {
            if (child.isAlive()) {
                child.destroyForcibly();
                child.waitFor(2, TimeUnit.SECONDS);
            }
        }
        String output = new String(child.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(finished, "publication lock cycle did not terminate: " + output);
        assertEquals(0, child.exitValue(), output);
    }

    @Test
    void changingOutputAdapterRejectsQueuedResultsAndReturningToAutoDoesNotReviveThem() throws Exception {
        try (ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
             ExecutorService workers = Executors.newSingleThreadExecutor();
             ProbeLoop loop = new ProbeLoop("output selection", scheduler, workers)) {
            CountDownLatch queued = new CountDownLatch(1);
            List<Runnable> ui = new CopyOnWriteArrayList<>();
            List<String> visible = new CopyOnWriteArrayList<>();
            loop.restart(0, 60_000, run -> {
                ui.add(() -> run.publish(() -> visible.add("previous output")));
                queued.countDown();
            });
            assertTrue(queued.await(1, TimeUnit.SECONDS));
            Diagnostics.select("other-adapter");
            ui.getFirst().run();
            Diagnostics.select("");
            ui.getFirst().run();
            assertTrue(visible.isEmpty());
        } finally {
            Diagnostics.select("");
        }
    }

    @Test
    void newScopesQueueOneImmediateRoundWithoutOverlappingTheCurrentScan() throws Exception {
        try (ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
             ExecutorService workers = Executors.newFixedThreadPool(2);
             ProbeLoop loop = new ProbeLoop("new WAN scope", scheduler, workers)) {
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1), refreshed = new CountDownLatch(1);
            AtomicInteger attempts = new AtomicInteger();
            loop.restart(0, 60_000, run -> {
                if (attempts.incrementAndGet() == 1) { entered.countDown(); release.await(); }
                else refreshed.countDown();
            });
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            for (int i = 0; i < 10; i++) loop.requestAfterCurrent();
            assertEquals(1, attempts.get());
            release.countDown();
            assertTrue(refreshed.await(1, TimeUnit.SECONDS));
            assertEquals(2, attempts.get());
        }
    }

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
    public static final class PublicationRace {
        private PublicationRace() {}

        public static void main(String[] args) throws Exception {
            ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(ThreadTool.daemon("race-scheduler"));
            ExecutorService workers = Executors.newFixedThreadPool(2, ThreadTool.daemon("race-worker"));
            ProbeLoop first = new ProbeLoop("first", scheduler, workers), second = new ProbeLoop("second", scheduler, workers);
            CompletableFuture<ProbeLoop.Run> firstRun = new CompletableFuture<>(), secondRun = new CompletableFuture<>();
            first.restart(0, 60_000, firstRun::complete);
            second.restart(0, 60_000, secondRun::complete);
            ProbeLoop.Run a = firstRun.get(2, TimeUnit.SECONDS), b = secondRun.get(2, TimeUnit.SECONDS);
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1), published = new CountDownLatch(2);
            Thread left = Thread.ofPlatform().daemon().unstarted(() -> a.publish(() -> {
                entered.countDown();
                try {
                    if (!release.await(2, TimeUnit.SECONDS)) throw new AssertionError("publication barrier timed out");
                } catch (InterruptedException interrupted) { throw new AssertionError(interrupted); }
                second.request();
                published.countDown();
            }));
            Thread right = Thread.ofPlatform().daemon().unstarted(() -> b.publish(() -> {
                first.request();
                published.countDown();
            }));
            left.start();
            if (!entered.await(2, TimeUnit.SECONDS)) throw new AssertionError("first publication did not enter");
            right.start();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            ThreadInfo blocked = null;
            while (System.nanoTime() < deadline) {
                blocked = ManagementFactory.getThreadMXBean().getThreadInfo(right.threadId());
                if (blocked != null && blocked.getThreadState() == Thread.State.BLOCKED && blocked.getLockOwnerId() == left.threadId()) break;
                Thread.sleep(1);
            }
            if (blocked == null || blocked.getThreadState() != Thread.State.BLOCKED || blocked.getLockOwnerId() != left.threadId())
                throw new AssertionError("second publication did not wait at the first publisher's monitor");
            release.countDown();
            if (!published.await(2, TimeUnit.SECONDS)) throw new AssertionError("cross-loop publication deadlocked");
            left.join(1000);
            right.join(1000);
            first.close();
            second.close();
            scheduler.shutdownNow();
            workers.shutdownNow();
        }
    }
}
