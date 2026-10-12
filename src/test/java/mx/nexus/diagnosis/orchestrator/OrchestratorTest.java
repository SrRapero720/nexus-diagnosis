package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Impact;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Run;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Task;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.*;

class OrchestratorTest {
    @Test
    void stopHaltsRoundsAndRestartArmsTheTaskAgain() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            AtomicInteger rounds = new AtomicInteger();
            Task task = orchestrator.task("stoppable", Impact.HEAVY, 0, () -> 20, run -> rounds.incrementAndGet());
            task.restart();
            await(() -> rounds.get() >= 2);
            task.stop();
            Thread.sleep(60);
            int stopped = rounds.get();
            Thread.sleep(100);
            assertEquals(stopped, rounds.get(), "a stopped task must not run more rounds");
            task.restart(run -> rounds.incrementAndGet());
            await(() -> rounds.get() > stopped);
        }
    }

    @Test
    void concurrentPublicationsCanRequestOtherTasksWithoutDeadlock() throws Exception {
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
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch queued = new CountDownLatch(1);
            List<Runnable> ui = new CopyOnWriteArrayList<>();
            List<String> visible = new CopyOnWriteArrayList<>();
            orchestrator.task("output selection", Impact.HEAVY, 0, () -> 60_000, run -> {
                ui.add(() -> run.publish(() -> visible.add("previous output")));
                queued.countDown();
            }).restart();
            assertTrue(queued.await(1, TimeUnit.SECONDS));
            Orchestrator.select("other-adapter");
            ui.getFirst().run();
            Orchestrator.select("");
            ui.getFirst().run();
            assertTrue(visible.isEmpty());
        } finally {
            Orchestrator.select("");
        }
    }

    @Test
    void newScopesQueueOneImmediateRoundWithoutOverlappingTheCurrentScan() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1), refreshed = new CountDownLatch(1);
            AtomicInteger attempts = new AtomicInteger();
            Task task = orchestrator.task("new WAN scope", Impact.HEAVY, 0, () -> 60_000, run -> {
                if (attempts.incrementAndGet() == 1) { entered.countDown(); release.await(); }
                else refreshed.countDown();
            });
            task.restart();
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            for (int i = 0; i < 10; i++) task.requestAfterCurrent();
            assertEquals(1, attempts.get());
            release.countDown();
            assertTrue(refreshed.await(1, TimeUnit.SECONDS));
            Thread.sleep(50);
            assertEquals(2, attempts.get(), "repeated requests coalesce into one round after the current one");
        }
    }

    @Test
    void timeoutsDoNotCancelFutureRoundsAndRecoveryPublishes() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            AtomicInteger attempts = new AtomicInteger();
            CountDownLatch recovered = new CountDownLatch(1);
            orchestrator.task("simulated outage", Impact.HEAVY, 0, () -> 20, run -> {
                if (attempts.incrementAndGet() <= 2) throw new SocketTimeoutException("simulated packet loss");
                run.publish(recovered::countDown);
            }).restart();
            assertTrue(recovered.await(2, TimeUnit.SECONDS));
            assertTrue(attempts.get() >= 3);
        }
    }

    @Test
    void changingSettingsDuringSlowRoundDiscardsOldResultAndUsesNewCadence() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1), refreshed = new CountDownLatch(3);
            List<String> results = new CopyOnWriteArrayList<>();
            AtomicInteger active = new AtomicInteger(), peak = new AtomicInteger(), period = new AtomicInteger(1000);
            Task task = orchestrator.task("slow server", Impact.HEAVY, 0, period::get, run -> {
                peak.accumulateAndGet(active.incrementAndGet(), Math::max);
                entered.countDown();
                release.await();
                run.publish(() -> results.add("old target"));
                active.decrementAndGet();
            });
            task.restart();
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            period.set(20);
            task.restart(run -> {
                peak.accumulateAndGet(active.incrementAndGet(), Math::max);
                run.publish(() -> results.add("new target"));
                active.decrementAndGet();
                refreshed.countDown();
            });
            task.request();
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
        List<Runnable> ui = new CopyOnWriteArrayList<>();
        List<String> visible = new CopyOnWriteArrayList<>();
        Orchestrator orchestrator = new Orchestrator();
        try {
            CountDownLatch queued = new CountDownLatch(1);
            Task task = orchestrator.task("queued UI update", Impact.HEAVY, 0, () -> 1000, run -> {
                ui.add(() -> run.publish(() -> visible.add("obsolete result")));
                queued.countDown();
            });
            task.restart();
            assertTrue(queued.await(1, TimeUnit.SECONDS));
            task.restart(run -> {});
            ui.getFirst().run();
            assertTrue(visible.isEmpty());
        } finally {
            orchestrator.close();
        }
        ui.getFirst().run();
        assertTrue(visible.isEmpty(), "a closed orchestrator never publishes");
    }

    @Test
    void exclusivityPausesOnlyItsTasksDiscardsTheirRoundAndReturnsMissedTurnsWhenReleased() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
            AtomicInteger probes = new AtomicInteger(), wifi = new AtomicInteger(), essential = new AtomicInteger();
            List<String> published = new CopyOnWriteArrayList<>();
            orchestrator.task("probe", Impact.HEAVY, 0, () -> 60_000, run -> {
                if (probes.incrementAndGet() == 1) {
                    entered.countDown();
                    release.await();
                }
                run.publish(() -> published.add("probe " + probes.get()));
            }, Exclusive.BANDWIDTH, Exclusive.TOOL).restart();
            orchestrator.task("wifi", Impact.LIGHT, 0, () -> 20, run -> wifi.incrementAndGet(), Exclusive.TOOL).restart();
            orchestrator.task("load monitor", Impact.LIGHT, 0, () -> 20, run -> essential.incrementAndGet()).restart();
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            orchestrator.exclusive(Exclusive.BANDWIDTH, true);
            assertTrue(orchestrator.exclusive() && orchestrator.exclusive(Exclusive.BANDWIDTH) && !orchestrator.exclusive(Exclusive.TOOL));
            release.countDown();
            int wifiBefore = wifi.get(), essentialBefore = essential.get();
            Thread.sleep(150);
            assertTrue(published.isEmpty(), "the round in flight when the bandwidth test started cannot publish");
            assertEquals(1, probes.get(), "a paused task does not start new rounds");
            assertTrue(wifi.get() > wifiBefore, "a task the bandwidth test does not pause keeps running");
            assertTrue(essential.get() > essentialBefore);
            orchestrator.exclusive(Exclusive.BANDWIDTH, false);
            await(() -> !published.isEmpty());
            assertEquals(List.of("probe 2"), published, "the discarded round is repeated once the link is free");
            orchestrator.exclusive(Exclusive.TOOL, true);
            int wifiPaused = wifi.get();
            Thread.sleep(100);
            assertTrue(wifi.get() <= wifiPaused + 1, "the load tool pauses Wi-Fi reads too");
            orchestrator.exclusive(Exclusive.TOOL, false);
        }
    }

    @Test
    void holdPausesATaskAndReleasingItRunsAnotherRound() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            AtomicInteger rounds = new AtomicInteger();
            Task ping = orchestrator.task("ping", Impact.HEAVY, 0, () -> 20, run -> rounds.incrementAndGet());
            ping.restart();
            await(() -> rounds.get() >= 1);
            ping.hold(true);
            Thread.sleep(60);
            int held = rounds.get();
            Thread.sleep(100);
            assertTrue(rounds.get() <= held + 1, "a held task stops after the round already in flight");
            ping.hold(false);
            await(() -> rounds.get() > held + 1);
        }
    }

    @Test
    void lightTasksShareTheLightThreadAndHeavyTasksUseBoundedWorkers() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            AtomicReference<String> light = new AtomicReference<>(), heavy = new AtomicReference<>();
            orchestrator.task("light", Impact.LIGHT, 0, () -> 60_000, run -> light.set(Thread.currentThread().getName())).restart();
            orchestrator.task("heavy", Impact.HEAVY, 0, () -> 60_000, run -> heavy.set(Thread.currentThread().getName())).restart();
            await(() -> light.get() != null && heavy.get() != null);
            assertTrue(light.get().startsWith("nexus-light-"), light.get());
            assertTrue(heavy.get().startsWith("nexus-heavy-"), heavy.get());
        }
    }

    @Test
    void closeInterruptsHeavyWorkAndReleasesItsThreadsWithinTheBoundedWait() throws Exception {
        Orchestrator orchestrator = new Orchestrator();
        CountDownLatch entered = new CountDownLatch(1);
        AtomicReference<Thread> worker = new AtomicReference<>();
        orchestrator.task("blocked", Impact.HEAVY, 0, () -> 60_000, run -> {
            worker.set(Thread.currentThread());
            entered.countDown();
            new CountDownLatch(1).await();
        }).restart();
        orchestrator.run("blocked job", () -> {
            try { new CountDownLatch(1).await(); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
        });
        assertTrue(entered.await(1, TimeUnit.SECONDS));
        long started = System.nanoTime();
        orchestrator.close();
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 2_500);
        worker.get().join(1000);
        assertFalse(worker.get().isAlive(), "closing interrupts the blocked round and ends its worker");
    }

    @Test
    void stoppingARoundStillQueuedBehindASaturatedPoolLetsTheTaskMeasureAgain() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch busy = new CountDownLatch(12), release = new CountDownLatch(1);
            // DOCE RONDAS PESADAS BLOQUEADAS OCUPAN TODO EL POOL: LA SIGUIENTE QUEDA EN COLA SIN EMPEZAR
            for (int i = 0; i < 12; i++) orchestrator.task("blocker " + i, Impact.HEAVY, 0, () -> 60_000, run -> {
                busy.countDown();
                release.await();
            }).restart();
            assertTrue(busy.await(2, TimeUnit.SECONDS), "the twelve heavy workers must be busy");
            AtomicInteger rounds = new AtomicInteger();
            Task hot = orchestrator.task("hot visor", Impact.HEAVY, 0, () -> 50, run -> rounds.incrementAndGet());
            hot.restart();
            Thread.sleep(150);
            assertEquals(0, rounds.get(), "the round waits in the backlog behind the blockers");
            hot.stop();
            release.countDown();
            hot.restart(run -> rounds.incrementAndGet());
            await(() -> rounds.get() >= 3);
            int before = rounds.get();
            hot.requestAfterCurrent();
            await(() -> rounds.get() > before);
        }
    }

    @Test
    void exclusivityInterruptsTheRoundInFlightOfAPausedTaskButNotOfAnEssentialOne() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch entered = new CountDownLatch(2), essentialRelease = new CountDownLatch(1);
            AtomicReference<Boolean> pausedInterrupted = new AtomicReference<>(), essentialInterrupted = new AtomicReference<>();
            orchestrator.task("probe", Impact.HEAVY, 0, () -> 60_000, run -> {
                entered.countDown();
                try { new CountDownLatch(1).await(); }
                catch (InterruptedException stop) { pausedInterrupted.set(true); throw stop; }
            }, Exclusive.BANDWIDTH).restart();
            orchestrator.task("load monitor", Impact.HEAVY, 0, () -> 60_000, run -> {
                entered.countDown();
                try { essentialRelease.await(); essentialInterrupted.set(false); }
                catch (InterruptedException stop) { essentialInterrupted.set(true); }
            }).restart();
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            orchestrator.exclusive(Exclusive.BANDWIDTH, true);
            await(() -> Boolean.TRUE.equals(pausedInterrupted.get()));
            essentialRelease.countDown();
            await(() -> essentialInterrupted.get() != null);
            assertFalse(essentialInterrupted.get(), "a task without pause reasons keeps its round");
        }
    }

    @Test
    void longUserJobsRunApartAndNeverDelayPeriodicRounds() throws Exception {
        try (Orchestrator orchestrator = new Orchestrator()) {
            CountDownLatch release = new CountDownLatch(1);
            List<String> jobThreads = new CopyOnWriteArrayList<>();
            // MAS TRABAJOS LARGOS QUE HILOS PESADOS: LOS TRABAJOS VAN A SU PROPIO POOL Y NO QUITAN TURNO A LAS RONDAS
            for (int i = 0; i < 16; i++) orchestrator.run("long job " + i, () -> {
                jobThreads.add(Thread.currentThread().getName());
                try { release.await(); } catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
            });
            AtomicInteger rounds = new AtomicInteger();
            orchestrator.task("gateway", Impact.HEAVY, 0, () -> 20, run -> rounds.incrementAndGet()).restart();
            try {
                await(() -> rounds.get() >= 3);
                await(() -> jobThreads.size() == 4);
                assertTrue(jobThreads.stream().allMatch(name -> name.startsWith("nexus-job-")), jobThreads.toString());
            } finally {
                release.countDown();
            }
            await(() -> jobThreads.size() == 16);
        }
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (!condition.getAsBoolean() && System.nanoTime() < deadline) Thread.sleep(5);
        assertTrue(condition.getAsBoolean(), "condition not reached within 2 s");
    }

    public static final class PublicationRace {
        private PublicationRace() {}

        public static void main(String[] args) throws Exception {
            Orchestrator orchestrator = new Orchestrator();
            CompletableFuture<Run> firstRun = new CompletableFuture<>(), secondRun = new CompletableFuture<>();
            Task first = orchestrator.task("first", Impact.HEAVY, 0, () -> 60_000, firstRun::complete);
            Task second = orchestrator.task("second", Impact.HEAVY, 0, () -> 60_000, secondRun::complete);
            first.restart();
            second.restart();
            Run a = firstRun.get(2, TimeUnit.SECONDS), b = secondRun.get(2, TimeUnit.SECONDS);
            CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1), published = new CountDownLatch(2);
            Thread left = Threads.factory("race-left").newThread(() -> a.publish(() -> {
                entered.countDown();
                try {
                    if (!release.await(2, TimeUnit.SECONDS)) throw new AssertionError("publication barrier timed out");
                } catch (InterruptedException interrupted) { throw new AssertionError(interrupted); }
                second.request();
                published.countDown();
            }));
            Thread right = Threads.factory("race-right").newThread(() -> b.publish(() -> {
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
            if (!published.await(2, TimeUnit.SECONDS)) throw new AssertionError("cross-task publication deadlocked");
            left.join(1000);
            right.join(1000);
            orchestrator.close();
        }
    }
}
