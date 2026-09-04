package com.nexus.diagnosis.net;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/** Programa una sonda sin solapamientos y descarta publicaciones de configuraciones reemplazadas. */
public final class ProbeLoop implements AutoCloseable {
    private final String name;
    private final ScheduledExecutorService scheduler;
    private final ExecutorService workers;
    private ScheduledFuture<?> timer;
    private Future<?> work;
    private Action action;
    private long generation;
    private boolean running, closed;

    @FunctionalInterface
    public interface Action {
        void measure(Run run) throws Exception;
    }

    public final class Run {
        private final long version;

        private Run(long version) { this.version = version; }

        public boolean current() {
            synchronized (ProbeLoop.this) {
                return !closed && generation == version;
            }
        }

        public void publish(Runnable update) {
            synchronized (ProbeLoop.this) {
                if (!closed && generation == version) update.run();
            }
        }
    }

    public ProbeLoop(String name, ScheduledExecutorService scheduler, ExecutorService workers) {
        this.name = name;
        this.scheduler = scheduler;
        this.workers = workers;
    }

    public synchronized void restart(long delayMs, long intervalMs, Action action) {
        if (closed) return;
        if (delayMs < 0 || intervalMs < 1) throw new IllegalArgumentException("invalid probe interval");
        if (timer != null) timer.cancel(false);
        generation++;
        this.action = action;
        timer = scheduler.scheduleWithFixedDelay(this::request, delayMs, intervalMs, TimeUnit.MILLISECONDS);
    }

    public synchronized void request() {
        if (closed || running || action == null) return;
        running = true;
        Run run = new Run(generation);
        Action measured = action;
        try {
            work = workers.submit(() -> {
                try {
                    if (run.current()) measured.measure(run);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Exception | LinkageError e) {
                    LOGGER.warn("Probe {} failed; the next round remains scheduled", name, e);
                } finally {
                    synchronized (ProbeLoop.this) {
                        running = false;
                        work = null;
                    }
                }
            });
        } catch (RejectedExecutionException e) {
            running = false;
            if (!workers.isShutdown()) LOGGER.warn("Probe {} could not start", name, e);
        }
    }

    @Override
    public synchronized void close() {
        closed = true;
        generation++;
        if (timer != null) timer.cancel(false);
        if (work != null) work.cancel(true);
    }
}
