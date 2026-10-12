package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.support.Threads;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CancellationException;

public final class McpJobs implements AutoCloseable {
    private final Map<String, Job> jobs = new LinkedHashMap<>();
    private boolean closed;

    @FunctionalInterface
    public interface Work { Object run(Job job) throws Exception; }

    public static final class Job {
        private final String id = UUID.randomUUID().toString(), name;
        private final long startedAt = System.currentTimeMillis();
        private final long selection = Diagnostics.selectionEpoch();
        private volatile String state = "running", error = "";
        private volatile Object result, progress;
        private volatile boolean cancelling;
        private volatile long finishedAt;
        private final boolean cancellable;
        private Thread thread;
        private Job(String name, boolean cancellable) { this.name = name; this.cancellable = cancellable; }
        public void progress(Object progress) {
            if (!current()) throw new CancellationException("La interfaz de pruebas cambió o el trabajo fue cancelado");
            this.progress = progress;
        }
        public boolean current() {
            return !cancelling && !Thread.currentThread().isInterrupted()
                    && (!cancellable || selection == Diagnostics.selectionEpoch());
        }
        public Map<String, Object> snapshot() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("id", id); out.put("name", name); out.put("state", state);
            out.put("startedAt", startedAt); out.put("finishedAt", finishedAt);
            out.put("progress", progress); out.put("result", result); out.put("error", error);
            out.put("cancellable", cancellable);
            return out;
        }
    }

    public synchronized Map<String, Object> start(String name, Work work) {
        return start(name, work, true);
    }

    public synchronized Map<String, Object> start(String name, Work work, boolean cancellable) {
        if (closed) throw new IllegalStateException("MCP is closing");
        if (jobs.values().stream().filter(job -> job.finishedAt == 0).count() >= 4)
            throw new IllegalStateException("Four jobs are already active; finish or cancel one first");
        while (jobs.size() >= 64) {
            String oldest = jobs.values().stream().filter(job -> job.finishedAt != 0).map(job -> job.id).findFirst().orElseThrow();
            jobs.remove(oldest);
        }
        Job job = new Job(name, cancellable);
        jobs.put(job.id, job);
        // HILO DEDICADO DE PLATAFORMA POR TRABAJO (COMO MUCHO CUATRO): SUS ECOS ICMP Y LECTURAS IPHLP SON LLAMADAS NATIVAS
        // BLOQUEANTES QUE FIJARIAN EL PORTADOR DE UN HILO VIRTUAL
        job.thread = Threads.factory("nexus-mcp-" + name).newThread(() -> {
            String terminal = "failed";
            try {
                if (!job.current()) throw new CancellationException();
                Object result = work.run(job);
                McpJson.write(result);
                if (!job.current()) throw new CancellationException("La interfaz de pruebas cambió");
                job.result = result;
                terminal = "completed";
            } catch (InterruptedException | CancellationException stopped) {
                Thread.currentThread().interrupt();
                terminal = "cancelled";
            } catch (Throwable failure) {
                job.error = failure.getMessage() == null ? failure.getClass().getSimpleName() : failure.getMessage();
            } finally {
                synchronized (job) {
                    boolean obsolete = job.cancellable && job.selection != Diagnostics.selectionEpoch();
                    if (obsolete) job.result = null;
                    job.state = job.cancelling || obsolete ? "cancelled" : terminal;
                    job.finishedAt = System.currentTimeMillis();
                }
            }
        });
        job.thread.start();
        return job.snapshot();
    }

    public synchronized Object inspect(String id, boolean cancel) {
        if (id.isEmpty()) return jobs.values().stream().map(Job::snapshot).toList();
        Job job = jobs.get(id);
        if (job == null) throw new IllegalArgumentException("Unknown job: " + id);
        synchronized (job) {
            if (cancel && job.finishedAt == 0) {
                if (!job.cancellable) throw new IllegalStateException("This adapter transaction must finish or roll back before it can be stopped");
                job.cancelling = true;
                job.state = "cancelling";
                job.thread.interrupt();
            }
        }
        return job.snapshot();
    }

    public synchronized boolean active() { return jobs.values().stream().anyMatch(job -> job.finishedAt == 0); }

    public synchronized Object summaries() {
        return jobs.values().stream().map(job -> Map.of("id", job.id, "name", job.name, "state", job.state,
                "startedAt", job.startedAt, "finishedAt", job.finishedAt, "error", job.error, "cancellable", job.cancellable)).toList();
    }

    @Override public synchronized void close() {
        closed = true;
        for (Job job: jobs.values()) synchronized (job) {
            if (job.finishedAt == 0 && job.cancellable) { job.cancelling = true; job.thread.interrupt(); }
        }
    }
}
