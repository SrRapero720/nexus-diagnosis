package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.support.Threads;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Trabajos largos del MCP con progreso, cancelación y retención. Cada trabajo guarda su resultado crudo y lo entrega
 * por una vista concisa o completa, así una consulta solo paga los tokens que pide.
 */
public final class McpJobs implements AutoCloseable {
    // LIMITES: TRABAJOS ACTIVOS A LA VEZ Y TERMINADOS RETENIDOS EN MEMORIA
    static final int ACTIVE_MAX = 4, RETAINED_MAX = 64;
    private final Map<String, Job> jobs = new LinkedHashMap<>();
    private long sequence;
    private boolean closed;

    /** Cuerpo de un trabajo, que corre en su propio hilo de plataforma. */
    @FunctionalInterface
    public interface Work { Object run(Job job) throws Exception; }

    /** Proyección del resultado crudo: concisa por defecto o completa con detail=full. */
    @FunctionalInterface
    public interface View { Object of(Object raw, boolean full); }

    /** Trabajo en curso o terminado con su estado, progreso y resultado. */
    public static final class Job {
        private final String id, name;
        private final long startedAt = System.currentTimeMillis();
        private final long selection = Diagnostics.selectionEpoch();
        private final boolean cancellable;
        private final View view;
        private final CountDownLatch done = new CountDownLatch(1);
        private volatile String state = "running", error = "";
        private volatile Object result, progress;
        private volatile boolean cancelling;
        private volatile long finishedAt;
        private Thread thread;

        private Job(String id, String name, boolean cancellable, View view) {
            this.id = id;
            this.name = name;
            this.cancellable = cancellable;
            this.view = view;
        }

        /** Publica el progreso o lanza CancellationException si el trabajo ya no es vigente. */
        public void progress(Object progress) {
            if (!this.current()) throw new CancellationException("The test adapter changed or the job was cancelled");
            this.progress = progress;
        }

        /** Indica si el trabajo sigue vigente: sin cancelar, sin interrumpir y, si es cancelable, con la misma interfaz de pruebas. */
        public boolean current() {
            return !this.cancelling && !Thread.currentThread().isInterrupted()
                    && (!this.cancellable || this.selection == Diagnostics.selectionEpoch());
        }

        /** Devuelve el identificador corto del trabajo. */
        public String id() { return this.id; }

        /** Devuelve el nombre del trabajo (herramienta o prueba). */
        public String name() { return this.name; }

        /** Indica si el trabajo ya terminó. */
        public boolean finished() { return this.finishedAt != 0; }

        // FOTO PARA EL AGENTE: EL RESULTADO SOLO VIAJA AL TERMINAR Y SEGUN LA VISTA PEDIDA
        Map<String, Object> snapshot(boolean full) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("id", this.id); out.put("name", this.name); out.put("state", this.state);
            out.put("startedAt", McpTools.time(this.startedAt));
            long end = this.finishedAt;
            out.put("elapsedMs", (end == 0 ? System.currentTimeMillis() : end) - this.startedAt);
            if (end == 0) out.put("progress", this.progress);
            else if (this.result != null) out.put("result", this.view.of(this.result, full));
            if (!this.error.isEmpty()) out.put("error", this.error);
            if (!this.cancellable && end == 0) out.put("cancellable", false);
            return out;
        }
    }

    /** Arranca un trabajo cancelable con la vista identidad. */
    public synchronized Job start(String name, Work work) {
        return this.start(name, work, true, (raw, full) -> raw);
    }

    /**
     * Arranca un trabajo en su propio hilo. Uno no cancelable (transacción del sistema) siempre termina aunque cambie
     * la interfaz de pruebas. Uno cancelable descarta su resultado si la interfaz cambió.
     */
    public synchronized Job start(String name, Work work, boolean cancellable, View view) {
        if (this.closed) throw new IllegalStateException("MCP is closing");
        List<String> active = new ArrayList<>();
        for (Job job: this.jobs.values()) if (job.finishedAt == 0) active.add(job.id + " (" + job.name + ")");
        if (active.size() >= ACTIVE_MAX)
            throw new IllegalStateException("Four jobs are already running: " + String.join(", ", active) + ". Wait for one with nexus_job or cancel it with nexus_job_cancel.");
        while (this.jobs.size() >= RETAINED_MAX) {
            String oldest = this.jobs.values().stream().filter(Job::finished).map(job -> job.id).findFirst().orElseThrow();
            this.jobs.remove(oldest);
        }
        Job job = new Job("j" + ++this.sequence, name, cancellable, view);
        this.jobs.put(job.id, job);
        // HILO DEDICADO DE PLATAFORMA POR TRABAJO (COMO MUCHO CUATRO): SUS ECOS ICMP Y LECTURAS IPHLP SON LLAMADAS NATIVAS
        // BLOQUEANTES QUE FIJARIAN EL PORTADOR DE UN HILO VIRTUAL
        job.thread = Threads.factory("nexus-mcp-" + name).newThread(() -> {
            String terminal = "failed";
            try {
                if (!job.current()) throw new CancellationException();
                Object result = work.run(job);
                // UNA PROYECCION QUE NO SE PUEDE SERIALIZAR TERMINA EL TRABAJO EN FALLO, NUNCA LO DEJA COLGADO
                if (result != null) McpJson.lean(job.view.of(result, true));
                if (!job.current()) throw new CancellationException("The test adapter changed");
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
                job.done.countDown();
            }
        });
        job.thread.start();
        return job;
    }

    /** Foto de un trabajo tras esperar hasta waitMs a que termine. */
    public Map<String, Object> await(String id, long waitMs, boolean full) throws InterruptedException {
        Job job = this.find(id);
        if (waitMs > 0) job.done.await(waitMs, TimeUnit.MILLISECONDS);
        return job.snapshot(full);
    }

    /** Pide cancelar un trabajo en curso y devuelve su foto. */
    public Map<String, Object> cancel(String id) {
        Job job = this.find(id);
        synchronized (job) {
            if (job.finishedAt == 0) {
                if (!job.cancellable) throw new IllegalStateException("Job " + id + " is a system change: it must finish or roll back and cannot be cancelled.");
                job.cancelling = true;
                job.state = "cancelling";
                job.thread.interrupt();
            }
        }
        return job.snapshot(false);
    }

    /** Trabajo en curso con ese nombre, o null. */
    public synchronized Job running(String name) {
        for (Job job: this.jobs.values()) if (job.finishedAt == 0 && job.name.equals(name)) return job;
        return null;
    }

    /** Indica si hay algún trabajo en curso. */
    public synchronized boolean active() {
        return this.jobs.values().stream().anyMatch(job -> job.finishedAt == 0);
    }

    /** Resúmenes de los trabajos más recientes primero, filtrados por estado (vacío = todos). */
    public synchronized List<Map<String, Object>> summaries(String state, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        List<Job> recent = new ArrayList<>(this.jobs.values());
        for (int i = recent.size() - 1; i >= 0 && out.size() < limit; i--) {
            Job job = recent.get(i);
            if (!state.isEmpty() && !job.state.equals(state)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", job.id); row.put("name", job.name); row.put("state", job.state);
            row.put("startedAt", McpTools.time(job.startedAt));
            if (!job.error.isEmpty()) row.put("error", job.error);
            out.add(row);
        }
        return out;
    }

    // TRABAJO POR SU ID. UNO DESCONOCIDO EXPLICA DONDE BUSCARLO
    synchronized Job find(String id) {
        Job job = this.jobs.get(id);
        if (job == null) throw new IllegalArgumentException("Unknown job '" + id + "'. List recent jobs with nexus_jobs. Finished jobs are kept until 64 newer ones exist or NeXus closes.");
        return job;
    }

    @Override public synchronized void close() {
        this.closed = true;
        for (Job job: this.jobs.values()) synchronized (job) {
            if (job.finishedAt == 0 && job.cancellable) { job.cancelling = true; job.thread.interrupt(); }
        }
    }
}
