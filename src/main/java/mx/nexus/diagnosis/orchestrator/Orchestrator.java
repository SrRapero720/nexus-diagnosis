package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.support.Threads;

import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Ejecutor de las tareas de diagnóstico. Las tareas ligeras y todos los temporizadores corren en el hilo ligero
 * compartido; las pesadas en un pool acotado con una sola ronda en vuelo por tarea y los trabajos puntuales del usuario
 * en otro pool propio. Una exclusividad activa (la medición de ancho de banda) suspende e interrumpe las tareas no
 * esenciales y una publicación nunca acepta resultados obsoletos.
 */
public final class Orchestrator implements AutoCloseable {
    // CADA TAREA PESADA TIENE COMO MUCHO UNA RONDA EN VUELO: ESTE TOPE SOLO ENCOLA SI CASI TODAS COINCIDEN A LA VEZ
    private static final int HEAVY_THREADS = 12;
    // LOS TRABAJOS DEL USUARIO PUEDEN ESPERAR MINUTOS (UAC, REARRANQUE DEL ADAPTADOR): VAN APARTE PARA NO AYUNAR A LAS RONDAS
    private static final int JOB_THREADS = 4;
    // AL TERMINAR UNA EXCLUSIVIDAD, LAS RONDAS PERDIDAS SE REPARTEN EN EL TIEMPO EN VEZ DE DISPARARSE JUNTAS
    private static final long RESUME_STAGGER_MS = 150;
    private static final long CLOSE_WAIT_MS = 2_000;
    // ORDEN UNICO DE BLOQUEOS: PUBLICACION -> TAREA -> TOPOLOGIA -> NetworkDiagnosis. UNA PUBLICACION PUEDE PEDIR
    // OTRAS TAREAS (SOLO ENCOLAN) PERO NUNCA HACE E/S NATIVA BAJO ESTE MONITOR
    private static final Object PUBLICATION = new Object();

    /** Impacto de una tarea: las ligeras corren en el hilo compartido, las pesadas en el pool acotado. */
    public enum Impact { LIGHT, HEAVY }

    /** Motivo de una exclusividad que suspende las tareas no esenciales. */
    public enum Exclusive { BANDWIDTH }

    /** Cuerpo de una ronda; recibe el contexto que decide si sus resultados siguen vigentes. */
    @FunctionalInterface
    public interface Action {
        /** Ejecuta la ronda con el contexto dado. */
        void measure(Run run) throws Exception;
    }

    private final ExecutorService heavy = Threads.pool("nexus-heavy", HEAVY_THREADS);
    private final ExecutorService jobs = Threads.pool("nexus-job", JOB_THREADS);
    private final ScheduledExecutorService light = Threads.light();
    private final List<Task> tasks = new CopyOnWriteArrayList<>();
    private final List<ScheduledFuture<?>> timers = new CopyOnWriteArrayList<>();
    private volatile int exclusive;
    private volatile boolean closed;

    // EJECUTA LA ACTUALIZACION SOLO SI LA INTERFAZ DE PRUEBAS NO CAMBIO DESDE QUE SE TOMO epoch
    static void publish(long epoch, Runnable update) {
        synchronized (PUBLICATION) {
            if (Diagnostics.selectionEpoch() == epoch) update.run();
        }
    }

    /** Cambia la interfaz de pruebas de forma atómica respecto a cualquier publicación en curso. */
    public static void select(String guid) {
        synchronized (PUBLICATION) {
            Diagnostics.select(guid);
        }
    }

    /**
     * Registra una tarea sin armarla; {@link Task#restart()} la arma tras {@code delayMs}, el escalón que la separa del
     * resto en el arranque. Solo las exclusividades de {@code pausedBy} la suspenden; sin ninguna es esencial.
     */
    public Task task(String name, Impact impact, long delayMs, LongSupplier periodMs, Action action, Exclusive... pausedBy) {
        int mask = 0;
        for (Exclusive reason: pausedBy) mask |= 1 << reason.ordinal();
        Task task = new Task(name, impact, mask, delayMs, periodMs, action);
        tasks.add(task);
        return task;
    }

    /** Trabajo puntual del usuario (exportar, capturar, aplicar, despertar); no lo suspende ninguna exclusividad. */
    public Future<?> run(String name, Runnable job) {
        return jobs.submit(() -> {
            try {
                job.run();
            } catch (CancellationException ignored) {
                // EL DUEÑO CANCELO EL TRABAJO; NO ES UN FALLO
            } catch (RuntimeException | LinkageError failure) {
                if (!closed) LOGGER.warn("Job {} failed", name, failure);
            } catch (Error fatal) {
                LOGGER.error("Job {} failed fatally", name, fatal);
            }
        });
    }

    /** Temporizador ligero de un solo disparo; tras cerrar el orquestador ya no actúa. */
    public void after(long delayMs, Runnable action) {
        if (closed) return;
        light.schedule(() -> { if (!closed) guarded("timer", action); }, delayMs, TimeUnit.MILLISECONDS);
    }

    /** Temporizador ligero periódico ajeno al modelo de tareas (ticks de interfaz); se cancela al cerrar. */
    public void every(long periodMs, Runnable action) {
        if (closed) return;
        timers.add(light.scheduleWithFixedDelay(() -> { if (!closed) guarded("timer", action); },
                periodMs, periodMs, TimeUnit.MILLISECONDS));
    }

    /**
     * Activa o libera una exclusividad: al activarla interrumpe las rondas en vuelo de las tareas que suspende; al quedar
     * libre, cada tarea que perdió su turno lo recupera escalonada.
     */
    public void exclusive(Exclusive reason, boolean on) {
        int bit = 1 << reason.ordinal(), before, after;
        synchronized (this) {
            before = exclusive;
            after = on ? before | bit : before & ~bit;
            exclusive = after;
        }
        long delay = 0;
        for (Task task: tasks) {
            boolean was = (before & task.pausedBy) != 0, now = (after & task.pausedBy) != 0;
            if (!was && now) task.suspend();
            else if (was && !now && task.takeMissed()) {
                light.schedule(task::request, delay, TimeUnit.MILLISECONDS);
                delay += RESUME_STAGGER_MS;
            }
        }
    }

    /** Indica si hay algún modo exclusivo activo. */
    public boolean exclusive() { return exclusive != 0; }
    /** Indica si el modo exclusivo dado está activo. */
    public boolean exclusive(Exclusive reason) { return (exclusive & 1 << reason.ordinal()) != 0; }

    // CIERRE DETERMINISTA: CANCELA TEMPORIZADORES Y RONDAS, INTERRUMPE LOS TRABAJOS Y ESPERA ACOTADO A AMBOS POOLS
    @Override
    public void close() {
        if (closed) return;
        closed = true;
        for (Task task: tasks) task.close();
        for (ScheduledFuture<?> timer: timers) timer.cancel(false);
        heavy.shutdownNow();
        jobs.shutdownNow();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CLOSE_WAIT_MS);
        try {
            if (!heavy.awaitTermination(CLOSE_WAIT_MS, TimeUnit.MILLISECONDS)
                    | !jobs.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS))
                LOGGER.warn("Diagnostic workers still finishing native calls after {} ms", CLOSE_WAIT_MS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private void guarded(String name, Runnable action) {
        try {
            action.run();
        } catch (RuntimeException | LinkageError failure) {
            LOGGER.warn("Light {} failed", name, failure);
        }
    }

    /**
     * Tarea periódica con una sola ronda en vuelo. Los ticks que llegan durante una ronda se descartan; una petición
     * posterior a la ronda en curso se encola una sola vez. Reiniciar o suspender invalida la ronda en vuelo; detener,
     * cerrar o suspender además la interrumpe.
     */
    public final class Task {
        private final String name;
        private final Impact impact;
        private final int pausedBy;
        private final long delayMs;
        private final LongSupplier periodMs;
        private Action action;
        private ScheduledFuture<?> timer;
        private Future<?> work;
        private Run current;
        // HILO QUE EJECUTA LA RONDA VIGENTE; null MIENTRAS ESPERA EN COLA
        private Thread runner;
        private long generation;
        private boolean running, pending, held, missed, closed;

        private Task(String name, Impact impact, int pausedBy, long delayMs, LongSupplier periodMs, Action action) {
            if (delayMs < 0) throw new IllegalArgumentException("invalid task delay");
            this.name = name;
            this.impact = impact;
            this.pausedBy = pausedBy;
            this.delayMs = delayMs;
            this.periodMs = periodMs;
            this.action = action;
        }

        /** Rearma la tarea con su periodo vigente; la ronda en vuelo sigue pero ya no puede publicar. */
        public synchronized void restart() { restart(action); }

        /** Rearma la tarea con otra acción y su periodo vigente. */
        public synchronized void restart(Action next) {
            restart(next, 0);
        }

        /** Rearma la tarea con otra acción y su primer turno no antes de su retardo ni de {@code firstMs}: conserva la fase. */
        public synchronized void restart(Action next, long firstMs) {
            if (closed || Orchestrator.this.closed) return;
            long period = periodMs.getAsLong();
            if (period < 1) throw new IllegalArgumentException("invalid task period");
            if (timer != null) timer.cancel(false);
            generation++;
            pending = running;
            action = next;
            timer = light.scheduleWithFixedDelay(this::tick, Math.max(delayMs, firstMs), period, TimeUnit.MILLISECONDS);
        }

        /** Detiene las rondas sin cerrar la tarea e interrumpe la que está en vuelo; restart la vuelve a armar. */
        public synchronized void stop() {
            if (closed) return;
            if (timer != null) timer.cancel(false);
            timer = null;
            generation++;
            pending = false;
            action = null;
            abandon();
        }

        /** Pide una ronda ahora; si ya hay una en vuelo, esta petición se descarta. */
        public void request() {
            Run run;
            Action measured;
            synchronized (this) {
                if (closed || action == null || running) return;
                if (held || (exclusive & pausedBy) != 0) {
                    missed = true;
                    return;
                }
                running = true;
                run = current = new Run(this, generation);
                measured = action;
            }
            try {
                if (impact == Impact.LIGHT) light.execute(() -> execute(run, measured));
                else {
                    Future<?> submitted = heavy.submit(() -> execute(run, measured));
                    synchronized (this) {
                        if (current == run) work = submitted;
                    }
                }
            } catch (RejectedExecutionException closedPool) {
                synchronized (this) {
                    if (current == run) {
                        current = null;
                        running = false;
                    }
                }
            }
        }

        /** Pide una ronda nada más termine la que está en vuelo, o ahora si no hay ninguna. */
        public void requestAfterCurrent() {
            synchronized (this) {
                if (closed || action == null) return;
                if (running) {
                    pending = true;
                    return;
                }
            }
            request();
        }

        /** Retiene la tarea (Hot Visor pausa el ping); al soltarla corre una ronda tras la que esté en vuelo. */
        public void hold(boolean on) {
            synchronized (this) {
                if (held == on) return;
                held = on;
                if (on) {
                    generation++;
                    return;
                }
            }
            requestAfterCurrent();
        }

        /** Cierra la tarea para siempre y la retira del orquestador. */
        public void close() {
            synchronized (this) {
                closed = true;
                generation++;
                if (timer != null) timer.cancel(false);
                abandon();
            }
            tasks.remove(this);
        }

        // SOLO SE INTERRUMPE UNA RONDA QUE YA CORRE. UNA QUE AUN ESPERA EN COLA SE CANCELA Y SE DA POR TERMINADA AQUI:
        // SU execute NUNCA CORRERA Y, SIN ESTO, running QUEDARIA ACTIVO PARA SIEMPRE Y LA TAREA NO VOLVERIA A MEDIR
        private void abandon() {
            if (current == null) return;
            if (runner != null) {
                runner.interrupt();
                return;
            }
            if (work != null) work.cancel(false);
            current = null;
            work = null;
            running = false;
        }

        // EL TEMPORIZADOR NUNCA DEBE LANZAR: UNA EXCEPCION CANCELARIA EN SILENCIO SU REPETICION
        private void tick() {
            try {
                request();
            } catch (RuntimeException failure) {
                LOGGER.warn("Task {} could not start", name, failure);
            }
        }

        private void execute(Run run, Action measured) {
            synchronized (this) {
                // RONDA ABANDONADA MIENTRAS ESPERABA EN COLA: YA NO ES LA VIGENTE Y SU ESTADO SE LIMPIO AL ABANDONARLA
                if (current != run) return;
                runner = Thread.currentThread();
            }
            try {
                if (run.current()) measured.measure(run);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } catch (CancellationException ignored) {
                // LA RONDA DEJO DE SER VIGENTE A MITAD DE SU MEDICION
            } catch (Exception | LinkageError failure) {
                if (run.current()) LOGGER.warn("Task {} failed; the next round remains scheduled", name, failure);
            } catch (Error fatal) {
                LOGGER.error("Task {} failed fatally", name, fatal);
            } finally {
                boolean again;
                synchronized (this) {
                    // LA INTERRUPCION DIRIGIDA A ESTA RONDA NO PASA AL SIGUIENTE TRABAJO DEL HILO
                    Thread.interrupted();
                    runner = null;
                    current = null;
                    work = null;
                    running = false;
                    again = pending;
                    pending = false;
                }
                if (again) request();
            }
        }

        // LA RONDA EN VUELO SE INTERRUMPE Y YA NO PUBLICA: SE REPITE AL LIBERAR LA EXCLUSIVIDAD PARA NO ESPERAR UN PERIODO
        private synchronized void suspend() {
            generation++;
            if (running) missed = true;
            abandon();
        }

        private synchronized boolean takeMissed() {
            boolean lost = missed && !closed && action != null;
            missed = false;
            return lost;
        }

        private synchronized boolean valid(long version) {
            return !closed && !Orchestrator.this.closed && generation == version;
        }
    }

    /**
     * Contexto de una ronda: deja de ser vigente al reiniciar, suspender, retener o cerrar su tarea, o al cambiar la
     * interfaz de pruebas.
     */
    public final class Run {
        private final Task task;
        private final long version;
        private final long selection = Diagnostics.selectionEpoch();

        private Run(Task task, long version) {
            this.task = task;
            this.version = version;
        }

        /** Indica si la ronda sigue vigente. */
        public boolean current() {
            return task.valid(version) && selection == Diagnostics.selectionEpoch();
        }

        /** Aplica la actualización de forma atómica con la vigencia de la ronda y de la interfaz de pruebas. */
        public void publish(Runnable update) {
            // LA SELECCION SE BLOQUEA ANTES DE LA TAREA: OTRO PUBLICADOR NO RETIENE UNA TAREA MIENTRAS ESPERA
            Orchestrator.publish(selection, () -> {
                synchronized (task) {
                    if (task.valid(version)) update.run();
                }
            });
        }
    }
}
