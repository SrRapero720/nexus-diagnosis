package mx.nexus.diagnosis.support;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;

/**
 * Única fábrica de hilos de la aplicación. Aloja el hilo ligero compartido (temporizadores y tareas de pocos
 * milisegundos) y el pool de abanico compartido para la E/S paralela interna de los componentes; los pools pesados y
 * los hilos dedicados se crean también aquí para que todos compartan nombre, tipo y ciclo de vida.
 */
public final class Threads {
    // UN HILO OCIOSO MAS DE ESTE TIEMPO SE LIBERA (PILA NATIVA + TLAB). EL POOL LO RECREA EN LA SIGUIENTE TAREA
    private static final long IDLE_SECONDS = 30;
    // ABANICO: BARRIDOS, SALTOS, DNS ACOTADO Y SONDAS POR EQUIPO. CADA COMPONENTE LIMITA SU PARTE CON fanout(n),
    // ASI QUE ESTE TOPE SOLO ENCOLA CUANDO VARIOS BARRIDOS COINCIDEN
    private static final int FANOUT_THREADS = 128;
    // UN SOLO HILO DE PLATAFORMA: CADA TEMPORIZADOR Y CADA TAREA LIGERA CORREN AQUI EN SERIE, SIN BLOQUEAR MAS DE
    // UNAS DECENAS DE MS. LO QUE PUEDE ESPERAR RED O UN TIMEOUT VA AL POOL PESADO O AL ABANICO
    private static final ScheduledThreadPoolExecutor LIGHT = new ScheduledThreadPoolExecutor(1, factory("nexus-light"));
    private static final ExecutorService FANOUT = pool("nexus-fanout", FANOUT_THREADS);
    // ACCIONES SOBRE WINDOWS (WI-FI, VPN, PUNTO DE ACCESO, ADAPTADORES, PROXY): UN SOLO HILO LAS SERIALIZA Y SUS ESPERAS DE
    // DECENAS DE SEGUNDOS NUNCA LLENAN nexus-job
    private static final ExecutorService CONTROL = pool("nexus-control", 1);

    static {
        LIGHT.setRemoveOnCancelPolicy(true);
        LIGHT.setKeepAliveTime(IDLE_SECONDS, TimeUnit.SECONDS);
        LIGHT.allowCoreThreadTimeOut(true);
    }

    private Threads() {}

    /** Fábrica de hilos de plataforma daemon con el nombre dado y su ordinal. */
    public static ThreadFactory factory(String role) {
        // SIN EL ORDINAL, LOS HILOS DE UN POOL COMPARTEN NOMBRE Y UN VOLCADO DE HILOS NO DISTINGUE CUAL ES CUAL
        AtomicInteger sequence = new AtomicInteger();
        return body -> {
            Thread thread = new Thread(body, role + '-' + sequence.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    /** Arranca un hilo dedicado de plataforma con ese nombre; solo para trabajos que necesitan un hilo propio y lo justifican. */
    public static Thread start(String role, Runnable body) {
        Thread thread = new Thread(body, role);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    /** Crea sin arrancar un hilo virtual con nombre; nunca para llamadas nativas bloqueantes, que fijarían su portador. */
    public static Thread virtual(String role, Runnable body) {
        return Thread.ofVirtual().name(role).unstarted(body);
    }

    /** Hilo ligero compartido: temporizadores y tareas que nunca bloquean más de unas decenas de milisegundos. */
    public static ScheduledExecutorService light() { return LIGHT; }

    /** Pool de abanico compartido para la E/S paralela interna de los componentes. */
    public static ExecutorService fanout() { return FANOUT; }

    /** Hilo único {@code nexus-control} que serializa las acciones que cambian Windows y espera su confirmación. */
    public static ExecutorService control() { return CONTROL; }

    /** Vista del abanico que nunca corre más de {@code permits} tareas a la vez; las demás esperan su turno en orden. */
    public static ExecutorService fanout(int permits) {
        if (permits < 1) throw new IllegalArgumentException("permits must be positive");
        return new Limited(FANOUT, permits);
    }

    /**
     * Pool de plataforma acotado: entrega cada tarea al último hilo que quedó libre, crea otro solo si todos trabajan y
     * nunca más de {@code threads}, encola el resto y deja expirar a los hilos que pasan un rato sin trabajo.
     */
    public static ExecutorService pool(String role, int threads) {
        if (threads < 1) throw new IllegalArgumentException("threads must be positive");
        return new Pool(factory(role), threads);
    }

    /** Detiene el hilo ligero, el abanico y el hilo de control al cerrar la aplicación, esperando como mucho {@code timeoutMs}. */
    public static void close(long timeoutMs) {
        LIGHT.shutdownNow();
        FANOUT.shutdownNow();
        CONTROL.shutdownNow();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        try {
            LIGHT.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            FANOUT.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            CONTROL.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    // EL ULTIMO HILO EN QUEDAR LIBRE TOMA LA SIGUIENTE TAREA: UN GRUPO PEQUEÑO ATIENDE LA CARGA HABITUAL Y EL RESTO EXPIRA.
    // ThreadPoolExecutor REPARTE EN ORDEN DE LLEGADA Y ASI NINGUN HILO QUE YA CREO LLEGA A ESTAR OCIOSO 30 s
    private static final class Pool extends AbstractExecutorService {
        private final ThreadFactory factory;
        private final int max;
        private final ArrayDeque<Runnable> backlog = new ArrayDeque<>();
        private final ArrayDeque<Worker> idle = new ArrayDeque<>();
        private final Set<Worker> workers = new HashSet<>();
        private boolean shutdown;

        Pool(ThreadFactory factory, int max) {
            this.factory = factory;
            this.max = max;
        }

        @Override
        public void execute(Runnable task) {
            Objects.requireNonNull(task);
            Worker started;
            synchronized (this) {
                if (shutdown) throw new RejectedExecutionException("pool is closed");
                Worker free = idle.pollFirst();
                if (free != null) {
                    free.next = task;
                    LockSupport.unpark(free.thread);
                    return;
                }
                if (workers.size() >= max) {
                    backlog.add(task);
                    return;
                }
                started = new Worker(task);
                workers.add(started);
            }
            started.thread.start();
        }

        @Override
        public synchronized void shutdown() {
            shutdown = true;
            for (Worker worker: idle) LockSupport.unpark(worker.thread);
        }

        @Override
        public synchronized List<Runnable> shutdownNow() {
            shutdown();
            List<Runnable> left = new ArrayList<>(backlog);
            backlog.clear();
            for (Worker worker: workers) worker.thread.interrupt();
            return left;
        }

        @Override
        public synchronized boolean isShutdown() { return shutdown; }

        @Override
        public synchronized boolean isTerminated() { return shutdown && workers.isEmpty(); }

        @Override
        public synchronized boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
            long deadline = System.nanoTime() + unit.toNanos(timeout);
            while (!isTerminated()) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return false;
                TimeUnit.NANOSECONDS.timedWait(this, left);
            }
            return true;
        }

        private final class Worker implements Runnable {
            private final Thread thread = factory.newThread(this);
            private Runnable next;

            Worker(Runnable first) { next = first; }

            @Override
            public void run() {
                try {
                    for (Runnable task = take(); task != null; task = take()) {
                        try {
                            task.run();
                        } catch (Throwable failure) {
                            thread.getUncaughtExceptionHandler().uncaughtException(thread, failure);
                        }
                    }
                } finally {
                    // UN Error FUERA DE LAS TAREAS TAMBIEN LIBERA EL CUPO
                    synchronized (Pool.this) {
                        workers.remove(this);
                        idle.remove(this);
                        Pool.this.notifyAll();
                    }
                }
            }

            // TAREA SIGUIENTE O null TRAS IDLE_SECONDS SIN TRABAJO. LA INTERRUPCION DE UNA CANCELADA NO PASA A LA SIGUIENTE.
            // EL HILO QUE EXPIRA SALE DEL CONTEO EN EL MISMO BLOQUEO: SI NO, execute DEJARIA UNA TAREA EN COLA SIN HILO
            private Runnable take() {
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(IDLE_SECONDS);
                synchronized (Pool.this) {
                    if (next == null) next = backlog.poll();
                    if (next == null && !shutdown) idle.push(this);
                }
                while (true) {
                    Thread.interrupted();
                    synchronized (Pool.this) {
                        if (next != null) {
                            Runnable task = next;
                            next = null;
                            return task;
                        }
                        if (shutdown || System.nanoTime() >= deadline) {
                            idle.remove(this);
                            workers.remove(this);
                            Pool.this.notifyAll();
                            return null;
                        }
                    }
                    LockSupport.parkNanos(this, Math.max(1, deadline - System.nanoTime()));
                }
            }
        }
    }

    // CUPO DE UN COMPONENTE SOBRE EL ABANICO: NO TIENE HILOS PROPIOS, SOLO ORDENA SUS TAREAS Y LIMITA CUANTAS CORREN
    private static final class Limited extends AbstractExecutorService {
        private final ExecutorService base;
        private final int permits;
        private final ArrayDeque<Runnable> waiting = new ArrayDeque<>();
        private final Set<Thread> active = new HashSet<>();
        private int running;
        private boolean shutdown;

        Limited(ExecutorService base, int permits) {
            this.base = base;
            this.permits = permits;
        }

        @Override
        public void execute(Runnable task) {
            synchronized (this) {
                if (shutdown) throw new RejectedExecutionException("fan-out view is closed");
                if (running >= permits) {
                    waiting.add(task);
                    return;
                }
                running++;
            }
            try {
                base.execute(() -> drain(task));
            } catch (RejectedExecutionException closed) {
                synchronized (this) {
                    running--;
                    notifyAll();
                }
                throw closed;
            }
        }

        // UN CUPO OCUPADO ATIENDE LA COLA HASTA VACIARLA. LA INTERRUPCION DE UNA TAREA CANCELADA NO PASA A LA SIGUIENTE.
        // EL HILO SE REGISTRA MIENTRAS CORRE UNA TAREA DE LA VISTA: shutdownNow SOLO INTERRUMPE ESE TRAMO, NUNCA OTRO TRABAJO
        private void drain(Runnable first) {
            Thread self = Thread.currentThread();
            synchronized (this) {
                active.add(self);
            }
            for (Runnable task = first; task != null; ) {
                try {
                    task.run();
                } catch (Throwable failure) {
                    self.getUncaughtExceptionHandler().uncaughtException(self, failure);
                }
                synchronized (this) {
                    Thread.interrupted();
                    task = waiting.poll();
                    if (task == null) {
                        active.remove(self);
                        running--;
                        notifyAll();
                    }
                }
            }
        }

        @Override
        public synchronized void shutdown() { shutdown = true; }

        @Override
        public synchronized List<Runnable> shutdownNow() {
            shutdown = true;
            List<Runnable> left = new ArrayList<>(waiting);
            waiting.clear();
            for (Thread thread: active) thread.interrupt();
            return left;
        }

        @Override
        public synchronized boolean isShutdown() { return shutdown; }

        @Override
        public synchronized boolean isTerminated() { return shutdown && running == 0; }

        @Override
        public synchronized boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
            long deadline = System.nanoTime() + unit.toNanos(timeout);
            while (!isTerminated()) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return false;
                TimeUnit.NANOSECONDS.timedWait(this, left);
            }
            return true;
        }
    }
}
