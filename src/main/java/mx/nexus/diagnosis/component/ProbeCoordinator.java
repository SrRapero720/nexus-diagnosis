package mx.nexus.diagnosis.component;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** Comparte una medición en curso y su resultado reciente, nunca ejecuta I/O bajo el bloqueo. */
public final class ProbeCoordinator {
    private final Map<Object, Entry> entries = new LinkedHashMap<>(32, 0.75f, true);
    private final int capacity;
    private final LongSupplier clock;
    private long generation;
    private int inFlight;

    /** Crea un coordinador con la capacidad dada y el reloj del sistema. */
    public ProbeCoordinator(int capacity) {
        this(capacity, System::nanoTime);
    }

    /** Crea un coordinador con la capacidad dada y un reloj inyectable. */
    public ProbeCoordinator(int capacity, LongSupplier clock) {
        if (capacity < 1) throw new IllegalArgumentException("Capacity must be positive");
        this.capacity = capacity;
        this.clock = Objects.requireNonNull(clock);
    }

    /** Devuelve la medición vigente de la clave, la reutiliza si es más reciente que {@code freshness} o espera a la que ya está en curso, y si no la ejecuta. */
    public <T> T measure(Object key, Duration freshness, Supplier<T> measurement) {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("Diagnostic request interrupted");
        Objects.requireNonNull(key);
        Objects.requireNonNull(measurement);
        long ttl = freshness.toNanos();
        if (ttl < 0) throw new IllegalArgumentException("Freshness must not be negative");
        Entry entry;
        boolean owner = false;
        synchronized (this) {
            long now = clock.getAsLong();
            entry = entries.get(key);
            if (entry != null && entry.future.isDone() && now - entry.completedAt >= ttl) {
                entries.remove(key);
                entry = null;
            }
            if (entry == null) {
                if (inFlight >= capacity) throw new RejectedExecutionException("Diagnostic measurements are busy");
                if (entries.size() >= capacity) {
                    var oldest = entries.entrySet().iterator();
                    while (oldest.hasNext() && entries.size() >= capacity) {
                        if (oldest.next().getValue().future.isDone()) oldest.remove();
                    }
                    if (entries.size() >= capacity) throw new RejectedExecutionException("Diagnostic measurements are busy");
                }
                entry = new Entry(generation);
                entries.put(key, entry);
                inFlight++;
                owner = true;
            }
        }
        if (owner) {
            try {
                T value = measurement.get();
                synchronized (this) {
                    entry.completedAt = clock.getAsLong();
                    if (entry.generation == generation) inFlight--;
                    else entries.remove(key, entry);
                    entry.future.complete(value);
                }
            } catch (Throwable error) {
                synchronized (this) {
                    entries.remove(key, entry);
                    if (entry.generation == generation) inFlight--;
                    entry.future.completeExceptionally(error);
                }
            }
        }
        try {
            @SuppressWarnings("unchecked") T value = (T) entry.future.get();
            return value;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new CancellationException("Diagnostic waiter interrupted");
        } catch (ExecutionException error) {
            if (error.getCause() instanceof RuntimeException runtime) throw runtime;
            if (error.getCause() instanceof Error fatal) throw fatal;
            throw new CompletionException(error.getCause());
        }
    }

    /** Retira la reutilización y libera el cupo. */
    public synchronized void invalidate() {
        // RETIRA LA REUTILIZACIÓN Y LIBERA EL CUPO: UN DUEÑO HUÉRFANO TERMINA SU I/O SIN OCUPAR EL CUPO DE LA
        // MEDICIÓN SIGUIENTE, QUE UN CUPO PEQUEÑO (CAPTURA DE ADAPTADORES) RECHAZARÍA
        generation++;
        entries.clear();
        inFlight = 0;
    }

    /** Devuelve la cantidad de entradas retenidas. */
    public synchronized int size() { return entries.size(); }

    private static final class Entry {
        final CompletableFuture<Object> future = new CompletableFuture<>();
        final long generation;
        long completedAt;

        Entry(long generation) { this.generation = generation; }
    }
}
