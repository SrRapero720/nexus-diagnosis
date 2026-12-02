package mx.nexus.diagnosis.support;

import java.util.LinkedHashMap;
import java.util.Map;

/** Caché LRU acotada y sincronizada, cuyas consultas de red ocurren fuera del bloqueo. */
public final class BoundedCache<K, V> {
    private final Map<K, V> entries = new LinkedHashMap<>(32, 0.75f, true);
    private final int capacity;

    /** Crea la caché con esa capacidad, que debe ser positiva. */
    public BoundedCache(int capacity) {
        if (capacity < 1) throw new IllegalArgumentException("Capacity must be positive");
        this.capacity = capacity;
    }

    /** Devuelve el valor de la clave y la marca como la más usada, null si no existe. */
    public synchronized V get(K key) { return entries.get(key); }

    /** Guarda el valor y descarta la entrada menos usada si se excede la capacidad. */
    public synchronized void put(K key, V value) {
        entries.put(key, value);
        if (entries.size() > capacity) entries.remove(entries.keySet().iterator().next());
    }

    /** Vacía la caché. */
    public synchronized void clear() { entries.clear(); }
    /** Devuelve cuántas entradas tiene. */
    public synchronized int size() { return entries.size(); }
}
