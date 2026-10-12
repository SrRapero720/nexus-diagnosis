package mx.nexus.diagnosis.support;

import java.util.LinkedHashMap;
import java.util.Map;

// LAS CONSULTAS DE RED OCURREN FUERA DEL LOCK; SOLO LA RETENCION LRU ES ATOMICA Y ACOTADA.
public final class BoundedCache<K, V> {
    private final Map<K, V> entries = new LinkedHashMap<>(32, 0.75f, true);
    private final int capacity;

    public BoundedCache(int capacity) {
        if (capacity < 1) throw new IllegalArgumentException("Capacity must be positive");
        this.capacity = capacity;
    }

    public synchronized V get(K key) { return entries.get(key); }

    public synchronized void put(K key, V value) {
        entries.put(key, value);
        if (entries.size() > capacity) entries.remove(entries.keySet().iterator().next());
    }

    public synchronized void clear() { entries.clear(); }
    public synchronized int size() { return entries.size(); }
}
