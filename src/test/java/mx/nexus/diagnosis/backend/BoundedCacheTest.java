package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;

import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.*;

class BoundedCacheTest {
    @Test
    void evictsTheLeastRecentlyUsedEntryWithoutDiscardingTheRest() {
        BoundedCache<String, Integer> cache = new BoundedCache<>(2);
        cache.put("old", 1);
        cache.put("recent", 2);
        assertEquals(1, cache.get("old"));
        cache.put("new", 3);
        assertNull(cache.get("recent"));
        assertEquals(1, cache.get("old"));
        assertEquals(3, cache.get("new"));
        cache.put("old", 4);
        assertEquals(2, cache.size());
        assertEquals(4, cache.get("old"));
        cache.clear();
        assertEquals(0, cache.size());
    }

    @Test
    void concurrentWritersCannotGrowPastCapacity() throws Exception {
        BoundedCache<Integer, Integer> cache = new BoundedCache<>(32);
        try (var workers = Executors.newFixedThreadPool(8)) {
            var tasks = new ArrayList<Future<?>>();
            for (int worker = 0; worker < 8; worker++) {
                int offset = worker * 1000;
                tasks.add(workers.submit(() -> {
                    for (int key = offset; key < offset + 1000; key++) {
                        cache.put(key, key);
                        cache.get(key);
                        assertTrue(cache.size() <= 32);
                    }
                }));
            }
            for (var task: tasks) task.get();
        }
        assertEquals(32, cache.size());
    }
}
