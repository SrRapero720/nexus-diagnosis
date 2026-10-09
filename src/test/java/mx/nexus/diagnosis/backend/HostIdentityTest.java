package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HostIdentityTest {
    @Test
    void sameIpInDifferentScopesAndMacsHasIndependentCache() {
        AtomicInteger lookups = new AtomicInteger();
        HostIdentity identities = new HostIdentity(() -> 0, 100, 10,
                (key, settings) -> key.scope() + '-' + key.mac() + '-' + lookups.incrementAndGet());
        assertEquals("lan-a-AA-1", identities.resolve(key("lan-a", "AA"), null));
        assertEquals("lan-b-AA-2", identities.resolve(key("lan-b", "AA"), null));
        assertEquals("lan-a-BB-3", identities.resolve(key("lan-a", "BB"), null));
        assertEquals("lan-a-AA-1", identities.resolve(key("lan-a", "AA"), null));
        assertEquals(3, lookups.get());
    }

    @Test
    void equivalentInflightLookupIsShared() throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        HostIdentity identities = new HostIdentity(() -> 0, 100, 10, (key, settings) -> {
            lookups.incrementAndGet();
            entered.countDown();
            try { release.await(2, TimeUnit.SECONDS); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
            return "shared";
        });
        try (var workers = Executors.newFixedThreadPool(2)) {
            var first = workers.submit(() -> identities.resolve(key("lan", "AA"), null));
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            var second = workers.submit(() -> identities.resolve(key("lan", "AA"), null));
            release.countDown();
            assertEquals("shared", first.get(2, TimeUnit.SECONDS));
            assertEquals("shared", second.get(2, TimeUnit.SECONDS));
        }
        assertEquals(1, lookups.get());
    }

    @Test
    void negativeEntryRetriesAndThenCachesSuccess() {
        AtomicLong now = new AtomicLong();
        AtomicInteger lookups = new AtomicInteger();
        HostIdentity identities = new HostIdentity(now::get, 100, 10,
                (key, settings) -> lookups.incrementAndGet() == 1 ? "" : "recovered");
        assertEquals("", identities.resolve(key("lan", "AA"), null));
        now.set(9);
        assertEquals("", identities.resolve(key("lan", "AA"), null));
        now.set(10);
        assertEquals("recovered", identities.resolve(key("lan", "AA"), null));
        now.set(50);
        assertEquals("recovered", identities.resolve(key("lan", "AA"), null));
        assertEquals(2, lookups.get());
    }

    private static HostIdentity.Key key(String scope, String mac) {
        return new HostIdentity.Key(scope, "{nic}", 7, "192.168.1.10", List.of("192.168.1.1"),
                "192.168.1.20", mac, true);
    }
}
