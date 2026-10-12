package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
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
                key -> key.scope() + '-' + key.mac().text().substring(15) + '-' + lookups.incrementAndGet());
        assertEquals("lan-a-AA-1", identities.resolve(key("lan-a", "AA")));
        assertEquals("lan-b-AA-2", identities.resolve(key("lan-b", "AA")));
        assertEquals("lan-a-BB-3", identities.resolve(key("lan-a", "BB")));
        assertEquals("lan-a-AA-1", identities.resolve(key("lan-a", "AA")));
        assertEquals(3, lookups.get());
    }

    @Test
    void equivalentInflightLookupIsShared() throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        HostIdentity identities = new HostIdentity(() -> 0, 100, 10, key -> {
            lookups.incrementAndGet();
            entered.countDown();
            try { release.await(2, TimeUnit.SECONDS); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
            return "shared";
        });
        try (var workers = Executors.newFixedThreadPool(2)) {
            var first = workers.submit(() -> identities.resolve(key("lan", "AA")));
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            var second = workers.submit(() -> identities.resolve(key("lan", "AA")));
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
                key -> lookups.incrementAndGet() == 1 ? "" : "recovered");
        assertEquals("", identities.resolve(key("lan", "AA")));
        now.set(9);
        assertEquals("", identities.resolve(key("lan", "AA")));
        now.set(10);
        assertEquals("recovered", identities.resolve(key("lan", "AA")));
        now.set(50);
        assertEquals("recovered", identities.resolve(key("lan", "AA")));
        assertEquals(2, lookups.get());
    }

    // LA ETIQUETA ES EL ULTIMO OCTETO DE UNA MAC UNICAST ADMINISTRADA LOCALMENTE
    private static HostIdentity.Key key(String scope, String octet) {
        return new HostIdentity.Key(scope, "{nic}", 7, Ip.parse("192.168.1.10"), List.of(Ip.parse("192.168.1.1")),
                Ip.parse("192.168.1.20"), Mac.parse("02:00:00:00:00:" + octet), true);
    }
}
