package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

class LocalLoadTest {
    @Test
    void onlyAssignedPhysicalPrivateOnLinkSubnetsCanReceiveLoad() {
        var ethernet = nic(4, Adapter.Category.ETHERNET, "192.168.4.20", 24);
        var wifi = nic(8, Adapter.Category.WIFI, "10.50.3.20", 23);
        var vpn = nic(9, Adapter.Category.TUNNEL, "192.168.4.75", 24);
        var publicNic = nic(11, Adapter.Category.ETHERNET, "8.8.8.2", 24);
        var carrier = nic(12, Adapter.Category.ETHERNET, "100.64.1.2", 24);
        var routed = nic(13, Adapter.Category.ETHERNET, "192.168.8.20", 24);
        var facts = new Adapter.Snapshot(List.of(ethernet, wifi, vpn, publicNic, carrier, routed), ethernet, List.of(
                route("192.168.4.0", 24, 4), route("10.50.2.0", 23, 8), route("192.168.4.0", 24, 9),
                route("8.8.8.0", 24, 11), route("100.64.1.0", 24, 12),
                new Route(Prefix.parse("192.168.8.0/24"), Ip.parse("192.168.4.1"), 13, 1, false)));
        var plans = LocalLoad.plans(facts);
        assertEquals(List.of(4, 8), plans.stream().map(LocalLoad.Plan::interfaceIndex).toList());
        assertEquals(List.of(Ip.parse("192.168.4.255"), Ip.parse("10.50.3.255")), plans.stream().map(LocalLoad.Plan::broadcast).toList());
        assertTrue(LocalLoad.plans(new Adapter.Snapshot(List.of(ethernet), ethernet, List.of())).isEmpty());
    }

    @Test
    void virtualEthernetCannotQualifyAsPhysicalHardware() {
        var physical = nic(4, Adapter.Category.ETHERNET, "192.168.4.20", 24);
        var virtual = nic(9, Adapter.Category.ETHERNET, "192.168.9.20", 24);
        var facts = new Adapter.Snapshot(List.of(physical, virtual), virtual,
                List.of(route("192.168.4.0", 24, 4), route("192.168.9.0", 24, 9)));
        var filtered = LocalLoad.physical(facts, Set.of(4));
        assertNull(filtered.primary());
        assertEquals(List.of(4), LocalLoad.plans(filtered).stream().map(LocalLoad.Plan::interfaceIndex).toList());
        assertTrue(LocalLoad.plans(LocalLoad.physical(facts, Set.of())).isEmpty());
    }

    @Test
    void stoppingClosesSocketAndDoesNotQueueMoreTraffic() throws Exception {
        var facts = facts();
        var sends = new AtomicInteger();
        var closes = new AtomicInteger();
        var active = new AtomicReference<LocalLoad>();
        try (LocalLoad test = new LocalLoad(() -> facts, plan -> new LocalLoad.Transport() {
            public void send(byte[] packet) {
                assertEquals(1024, packet.length);
                if (sends.incrementAndGet() == 3) active.get().stop();
            }
            public void close() { closes.incrementAndGet(); }
        })) {
            active.set(test);
            var result = test.start(LocalLoad.plans(facts).getFirst(), progress -> {}).get(2, TimeUnit.SECONDS);
            assertEquals(3, result.packets());
            assertEquals(3072, result.bytes());
            assertFalse(test.running());
            assertEquals(1, closes.get());
        }
    }

    @Test
    void sourceLossAbortsBeforeTheNextSecondOfTrafficAndInvalidPlansNeverOpenSocket() throws Exception {
        var facts = facts();
        var sends = new AtomicInteger();
        var opened = new AtomicInteger();
        var current = new AtomicReference<>(facts);
        try (LocalLoad test = new LocalLoad(current::get, plan -> {
            opened.incrementAndGet();
            return new LocalLoad.Transport() {
                public void send(byte[] packet) {
                    sends.incrementAndGet();
                    current.set(new Adapter.Snapshot(List.of(), null, List.of()));
                }
                public void close() {}
            };
        })) {
            var plan = LocalLoad.plans(facts).getFirst();
            var result = test.start(plan, LocalLoad.Level.LOW, progress -> {}).get(3, TimeUnit.SECONDS);
            assertTrue(result.packets() <= 27, "Traffic must stop at the first 100 ms source recheck");
            assertTrue(result.detail().contains("cambió"));
            assertThrows(IllegalArgumentException.class, () -> test.start(plan, progress -> {}));
            assertEquals(1, opened.get());
        }
    }

    @Test
    void transportFailureIsReportedAndResourcesClose() throws Exception {
        var facts = facts();
        var closed = new AtomicInteger();
        try (LocalLoad test = new LocalLoad(() -> facts, plan -> new LocalLoad.Transport() {
            public void send(byte[] packet) throws IOException { throw new IOException("driver failure"); }
            public void close() { closed.incrementAndGet(); }
        })) {
            var result = test.start(LocalLoad.plans(facts).getFirst(), progress -> {}).get(2, TimeUnit.SECONDS);
            assertEquals(0, result.packets());
            assertEquals("driver failure", result.detail());
            assertEquals(1, closed.get());
        }
    }

    @Test
    void continuousLoadSurvivesTheOldDeadlineAndIntensityCanChangeWithoutRestart() throws Exception {
        var facts = facts();
        var sends = new AtomicInteger();
        var opens = new AtomicInteger();
        try (LocalLoad test = new LocalLoad(() -> facts, plan -> {
            opens.incrementAndGet();
            return new LocalLoad.Transport() {
                public void send(byte[] packet) { sends.incrementAndGet(); }
                public void close() {}
            };
        })) {
            var result = test.start(LocalLoad.plans(facts).getFirst(), LocalLoad.Level.LOW, progress -> {});
            assertThrows(TimeoutException.class, () -> result.get(11, TimeUnit.SECONDS));
            assertTrue(test.running());
            assertTrue(sends.get() > 0);
            test.level(LocalLoad.Level.MAX);
            assertEquals(2048 * 1024, test.level().bytesPerSecond());
            assertThrows(IllegalStateException.class, () -> test.start(LocalLoad.plans(facts).getFirst(), progress -> {}));
            test.stop();
            assertFalse(result.get(2, TimeUnit.SECONDS).running());
            assertEquals(1, opens.get());
        }
    }

    private static Adapter.Snapshot facts() {
        var nic = nic(4, Adapter.Category.ETHERNET, "192.168.4.20", 24);
        return new Adapter.Snapshot(List.of(nic), nic, List.of(route("192.168.4.0", 24, 4)));
    }

    private static Route route(String prefix, int length, int index) {
        return new Route(new Prefix(Ip.parse(prefix), length), Ip.ANY_V4, index, 1, false);
    }

    private static Adapter nic(int index, Adapter.Category category, String ip, int prefix) {
        return new Adapter("NIC " + index, "", null, "nic-" + index, category, true,
                category == Adapter.Category.TUNNEL ? 23 : category == Adapter.Category.WIFI ? 71 : 6,
                index, index, 1_000_000_000, 1_000_000_000, 1500, 1500, 10, 10, false, null, "",
                List.of(new AssignedIp(Ip.parse(ip), prefix, 4, 0, 0)), List.of(), List.of(), List.of(), null, null, false, false);
    }
}
