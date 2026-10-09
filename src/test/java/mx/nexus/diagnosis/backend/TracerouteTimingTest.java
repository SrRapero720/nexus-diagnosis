package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicIntegerArray;

import static mx.nexus.diagnosis.config.Timing.DNS_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.TRACE_TIMEOUT;
import static org.junit.jupiter.api.Assertions.*;

class TracerouteTimingTest {
    @Test
    void thirdProbeCanRecoverAHopAndEachHopKeepsThreeTimings() throws Exception {
        Settings config = Settings.get().copy();
        config.timing(TRACE_TIMEOUT, 100);
        AtomicIntegerArray calls = new AtomicIntegerArray(3);
        List<Traceroute.Hop> hops = new ArrayList<>();
        Traceroute.trace("trace.test", 2, false, false, config, hops::add,
                (host, ipv6) -> InetAddress.getLoopbackAddress(),
                (address, ttl, timeout) -> {
                    int sample = calls.incrementAndGet(ttl);
                    return new IcmpEcho.Reply(sample < 3 ? 11010 : ttl == 2 ? 0 : 11013, sample < 3 ? null : address, 2);
                }, ip -> "");
        assertEquals(3, calls.get(1));
        assertEquals(3, calls.get(2));
        assertEquals(2, hops.size());
        assertTrue(hops.stream().allMatch(Traceroute.Hop::ok));
        assertTrue(hops.stream().allMatch(hop -> hop.ms().startsWith("* · * · ")));
    }

    @Test
    void stuckReverseDnsDoesNotHideSuccessfulHopsOrFreezeTrace() throws Exception {
        Settings config = Settings.get().copy();
        config.timing(DNS_TIMEOUT, 100);
        config.timing(TRACE_TIMEOUT, 100);
        List<Traceroute.Hop> hops = new ArrayList<>();
        CountDownLatch release = new CountDownLatch(1);
        try {
            long start = System.nanoTime();
            Traceroute.trace("trace.test", 2, true, false, config, hops::add,
                    (host, ipv6) -> InetAddress.getLoopbackAddress(),
                    (address, ttl, timeout) -> new IcmpEcho.Reply(ttl == 2 ? 0 : 11013, address, 1),
                    ip -> {
                        while (release.getCount() != 0) {
                            try { release.await(); } catch (InterruptedException ignored) {}
                        }
                        return "late name";
                    });
            assertTrue((System.nanoTime() - start) / 1_000_000L < 800);
            assertEquals(2, hops.size());
            assertTrue(hops.stream().allMatch(Traceroute.Hop::ok));
            assertTrue(hops.stream().allMatch(hop -> hop.host().isEmpty()));
        } finally {
            release.countDown();
        }
    }
}
