package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.data.Hop;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicIntegerArray;

import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static org.junit.jupiter.api.Assertions.*;

class TracerouteTimingTest {
    private int dnsMs, traceHopMs;

    @BeforeEach
    void shortTimeouts() {
        dnsMs = TIMEOUTS.dnsMs;
        traceHopMs = TIMEOUTS.traceHopMs;
        TIMEOUTS.dnsMs = 100;
        TIMEOUTS.traceHopMs = 100;
    }

    @AfterEach
    void restoreTimeouts() {
        TIMEOUTS.dnsMs = dnsMs;
        TIMEOUTS.traceHopMs = traceHopMs;
    }

    @Test
    void thirdProbeCanRecoverAHopAndEachHopKeepsThreeTimings() throws Exception {
        AtomicIntegerArray calls = new AtomicIntegerArray(3);
        List<Hop> hops = new ArrayList<>();
        Traceroute.trace("trace.test", 2, false, false, hops::add,
                (host, ipv6) -> InetAddress.getLoopbackAddress(),
                (address, ttl, timeout) -> {
                    int sample = calls.incrementAndGet(ttl);
                    return new IcmpEcho.Reply(sample < 3 ? 11010 : ttl == 2 ? 0 : 11013, sample < 3 ? null : address, 2);
                }, ip -> "");
        assertEquals(3, calls.get(1));
        assertEquals(3, calls.get(2));
        assertEquals(2, hops.size());
        assertTrue(hops.stream().allMatch(Hop::ok));
        assertTrue(hops.stream().allMatch(hop -> hop.ms().startsWith("* · * · ")));
    }

    @Test
    void stuckReverseDnsDoesNotHideSuccessfulHopsOrFreezeTrace() throws Exception {
        List<Hop> hops = new ArrayList<>();
        CountDownLatch release = new CountDownLatch(1);
        try {
            long start = System.nanoTime();
            Traceroute.trace("trace.test", 2, true, false, hops::add,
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
            assertTrue(hops.stream().allMatch(Hop::ok));
            assertTrue(hops.stream().allMatch(hop -> hop.host().isEmpty()));
        } finally {
            release.countDown();
        }
    }
}
