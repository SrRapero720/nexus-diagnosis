package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicIntegerArray;

import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static org.junit.jupiter.api.Assertions.*;

class TracerouteTimingTest {
    private static final IcmpEcho.Reply LOST = new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, 0);
    private int dnsMs;

    @BeforeEach
    void shortTimeouts() {
        dnsMs = TIMEOUTS.dnsMs;
        TIMEOUTS.dnsMs = 100;
    }

    @AfterEach
    void restoreTimeouts() {
        TIMEOUTS.dnsMs = dnsMs;
    }

    private static List<List<Hop>> trace(int maxHops, boolean resolveNames, Traceroute.Probe probe,
                                         java.util.function.Function<String, String> reverse) throws Exception {
        List<List<Hop>> updates = new ArrayList<>();
        Traceroute.trace("trace.test", maxHops, resolveNames, false, 100, snapshot -> { synchronized (updates) { updates.add(snapshot); } },
                (host, ipv6) -> InetAddress.getLoopbackAddress(), probe, reverse);
        return updates;
    }

    @Test
    void thirdProbeCanRecoverAHopAndEachHopKeepsThreeTimings() throws Exception {
        AtomicIntegerArray calls = new AtomicIntegerArray(3);
        List<List<Hop>> updates = trace(2, false, (address, ttl, timeout) -> {
            assertEquals(100, timeout, "the caller's probe wait is used, not the configured one");
            int sample = calls.incrementAndGet(ttl);
            return new IcmpEcho.Reply(sample < 3 ? 11010 : ttl == 2 ? 0 : 11013, sample < 3 ? null : address, 2);
        }, ip -> "");
        assertEquals(3, calls.get(1));
        assertEquals(3, calls.get(2));
        List<Hop> hops = updates.getLast();
        assertEquals(2, hops.size());
        assertTrue(hops.stream().allMatch(Hop::ok));
        assertTrue(hops.stream().allMatch(Hop::complete));
        assertTrue(hops.stream().allMatch(hop -> hop.ms().startsWith("* · * · ")));
        assertTrue(updates.stream().anyMatch(snapshot -> snapshot.stream().anyMatch(hop -> !hop.complete())),
                "partial tuples are published while the hop is still measuring");
    }

    @Test
    void reachingTheDestinationDropsTheHopsLaunchedBeyondIt() throws Exception {
        List<List<Hop>> updates = trace(30, false, (address, ttl, timeout) -> new IcmpEcho.Reply(ttl == 3 ? 0 : 11013, address, 1), ip -> "");
        List<Hop> hops = updates.getLast();
        assertEquals(3, hops.size(), "the window launched more TTLs but only those up to the destination remain");
        assertTrue(hops.stream().allMatch(Hop::complete));
        assertTrue(updates.stream().noneMatch(snapshot -> snapshot.stream().filter(hop -> !hop.complete()).count() > Traceroute.WINDOW),
                "never more hops measuring at once than the sliding window");
    }

    @Test
    void aSilentRunAsWideAsTheWindowEndsTheTraceAndSilentGapsInsideDoNot() throws Exception {
        long start = System.nanoTime();
        List<Hop> silent = trace(30, false, (address, ttl, timeout) -> LOST, ip -> "").getLast();
        assertEquals(Traceroute.WINDOW, silent.size(), "a destination that never answers stops after one silent window");
        assertTrue(silent.stream().allMatch(hop -> hop.complete() && !hop.ok()));
        assertTrue((System.nanoTime() - start) / 1_000_000L < 2_000, "no wait for the thirty TTLs");

        List<Hop> gap = trace(30, false, (address, ttl, timeout) -> ttl >= 2 && ttl <= 5 ? LOST
                : new IcmpEcho.Reply(ttl == 7 ? 0 : 11013, address, 1), ip -> "").getLast();
        assertEquals(7, gap.size(), "four silent hops followed by answers do not end the trace");
        assertTrue(gap.get(6).ok());
    }

    @Test
    void stuckReverseDnsDoesNotHideSuccessfulHopsOrFreezeTraceOrPublishAfterTheEnd() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        List<List<Hop>> updates;
        try {
            long start = System.nanoTime();
            updates = trace(2, true, (address, ttl, timeout) -> new IcmpEcho.Reply(ttl == 2 ? 0 : 11013, address, 1), ip -> {
                while (release.getCount() != 0) {
                    try { release.await(); } catch (InterruptedException ignored) {}
                }
                return "late name";
            });
            assertTrue((System.nanoTime() - start) / 1_000_000L < 800);
            List<Hop> hops = updates.getLast();
            assertEquals(2, hops.size());
            assertTrue(hops.stream().allMatch(Hop::ok));
            assertTrue(hops.stream().allMatch(hop -> hop.host().isEmpty()));
        } finally {
            release.countDown();
        }
        int published = updates.size();
        Thread.sleep(150);
        assertEquals(published, updates.size(), "a name resolved after the final snapshot is never published");
    }

    @Test
    void aConsumerFailureAbortsTheTraceOnTheCallerThread() {
        CancellationException stale = assertThrows(CancellationException.class, () -> Traceroute.trace("trace.test", 30, false, false, 100,
                snapshot -> { if (snapshot.stream().anyMatch(Hop::ok)) throw new CancellationException("map is stale"); },
                (host, ipv6) -> InetAddress.getLoopbackAddress(), (address, ttl, timeout) -> new IcmpEcho.Reply(11013, address, 1), ip -> ""));
        assertEquals("map is stale", stale.getMessage());
    }

    @Test
    void persistentSpikeAndCarriedLossRaiseWarningsButDeprioritisedRoutersDoNot() {
        List<Hop> hops = List.of(new Hop(1, Ip.parse("192.0.2.1"), "", List.of(1.0, 1.0, 1.0)),
                new Hop(2, Ip.parse("192.0.2.2"), "", List.of(200.0, 210.0, 205.0)),
                new Hop(3, Ip.parse("192.0.2.3"), "", List.of(2.0, 2.0, 2.0)),
                new Hop(4, Ip.parse("192.0.2.4"), "", List.of(-1.0, -1.0, 3.0)),
                new Hop(5, null, "", List.of(-1.0, -1.0, -1.0)),
                new Hop(6, Ip.parse("192.0.2.6"), "", List.of(140.0, -1.0, 145.0)));
        List<Traceroute.Verdict> verdicts = Traceroute.assess(hops);
        assertEquals(State.GOOD, verdicts.get(0).state());
        assertEquals(State.GOOD, verdicts.get(1).state(), "hop 3 proves the rise did not persist");
        assertEquals(State.AMBER, verdicts.get(3).state(), "the loss carries: no later hop answered all three probes");
        assertEquals("posible pérdida de paquetes", verdicts.get(3).reason());
        assertEquals(State.NEUTRAL, verdicts.get(4).state(), "a silent hop is not a loss");
        assertEquals(State.AMBER, verdicts.get(5).state(), "the last hop keeps its own rise");
        assertTrue(verdicts.get(5).reason().startsWith("salto de latencia +14"));

        List<Hop> limited = List.of(hops.get(0), hops.get(3), new Hop(3, Ip.parse("192.0.2.9"), "", List.of(4.0, 4.0, 4.0)));
        assertEquals(State.GOOD, Traceroute.assess(limited).get(1).state(), "a router that rate-limits ICMP is not packet loss");
    }
}
