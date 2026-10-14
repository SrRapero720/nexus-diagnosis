package mx.nexus.diagnosis.component;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

// IMPACTO POR SALTO: MEDIAS DE TRES SONDAS TTL, VISIBILIDAD POR ECO DIRECTO, SALTO ANTERIOR, MUDOS Y MAXIMO DE RONDA.
class HotVisorTest {
    private static final Ip DESTINATION = Ip.parse("198.51.100.1");

    private static HotVisor.Target target(int leg, int n) {
        return new HotVisor.Target(leg, new Hop(n, Ip.parse("192.0.2." + n), "", List.of(1.0)), DESTINATION, 7, Ip.parse("192.0.2.100"));
    }

    private static HotVisor.Sample sample(int leg, int n, double mean) {
        return new HotVisor.Sample(target(leg, n), mean, true, false);
    }

    private static IcmpEcho.Reply expired(HotVisor.Target target, double ms) {
        return new IcmpEcho.Reply(11013, target.hop().ip().inet(), ms);
    }

    private static final IcmpEcho.Reply LOST = new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, 0);

    @Test
    void addedLatencyIsTheRiseOverThePreviousRespondingHopAndNeverNegative() {
        List<HotVisor.Row> rows = HotVisor.rows(List.of(sample(0, 1, 2), sample(0, 2, 12), sample(0, 3, 8), sample(0, 4, 20)));
        assertEquals(2, rows.get(0).added(), 1e-9, "the first responding hop carries its own mean");
        assertEquals(10, rows.get(1).added(), 1e-9);
        assertEquals(0, rows.get(2).added(), 1e-9, "a faster hop adds nothing");
        assertEquals(12, rows.get(3).added(), 1e-9, "compared with the previous hop, not the maximum so far");
    }

    @Test
    void silentHopsAreSkippedWhenLookingForThePreviousHopAndNeverHighlighted() {
        List<HotVisor.Row> rows = HotVisor.rows(List.of(sample(0, 1, 5), sample(0, 2, Double.NaN), sample(0, 3, 9)));
        assertTrue(rows.get(1).silent());
        assertTrue(Double.isNaN(rows.get(1).added()));
        assertEquals(0.0, rows.get(1).ratio());
        assertFalse(rows.get(1).peak());
        assertEquals(4, rows.get(2).added(), 1e-9, "the silent hop is not the reference");
        assertEquals(0.8, rows.get(2).ratio(), 1e-9);
        assertTrue(rows.get(0).peak());
    }

    @Test
    void ratioIsRelativeToTheRoundMaximumAndOnlyTheLargestIsHighlighted() {
        List<HotVisor.Row> rows = HotVisor.rows(List.of(sample(0, 1, 1), sample(0, 2, 11), sample(0, 3, 16)));
        assertEquals(0.1, rows.get(0).ratio(), 1e-9);
        assertEquals(1.0, rows.get(1).ratio(), 1e-9);
        assertEquals(0.5, rows.get(2).ratio(), 1e-9);
        assertEquals(List.of(false, true, false), rows.stream().map(HotVisor.Row::peak).toList());
    }

    @Test
    void vpnLegsFormOneTrajectoryAndTheTunnelSubtractsTheCarrierLatency() {
        List<HotVisor.Row> rows = HotVisor.rows(List.of(sample(0, 1, 30), sample(0, 2, 40), sample(1, 1, 43), sample(1, 2, 45)));
        assertEquals(3, rows.get(2).added(), 1e-9, "the first tunnel hop adds only its rise over the VPN endpoint");
        assertEquals(30, rows.get(0).added(), 1e-9);
        assertTrue(rows.get(0).peak());
        assertEquals(0.1, rows.get(2).ratio(), 1e-9);
    }

    @Test
    void roundWithoutMeasurableImpactHasNoHighlight() {
        List<HotVisor.Row> rows = HotVisor.rows(List.of(sample(0, 1, 0), sample(0, 2, Double.NaN)));
        assertTrue(rows.stream().noneMatch(HotVisor.Row::peak));
        assertTrue(rows.stream().allMatch(row -> row.ratio() == 0));
    }

    @Test
    void hopMeanAveragesOnlyTheTtlRepliesFromTheExpectedAddress() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            AtomicInteger calls = new AtomicInteger();
            List<HotVisor.Sample> samples = HotVisor.measure(List.of(target(0, 1)), 500, pool, () -> true, (item, ttl, timeout) -> {
                assertEquals(500, timeout);
                assertEquals(1, ttl, "the controlled trace probes the hop's own TTL");
                double ms = new double[]{4, -1, 8}[calls.getAndIncrement() % 3];
                return ms < 0 ? LOST : expired(item, ms);
            }, (item, timeout) -> 2);
            assertEquals(6, samples.get(0).mean(), 1e-9);
            assertTrue(samples.get(0).visible());
            assertFalse(samples.get(0).changed());
            samples = HotVisor.measure(List.of(target(0, 2)), 500, pool, () -> true, (item, ttl, timeout) -> LOST, (item, timeout) -> -1);
            assertTrue(samples.get(0).silent(), "no TTL replies in the three probes means a silent hop");
            assertFalse(samples.get(0).visible(), "no direct echo reply means a restricted hop");
        } finally { pool.shutdownNow(); }
    }

    @Test
    void aReplyFromAnotherAddressAtTheSameTtlIsARouteChangeNotAMeasurement() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            InetAddress other = Ip.parse("192.0.2.200").inet();
            List<HotVisor.Sample> samples = HotVisor.measure(List.of(target(0, 1)), 100, pool, () -> true,
                    (item, ttl, timeout) -> new IcmpEcho.Reply(11013, other, 3), (item, timeout) -> 1);
            assertTrue(samples.get(0).silent());
            assertTrue(samples.get(0).changed());
            assertTrue(samples.get(0).visible(), "direct visibility is independent of the TTL mismatch");
        } finally { pool.shutdownNow(); }
    }

    @Test
    void roundSendsThreeTtlProbesAndUpToThreeEchoesPerHopAndHonoursThePoolBound() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            AtomicInteger running = new AtomicInteger(), peak = new AtomicInteger(), probes = new AtomicInteger(), echoes = new AtomicInteger();
            List<HotVisor.Target> targets = new ArrayList<>();
            for (int n = 1; n <= 12; n++) targets.add(target(0, n));
            HotVisor.measure(targets, 100, pool, () -> true, (item, ttl, timeout) -> {
                probes.incrementAndGet();
                peak.accumulateAndGet(running.incrementAndGet(), Math::max);
                try { Thread.sleep(5); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                running.decrementAndGet();
                return expired(item, 1);
            }, (item, timeout) -> {
                echoes.incrementAndGet();
                return -1;
            });
            assertEquals(36, probes.get());
            assertEquals(36, echoes.get(), "a restricted hop receives all three echoes before giving up");
            assertTrue(peak.get() <= 3, "concurrency " + peak.get());
        } finally { pool.shutdownNow(); }
    }

    @Test
    void firstEchoReplyEndsTheVisibilityCheck() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            AtomicInteger echoes = new AtomicInteger();
            List<HotVisor.Sample> samples = HotVisor.measure(List.of(target(0, 1)), 100, pool, () -> true,
                    (item, ttl, timeout) -> expired(item, 1), (item, timeout) -> echoes.incrementAndGet() == 1 ? 2 : -1);
            assertEquals(1, echoes.get());
            assertTrue(samples.get(0).visible());
        } finally { pool.shutdownNow(); }
    }

    @Test
    void staleRoundStopsSendingProbes() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            AtomicInteger probes = new AtomicInteger();
            HotVisor.measure(List.of(target(0, 1)), 100, pool, () -> probes.get() < 1, (item, ttl, timeout) -> {
                probes.incrementAndGet();
                return expired(item, 1);
            }, (item, timeout) -> {
                probes.incrementAndGet();
                return 1;
            });
            assertTrue(probes.get() <= 2, "each task sends at most one probe before noticing the stale round");
        } finally { pool.shutdownNow(); }
    }

    @Test
    void targetsChainVpnLegsWithTheirEgressAndDestinationAndSkipUnansweredHops() {
        Hop router = new Hop(1, Ip.parse("192.168.0.1"), "router", List.of(1.0)), tunnel = new Hop(1, Ip.parse("10.8.0.1"), "", List.of(9.0));
        List<Traceroute.Leg> legs = List.of(
                new Traceroute.Leg("carrier", "ONT → VPN", Ip.parse("203.0.113.1"), 20, Ip.parse("192.168.0.72"), List.of(router, new Hop(2, null, "", List.of(-1.0, -1.0, -1.0))), ""),
                new Traceroute.Leg("tunnel", "VPN → destino", Ip.parse("1.1.1.1"), 52, Ip.parse("10.8.0.2"), List.of(tunnel), ""));
        List<HotVisor.Target> targets = HotVisor.targets(legs);
        assertEquals(2, targets.size());
        assertEquals(new HotVisor.Target(0, router, Ip.parse("203.0.113.1"), 20, Ip.parse("192.168.0.72")), targets.get(0));
        assertEquals(new HotVisor.Target(1, tunnel, Ip.parse("1.1.1.1"), 52, Ip.parse("10.8.0.2")), targets.get(1));
    }
}
