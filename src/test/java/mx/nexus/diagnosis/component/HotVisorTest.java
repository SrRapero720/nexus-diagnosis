package mx.nexus.diagnosis.component;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Hop;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

// IMPACTO POR SALTO: MEDIAS DE TRES ECOS, SALTO ANTERIOR QUE RESPONDIO, SALTOS MUDOS Y MAXIMO DE LA RONDA.
class HotVisorTest {
    private static HotVisor.Target target(int leg, int n) {
        return new HotVisor.Target(leg, "", new Hop(n, Ip.parse("192.0.2." + n), "", ""), 7, Ip.parse("192.0.2.100"));
    }

    private static HotVisor.Sample sample(int leg, int n, double mean) {
        return new HotVisor.Sample(target(leg, n), mean);
    }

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
    void everyLegRestartsTheChainButSharesTheRoundMaximum() {
        List<HotVisor.Row> rows = HotVisor.rows(List.of(sample(0, 1, 30), sample(0, 2, 40), sample(1, 1, 3), sample(1, 2, 5)));
        assertEquals(3, rows.get(2).added(), 1e-9, "the tunnel does not subtract the carrier latency");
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
    void hopMeanAveragesOnlyTheRepliesOfItsThreeProbes() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            AtomicInteger calls = new AtomicInteger();
            List<HotVisor.Sample> samples = HotVisor.measure(List.of(target(0, 1)), 500, pool, () -> true, (item, timeout) -> {
                assertEquals(500, timeout);
                return new double[]{4, -1, 8}[calls.getAndIncrement() % 3];
            });
            assertEquals(6, samples.get(0).mean(), 1e-9);
            samples = HotVisor.measure(List.of(target(0, 2)), 500, pool, () -> true, (item, timeout) -> -1);
            assertTrue(samples.get(0).silent(), "no replies in the three probes means a silent hop");
        } finally { pool.shutdownNow(); }
    }

    @Test
    void roundSendsExactlyThreeProbesPerHopAndHonoursThePoolBound() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            AtomicInteger running = new AtomicInteger(), peak = new AtomicInteger(), probes = new AtomicInteger();
            List<HotVisor.Target> targets = new ArrayList<>();
            for (int n = 1; n <= 12; n++) targets.add(target(0, n));
            HotVisor.measure(targets, 100, pool, () -> true, (item, timeout) -> {
                probes.incrementAndGet();
                peak.accumulateAndGet(running.incrementAndGet(), Math::max);
                try { Thread.sleep(5); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                running.decrementAndGet();
                return 1;
            });
            assertEquals(36, probes.get());
            assertTrue(peak.get() <= 3, "concurrency " + peak.get());
        } finally { pool.shutdownNow(); }
    }

    @Test
    void staleRoundStopsSendingProbes() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            AtomicInteger probes = new AtomicInteger();
            HotVisor.measure(List.of(target(0, 1)), 100, pool, () -> probes.get() < 1, (item, timeout) -> {
                probes.incrementAndGet();
                return 1;
            });
            assertEquals(1, probes.get());
        } finally { pool.shutdownNow(); }
    }

    @Test
    void targetsKeepVpnLegsWithTheirEgressAndSkipUnansweredHops() {
        Hop router = new Hop(1, Ip.parse("192.168.0.1"), "router", "1 ms"), tunnel = new Hop(1, Ip.parse("10.8.0.1"), "", "9 ms");
        List<Traceroute.Leg> legs = List.of(
                new Traceroute.Leg("carrier", "ONT → VPN", Ip.parse("203.0.113.1"), 20, Ip.parse("192.168.0.72"), List.of(router, new Hop(2, null, "", "")), ""),
                new Traceroute.Leg("tunnel", "VPN → destino", Ip.parse("1.1.1.1"), 52, Ip.parse("10.8.0.2"), List.of(tunnel), ""));
        List<HotVisor.Target> targets = HotVisor.targets(legs);
        assertEquals(2, targets.size());
        assertEquals(new HotVisor.Target(0, "ONT → VPN", router, 20, Ip.parse("192.168.0.72")), targets.get(0));
        assertEquals(new HotVisor.Target(1, "VPN → destino", tunnel, 52, Ip.parse("10.8.0.2")), targets.get(1));
        assertEquals("", HotVisor.targets(List.of(legs.get(1))).getFirst().label(), "single-leg traces need no header");
    }
}
