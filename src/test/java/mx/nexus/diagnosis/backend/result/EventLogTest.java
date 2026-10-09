package mx.nexus.diagnosis.backend.result;

import mx.nexus.diagnosis.backend.result.EventLog.Kind;
import mx.nexus.diagnosis.report.State;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class EventLogTest {
    @Test
    void stoppingOneProbeKeepsTheOtherSymptomsActive() {
        EventLog log = new EventLog();
        observe(log, "internet", Kind.INTERNET, State.BAD, 1000);
        observe(log, "ping", Kind.PING, State.AMBER, 1100);
        assertEquals(1, log.entries().size());
        log.stop("ping", 2000, "target changed");
        assertEquals(2, log.entries().size());
        assertEquals(1, log.entries().stream().filter(EventLog.Entry::active).count());
        assertTrue(log.entries().stream().anyMatch(entry -> !entry.active() && entry.detail().contains("target changed")));
        observe(log, "ping", Kind.PING, State.GOOD, 2200);
        log.settle(100_000);
        assertTrue(log.entries().stream().noneMatch(entry -> entry.state() == State.GOOD));
        observe(log, "internet", Kind.INTERNET, State.GOOD, 101_000);
        log.settle(200_000);
        assertEquals(1, log.entries().stream().filter(entry -> entry.state() == State.GOOD).count());
    }

    @Test
    void lateGatewayCauseMergesTheCascadeAndWaitsForEveryRecovery() {
        EventLog log = new EventLog();
        log.correlation(2000);
        observe(log, "ping", Kind.PING, State.AMBER, 1000);
        observe(log, "dns:1", Kind.DNS, State.BAD, 1200);
        observe(log, "internet", Kind.INTERNET, State.BAD, 1500);
        observe(log, "gateway", Kind.GATEWAY, State.BAD, 1800);
        assertEquals(1, log.entries().size());
        var failure = log.entries().getFirst();
        assertEquals(4, failure.symptoms());
        assertEquals(1000, failure.at());
        assertEquals(State.BAD, failure.state());

        observe(log, "gateway", Kind.GATEWAY, State.GOOD, 3000);
        observe(log, "internet", Kind.INTERNET, State.NEUTRAL, 4000);
        log.settle(10_000);
        assertEquals(1, log.entries().size());
        observe(log, "internet", Kind.INTERNET, State.GOOD, 11_000);
        observe(log, "dns:1", Kind.DNS, State.GOOD, 12_000);
        observe(log, "ping", Kind.PING, State.GOOD, 13_000);
        log.settle(14_999);
        assertEquals(1, log.entries().size());
        log.settle(15_000);
        assertEquals(2, log.entries().size());
        var solution = log.entries().getFirst();
        assertEquals(State.GOOD, solution.state());
        assertEquals(12_000, solution.durationMs());
        assertEquals(failure.id(), solution.incidentId());
        assertFalse(log.entries().getLast().active());
    }

    @Test
    void repeatedFailuresAndBriefRepliesRemainOneIncident() {
        EventLog log = new EventLog();
        observe(log, "ping", Kind.PING, State.AMBER, 1000);
        observe(log, "ping", Kind.PING, State.GOOD, 2000);
        observe(log, "ping", Kind.PING, State.AMBER, 3000);
        for (int i = 4; i < 100; i++) observe(log, "ping", Kind.PING, State.AMBER, i * 1000L);
        log.settle(200_000);
        assertEquals(1, log.entries().size());
        assertEquals(1000, log.entries().getFirst().at());
        assertTrue(log.entries().getFirst().active());
    }

    @Test
    void healthyBaselineUnknownAndStaleSamplesNeverCreateRecoveries() {
        EventLog log = new EventLog();
        observe(log, "internet", Kind.INTERNET, State.GOOD, 1000);
        assertTrue(log.entries().isEmpty());
        observe(log, "internet", Kind.INTERNET, State.BAD, 3000);
        observe(log, "internet", Kind.INTERNET, State.GOOD, 2000);
        observe(log, "internet", Kind.INTERNET, State.NEUTRAL, 4000);
        log.settle(100_000);
        assertEquals(1, log.entries().size());
        assertTrue(log.entries().getFirst().active());
        log.reset(110_000, "test configuration");
        log.settle(200_000);
        assertEquals(1, log.entries().size());
        assertFalse(log.entries().getFirst().active());
        assertTrue(log.entries().getFirst().detail().contains("test configuration"));
    }

    @Test
    void ongoingCauseAbsorbsLaterSymptomsButNotAnOlderIndependentFailure() {
        EventLog log = new EventLog();
        log.correlation(2000);
        observe(log, "old-dns", Kind.DNS, State.BAD, 1000);
        observe(log, "gateway", Kind.GATEWAY, State.BAD, 10_000);
        observe(log, "gateway", Kind.GATEWAY, State.BAD, 19_000);
        observe(log, "ping", Kind.PING, State.AMBER, 20_000);
        assertEquals(2, log.entries().size());
        assertEquals(2, log.entries().getFirst().symptoms());
    }

    @Test
    void positiveInternetEvidencePreventsGatewayAttribution() {
        EventLog log = new EventLog();
        observe(log, "ping", Kind.PING, State.AMBER, 1000);
        observe(log, "internet", Kind.INTERNET, State.GOOD, 1100);
        observe(log, "gateway", Kind.GATEWAY, State.BAD, 1200);
        assertEquals(2, log.entries().size());
    }

    @Test
    void historyIsBoundedAndNewestFirst() {
        EventLog log = new EventLog();
        log.correlation(1500);
        for (int i = 0; i < 400; i++) {
            long at = 1 + i * 10_000L;
            observe(log, "ping", Kind.PING, State.AMBER, at);
            observe(log, "ping", Kind.PING, State.GOOD, at + 1000);
            log.settle(at + 3000);
        }
        assertEquals(EventLog.LIMIT, log.entries().size());
        assertEquals(800, log.entries().getFirst().id());
        assertEquals(501, log.entries().getLast().id());
    }

    @Test
    void recoveryUsesTheLatestMeasurementWhenCallbacksArriveOutOfOrder() {
        EventLog log = new EventLog();
        log.correlation(1500);
        observe(log, "gateway", Kind.GATEWAY, State.BAD, 1000);
        observe(log, "internet", Kind.INTERNET, State.BAD, 1500);
        observe(log, "internet", Kind.INTERNET, State.GOOD, 10_000);
        observe(log, "gateway", Kind.GATEWAY, State.GOOD, 9000);
        log.settle(20_000);
        assertEquals(10_000, log.entries().getFirst().at());
        assertEquals(9000, log.entries().getFirst().durationMs());
    }

    private static void observe(EventLog log, String key, Kind kind, State state, long at) {
        log.observe(key, kind, state, kind.name() + " failed", kind.name() + " recovered", key + " at " + at, at);
    }
}
