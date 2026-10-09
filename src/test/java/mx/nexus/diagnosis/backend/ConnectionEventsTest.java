package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.DnsAggregate;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.LanAnomalies;
import mx.nexus.diagnosis.report.State;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ConnectionEventsTest {
    @Test
    void newPingDestinationDoesNotRecoverOrInheritThePreviousFailure() {
        ConnectionEvents events = new ConnectionEvents();
        events.ping(0, "192.168.1.2", new PingProbe.Result("192.168.1.2", -1, true, true), 1000, 1000);
        events.resetPing(2000);
        events.ping(0, "192.168.1.3", new PingProbe.Result("192.168.1.3", 2, true, true), 1000, 3000);
        events.log().settle(100_000);
        assertEquals(1, events.log().entries().size());
        assertFalse(events.log().entries().getFirst().active());
        assertEquals(State.AMBER, events.log().entries().getFirst().state());
        events.ping(0, "192.168.1.3", new PingProbe.Result("192.168.1.3", -1, true, true), 1000, 101_000);
        var failure = events.log().entries().getFirst();
        assertTrue(failure.detail().contains("192.168.1.3"));
        assertTrue(failure.detail().contains("1 paquetes sin respuesta"));
        assertFalse(failure.detail().contains("192.168.1.2"));
    }

    @Test
    void ipv4OnlySuccessIsNotAnInternetFailureAndUnknownDoesNotRepairIpv6() {
        ConnectionEvents events = new ConnectionEvents();
        events.internet(0, eye(true, false, false), 1000);
        assertTrue(events.log().entries().isEmpty());
        events.internet(0, eye(true, false, true), 2000);
        assertEquals(State.AMBER, events.log().entries().getFirst().state());
        events.internet(0, eye(true, false, false), 3000);
        events.log().settle(100_000);
        assertEquals(1, events.log().entries().size());
        events.internet(0, eye(true, true, true), 101_000);
        events.log().settle(200_000);
        assertEquals(State.GOOD, events.log().entries().getFirst().state());
    }

    @Test
    void onlyMeasuredPrimaryGatewayFailuresAreRecorded() {
        ConnectionEvents events = new ConnectionEvents();
        events.network(network(), List.of(), 1000);
        long epoch = events.epoch();
        events.gateways(epoch, List.of(new LanMonitor.GatewayCheck(19, "192.168.2.1", 2000,
                new Iphlp.NeighborResolution(true, "", 67))));
        events.gateways(epoch, List.of(new LanMonitor.GatewayCheck(12, "192.168.1.1", 2000,
                new Iphlp.NeighborResolution(false, "", -1))));
        assertTrue(events.log().entries().isEmpty());
        events.gateways(epoch, List.of(new LanMonitor.GatewayCheck(12, "192.168.1.1", 3000,
                new Iphlp.NeighborResolution(true, "", 67))));
        assertEquals(1, events.log().entries().size());
        assertTrue(events.log().entries().getFirst().detail().contains("192.168.1.1"));
    }

    @Test
    void ipv6GatewayFailureIsMeasuredByNdpIndependently() {
        ConnectionEvents events = new ConnectionEvents();
        events.network(networkV6(), List.of(), 1000);
        events.gateways(events.epoch(), List.of(new LanMonitor.GatewayCheck(12, "fe80::1", 2000,
                new Iphlp.NeighborResolution(true, "", 67))));

        var failure = events.log().entries().getFirst();
        assertTrue(failure.title().contains("IPv6"));
        assertTrue(failure.detail().contains("NDP"));
    }

    @Test
    void networkChangeRejectsInFlightResultsAndDisconnectedBaselineIsAnEvent() {
        ConnectionEvents events = new ConnectionEvents();
        events.network(network(), List.of(), 1000);
        long stale = events.epoch();
        events.network(new AdapterFacts.Snapshot(List.of(), null, List.of()), List.of(), 2000);
        events.internet(stale, eye(true, true, true), 3000);
        events.log().settle(100_000);
        assertEquals(1, events.log().entries().size());
        assertEquals(State.BAD, events.log().entries().getFirst().state());
        events.configure(Settings.get().copy(), true);
        events.internet(stale, eye(false, false, false), 200_000);
        assertEquals(1, events.log().entries().size());
    }

    @Test
    void dnsAndPingLossCarryEndpointsCountsAndMeasuredTimes() {
        ConnectionEvents events = new ConnectionEvents();
        Settings.Resolver resolver = new Settings.Resolver("Test DNS", "192.0.2.53");
        events.dns(0, resolver, "example.test", new DnsAggregate(1, 2, 12, 2, false, false), 2000, 2012, 1000);
        var dns = events.log().entries().getFirst();
        assertEquals(State.AMBER, dns.state());
        assertTrue(dns.detail().contains("192.0.2.53"));
        assertTrue(dns.detail().contains("1/2"));
        assertTrue(dns.detail().contains("2012 ms"));

        events.ping(0, "example.test", new PingProbe.Result("", -1, false, false), 1000, 2000);
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", -1, true, true), 1000, 3000);
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", 12, true, true), 1000, 4000);
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", -1, true, true), 1000, 5000);
        var ping = events.log().entries().getFirst();
        assertTrue(ping.detail().contains("2 paquetes sin respuesta"));
        assertTrue(ping.detail().contains("1 intentos sin envío"));
        assertTrue(ping.detail().contains("example.test (192.0.2.1)"));
        assertEquals(2, events.log().entries().size());
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", 8, true, true), 1000, 6000);
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", 9, true, true), 1000, 7000);
        events.log().settle(100_000);
        assertEquals(2, events.log().entries().size());
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", 10, true, true), 1000, 101_000);
        events.log().settle(200_000);
        assertEquals(State.GOOD, events.log().entries().getFirst().state());
    }

    @Test
    void unavailableIcmpDoesNotClaimLossOrRecovery() {
        ConnectionEvents events = new ConnectionEvents();
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", -1, false, false), 1000, 1000);
        events.ping(0, "example.test", new PingProbe.Result("192.0.2.1", -1, false, false), 1000, 2000);
        events.log().settle(100_000);
        assertEquals(1, events.log().entries().size());
        assertTrue(events.log().entries().getFirst().title().contains("ICMP no disponible"));
        assertTrue(events.log().entries().getFirst().detail().contains("No se envió ICMP"));
        assertEquals(State.AMBER, events.log().entries().getFirst().state());
    }

    @Test
    void lanPressureBecomesATechnicalIncidentAndRecovers() {
        ConnectionEvents events = new ConnectionEvents();
        LanAnomalies warning = new LanAnomalies(1_000, List.of(), null, List.of(traffic(LanAnomalies.Level.WARNING)),
                LanAnomalies.Level.GOOD, "", List.of());
        events.lan(0, warning);

        var incident = events.log().entries().getFirst();
        assertEquals(State.AMBER, incident.state());
        assertTrue(incident.title().contains("capa 2"));
        assertTrue(incident.detail().contains("utilization=95.0/10.0%"));

        LanAnomalies clean = new LanAnomalies(2_000, List.of(), null, List.of(traffic(LanAnomalies.Level.GOOD)),
                LanAnomalies.Level.GOOD, "", List.of());
        events.lan(0, clean);
        events.log().settle(100_000);
        assertTrue(events.log().entries().stream().anyMatch(entry -> entry.state() == State.GOOD));
    }

    private static Eyeballs.Report eye(boolean v4, boolean v6, boolean resolvedV6) {
        Eyeballs.Leg first = new Eyeballs.Leg(true, "192.0.2.1", v4, v4 ? 12 : -1, v4, v4 ? 14 : -1, false);
        Eyeballs.Leg second = new Eyeballs.Leg(resolvedV6, resolvedV6 ? "2001:db8::1" : null, v6, v6 ? 10 : -1,
                v6, v6 ? 15 : -1, false);
        return new Eyeballs.Report(List.of(new Eyeballs.Race("example.test", first, second)), Eyeballs.Verdict.NO_V6,
                v4 ? 12 : -1, v6 ? 10 : -1, v4 ? 1 : 0, v6 ? 1 : 0, resolvedV6 ? 1 : 0, v6);
    }

    private static LanAnomalies.Traffic traffic(LanAnomalies.Level level) {
        return new LanAnomalies.Traffic(12, "Ethernet", 1_000,
                950_000_000, 100_000_000, 100_000, 10_000,
                0, 0, 100, 0, 0, 95.0, 10.0, false, false, false,
                0, 0, 0, 0, 0, 0, 0, 0, 0, level,
                level == LanAnomalies.Level.GOOD ? "Carga normal" : "Saturación entrante");
    }

    private static AdapterFacts.Snapshot network() {
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Test NIC", "00:11:22:33:44:55", "test-guid",
                AdapterFacts.Category.ETHERNET, true, 6, 12, 12, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 25, 25,
                true, "192.168.1.1", "", List.of(new IphlpUnicast("192.168.1.10", 24, 4, 3, 3)), List.of(),
                List.of("192.168.1.1"), List.of(), "192.168.1.1", "", false, false);
        return new AdapterFacts.Snapshot(List.of(nic), nic, List.of(new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 12, 25, false)));
    }

    private static AdapterFacts.Snapshot networkV6() {
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Test NIC", "00:11:22:33:44:55", "test-guid",
                AdapterFacts.Category.ETHERNET, true, 6, 12, 12, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 25, 25,
                true, "192.168.1.1", "", List.of(new IphlpUnicast("192.168.1.10", 24, 4, 3, 3)),
                List.of(new IphlpUnicast("2001:db8::10", 64, 4, 4, 5)), List.of("192.168.1.1"),
                List.of("2001:4860:4860::8888"), "192.168.1.1", "fe80::1", false, false);
        return new AdapterFacts.Snapshot(List.of(nic), nic, List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 12, 25, false),
                new IphlpRoute("::", 0, "fe80::1", 12, 25, false)));
    }
}
