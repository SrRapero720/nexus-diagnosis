package mx.nexus.diagnosis.nativebridge;

import java.util.List;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class Tcpip4199Test {

    @Test
    void parsesStructured4199WithoutUsingLocalizedMessageText() {
        Tcpip4199.Event event = Tcpip4199.parse("""
                <Event><System><EventRecordID>481516</EventRecordID>
                <TimeCreated SystemTime="2026-08-25T18:40:12.0000000Z"/></System>
                <EventData><Data Name="IPAddress">192.168.1.20</Data>
                <Data Name="MacAddress">66-77-88-99-aa-bb</Data></EventData></Event>
                """);

        assertNotNull(event);
        assertEquals(481516, event.recordId());
        assertEquals("192.168.1.20", event.ip());
        assertEquals("66:77:88:99:AA:BB", event.mac());
        assertTrue(event.atMillis() > 0);
    }

    @Test
    void keepsOnlyCurrentLocalUnicastIpv4WithForeignUnicastMac() {
        AdapterFacts.Snapshot adapters = snapshot(4);
        List<Tcpip4199.Observation> result = Tcpip4199.relevant(List.of(
                new Tcpip4199.Event(10, 1, "192.168.1.4", "66:77:88:99:AA:BB"),
                new Tcpip4199.Event(11, 1, "192.168.1.4", "00:11:22:33:44:04"),
                new Tcpip4199.Event(12, 1, "192.168.1.99", "66:77:88:99:AA:BB"),
                new Tcpip4199.Event(13, 1, "224.0.0.1", "66:77:88:99:AA:BB"),
                new Tcpip4199.Event(14, 1, "192.168.1.4", "01:00:5E:00:00:01")), adapters);

        assertEquals(1, result.size());
        Tcpip4199.Observation observation = result.getFirst();
        assertEquals(4, observation.ifIndex());
        assertEquals("192.168.1.4", observation.ip());
        assertEquals("66:77:88:99:AA:BB", observation.foreignMac());
        assertEquals(4, observation.dadState());
    }

    @Test
    void macAndIpv4ValidatorsRejectBroadcastAndMulticast() {
        assertFalse(Tcpip4199.unicastV4("255.255.255.255"));
        assertFalse(Tcpip4199.unicastV4("224.1.2.3"));
        assertFalse(Tcpip4199.validForeignMac("FF:FF:FF:FF:FF:FF", "00:11:22:33:44:55"));
        assertFalse(Tcpip4199.validForeignMac("01:00:5E:00:00:01", "00:11:22:33:44:55"));
    }

    @Test
    void watermarkNeverImportsHistoryAndOnlyAdvancesWithNewEvents() {
        Tcpip4199.Event historical = new Tcpip4199.Event(40, 500, "192.168.1.4", "66:77:88:99:AA:BB");
        Tcpip4199.Watermark first = Tcpip4199.advance(false, 0, 1_000, historical, List.of(historical));
        assertTrue(first.initialized());
        assertEquals(40, first.recordId());
        assertTrue(first.events().isEmpty());

        Tcpip4199.Event duringStartup = new Tcpip4199.Event(41, 1_001, "192.168.1.4", "66:77:88:99:AA:BB");
        Tcpip4199.Event latestStartup = new Tcpip4199.Event(42, 1_002, "192.168.1.4", "66:77:88:99:AA:CC");
        Tcpip4199.Watermark freshFirst = Tcpip4199.advance(false, 0, 1_000, latestStartup,
                List.of(latestStartup, duringStartup, historical));
        assertEquals(List.of(duringStartup, latestStartup), freshFirst.events());

        Tcpip4199.Event newer = new Tcpip4199.Event(43, 1_100, "192.168.1.4", "66:77:88:99:AA:BB");
        Tcpip4199.Watermark next = Tcpip4199.advance(true, first.recordId(), 1_000, newer, List.of(newer));
        assertEquals(43, next.recordId());
        assertEquals(List.of(newer), next.events());

        Tcpip4199.Event afterClear = new Tcpip4199.Event(2, 1_200, "192.168.1.4", "66:77:88:99:AA:BB");
        Tcpip4199.Watermark reset = Tcpip4199.advance(true, next.recordId(), 1_000, afterClear, List.of());
        assertEquals(List.of(afterClear), reset.events());
    }

    @Test
    void nativeReadIsGatedAndInitialPollRejectsHistory() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Tcpip4199.available(),
                "wevtapi is only available on Windows");
        long startedBefore = System.currentTimeMillis();
        Tcpip4199 reader = new Tcpip4199();
        Tcpip4199.Poll first = reader.poll();
        assertTrue(first.available());
        assertTrue(first.initialized());
        assertTrue(first.events().stream().allMatch(event -> event.atMillis() >= startedBefore),
                "the high-watermark poll must reject events older than this reader");
    }

    private static AdapterFacts.Snapshot snapshot(int ifIndex) {
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet " + ifIndex, "NIC " + ifIndex,
                "00:11:22:33:44:0" + ifIndex, "{00000000-0000-0000-0000-00000000000" + ifIndex + "}",
                AdapterFacts.Category.ETHERNET, true, 6, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L, 1500, 1500,
                10, 10, true, "192.168.1.1", "lan", List.of(new IphlpUnicast("192.168.1." + ifIndex, 24, 4, 3, 3)),
                List.of(), List.of(), List.of(), "192.168.1.1", "", false, false);
        return new AdapterFacts.Snapshot(List.of(nic), nic, List.<IphlpRoute>of());
    }
}
