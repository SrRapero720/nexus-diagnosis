package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Adapter;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
        assertEquals(Ip.parse("192.168.1.20"), event.ip());
        assertEquals(Mac.parse("66:77:88:99:AA:BB"), event.mac());
        assertTrue(event.atMillis() > 0);
    }

    @Test
    void keepsOnlyCurrentLocalUnicastIpv4WithForeignUnicastMac() {
        Adapter.Snapshot adapters = snapshot(4);
        List<Tcpip4199.Observation> result = Tcpip4199.relevant(List.of(
                new Tcpip4199.Event(10, 1, Ip.parse("192.168.1.4"), Mac.parse("66:77:88:99:AA:BB")),
                new Tcpip4199.Event(11, 1, Ip.parse("192.168.1.4"), Mac.parse("00:11:22:33:44:04")),
                new Tcpip4199.Event(12, 1, Ip.parse("192.168.1.99"), Mac.parse("66:77:88:99:AA:BB")),
                new Tcpip4199.Event(13, 1, Ip.parse("224.0.0.1"), Mac.parse("66:77:88:99:AA:BB")),
                new Tcpip4199.Event(14, 1, Ip.parse("192.168.1.4"), Mac.parse("01:00:5E:00:00:01"))), adapters);

        assertEquals(1, result.size());
        Tcpip4199.Observation observation = result.getFirst();
        assertEquals(4, observation.ifIndex());
        assertEquals(Ip.parse("192.168.1.4"), observation.ip());
        assertEquals(Mac.parse("66:77:88:99:AA:BB"), observation.foreignMac());
        assertEquals(4, observation.dadState());
    }

    @Test
    void macAndIpv4ValidatorsRejectBroadcastAndMulticast() {
        assertFalse(Tcpip4199.unicastV4(Ip.parse("255.255.255.255")));
        assertFalse(Tcpip4199.unicastV4(Ip.parse("224.1.2.3")));
        assertFalse(Tcpip4199.unicastV4(Ip.parse("0.1.2.3")));
        assertFalse(Tcpip4199.unicastV4(Ip.parse("240.0.0.4")));
        assertFalse(Tcpip4199.unicastV4(Ip.parse("127.0.0.1")));
        // LOS ADAPTADORES TUN (198.18/15) Y CLAT (192.0.0/24) USAN RANGOS RESERVADOS Y TAMBIEN SUFREN CONFLICTOS
        for (String assigned: List.of("100.64.0.4", "169.254.1.4", "198.18.0.1", "192.0.0.4", "192.0.2.4"))
            assertTrue(Tcpip4199.unicastV4(Ip.parse(assigned)), assigned);
        assertFalse(Tcpip4199.unicastV4(null));
        assertFalse(Tcpip4199.validForeignMac(Mac.parse("FF:FF:FF:FF:FF:FF"), Mac.parse("00:11:22:33:44:55")));
        assertFalse(Tcpip4199.validForeignMac(Mac.parse("01:00:5E:00:00:01"), Mac.parse("00:11:22:33:44:55")));
    }

    @Test
    void watermarkNeverImportsHistoryAndOnlyAdvancesWithNewEvents() {
        Tcpip4199.Event historical = new Tcpip4199.Event(40, 500, Ip.parse("192.168.1.4"), Mac.parse("66:77:88:99:AA:BB"));
        Tcpip4199.Watermark first = Tcpip4199.advance(false, 0, 1_000, List.of(entry(historical)));
        assertEquals(40, first.recordId());
        assertTrue(first.events().isEmpty());

        Tcpip4199.Event duringStartup = new Tcpip4199.Event(41, 1_001, Ip.parse("192.168.1.4"), Mac.parse("66:77:88:99:AA:BB"));
        Tcpip4199.Event latestStartup = new Tcpip4199.Event(43, 1_002, Ip.parse("192.168.1.4"), Mac.parse("66:77:88:99:AA:CC"));
        Tcpip4199.Watermark freshFirst = Tcpip4199.advance(false, 0, 1_000, List.of(entry(latestStartup),
                new Tcpip4199.Entry(42, 1_001, null), entry(duringStartup), entry(historical)));
        assertEquals(43, freshFirst.recordId());
        assertEquals(List.of(duringStartup, latestStartup), freshFirst.events());

        // OTRO EVENTO DEL CANAL MAS NUEVO QUE EL ULTIMO 4199 TAMBIEN MUEVE LA MARCA: LA SIGUIENTE LECTURA PARA AHI
        Tcpip4199.Watermark quiet = Tcpip4199.advance(true, 43, 1_000, List.of(new Tcpip4199.Entry(50, 1_050, null),
                entry(latestStartup)));
        assertEquals(50, quiet.recordId());
        assertTrue(quiet.events().isEmpty());

        Tcpip4199.Event newer = new Tcpip4199.Event(51, 1_100, Ip.parse("192.168.1.4"), Mac.parse("66:77:88:99:AA:BB"));
        Tcpip4199.Watermark next = Tcpip4199.advance(true, quiet.recordId(), 1_000, List.of(entry(newer),
                new Tcpip4199.Entry(50, 1_050, null)));
        assertEquals(51, next.recordId());
        assertEquals(List.of(newer), next.events());
        assertEquals(51, Tcpip4199.advance(true, 51, 1_000, List.of()).recordId(), "an empty read keeps the watermark");

        Tcpip4199.Event afterClear = new Tcpip4199.Event(2, 1_200, Ip.parse("192.168.1.4"), Mac.parse("66:77:88:99:AA:BB"));
        Tcpip4199.Watermark reset = Tcpip4199.advance(true, next.recordId(), 1_000, List.of(entry(afterClear)));
        assertEquals(2, reset.recordId());
        assertEquals(List.of(afterClear), reset.events());
    }

    @Test
    void onlyTcpipConflictEventsCarryAConflict() {
        String conflict = """
                <Event><System><Provider Name='Tcpip'/><EventID Qualifiers='16384'>4199</EventID>
                <EventRecordID>77</EventRecordID><TimeCreated SystemTime='2026-08-25T18:40:12.0000000Z'/></System>
                <EventData><Data>192.168.1.20</Data><Data>66-77-88-99-aa-bb</Data></EventData></Event>
                """;
        Tcpip4199.Entry entry = Tcpip4199.entry(conflict);
        assertNotNull(entry);
        assertEquals(77, entry.recordId());
        assertTrue(entry.atMillis() > 0, "EvtRender writes single-quoted attributes");
        assertNotNull(entry.conflict());
        assertEquals(Ip.parse("192.168.1.20"), entry.conflict().ip());
        Tcpip4199.Entry other = Tcpip4199.entry(conflict.replace("Tcpip", "Service Control Manager"));
        assertNotNull(other);
        assertNull(other.conflict(), "an unrelated System event only moves the watermark");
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

    private static Adapter.Snapshot snapshot(int ifIndex) {
        Adapter nic = new Adapter("Ethernet " + ifIndex, "NIC " + ifIndex,
                Mac.parse("00:11:22:33:44:0" + ifIndex), "{00000000-0000-0000-0000-00000000000" + ifIndex + "}",
                Adapter.Category.ETHERNET, true, 6, ifIndex, ifIndex, 1_000_000_000L, 1_000_000_000L, 1500, 1500,
                10, 10, true, Ip.parse("192.168.1.1"), "lan", List.of(new AssignedIp(Ip.parse("192.168.1." + ifIndex), 24, 4, 3, 3)),
                List.of(), List.of(), List.of(), Ip.parse("192.168.1.1"), null, false, false);
        return new Adapter.Snapshot(List.of(nic), nic, List.<Route>of());
    }

    private static Tcpip4199.Entry entry(Tcpip4199.Event event) {
        return new Tcpip4199.Entry(event.recordId(), event.atMillis(), event);
    }
}
