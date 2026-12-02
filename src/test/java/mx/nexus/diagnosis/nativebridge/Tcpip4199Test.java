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
    void onlyTcpipConflictHeadersAreConflicts() {
        // LA CABECERA TIPADA DECIDE SIN RENDERIZAR XML: PROVEEDOR CLASICO Tcpip E ID 4199, SIN DISTINGUIR MAYUSCULAS
        assertTrue(Tcpip4199.conflict(new Wevt.Entry("System", 77, 1, "Tcpip", 4199, 2, null, null)));
        assertTrue(Tcpip4199.conflict(new Wevt.Entry("System", 78, 1, "TCPIP", 4199, 2, null, null)));
        assertFalse(Tcpip4199.conflict(new Wevt.Entry("System", 79, 1, "Service Control Manager", 4199, 2, null, null)));
        assertFalse(Tcpip4199.conflict(new Wevt.Entry("System", 80, 1, "Tcpip", 4227, 3, null, null)));
    }

    @Test
    void parsesUnnamedDataWithSingleQuotedAttributes() {
        Tcpip4199.Event event = Tcpip4199.parse("""
                <Event><System><Provider Name='Tcpip'/><EventID Qualifiers='16384'>4199</EventID>
                <EventRecordID>77</EventRecordID><TimeCreated SystemTime='2026-08-25T18:40:12.0000000Z'/></System>
                <EventData><Data>192.168.1.20</Data><Data>66-77-88-99-aa-bb</Data></EventData></Event>
                """);
        assertNotNull(event);
        assertEquals(77, event.recordId());
        assertTrue(event.atMillis() > 0, "EvtRender writes single-quoted attributes");
        assertEquals(Ip.parse("192.168.1.20"), event.ip());
        assertEquals(Mac.parse("66:77:88:99:AA:BB"), event.mac());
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
}
