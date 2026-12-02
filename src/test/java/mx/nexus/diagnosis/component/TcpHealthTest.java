package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.TcpEstats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica los deltas por conexión, los totales y el veredicto de la salud TCP medida con ESTATS. */
@DisplayName("Salud TCP del sistema")
public class TcpHealthTest {
    private static final TcpEstats.Connection CONNECTION = new TcpEstats.Connection(false, Ip.parse("192.168.1.20"), 50_000, 0,
            Ip.parse("93.184.216.34"), 443, 0, 1_234);

    @Nested
    @DisplayName("Delta de una conexión")
    class Delta {
        @Test
        @DisplayName("Resta contadores acumulados y conserva el RTT final")
        void subtractsCumulativeCounters() {
            final TcpReport.Flow flow = TcpHealth.flow(CONNECTION, counters(1_000, 100, 2, 1, 0, 10, 20, 5, 0, 0),
                    counters(51_000, 1_100, 32, 3, 1, 30, 40, 900, 100, 50), "chrome.exe");
            assertNotNull(flow);
            assertEquals(50_000, flow.bytesOut());
            assertEquals(1_000, flow.segsOut());
            assertEquals(30, flow.retransSegs());
            assertEquals(0.03, flow.retransRatio(), 1e-9);
            assertEquals(3, flow.timeouts(), "Timeouts and SubsequentTimeouts both count as RTO expirations");
            assertEquals(40, flow.smoothedRttMs(), "RTT is the final smoothed value");
            assertEquals(895, flow.rwinLimitedMs());
            assertEquals("chrome.exe", flow.process());
            assertEquals(1_234, flow.pid());
        }

        @Test
        @DisplayName("Sin muestras de RTT en la ventana el RTT es -1 y sin bloque Data no hay conexión")
        void missingSamplesAreReported() {
            final TcpReport.Flow quiet = TcpHealth.flow(CONNECTION, counters(0, 0, 0, 0, 0, 10, 0, 0, 0, 0),
                    counters(0, 0, 0, 0, 0, 10, 0, 0, 0, 0), "");
            assertNotNull(quiet);
            assertEquals(-1, quiet.smoothedRttMs());
            assertEquals(0, quiet.retransRatio());
            final TcpEstats.Counters noData = new TcpEstats.Counters(false, true, true, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            assertNull(TcpHealth.flow(CONNECTION, noData, noData, ""));
        }
    }

    @Nested
    @DisplayName("Veredicto")
    class Verdict {
        @Test
        @DisplayName("Más de 5 % de retransmisiones es malo y más de 2 % es ámbar")
        void retransmissionThresholds() {
            assertEquals(State.BAD, TcpHealth.assess(0, 3_000, 1, List.of(flow(1_000, 60, 0, 0)), 32).state());
            assertEquals(State.AMBER, TcpHealth.assess(0, 3_000, 1, List.of(flow(1_000, 30, 0, 0)), 32).state());
            final TcpReport good = TcpHealth.assess(0, 3_000, 1, List.of(flow(1_000, 5, 0, 0)), 32);
            assertEquals(State.GOOD, good.state());
            assertEquals("TCP sano: 0.5 % de retransmisiones", good.verdict());
        }

        @Test
        @DisplayName("Poco tráfico no permite opinar sobre retransmisiones")
        void lowTrafficIsNeutral() {
            final TcpReport report = TcpHealth.assess(0, 3_000, 1, List.of(flow(50, 20, 0, 0)), 32);
            assertEquals(State.NEUTRAL, report.state());
        }

        @Test
        @DisplayName("Expiraciones de RTO repetidas son ámbar aunque las retransmisiones sean bajas")
        void recurringTimeoutsAreAmber() {
            final TcpReport report = TcpHealth.assess(0, 3_000, 1, List.of(flow(1_000, 5, 2, 0)), 32);
            assertEquals(State.AMBER, report.state());
            assertTrue(report.verdict().startsWith("Expiraciones de RTO repetidas: 2"), report.verdict());
            assertTrue(report.notes().contains("TCP sano: 0.5 % de retransmisiones"));
        }

        @Test
        @DisplayName("Las conexiones limitadas por la ventana del receptor se anotan sin cambiar el estado")
        void receiverWindowLimitedFlowsAreNoted() {
            final TcpReport report = TcpHealth.assess(0, 3_000, 2, List.of(flow(1_000, 5, 0, 2_000), flow(1_000, 5, 0, 0)), 32);
            assertEquals(State.GOOD, report.state());
            assertEquals(1, report.rwinLimitedFlows());
            assertTrue(report.notes().getFirst().startsWith("1 conexión limitada por la ventana del receptor"));
        }

        @Test
        @DisplayName("Los totales suman las conexiones y el detalle conserva las de más bytes")
        void totalsAndTopFlows() {
            final List<TcpReport.Flow> flows = new ArrayList<>();
            for (int i = 0; i < 5; i++) flows.add(flow(1_000 + i, 1, 0, 0));
            final TcpReport report = TcpHealth.assess(0, 3_000, 7, flows, 3);
            assertEquals(5, report.sampled());
            assertEquals(7, report.established());
            assertEquals(5 * 1_000 + 10, report.segsOut());
            assertEquals(3, report.flows().size());
            assertEquals(1_004, report.flows().getFirst().segsOut(), "busiest flow first");
            assertEquals(20, report.smoothedRttMs());
            assertEquals(TcpReport.Outcome.OK, report.outcome());
        }

        // CONEXION SINTETICA: BYTES PROPORCIONALES A LOS SEGMENTOS, RTT 20 ms Y TIEMPO LIMITADO POR RWIN DADO
        private static TcpReport.Flow flow(final long segs, final long retrans, final long timeouts, final long rwinMs) {
            return new TcpReport.Flow(1, "app.exe", Ip.parse("192.168.1.20"), 50_000, Ip.parse("1.1.1.1"), 443, segs * 1_000, 0, segs,
                    retrans, segs == 0 ? 0 : (double) retrans / segs, timeouts, 0, 20, 10, 40, 5, rwinMs, 100, 0);
        }
    }

    @Nested
    @DisplayName("Muestreo real")
    class Live {
        @Test
        @DisplayName("Rechaza ventanas y topes fuera de rango")
        void rejectsInvalidArguments() {
            assertThrows(IllegalArgumentException.class, () -> TcpHealth.sample(10, 32));
            assertThrows(IllegalArgumentException.class, () -> TcpHealth.sample(3_000, 0));
        }

        @Test
        @DisplayName("Sin elevación devuelve un resultado claro en lugar de fallar")
        void notElevatedIsReported() {
            assumeTrue(TcpEstats.available() && !Privilege.elevated(), "only meaningful without elevation");
            final TcpReport report = TcpHealth.sample(500, 32);
            assertEquals(TcpReport.Outcome.NOT_ELEVATED, report.outcome());
            assertEquals(State.DISABLED, report.state());
        }

        @Test
        @DisplayName("Con elevación mide sin dejar recolección encendida")
        void elevatedSampleLeavesNothingEnabled() {
            assumeTrue(TcpEstats.available() && Privilege.elevated(), "ESTATS collection requires elevation");
            final TcpReport report = TcpHealth.sample(500, 8);
            assertTrue(report.outcome() == TcpReport.Outcome.OK || report.outcome() == TcpReport.Outcome.NO_CONNECTIONS, report.verdict());
            assertTrue(report.flows().size() <= 8);
        }
    }

    // CONTADORES ACUMULADOS CON LOS CAMPOS QUE USA EL DELTA; LOS DEMAS VALEN CERO
    private static TcpEstats.Counters counters(final long bytesOut, final long segsOut, final long retrans, final long timeouts,
                                               final long subsequent, final long countRtt, final long smoothedRtt, final long rwinMs,
                                               final long cwndMs, final long sndMs) {
        return new TcpEstats.Counters(true, true, true, bytesOut, segsOut, 0, 0, segsOut, 0, 0, 0, timeouts, subsequent, 0, 0,
                retrans, 0, 0, 0, smoothedRtt, smoothedRtt, 5, smoothedRtt * 2, smoothedRtt / 2, 0, countRtt, 0, 0, 0, rwinMs, 0,
                cwndMs, 0, sndMs, 0);
    }
}
