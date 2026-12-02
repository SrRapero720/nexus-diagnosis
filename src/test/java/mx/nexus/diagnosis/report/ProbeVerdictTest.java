package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.ProbeFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Verifica los veredictos compartidos por la ventana y el PDF para NAT, canales y eventos de Windows. */
@DisplayName("Veredictos de enlace, eventos y NAT")
public class ProbeVerdictTest {
    @Nested
    @DisplayName("Aviso NAT")
    class Nat {
        @Test
        @DisplayName("La NAT moderada informa, con CGNAT avisa y la estricta sigue siendo mala")
        void moderateOnlyInforms() {
            NatResult moderate = ProbeFixtures.nat();
            assertEquals(State.AMBER, moderate.state());
            assertEquals(State.NEUTRAL, ProbeVerdict.natNotice(moderate));
            assertEquals(State.AMBER, ProbeVerdict.natNotice(with(moderate, NatResult.Gaming.MODERATE, true, State.AMBER)));
            assertEquals(State.BAD, ProbeVerdict.natNotice(with(moderate, NatResult.Gaming.STRICT, false, State.BAD)));
            assertEquals(State.GOOD, ProbeVerdict.natNotice(with(moderate, NatResult.Gaming.OPEN, false, State.GOOD)));
            assertEquals(State.NEUTRAL, ProbeVerdict.natNotice(null));
        }

        private static NatResult with(NatResult base, NatResult.Gaming gaming, boolean cgnat, State state) {
            return new NatResult(base.mapping(), base.filtering(), base.hairpin(), base.classic(), gaming, base.localIp(), base.localPort(),
                    base.publicIp(), base.publicPort(), cgnat, false, base.server(), state, base.summary(), base.at());
        }
    }

    @Nested
    @DisplayName("Registro de Windows")
    class Events {
        @Test
        @DisplayName("Un canal deshabilitado o ausente queda gris y una lectura fallida en ámbar")
        void channelsNeverFailWhenDisabled() {
            assertEquals(State.GOOD, ProbeVerdict.channelState(EventReport.Status.READ));
            for (EventReport.Status gray: new EventReport.Status[]{EventReport.Status.DISABLED, EventReport.Status.ABSENT,
                    EventReport.Status.UNAVAILABLE}) assertEquals(State.DISABLED, ProbeVerdict.channelState(gray), gray.name());
            assertEquals(State.AMBER, ProbeVerdict.channelState(EventReport.Status.DENIED));
            assertEquals("Deshabilitado", ProbeVerdict.channelText(EventReport.Status.DISABLED));
        }

        @Test
        @DisplayName("Errores son malos, advertencias e incidentes ámbar y lo informativo neutral")
        void eventStatesFollowLevelAndIncident() {
            EventReport report = ProbeFixtures.events(1_000_000L);
            assertEquals(State.AMBER, ProbeVerdict.eventState(report.events().get(0)), "warning link loss");
            assertEquals(State.NEUTRAL, ProbeVerdict.eventState(report.events().get(1)), "informational reconnect");
            assertEquals(State.BAD, ProbeVerdict.eventState(report.events().get(2)), "DHCP error");
            assertEquals("Error", ProbeVerdict.levelText(2));
            assertEquals("Información", ProbeVerdict.levelText(4));
        }
    }
}
