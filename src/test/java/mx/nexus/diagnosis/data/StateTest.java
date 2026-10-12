package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

// UN SOLO REDUCTOR DE ESTADOS PARA REPORTE E INTERFAZ: LO NO MEDIDO SOLO DOMINA EN MODO ESTRICTO.
class StateTest {
    @Test
    void worstKeepsStrictAndLenientNeutralSemantics() {
        assertEquals(State.NEUTRAL, State.worst(true, State.GOOD, State.NEUTRAL));
        assertEquals(State.GOOD, State.worst(false, State.GOOD, State.NEUTRAL));
        assertEquals(State.NEUTRAL, State.worst(false, State.NEUTRAL));
        assertEquals(State.NEUTRAL, State.worst(true));
        for (boolean strict: new boolean[]{true, false}) {
            assertEquals(State.BAD, State.worst(strict, State.GOOD, State.AMBER, State.BAD, State.NEUTRAL));
            assertEquals(State.AMBER, State.worst(strict, State.NEUTRAL, State.AMBER, State.GOOD));
        }
    }

    @Test
    void severityOrdersBadAboveAmberInBothModes() {
        for (boolean strict: new boolean[]{true, false}) {
            assertEquals(3, State.BAD.severity(strict));
            assertEquals(2, State.AMBER.severity(strict));
        }
        assertEquals(1, State.NEUTRAL.severity(true));
        assertEquals(0, State.NEUTRAL.severity(false));
    }
}
