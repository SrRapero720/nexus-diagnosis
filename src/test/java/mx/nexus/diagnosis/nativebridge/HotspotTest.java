package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.HotspotState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica la lectura del punto de acceso móvil por WinRT en este equipo: activación, perfil con Internet, capacidad y
 * estado con su SSID, o un motivo claro si Windows no lo permite. Nunca lo enciende, apaga ni configura.
 */
@DisplayName("Punto de acceso móvil")
public class HotspotTest {
    @Test
    @DisplayName("El estado se lee completo o explica por qué no está disponible")
    void stateIsReadableOrExplained() throws IOException {
        assumeTrue(Hotspot.available(), "combase WinRT activation unavailable");
        HotspotState state = Hotspot.state();
        if (!state.available()) {
            assertFalse(state.reason().isBlank());
            assertEquals(HotspotState.Status.UNKNOWN, state.status());
            return;
        }
        assertTrue(state.maxClients() > 0, state.toString());
        assertTrue(state.clients() >= 0 && state.clients() <= state.maxClients(), state.toString());
        assertTrue(state.ssid().length() <= 32, state.ssid());
        assertTrue(state.reason().isEmpty());
    }

    @Test
    @DisplayName("Los estados nativos se traducen en orden")
    void statusCodes() {
        assertEquals(HotspotState.Status.UNKNOWN, HotspotState.status(0));
        assertEquals(HotspotState.Status.ON, HotspotState.status(1));
        assertEquals(HotspotState.Status.OFF, HotspotState.status(2));
        assertEquals(HotspotState.Status.IN_TRANSITION, HotspotState.status(3));
        assertEquals(HotspotState.Status.UNKNOWN, HotspotState.status(9));
    }
}
