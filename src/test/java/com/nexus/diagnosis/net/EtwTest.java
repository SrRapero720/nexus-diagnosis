package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pruebas de ETW: la sonda de capacidad debe ser coherente con la elevacion, y la muestra acotada
 * ({@link Etw#sample()}) debe dar un resultado honesto sin elevacion (StartTraceW deniega, started=false con un
 * codigo Win32 real) y no dejar la sesion colgada (dos muestras seguidas dan el mismo veredicto). El caso
 * elevado que si arranca la sesion no se automatiza (necesita un token de administrador o Performance Log Users).
 */
class EtwTest {

    @Test
    void capabilityIsCoherentWithElevation() {
        Etw.EtwCapability cap = Etw.probe();
        assertNotNull(cap.reason(), "reason must never be null");
        if (cap.available()) {
            // DISPONIBLE IMPLICA ELEVADO O MIEMBRO DE Performance Log Users
            assertTrue(Privilege.elevated() || Privilege.memberOf("S-1-5-32-559"),
                    "ETW available must imply elevation or Performance Log Users membership");
        } else {
            assertFalse(Privilege.elevated(), "a non-available capability cannot come from an elevated process");
        }
    }

    @Test
    @Timeout(30)
    void sampleIsHonestAndCleansUp() {
        assumeTrue(Etw.available(), "ETW trace-control APIs not bound (non-Windows?)");
        Etw.Sample s = Etw.sample();
        assertNotNull(s);
        LOGGER.info("ETW sample: started={} providerEnabled={} code={} elapsed={} buffers={} written={} lost={} rtLost={} (elevated={})",
                s.started(), s.providerEnabled(), s.code(), s.elapsedMs(), s.numberOfBuffers(), s.buffersWritten(),
                s.eventsLost(), s.realtimeLost(), Privilege.elevated());
        if (s.started()) {
            // ARRANCAR UNA SESION IMPLICA ELEVACION O Performance Log Users; LOS CONTADORES SON NO NEGATIVOS
            assertTrue(Privilege.elevated() || Privilege.memberOf("S-1-5-32-559"),
                    "an ETW session can only start when elevated or in Performance Log Users");
            assertEquals(0, s.code(), "a started session reports no failure code");
            assertTrue(s.buffersWritten() >= 0 && s.eventsLost() >= 0 && s.numberOfBuffers() >= 0);
        } else {
            // SIN PERMISO: StartTraceW DEVUELVE UN CODIGO WIN32 REAL (TIPICAMENTE ERROR_ACCESS_DENIED = 5)
            assertNotEquals(0, s.code(), "a denied start must carry a real Win32 code");
            assertFalse(s.providerEnabled(), "a session that never started cannot have enabled a provider");
        }
        // LA SEGUNDA MUESTRA DEBE DAR EL MISMO VEREDICTO: SI LA PRIMERA DEJARA UNA SESION COLGADA, ESTA VERIA ALREADY_EXISTS
        Etw.Sample again = Etw.sample();
        assertEquals(s.started(), again.started(), "a leaked session would change the second sample's verdict");
    }
}
