package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Prueba de la sonda WFP. Sin elevacion, abrir el motor suele fallar y se reporta el codigo Win32 EXACTO (no se
 * fija a 5, porque el acceso depende del ACL del motor y de la pertenencia a grupos). Cuando el proceso YA esta
 * elevado (el usuario corrio {@code gradle test} desde una consola de administrador, sin UAC de por medio),
 * ademas se verifica que {@code FwpmEngineOpen0} abre y cierra: es la ruta real sobre la que X7b se monta.
 */
class WfpTest {

    @Test
    void engineProbeReportsExactStateForThisElevation() {
        assumeTrue(Wfp.available(), "fwpuclnt not bound (non-Windows?)");
        Wfp.EngineProbe p = Wfp.probeEngine();
        LOGGER.info("WFP engine probe: opened={} code={} elevated={}", p.opened(), p.code(), Privilege.elevated());
        if (Privilege.elevated()) {
            // CONSOLA ELEVADA: PRUEBA LA RUTA REAL FwpmEngineOpen0 SIN NINGUN PROMPT MODAL
            assertTrue(p.opened(), "an elevated process must open the WFP engine, code=" + p.code());
            assertEquals(0, p.code());
            assertFalse(p.requiresElevation());
        } else if (p.opened()) {
            // APERTURA SIN ADMIN (p.ej. Network Configuration Operators): VALIDA, NO ES UN ERROR
            assertEquals(0, p.code());
        } else {
            // SIN ELEVACION Y SIN PODER ABRIR: REQUIRES_ELEVATION CON EL CODIGO OBSERVADO (TIPICAMENTE 5)
            assertNotEquals(0, p.code(), "an unelevated failure must carry a real Win32 code");
            assertTrue(p.requiresElevation());
        }
    }
}
