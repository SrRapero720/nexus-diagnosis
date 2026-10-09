package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.Elevate;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Wfp;

// PRUEBA LA ENTRADA AL DIAGNÓSTICO PROFUNDO SIN UAC: ELEVADO EJECUTA EN PROCESO Y REPORTA EL ESTADO REAL.
// EN DESARROLLO SIN ELEVACIÓN NI HABILITACIÓN EXPLÍCITA DEVUELVE UNAVAILABLE_IN_DEV SIN LANZAR PROCESOS.
class DeepDiagnosisTest {

    @Test
    @Timeout(30)
    void runReturnsHonestStateWithoutFiringUac() {
        assumeTrue(HelperPipe.available() && Elevate.available() && Wfp.available(), "native layer not bound (non-Windows?)");
        DeepDiagnosis.DeepResult r = DeepDiagnosis.run(Settings.get());
        assertNotNull(r);
        LOGGER.info("DeepDiagnosis.run -> state={} wfpOpened={} code={} (elevated={})",
                r.state(), r.wfpEngineOpened(), r.wfpCode(), Privilege.elevated());
        if (Privilege.elevated()) {
            // EN PROCESO: OK SI ABRIO EL MOTOR, REQUIRES_ELEVATION SI NO
            DeepDiagnosis.State expected = r.wfpEngineOpened() ? DeepDiagnosis.State.OK : DeepDiagnosis.State.REQUIRES_ELEVATION;
            assertSame(expected, r.state());
        } else {
            // DEV SIN ELEVAR: NO SE ELEVA NADA; EL ENDPOINT SE ENLAZA Y SE LIBERA LIMPIAMENTE
            assertSame(DeepDiagnosis.State.UNAVAILABLE_IN_DEV, r.state());
        }
    }
}
