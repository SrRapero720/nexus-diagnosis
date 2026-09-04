package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.Elevate;
import com.nexus.diagnosis.win.Privilege;
import com.nexus.diagnosis.win.Wfp;

/**
 * Prueba de la entrada unica del diagnostico profundo SIN disparar UAC. Elevado: corre en proceso y da OK (o
 * REQUIRES_ELEVATION con el codigo). Sin elevar y en desarrollo (no imagen nativa, sin la propiedad dev): enlaza
 * el endpoint, intenta elevar, obtiene {@code UNAVAILABLE_IN_DEV} y lo devuelve sin lanzar ningun proceso.
 */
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
