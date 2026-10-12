package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.config.NexusConfig;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.DEEP;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Wfp;

// PRUEBA EL DIAGNÓSTICO PROFUNDO EN PROCESO: ELEVADO REPORTA EL ESTADO REAL DEL MOTOR WFP; SIN ELEVACIÓN DEVUELVE
// REQUIRES_ELEVATION SIN ABRIR SESIONES NI LANZAR PROCESOS.
class DeepDiagnosisTest {

    @Test
    @Timeout(30)
    void runReturnsHonestStateWithoutFiringUac() {
        assumeTrue(Wfp.available(), "native layer not bound (non-Windows?)");
        DeepDiagnosis.DeepResult r = DeepDiagnosis.run(DEEP);
        assertNotNull(r);
        LOGGER.info("DeepDiagnosis.run -> state={} wfpOpened={} code={} (elevated={})",
                r.state(), r.wfpEngineOpened(), r.wfpCode(), Privilege.elevated());
        if (Privilege.elevated()) {
            // EN PROCESO: OK SI ABRIO EL MOTOR, REQUIRES_ELEVATION SI NO
            DeepDiagnosis.State expected = r.wfpEngineOpened() ? DeepDiagnosis.State.OK : DeepDiagnosis.State.REQUIRES_ELEVATION;
            assertSame(expected, r.state());
        } else {
            assertSame(DeepDiagnosis.State.REQUIRES_ELEVATION, r.state());
            assertFalse(r.wfpEngineOpened());
        }
    }

    @Test
    void rejectedParameterSetFailsBeforeTouchingNativeAudits() {
        NexusConfig.Deep deep = DEEP.copy();
        deep.dhcpRetryMs = deep.dhcpWindowMs;
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class, () -> DeepDiagnosis.run(deep));
        assertTrue(rejected.getMessage().contains("DHCP"), rejected.getMessage());
    }
}
