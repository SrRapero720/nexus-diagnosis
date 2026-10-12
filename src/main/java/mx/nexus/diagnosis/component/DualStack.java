package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// EVALUACION DE DOBLE PILA (IPV4/IPV6) DEL ADAPTADOR ACTIVO: CRUZA LAS SEÑALES DE CONFIGURACION DE ADAPTERFACTS
// (DIRECCION, PUERTA DE ENLACE Y DNS POR FAMILIA) CON EL EGRESO REAL OBSERVADO POR EYEBALLS (CONEXIONES TCP/TLS A ANCLAS PUBLICAS).
public final class DualStack {
    private static final Marker IT = MarkerManager.getMarker(DualStack.class.getSimpleName());

    private DualStack() {}

    // VEREDICTO DE DOBLE PILA DEL ADAPTADOR ACTIVO.
    public enum Verdict {DUAL_OK, V6_BROKEN, V4_ONLY, V6_ONLY, V4_BROKEN}

    // RESULTADO CON EL VEREDICTO, LAS SEÑALES QUE LO SOSTIENEN Y EL VEREDICTO DE HAPPY EYEBALLS QUE LO ALIMENTA.
    public record Assessment(Verdict verdict, boolean hasGlobalV6, boolean hasV6Gateway, boolean hasV6Dns,
                             boolean v6Egress, Eyeballs.Verdict eye) {}

    // MAPEA EL REPORTE DE Eyeballs A LAS SEÑALES DE EGRESO: v4 = ALGUN connect v4 OK, v6 = EGRESO v6 REAL DEL REPORTE
    public static Assessment assess(Adapter primary, Eyeballs.Report eye) {
        boolean v4Egress = eye != null && eye.v4Ok() > 0;
        boolean v6Egress = eye != null && eye.v6Egress();
        return assess(primary, v4Egress, v6Egress, eye != null ? eye.verdict() : null);
    }

    private static Assessment assess(Adapter primary, boolean v4Egress, boolean v6Egress, Eyeballs.Verdict eye) {
        boolean hasGlobalV6 = primary != null && primary.hasGlobalV6();
        boolean hasV6Gateway = primary != null && primary.gatewayV6() != null;
        boolean hasV6Dns = primary != null && !primary.dnsV6().isEmpty();
        boolean hasV4Config = primary != null && !primary.unicastV4().isEmpty();

        // ORDEN: AMBAS SALIDAS = OK; v6 CONFIGURADA SIN SALIDA (CON v4) = ROTA; SIN v6 GLOBAL = SOLO v4;
        // SIN SALIDA v4 PERO CON v4 CONFIGURADA Y v6 VIVA = v4 ROTA; SIN v4 Y CON v6 = SOLO v6
        Verdict verdict;
        if (v4Egress && v6Egress) {
            verdict = Verdict.DUAL_OK;
        } else if (hasGlobalV6 && !v6Egress && v4Egress) {
            verdict = Verdict.V6_BROKEN;
        } else if (!hasGlobalV6 && v4Egress) {
            verdict = Verdict.V4_ONLY;
        } else if (v6Egress && !v4Egress && hasV4Config) {
            verdict = Verdict.V4_BROKEN;
        } else if (v6Egress && !v4Egress) {
            verdict = Verdict.V6_ONLY;
        } else {
            verdict = Verdict.V4_ONLY;   // NADA ENCAJA (SIN EGRESO CLARO): SE TRATA COMO SOLO v4 DEGRADADO
        }

        Assessment a = new Assessment(verdict, hasGlobalV6, hasV6Gateway, hasV6Dns, v6Egress, eye);
        LOGGER.debug(IT, "Dual-stack {}: globalV6={} v6Gw={} v6Dns={} v6Egress={} eyeballs={}",
                verdict, hasGlobalV6, hasV6Gateway, hasV6Dns, v6Egress, eye);
        return a;
    }
}
