package com.nexus.diagnosis.net;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Evaluacion de doble pila (IPv4/IPv6) del adaptador activo: cruza las señales de configuracion de
 * {@link AdapterFacts} (direccion, puerta de enlace y DNS por familia) con el egreso real observado por
 * {@link Eyeballs} (conexiones TCP/TLS a anclas publicas). El caso critico es {@code V6_BROKEN}: hay IPv6
 * global pero no hay salida v6, el precursor de "algunas paginas cuelgan".
 */
public final class DualStack {
    private static final Marker IT = MarkerManager.getMarker(DualStack.class.getSimpleName());

    private DualStack() {}

    /** Veredicto de doble pila del adaptador activo. */
    public enum Verdict { DUAL_OK, V6_BROKEN, V4_ONLY, V6_ONLY, V4_BROKEN }

    /** Resultado con el veredicto, las señales que lo sostienen y el veredicto de Happy Eyeballs que lo alimenta. */
    public record Assessment(Verdict verdict, boolean hasGlobalV6, boolean hasV6Gateway, boolean hasV6Dns,
                             boolean v6Egress, Eyeballs.Verdict eye) {}

    // DOBLE PILA A PARTIR DE UNA CARRERA DE Eyeballs: EL EGRESO v4/v6 SALE DE CONEXIONES REALES, NO DE UN FETCH HTTP
    public static Assessment evaluate(Eyeballs.Report eye) {
        return assess(SystemInfo.adapterFacts().primary(), eye);
    }

    // MAPEA EL REPORTE DE Eyeballs A LAS SEÑALES DE EGRESO: v4 = ALGUN connect v4 OK, v6 = ALGUN connect v6 OK
    public static Assessment assess(AdapterFacts.Nic primary, Eyeballs.Report eye) {
        boolean v4Egress = eye != null && eye.v4Ok() > 0;
        boolean v6Egress = eye != null && eye.v6Egress();
        return assess(primary, v4Egress, v6Egress, eye != null ? eye.verdict() : null);
    }

    public static Assessment assess(AdapterFacts.Nic primary, boolean v4Egress, boolean v6Egress) {
        return assess(primary, v4Egress, v6Egress, null);
    }

    public static Assessment assess(AdapterFacts.Nic primary, boolean v4Egress, boolean v6Egress, Eyeballs.Verdict eye) {
        if (primary == null) return new Assessment(Verdict.V4_ONLY, false, false, false, v6Egress, eye);
        boolean hasGlobalV6 = primary.hasGlobalV6();
        boolean hasV6Gateway = primary.hasV6Gateway();
        boolean hasV6Dns = primary.hasV6Dns();
        boolean hasV4Config = !primary.unicastV4().isEmpty();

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
        LOGGER.info(IT, "Dual-stack {}: globalV6={} v6Gw={} v6Dns={} v6Egress={} eyeballs={}",
                verdict, hasGlobalV6, hasV6Gateway, hasV6Dns, v6Egress, eye);
        return a;
    }
}
