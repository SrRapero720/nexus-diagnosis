package com.nexus.diagnosis.net;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Evaluacion de doble pila (IPv4/IPv6) del adaptador activo a partir de datos ya disponibles: direcciones,
 * puerta de enlace y DNS de {@link AdapterFacts}, mas la salida publica de {@link SystemInfo.Identity}.
 * El caso critico es {@code V6_BROKEN}: hay direccion IPv6 global pero no hay salida v6, el precursor de
 * "algunas paginas cuelgan". El Happy Eyeballs completo llega en una etapa posterior.
 */
public final class DualStack {
    private static final Marker IT = MarkerManager.getMarker(DualStack.class.getSimpleName());

    private DualStack() {}

    /** Veredicto de doble pila del adaptador activo. */
    public enum Verdict { DUAL_OK, V6_BROKEN, V4_ONLY, V6_ONLY, V4_BROKEN }

    /** Resultado con el veredicto y las señales que lo sostienen. */
    public record Assessment(Verdict verdict, boolean hasGlobalV6, boolean hasV6Gateway, boolean hasV6Dns, boolean v6Egress) {}

    // CAPTURA LOS ADAPTADORES Y EVALUA CON LA SALIDA PUBLICA (IP v4/v6 NO VACIAS = HAY EGRESO DE ESA FAMILIA)
    public static Assessment evaluate(String publicV4, String publicV6) {
        AdapterFacts.Snapshot snap = SystemInfo.adapterFacts();
        return assess(snap.primary(), publicV4 != null && !publicV4.isBlank(), publicV6 != null && !publicV6.isBlank());
    }

    public static Assessment assess(AdapterFacts.Nic primary, boolean v4Egress, boolean v6Egress) {
        if (primary == null) return new Assessment(Verdict.V4_ONLY, false, false, false, v6Egress);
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

        Assessment a = new Assessment(verdict, hasGlobalV6, hasV6Gateway, hasV6Dns, v6Egress);
        LOGGER.info(IT, "Dual-stack {}: globalV6={} v6Gw={} v6Dns={} v6Egress={}",
                verdict, hasGlobalV6, hasV6Gateway, hasV6Dns, v6Egress);
        return a;
    }
}
