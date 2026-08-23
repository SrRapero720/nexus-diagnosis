package com.nexus.diagnosis.report;

import java.util.List;
import java.util.function.Function;

import com.nexus.diagnosis.data.DnsHealth;
import com.nexus.diagnosis.data.DnsHealth.Probe;

/**
 * Mapeo puro (sin JavaFX) de la salud de un resolver a los estados de pildora de seguridad DNS. Vive sin
 * dependencias de la GUI para que su logica pueda probarse sin arrancar el toolkit; DashboardView solo pinta.
 */
public final class DnsVerdict {
    private DnsVerdict() {}

    // ===================== POR RESOLVER =====================

    public static State doh(DnsHealth h) { return fromProbe(h.doh()); }

    public static State dot(DnsHealth h) { return fromProbe(h.dot()); }

    // SUPPORTED=OK; REFUSED/UNSUPPORTED=NEGATIVO; TIMEOUT=AMBAR (SILENCIO, EVIDENCIA DEBIL); UNKNOWN=NEUTRO
    static State fromProbe(Probe p) {
        return switch (p) {
            case SUPPORTED -> State.GOOD;
            case REFUSED, UNSUPPORTED -> State.BAD;
            case TIMEOUT -> State.AMBER;
            case UNKNOWN -> State.NEUTRAL;
        };
    }

    // VERDE SOLO SI VALIDA Y EXIGE; AMBAR SI SOLO UNA; ROJO SI NINGUNA (LATITUD: SIN DNSSEC = DEBILIDAD REAL)
    public static State dnssec(DnsHealth h) {
        if (!probed(h)) return State.NEUTRAL;
        if (h.dnssecValidates() && h.dnssecEnforces()) return State.GOOD;
        if (h.dnssecValidates() || h.dnssecEnforces()) return State.AMBER;
        return State.BAD;
    }

    // FUGAS: SECUESTRO/DIVERGENCIA = MANIPULACION (ROJO); SOMBREADO POR hosts = CONFIG LOCAL (AMBAR); LIMPIO = VERDE
    public static State leaks(DnsHealth h) {
        if (h.hijack() || h.divergent()) return State.BAD;
        if (h.hostsShadowed()) return State.AMBER;
        return State.GOOD;
    }

    // LAS SONDAS CARAS (DNSSEC/DoT/DoH) NO CORRIERON SI AMBAS CIFRADAS SIGUEN EN UNKNOWN
    private static boolean probed(DnsHealth h) {
        return h.dot() != DnsHealth.Probe.UNKNOWN || h.doh() != DnsHealth.Probe.UNKNOWN;
    }

    // ===================== AGREGADO (PEOR CASO ENTRE RESOLVERS) =====================

    // LA SEGURIDAD ES TAN FUERTE COMO SU ESLABON MAS DEBIL: EL ESTADO MAS SEVERO GANA; LISTA VACIA = NEUTRAL
    public static State aggregate(List<DnsHealth> hs, Function<DnsHealth, State> pill) {
        if (hs.isEmpty()) return State.NEUTRAL;
        State worst = State.GOOD;
        for (DnsHealth h: hs) {
            State s = pill.apply(h);
            if (severity(s) > severity(worst)) worst = s;
        }
        return worst;
    }

    // ORDEN DE SEVERIDAD: GOOD < NEUTRAL (DESCONOCIDO ES MAS DEBIL QUE CONFIRMADO) < AMBER < BAD
    static int severity(State s) {
        return switch (s) {
            case GOOD -> 0;
            case NEUTRAL -> 1;
            case AMBER -> 2;
            case BAD -> 3;
        };
    }

    public static long latestStamp(List<DnsHealth> hs) {
        long max = 0;
        for (DnsHealth h: hs) if (h.stamp() > max) max = h.stamp();
        return max;
    }
}
