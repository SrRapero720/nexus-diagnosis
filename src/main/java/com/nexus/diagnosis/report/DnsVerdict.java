package com.nexus.diagnosis.report;

import com.nexus.diagnosis.data.DnsHealth;
import com.nexus.diagnosis.data.DnsHealth.Probe;

import java.util.List;
import java.util.function.Function;

/**
 * Mapeo puro (sin JavaFX) de la salud de un resolver a los estados de pildora de seguridad DNS. Vive sin
 * dependencias de la GUI para que su logica pueda probarse sin arrancar el toolkit; DashboardView solo pinta.
 */
public final class DnsVerdict {
    private DnsVerdict() {
    }

    // ===================== POR RESOLVER =====================

    public static State doh(DnsHealth h) {
        return fromProbe(h.doh());
    }

    public static State dot(DnsHealth h) {
        return fromProbe(h.dot());
    }

    // LA AUSENCIA DE DNS CIFRADO ES UNA ADVERTENCIA DE PRIVACIDAD, NO UNA FALLA DE RESOLUCION
    static State fromProbe(Probe p) {
        return switch (p) {
            case SUPPORTED -> State.GOOD;
            case REFUSED, UNSUPPORTED, TIMEOUT -> State.AMBER;
            case UNKNOWN -> State.NEUTRAL;
        };
    }

    // DNSSEC AUSENTE O PARCIAL ES ADVERTENCIA; SI DNS/53 FUE INTERCEPTADO, NO SE ATRIBUYE EL RESULTADO
    public static State dnssec(DnsHealth h) {
        if (!h.dnssecProbed()) return State.NEUTRAL;
        if (h.dnssecValidates() && h.dnssecEnforces()) return State.GOOD;
        if (h.dnssecValidates() || h.dnssecEnforces()) return State.AMBER;
        return State.AMBER;
    }

    // FUGAS: SECUESTRO/DIVERGENCIA = PROBLEMA; HOSTS = AVISO; DNS/53 ALTERADO SOLO QUEDA INFORMATIVO.
    public static State leaks(DnsHealth h) {
        if (h.hijack() || h.divergent()) return State.BAD;
        if (h.hostsShadowed()) return State.AMBER;
        if (h.dns53Intercepted() || h.dns53Untrusted()) return State.NEUTRAL;
        return State.GOOD;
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

}
