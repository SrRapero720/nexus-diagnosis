package mx.nexus.diagnosis.report;


import mx.nexus.diagnosis.data.DnsHealth.Probe;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.DnsHealth;
import java.util.List;
import java.util.function.Function;

// MAPEO PURO DE LA SALUD DNS A ESTADOS VISUALES, COMPARTIDO POR LA INTERFAZ Y EL REPORTE.
// LA LÓGICA NO DEPENDE DE JAVAFX Y PUEDE PROBARSE SIN INICIAR LA INTERFAZ.
public final class DnsVerdict {
    private DnsVerdict() {}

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

    // LA SEGURIDAD ES TAN FUERTE COMO SU ESLABON MAS DEBIL: EL ESTADO MAS SEVERO GANA Y UN RESOLVER SIN SONDEAR
    // PESA MAS QUE UNO CORRECTO (REDUCTOR ESTRICTO); LISTA VACIA = NEUTRAL
    public static State aggregate(List<DnsHealth> hs, Function<DnsHealth, State> pill) {
        return State.worst(true, hs.stream().map(pill).toArray(State[]::new));
    }

}
