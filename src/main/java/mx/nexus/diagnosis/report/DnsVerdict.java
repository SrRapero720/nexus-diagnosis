package mx.nexus.diagnosis.report;


import mx.nexus.diagnosis.data.DnsHealth.Probe;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.DnsHealth;
import java.util.List;
import java.util.function.Function;

/** Mapeo puro de la salud DNS a estados visuales, sin depender de JavaFX. */
public final class DnsVerdict {
    private DnsVerdict() {}

    // ===================== POR RESOLVER =====================

    /** Devuelve el estado de DNS sobre HTTPS. */
    public static State doh(DnsHealth h) {
        return fromProbe(h.doh());
    }

    /** Devuelve el estado de DNS sobre TLS. */
    public static State dot(DnsHealth h) {
        return fromProbe(h.dot());
    }

    // DNS CIFRADO QUE EL SERVIDOR NO OFRECE ES INFORMATIVO: LA MAYORIA DE RESOLVERS DE ISP Y ROUTERS NO LO TIENEN
    static State fromProbe(Probe p) {
        return p == Probe.SUPPORTED ? State.GOOD : State.NEUTRAL;
    }

    /** Devuelve el estado de DNSSEC, donde solo validar y exigir cuenta como protegido. */
    public static State dnssec(DnsHealth h) {
        return h.dnssecProbed() && h.dnssecValidates() && h.dnssecEnforces() ? State.GOOD : State.NEUTRAL;
    }

    /** Devuelve el estado de fugas, donde el secuestro o la divergencia es problema, los hosts son aviso y el DNS/53 alterado es informativo. */
    public static State leaks(DnsHealth h) {
        if (h.hijack() || h.divergent()) return State.BAD;
        if (h.hostsShadowed()) return State.AMBER;
        if (h.dns53Intercepted() || h.dns53Untrusted()) return State.NEUTRAL;
        return State.GOOD;
    }

    // ===================== AGREGADO (PEOR CASO ENTRE RESOLVERS) =====================

    /** Devuelve el estado más severo de los resolvers, con la lista vacía como neutral. */
    public static State aggregate(List<DnsHealth> hs, Function<DnsHealth, State> pill) {
        return State.worst(true, hs.stream().map(pill).toArray(State[]::new));
    }

}
