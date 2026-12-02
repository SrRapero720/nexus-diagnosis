package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.CachedMtu;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/** Descubre PMTU IPv4 por ecos DF y alimenta la caché PMTU IPv6 del kernel para leerla con IP Helper. */
public final class Pmtu {
    private static final Marker IT = MarkerManager.getMarker(Pmtu.class.getSimpleName());
    // VENTANA DE BUSQUEDA IPV4 ENTRE 1200 Y 1500; EL LIMITE NO REPRESENTA EL MINIMO DEL PROTOCOLO IPV6.
    private static final int FLOOR_MTU = 1200, CEIL_MTU = 1500;
    private static final int V4_OVERHEAD = 28, V6_OVERHEAD = 48;   // IP(20/40) + ICMP(8): payload = MTU - OVERHEAD
    // CODIGOS DE UNA SONDA: PASA, DEMASIADO GRANDE (RESPUESTA ICMP) O TIMEOUT (SILENCIO)
    private static final int PASS = 0, TOO_BIG = 1, TIMEOUT_HIT = 2;

    public static final String CLEAN = "CLEAN", REDUCED = "REDUCED", BLACK_HOLE = "BLACK_HOLE", UNKNOWN = "UNKNOWN";

    private Pmtu() {}

    /** Path MTU medido, veredicto (CLEAN, REDUCED, BLACK_HOLE o UNKNOWN) y el destino contra el que se midió. */
    public record PathMtu(int mtu, String verdict, String target, String reason) {
        /** Normaliza el veredicto, el destino y el motivo nulos a texto vacío. */
        public PathMtu {
            verdict = verdict == null ? UNKNOWN : verdict;
            target = target == null ? "" : target;
            reason = reason == null ? "" : reason;
        }

        /** Crea un resultado sin motivo. */
        public PathMtu(int mtu, String verdict, String target) {
            this(mtu, verdict, target, "");
        }
    }

    /**
     * Mide el path MTU hacia el host de traza si es una IPv4 pública y después prueba las anclas públicas.
     * Un nombre no se asume público. Es bloqueante, lanzar en un hilo de fondo.
     */
    public static PathMtu discover(String traceHost) {
        int timeout = TIMEOUTS.pmtuMs;
        Set<Ip> targets = new LinkedHashSet<>();
        Ip trace = Ip.parse(traceHost);
        if (trace != null && !trace.v6() && trace.global()) targets.add(trace);
        for (Dns anchor: Dns.ANCHORS) targets.add(anchor.primary(false));
        String all = targets.stream().map(Ip::text).collect(Collectors.joining(", "));
        if (!IcmpEcho.available())
            return new PathMtu(0, UNKNOWN, all, "ICMP nativo no está disponible; UAC no es requerido");
        StringBuilder failures = new StringBuilder();
        for (Ip target: targets) {
            PathMtu measured = discover(target.inet(), target.text(), timeout);
            if (!UNKNOWN.equals(measured.verdict())) {
                LOGGER.debug(IT, "PMTU to {} = {} ({})", target, measured.mtu(), measured.verdict());
                return measured;
            }
            if (!failures.isEmpty()) failures.append("; ");
            failures.append(target).append(": ").append(measured.reason());
        }
        return new PathMtu(0, UNKNOWN, all, failures + "; la prueba PMTU no depende de permisos de administrador");
    }

    /** Genera entradas PMTU IPv6 en el kernel, el valor autoritativo se lee después de MIB_IPPATH_ROW. */
    public static void refreshIpv6Paths(Adapter owner) {
        if (owner == null || !IcmpEcho.available()) return;
        // ORIGEN: UNA GLOBAL USABLE, PREFERIDA SI LA HAY; UNA ULA O LINK-LOCAL NO ALCANZA LAS ANCLAS PUBLICAS
        AssignedIp source = owner.source(Dns.ANCHORS.getFirst().primary(true));
        if (source == null || !source.ip().global()) return;
        try {
            for (Dns anchor: Dns.ANCHORS)
                IcmpEcho.probeDf(source.ip().inet(), anchor.primary(true).inet(), CEIL_MTU - V6_OVERHEAD, TIMEOUTS.pmtuMs);
        } catch (RuntimeException e) {
            LOGGER.debug(IT, "IPv6 PMTU cache refresh failed for {}", owner.friendly(), e);
        }
    }

    /**
     * Devuelve la MTU de ruta que Windows ya aprendió para los destinos de Internet de una dirección, distingue el PMTU real de la MTU del adaptador.
     * Una asociación por familia no prueba el origen NAT. Devuelve null si la caché no tiene evidencia.
     */
    public static CachedMtu cached(Ip source, int interfaceIndex, Iphlp.PathSnapshot snapshot) {
        if (source == null || snapshot == null || !snapshot.ok()) return null;
        List<Iphlp.IpPath> candidates = new ArrayList<>();
        for (Iphlp.IpPath path: snapshot.paths()) {
            if (path == null || path.ifIndex() != interfaceIndex || path.destination().v6() != source.v6()
                    || path.nextHop() == null || path.destination().same(path.nextHop())) continue;
            // SOLO DESTINOS DE INTERNET CON UNA MTU VALIDA PARA SU FAMILIA (IPV6 EXIGE 1280, IPV4 576)
            if (path.destination().global() && path.pathMtu() >= (source.v6() ? 1280 : 576)) candidates.add(path);
        }
        boolean exact = candidates.stream().anyMatch(path -> source.same(path.source()));
        int minimum = Integer.MAX_VALUE, maximum = 0;
        Set<Ip> targets = new LinkedHashSet<>();
        for (Iphlp.IpPath path: candidates) {
            if (exact && !source.same(path.source())) continue;
            minimum = Math.min(minimum, path.pathMtu());
            maximum = Math.max(maximum, path.pathMtu());
            targets.add(path.destination());
        }
        return minimum == Integer.MAX_VALUE ? null
                : new CachedMtu(minimum, maximum, targets.size(), exact, targets.stream().limit(5).toList());
    }

    private static PathMtu discover(InetAddress dest, String target, int timeout) {
        int overhead = dest instanceof Inet6Address ? V6_OVERHEAD : V4_OVERHEAD;
        int floorP = FLOOR_MTU - overhead, ceilP = CEIL_MTU - overhead;

        // EL SUELO DEBE PASAR PARA QUE LA MEDIDA VALGA; SI NI EL SUELO LLEGA, EL DESTINO NO ADMITE ESTA SONDA.
        int floorStatus = dfStatus(dest, floorP, timeout);
        if (floorStatus != PASS) return new PathMtu(0, UNKNOWN, target,
                floorStatus == TOO_BIG ? "la ruta no admite la MTU mínima de 1200" : "sin respuesta ICMP DF a MTU 1200");
        // SI EL TECHO PASA, LA RUTA ESTA LIMPIA A 1500 Y NO HACE FALTA BUSCAR.
        int ceilingStatus = dfStatus(dest, ceilP, timeout);
        if (ceilingStatus == PASS)
            return new PathMtu(CEIL_MTU, CLEAN, target, "Respondió con MTU 1500 y no fragmentar");

        // BUSQUEDA BINARIA: lo = MAYOR PAYLOAD QUE PASA, hi = MENOR QUE FALLA; SE GUARDA EL MOTIVO DEL FALLO EN hi
        int lo = floorP, hi = ceilP, boundaryStatus = ceilingStatus;
        while (hi - lo > 1) {
            int mid = (lo + hi) >>> 1;
            int st = dfStatus(dest, mid, timeout);
            if (st == PASS) {
                lo = mid;
            } else {
                hi = mid;
                boundaryStatus = st;
            }
        }
        int mtu = lo + overhead;
        // EL ROUTER AVISO (TOO_BIG) = REDUCCION LEGITIMA; SILENCIO (TIMEOUT) SOBRE UN TAMAÑO MENOR QUE SI PASA = AGUJERO NEGRO
        String verdict = boundaryStatus == TOO_BIG ? REDUCED : BLACK_HOLE;
        String reason = boundaryStatus == TOO_BIG ? "La ruta respondió Packet Too Big por encima de MTU " + mtu
                : "Los tamaños superiores a MTU " + mtu + " dejaron de responder sin Packet Too Big";
        return new PathMtu(mtu, verdict, target, reason);
    }

    // UNA SONDA DF; REINTENTA UNA VEZ ANTE UN TIMEOUT PARA QUE UN SOLO PAQUETE PERDIDO NO FINJA UN AGUJERO NEGRO
    private static int dfStatus(InetAddress dest, int payload, int timeoutMs) {
        for (int attempt = 0; attempt < 2; attempt++) {
            Diagnostics.Source source = Diagnostics.source(dest);
            IcmpEcho.Reply r = source.address() == null ? IcmpEcho.probeDf(dest, payload, timeoutMs)
                    : IcmpEcho.probeDf(source.address(), dest, payload, timeoutMs);
            if (r.reached()) return PASS;
            if (r.tooBig()) return TOO_BIG;
        }
        return TIMEOUT_HIT;
    }
}
