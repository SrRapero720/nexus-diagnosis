package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.PMTU_TIMEOUT;

// DESCUBRE PMTU IPV4 POR ECOS DF Y ALIMENTA LA CACHE PMTU IPV6 DEL KERNEL PARA LEERLA CON IP HELPER.
public final class Pmtu {
    private static final Marker IT = MarkerManager.getMarker(Pmtu.class.getSimpleName());
    // VENTANA DE BUSQUEDA IPV4 ENTRE 1200 Y 1500; EL LIMITE NO REPRESENTA EL MINIMO DEL PROTOCOLO IPV6.
    private static final int FLOOR_MTU = 1200, CEIL_MTU = 1500;
    private static final int V4_OVERHEAD = 28, V6_OVERHEAD = 48;   // IP(20/40) + ICMP(8): payload = MTU - OVERHEAD
    private static final String FALLBACK = "1.1.1.1";
    private static final List<String> PUBLIC_FALLBACKS = List.of(FALLBACK, "8.8.8.8", "9.9.9.9");
    private static final List<String> PUBLIC_V6 = List.of("2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe");
    // CODIGOS DE UNA SONDA: PASA, DEMASIADO GRANDE (RESPUESTA ICMP) O TIMEOUT (SILENCIO)
    private static final int PASS = 0, TOO_BIG = 1, TIMEOUT_HIT = 2;

    public static final String CLEAN = "CLEAN", REDUCED = "REDUCED", BLACK_HOLE = "BLACK_HOLE", UNKNOWN = "UNKNOWN";

    private Pmtu() {}

    // PATH MTU MEDIDO, VEREDICTO (CLEAN/REDUCED/BLACK_HOLE/UNKNOWN) Y EL DESTINO CONTRA EL QUE SE MIDIO.
    public record PathMtu(int mtu, String verdict, String target, String reason) {
        public PathMtu {
            verdict = verdict == null ? UNKNOWN : verdict;
            target = target == null ? "" : target;
            reason = reason == null ? "" : reason;
        }

        public PathMtu(int mtu, String verdict, String target) {
            this(mtu, verdict, target, "");
        }
    }

    // MIDE EL PATH MTU HACIA EL HOST DE TRAZA SI ES PUBLICO, SI NO A 1.1.1.1. BLOQUEANTE: LANZAR EN UN HILO DE FONDO

    // MIDE UNA RUTA USANDO LA FOTO DE AJUSTES RECIBIDA DURANTE TODA LA BUSQUEDA BINARIA.
    public static PathMtu discover(String traceHost, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        Set<String> targets = targets(traceHost);
        if (!IcmpEcho.available())
            return new PathMtu(0, UNKNOWN, String.join(", ", targets), "ICMP nativo no está disponible; UAC no es requerido");
        StringBuilder failures = new StringBuilder();
        for (String target: targets) {
            InetAddress dest;
            try {
                dest = InetAddress.getByName(target);
            } catch (UnknownHostException e) {
                if (!failures.isEmpty()) failures.append("; ");
                failures.append(target).append(": dirección inválida");
                continue;
            }
            PathMtu measured = discover(dest, target, settings.timing(PMTU_TIMEOUT));
            if (!UNKNOWN.equals(measured.verdict())) {
                LOGGER.debug(IT, "PMTU to {} = {} ({})", target, measured.mtu(), measured.verdict());
                return measured;
            }
            if (!failures.isEmpty()) failures.append("; ");
            failures.append(target).append(": ").append(measured.reason());
        }
        return new PathMtu(0, UNKNOWN, String.join(", ", targets),
                failures + "; la prueba PMTU no depende de permisos de administrador");
    }

    // GENERA ENTRADAS PMTU IPV6 EN EL KERNEL; EL VALOR AUTORITATIVO SE LEE DESPUÉS DE MIB_IPPATH_ROW.
    public static void refreshIpv6Paths(AdapterFacts.Nic owner, Settings settings) {
        if (owner == null || settings == null || !IcmpEcho.available()) return;
        IphlpUnicast source = null;
        for (IphlpUnicast address: owner.unicastV6())
            if (!address.duplicate() && address.dadState() == 4 && IpTools.isGlobalV6(address.ip())) {
                source = address;
                break;
            }
        if (source == null) for (IphlpUnicast address: owner.unicastV6())
            if (!address.duplicate() && IpTools.isGlobalV6(address.ip())) {
                source = address;
                break;
            }
        if (source == null) return;
        try {
            InetAddress local = InetAddress.getByName(source.ip());
            for (String target: PUBLIC_V6) {
                InetAddress destination = InetAddress.getByName(target);
                IcmpEcho.probeDf(local, destination, CEIL_MTU - V6_OVERHEAD, settings.timing(PMTU_TIMEOUT));
            }
        } catch (RuntimeException | UnknownHostException e) {
            LOGGER.debug(IT, "IPv6 PMTU cache refresh failed for {}", owner.friendly(), e);
        }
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

    // DESTINO DE MEDIDA: EL HOST DE TRAZA SI ES UN LITERAL v4 PUBLICO, SI NO 1.1.1.1 (UN NOMBRE NO SE ASUME PUBLICO)
    private static String publicTarget(String traceHost) {
        if (IpTools.isV4Literal(traceHost) && !IpTools.isPrivate(traceHost)) return traceHost;
        return FALLBACK;
    }

    private static Set<String> targets(String traceHost) {
        LinkedHashSet<String> targets = new LinkedHashSet<>();
        targets.add(publicTarget(traceHost));
        targets.addAll(PUBLIC_FALLBACKS);
        return targets;
    }
}
