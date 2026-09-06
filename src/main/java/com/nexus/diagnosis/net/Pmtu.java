package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.win.IcmpEcho;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.PMTU_TIMEOUT;

/**
 * Descubrimiento del Path MTU por busqueda binaria de ecos ICMP con Don't-Fragment: encuentra el mayor
 * payload que llega a un destino publico y clasifica el resultado. Distingue una reduccion legitima
 * (el router responde "Packet Too Big", tipico de PPPoE 1492 o tunel 1480) de un agujero negro de MTU
 * (el DF grande se pierde en silencio, sin respuesta ICMP), la causa clasica de "algunas paginas cuelgan".
 */
public final class Pmtu {
    private static final Marker IT = MarkerManager.getMarker(Pmtu.class.getSimpleName());
    // SUELO 1200 (MINIMO PRACTICO IPv6) Y TECHO 1500 (ETHERNET); LA MTU DE INTERNET NO SUELE PASAR DE 1500
    private static final int FLOOR_MTU = 1200, CEIL_MTU = 1500;
    private static final int V4_OVERHEAD = 28, V6_OVERHEAD = 48;   // IP(20/40) + ICMP(8): payload = MTU - OVERHEAD
    private static final String FALLBACK = "1.1.1.1";
    // CODIGOS DE UNA SONDA: PASA, DEMASIADO GRANDE (RESPUESTA ICMP) O TIMEOUT (SILENCIO)
    private static final int PASS = 0, TOO_BIG = 1, TIMEOUT_HIT = 2;

    public static final String CLEAN = "CLEAN", REDUCED = "REDUCED", BLACK_HOLE = "BLACK_HOLE", UNKNOWN = "UNKNOWN";

    private Pmtu() {
    }

    /**
     * Path MTU medido, veredicto (CLEAN/REDUCED/BLACK_HOLE/UNKNOWN) y el destino contra el que se midio.
     */
    public record PathMtu(int mtu, String verdict, String target) {
    }

    // MIDE EL PATH MTU HACIA EL HOST DE TRAZA SI ES PUBLICO, SI NO A 1.1.1.1. BLOQUEANTE: LANZAR EN UN HILO DE FONDO

    /**
     * Mide una ruta usando la foto de ajustes recibida durante toda la busqueda binaria.
     */
    public static PathMtu discover(String traceHost, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        String target = publicTarget(traceHost);
        if (!IcmpEcho.available()) return new PathMtu(0, UNKNOWN, target);
        InetAddress dest;
        try {
            dest = InetAddress.getByName(target);
        } catch (UnknownHostException e) {
            LOGGER.debug(IT, "PMTU target {} did not resolve", target, e);
            return new PathMtu(0, UNKNOWN, target);
        }
        int overhead = dest instanceof Inet6Address ? V6_OVERHEAD : V4_OVERHEAD;
        int floorP = FLOOR_MTU - overhead, ceilP = CEIL_MTU - overhead;

        // EL SUELO DEBE PASAR PARA QUE LA MEDIDA VALGA; SI NI EL SUELO LLEGA, EL DESTINO NO RESPONDE AL ECO
        if (dfStatus(dest, floorP, settings.timing(PMTU_TIMEOUT)) != PASS) return new PathMtu(0, UNKNOWN, target);
        // SI EL TECHO PASA, LA RUTA ESTA LIMPIA A 1500 Y NO HACE FALTA BUSCAR
        if (dfStatus(dest, ceilP, settings.timing(PMTU_TIMEOUT)) == PASS) return new PathMtu(CEIL_MTU, CLEAN, target);

        // BUSQUEDA BINARIA: lo = MAYOR PAYLOAD QUE PASA, hi = MENOR QUE FALLA; SE GUARDA EL MOTIVO DEL FALLO EN hi
        int lo = floorP, hi = ceilP, boundaryStatus = TIMEOUT_HIT;
        while (hi - lo > 1) {
            int mid = (lo + hi) >>> 1;
            int st = dfStatus(dest, mid, settings.timing(PMTU_TIMEOUT));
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
        LOGGER.info(IT, "PMTU to {} = {} ({})", target, mtu, verdict);
        return new PathMtu(mtu, verdict, target);
    }

    // UNA SONDA DF; REINTENTA UNA VEZ ANTE UN TIMEOUT PARA QUE UN SOLO PAQUETE PERDIDO NO FINJA UN AGUJERO NEGRO
    private static int dfStatus(InetAddress dest, int payload, int timeoutMs) {
        for (int attempt = 0; attempt < 2; attempt++) {
            IcmpEcho.Reply r = IcmpEcho.probeDf(dest, payload, timeoutMs);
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
}
