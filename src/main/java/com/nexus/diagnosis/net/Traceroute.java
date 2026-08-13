package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Traceroute nativo por ICMP (iphlpapi) con el TTL forzado salto a salto por IP_OPTION_INFORMATION.
 * Lanza todas las sondas en paralelo — no salto a salto como tracert — y las emite en orden para el
 * revelado progresivo, cortando en el destino. El RTT sale de nanoTime, con precision sub-ms en la LAN.
 */
public final class Traceroute {
    private static final Marker IT = MarkerManager.getMarker(Traceroute.class.getSimpleName());
    private static final int TIMEOUT = 1500;    // ms POR SONDA, IGUAL QUE EL -w DEL tracert ANTERIOR

    private Traceroute() {}

    public record Hop(int n, String ip, String host, boolean ok, String ms) {}

    // SONDA RESUELTA: LA RESPUESTA ICMP Y SU PTR (VACIO SI NO SE PIDIO O NO RESUELVE)
    private record Probed(IcmpEcho.Reply reply, String host) {}

    public static void trace(String host, int maxHops, boolean resolveNames, boolean ipv6, Consumer<Hop> onHop) throws IOException, InterruptedException {
        if (!IcmpEcho.available()) throw new IOException("native ICMP (iphlpapi) is not available");
        InetAddress dest = Family.resolve(host, ipv6);

        // POOL DE BARRIDO COMPARTIDO (NO SE APAGA): TODAS LAS SONDAS EN VUELO, EL TIEMPO LO MARCA EL SALTO MAS LENTO
        // CON resolveNames EL PTR CORRE DENTRO DE LA MISMA TAREA: EL NOMBRE LLEGA EN PARALELO, NO SERIALIZA LA EMISION
        ExecutorService pool = ThreadTool.sweep();
        List<Future<Probed>> probes = new ArrayList<>(maxHops);
        for (int ttl = 1; ttl <= maxHops; ttl++) {
            int t = ttl;
            probes.add(pool.submit(() -> {
                IcmpEcho.Reply r = IcmpEcho.probe(dest, t, TIMEOUT);
                String name = resolveNames && r.answered() ? SystemInfo.reverseName(r.from().getHostAddress()) : null;
                return new Probed(r, name == null ? "" : name);
            }));
        }
        // SE EMITE EN ORDEN Y SE CORTA EN EL DESTINO (IP_SUCCESS): LOS SALTOS SUPERIORES YA NO IMPORTAN
        for (int i = 0; i < maxHops; i++) {
            Probed p;
            try {
                p = probes.get(i).get();
            } catch (ExecutionException e) {
                LOGGER.debug(IT, "hop {} probe failed", i + 1, e.getCause());
                p = null;
            }
            int n = i + 1;
            if (p == null || !p.reply().answered()) {
                onHop.accept(new Hop(n, "", "", false, ""));
                continue;
            }
            IcmpEcho.Reply r = p.reply();
            onHop.accept(new Hop(n, r.from().getHostAddress(), p.host(), true, fmtMs(r.ms())));
            if (r.reached()) break;
        }
    }

    // PRECISION SUB-ms EN LA LAN (nanoTime), ENTERO EN SALTOS LEJANOS DONDE LOS DECIMALES SOBRAN
    private static String fmtMs(double ms) {
        if (ms < 10) return String.format(Locale.US, "%.2f ms", ms);
        if (ms < 100) return String.format(Locale.US, "%.1f ms", ms);
        return Math.round(ms) + " ms";
    }
}
