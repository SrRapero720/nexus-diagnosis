package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Traceroute nativo por ICMP (iphlpapi) con el TTL forzado salto a salto por IP_OPTION_INFORMATION.
 * Lanza todas las sondas en paralelo — no salto a salto como tracert — y las emite en orden para el
 * revelado progresivo, cortando en el destino. El RTT sale de nanoTime, con precision sub-ms en la LAN.
 */
public final class Traceroute {
    private static final int TIMEOUT = 1500;    // ms POR SONDA, IGUAL QUE EL -w DEL tracert ANTERIOR
    private static final int MAX_PARALLEL = 48; // TECHO DE HILOS: maxHops SUELE SER 30, ESTO ACOTA EL POOL

    private Traceroute() {}

    public record Hop(int n, String ip, boolean ok, String ms) {}

    // resolveNames SE RESERVA: EL ICMP NATIVO DEVUELVE IPs Y EL DNS INVERSO POR SALTO SERA UNA CAPA POSTERIOR
    public static void trace(String host, int maxHops, boolean resolveNames, boolean ipv6, Consumer<Hop> onHop) throws IOException, InterruptedException {
        if (!IcmpEcho.available()) throw new IOException("native ICMP (iphlpapi) is not available");
        InetAddress dest = Family.resolve(host, ipv6);

        int threads = Math.max(1, Math.min(maxHops, MAX_PARALLEL));
        ExecutorService pool = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "nexus-trace");
            t.setDaemon(true);
            return t;
        });
        try {
            // TODAS LAS SONDAS EN VUELO A LA VEZ: EL TIEMPO TOTAL LO MARCA EL SALTO MAS LENTO, NO LA SUMA
            List<Future<IcmpEcho.Reply>> probes = new ArrayList<>(maxHops);
            for (int ttl = 1; ttl <= maxHops; ttl++) {
                int t = ttl;
                probes.add(pool.submit(() -> IcmpEcho.probe(dest, t, TIMEOUT)));
            }
            // SE EMITE EN ORDEN Y SE CORTA EN EL DESTINO (IP_SUCCESS): LOS SALTOS SUPERIORES YA NO IMPORTAN
            for (int i = 0; i < maxHops; i++) {
                IcmpEcho.Reply r;
                try {
                    r = probes.get(i).get();
                } catch (ExecutionException e) {
                    LOGGER.debug("hop {} probe failed", i + 1, e.getCause());
                    r = null;
                }
                int n = i + 1;
                if (r == null || !r.answered()) {
                    onHop.accept(new Hop(n, "", false, ""));
                    continue;
                }
                onHop.accept(new Hop(n, r.from().getHostAddress(), true, fmtMs(r.ms())));
                if (r.reached()) break;
            }
        } finally {
            pool.shutdownNow();
        }
    }

    // PRECISION SUB-ms EN LA LAN (nanoTime), ENTERO EN SALTOS LEJANOS DONDE LOS DECIMALES SOBRAN
    private static String fmtMs(double ms) {
        if (ms < 10) return String.format(Locale.US, "%.2f ms", ms);
        if (ms < 100) return String.format(Locale.US, "%.1f ms", ms);
        return Math.round(ms) + " ms";
    }
}
