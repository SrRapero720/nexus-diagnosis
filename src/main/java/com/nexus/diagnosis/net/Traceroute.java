package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.*;

import com.nexus.diagnosis.config.Settings;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Function;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import com.nexus.diagnosis.win.IcmpEcho;

/**
 * Traceroute nativo por ICMP (iphlpapi) con el TTL forzado salto a salto por IP_OPTION_INFORMATION.
 * Lanza todas las sondas en paralelo — no salto a salto como tracert — y las emite en orden para el
 * revelado progresivo, cortando en el destino. El RTT sale de nanoTime, con precision sub-ms en la LAN.
 */
public final class Traceroute {
    private static final Marker IT = MarkerManager.getMarker(Traceroute.class.getSimpleName());

    private Traceroute() {}

    public record Hop(int n, String ip, String host, boolean ok, String ms) {}

    // SONDA RESUELTA: LA RESPUESTA ICMP Y SU PTR (VACIO SI NO SE PIDIO O NO RESUELVE)
    private record Probed(IcmpEcho.Reply reply, Future<String> host) {}

    @FunctionalInterface
    interface Probe {
        IcmpEcho.Reply probe(InetAddress target, int ttl, int timeoutMs);
    }

    public static void trace(String host, int maxHops, boolean resolveNames, boolean ipv6, Settings config,
                             Consumer<Hop> onHop) throws IOException, InterruptedException {
        if (!IcmpEcho.available()) throw new IOException("native ICMP (iphlpapi) is not available");
        trace(host, maxHops, resolveNames, ipv6, config, onHop, IpTools::resolve, IcmpEcho::probe,
                ip -> SystemInfo.reverseName(ip, config));
    }

    static void trace(String host, int maxHops, boolean resolveNames, boolean ipv6, Settings config,
                      Consumer<Hop> onHop, PingProbe.Resolver resolver, Probe probe,
                      Function<String, String> reverse) throws IOException, InterruptedException {
        int timeout = config.timing(TRACE_TIMEOUT), dnsTimeout = config.timing(DNS_TIMEOUT);
        ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();
        List<Future<Probed>> probes = new ArrayList<>(maxHops);
        Future<InetAddress> resolved = pool.submit(() -> resolver.resolve(host, ipv6));
        try {
            InetAddress dest;
            try {
                dest = resolved.get(dnsTimeout, TimeUnit.MILLISECONDS);
            } catch (TimeoutException | ExecutionException e) {
                throw new IOException("traceroute target resolution failed", e);
            }
            long deadline = System.nanoTime() + timeout * 1_000_000L;
            long nameDeadline = deadline + dnsTimeout * 1_000_000L;
            for (int ttl = 1; ttl <= maxHops; ttl++) {
                int t = ttl;
                probes.add(pool.submit(() -> {
                    IcmpEcho.Reply reply = probe.probe(dest, t, timeout);
                    Future<String> name = resolveNames && reply.answered()
                            ? pool.submit(() -> reverse.apply(reply.from().getHostAddress())) : null;
                    return new Probed(reply, name);
                }));
            }
            // UN PTR LENTO NO DESCARTA EL ECO YA RECIBIDO NI BLOQUEA LA TRAZA INDEFINIDAMENTE.
            for (int i = 0; i < maxHops; i++) {
                Probed measured = null;
                try {
                    measured = probes.get(i).get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                } catch (TimeoutException | ExecutionException e) {
                    LOGGER.debug(IT, "hop {} probe failed", i + 1, e);
                }
                int n = i + 1;
                if (measured == null || !measured.reply().answered()) {
                    onHop.accept(new Hop(n, "", "", false, ""));
                    continue;
                }
                String name = "";
                if (measured.host() != null) {
                    try {
                        String result = measured.host().get(Math.max(0, nameDeadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                        if (result != null) name = result;
                    } catch (TimeoutException | ExecutionException e) {
                        measured.host().cancel(true);
                    }
                }
                IcmpEcho.Reply reply = measured.reply();
                onHop.accept(new Hop(n, reply.from().getHostAddress(), name, true, Text.ms(reply.ms())));
                if (reply.reached()) break;
            }
        } finally {
            resolved.cancel(true);
            for (Future<Probed> future: probes) future.cancel(true);
            pool.shutdownNow();
        }
    }
}
