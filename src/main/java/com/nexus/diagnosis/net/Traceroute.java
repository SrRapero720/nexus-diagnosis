package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.win.IcmpEcho;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.Function;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.DNS_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.TRACE_TIMEOUT;

// TRACEROUTE NATIVO POR ICMP (IPHLPAPI) CON EL TTL FORZADO SALTO A SALTO POR
// IP_OPTION_INFORMATION. EL RTT SALE DE NANOTIME, CON PRECISION SUB-MS EN LA LAN.
public final class Traceroute {
    private static final Marker IT = MarkerManager.getMarker(Traceroute.class.getSimpleName());
    private static final int PROBES = 3;

    private Traceroute() {}

    public record Hop(int n, String ip, String host, boolean ok, String ms) {}

    // SONDA RESUELTA: LA RESPUESTA ICMP Y SU PTR (VACIO SI NO SE PIDIO O NO RESUELVE)
    private record Probed(IcmpEcho.Reply reply, String times, Future<String> host) {}

    @FunctionalInterface
    interface Probe {
        IcmpEcho.Reply probe(InetAddress target, int ttl, int timeoutMs);
    }

    public static void trace(String host, int maxHops, boolean resolveNames, boolean ipv6, Settings config, Consumer<Hop> onHop) throws IOException, InterruptedException {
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
            long deadline = System.nanoTime() + (PROBES * timeout + 250L) * 1_000_000L;
            long nameDeadline = deadline + dnsTimeout * 1_000_000L;
            for (int ttl = 1; ttl <= maxHops; ttl++) {
                int t = ttl;
                probes.add(pool.submit(() -> {
                    IcmpEcho.Reply reply = null;
                    List<String> times = new ArrayList<>(PROBES);
                    for (int sample = 0; sample < PROBES; sample++) {
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        IcmpEcho.Reply current = probe.probe(dest, t, timeout);
                        times.add(current.answered() ? Text.ms(current.ms()) : "*");
                        if (reply == null || !reply.answered() || current.reached()) reply = current;
                    }
                    String address = reply.answered() ? reply.from().getHostAddress() : "";
                    Future<String> name = resolveNames && reply.answered()
                            ? pool.submit(() -> reverse.apply(address)) : null;
                    return new Probed(reply, String.join(" · ", times), name);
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
                onHop.accept(new Hop(n, reply.from().getHostAddress(), name, true, measured.times()));
                if (reply.reached()) break;
            }
        } finally {
            resolved.cancel(true);
            for (Future<Probed> future: probes) future.cancel(true);
            pool.shutdownNow();
        }
    }
}
