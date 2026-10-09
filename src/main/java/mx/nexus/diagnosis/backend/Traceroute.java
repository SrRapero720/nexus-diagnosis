package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Ras;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.Function;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.DNS_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.TRACE_TIMEOUT;

// TRACEROUTE NATIVO POR ICMP (IPHLPAPI) CON EL TTL FORZADO SALTO A SALTO POR
// IP_OPTION_INFORMATION. EL RTT SALE DE NANOTIME, CON PRECISION SUB-MS EN LA LAN.
public final class Traceroute {
    private static final Marker IT = MarkerManager.getMarker(Traceroute.class.getSimpleName());
    private static final int PROBES = 3;

    private Traceroute() {}

    public record Hop(int n, String ip, String host, boolean ok, String ms) {}

    public record Leg(String kind, String label, String target, int interfaceIndex, String source, List<Hop> hops, String detail) {
        public Leg { hops = List.copyOf(hops); }
        Leg measured(List<Hop> result) { return new Leg(kind, label, target, interfaceIndex, source, result, detail); }
    }

    public static List<Leg> plan(AdapterFacts.Snapshot adapters, List<Ras.Connection> tunnels,
                                 InetAddress destination, int selectedIndex) {
        Diagnostics.Source source = Diagnostics.source(adapters, destination, selectedIndex);
        AdapterFacts.Nic nic = adapters.nics().stream().filter(item -> item.ifIndex() == source.interfaceIndex()
                || item.ipv6IfIndex() == source.interfaceIndex()).findFirst().orElse(null);
        List<Leg> legs = new ArrayList<>();
        boolean vpn = nic != null && nic.category() == AdapterFacts.Category.TUNNEL;
        if (vpn) {
            Ras.Connection tunnel = tunnels.stream().filter(item -> item.name().equalsIgnoreCase(nic.friendly())).findFirst().orElse(null);
            int carrier = tunnel == null ? -1 : NetworkMap.carrier(adapters, tunnel);
            if (carrier > 0 && IpTools.isIp(tunnel.remoteEndpoint())) {
                try {
                    Diagnostics.Source outer = Diagnostics.source(adapters, IpTools.parseIp(tunnel.remoteEndpoint()), carrier);
                    legs.add(new Leg("carrier", "ONT / enlace físico → VPN", tunnel.remoteEndpoint(), outer.interfaceIndex(),
                            outer.address().getHostAddress(), List.of(), "Traza independiente al extremo exterior; su TTL no se suma al del túnel."));
                } catch (IllegalArgumentException unavailable) {
                    legs.add(new Leg("carrier", "ONT / enlace físico → VPN", tunnel.remoteEndpoint(), carrier, "", List.of(), unavailable.getMessage()));
                }
            } else legs.add(new Leg("carrier", "ONT / enlace físico → VPN", "", -1, "", List.of(),
                    "El proveedor VPN no expone su extremo exterior y adaptador portador mediante RAS."));
        }
        legs.add(new Leg(vpn ? "tunnel" : "direct", vpn ? "VPN → destino" : "Origen → destino",
                destination.getHostAddress(), source.interfaceIndex(), source.address() == null ? "" : source.address().getHostAddress(),
                List.of(), vpn ? "Los saltos encapsulados del enlace físico pertenecen al tramo anterior." : ""));
        return List.copyOf(legs);
    }

    public static List<Leg> path(String host, int maxHops, boolean resolveNames, boolean ipv6, int selectedIndex,
                                 Settings config, Consumer<List<Leg>> progress) throws IOException, InterruptedException {
        if (!IcmpEcho.available()) throw new IOException("native ICMP (iphlpapi) is not available");
        ExecutorService resolver = Executors.newVirtualThreadPerTaskExecutor();
        Future<InetAddress> pending = resolver.submit(() -> IpTools.resolve(host, ipv6, selectedIndex));
        try {
            InetAddress target;
            try { target = pending.get(config.timing(DNS_TIMEOUT), TimeUnit.MILLISECONDS); }
            catch (ExecutionException | TimeoutException failure) { throw new IOException("traceroute target resolution failed", failure); }
            List<Leg> legs = new ArrayList<>(plan(AdapterFacts.capture(), Ras.connections(), target, selectedIndex));
            progress.accept(List.copyOf(legs));
            for (int index = 0; index < legs.size(); index++) {
                Leg leg = legs.get(index);
                if (leg.target().isBlank() || leg.kind().equals("carrier") && leg.source().isBlank()) continue;
                int position = index;
                List<Hop> hops = new ArrayList<>();
                InetAddress destination = Diagnostics.scoped(InetAddress.ofLiteral(leg.target()), leg.interfaceIndex());
                InetAddress source = Diagnostics.scoped(IpTools.parseIp(leg.source()), leg.interfaceIndex());
                if (!Diagnostics.selectedGuid().isBlank() && source != null)
                    Diagnostics.requireRoute(leg.interfaceIndex(), source, destination);
                trace(leg.target(), maxHops, resolveNames, destination.getAddress().length == 16, config, hop -> {
                    hops.add(hop); legs.set(position, leg.measured(hops)); progress.accept(List.copyOf(legs));
                }, (name, v6) -> destination, (address, ttl, timeout) -> source == null
                        ? IcmpEcho.probe(address, ttl, timeout) : IcmpEcho.probe(source, address, ttl, timeout),
                        ip -> SystemInfo.reverseName(ip, config));
            }
            return List.copyOf(legs);
        } finally { pending.cancel(true); resolver.shutdownNow(); }
    }

    // SONDA RESUELTA: LA RESPUESTA ICMP Y SU PTR (VACIO SI NO SE PIDIO O NO RESUELVE)
    private record Probed(IcmpEcho.Reply reply, String times, Future<String> host) {}

    @FunctionalInterface
    interface Probe {
        IcmpEcho.Reply probe(InetAddress target, int ttl, int timeoutMs);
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
