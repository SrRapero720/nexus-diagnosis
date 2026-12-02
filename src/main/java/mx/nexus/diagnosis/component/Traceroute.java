package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.BoundedCache;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;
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
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/**
 * Traceroute nativo por ICMP (IPHLPAPI) con el TTL forzado salto a salto por IP_OPTION_INFORMATION.
 * Los TTL se sondean en una ventana deslizante y cada sonda publica la lista completa para verla en vivo.
 */
public final class Traceroute {
    private static final Marker IT = MarkerManager.getMarker(Traceroute.class.getSimpleName());
    /** Latencia añadida (ms) sobre el salto anterior que, si persiste hasta el destino, marca la traza con aviso. */
    public static final int SPIKE_MS = 100;
    // TTL EN VUELO A LA VEZ: UN SALTO MUDO NO DETIENE LA VISTA Y LA RUTA NO RECIBE TREINTA SONDAS DE GOLPE.
    // UNA RACHA DE ESTE TAMAÑO SIN RESPUESTA TRAS EL ULTIMO SALTO QUE CONTESTO DA LA TRAZA POR TERMINADA
    static final int WINDOW = 6;
    /** Motivo que acompaña a un salto mudo que muestra el último router conocido en su TTL. */
    public static final String REMEMBERED = "último salto conocido";
    // MEMORIA COMPARTIDA DE LAS TRAZAS DE LA VENTANA Y DEL MCP: ULTIMA RUTA POR INTERFAZ, ORIGEN Y DESTINO
    private static final Memory MEMORY = new Memory(32);

    private Traceroute() {}

    /** Tramo de una ruta: tipo, etiqueta, destino, interfaz, origen, saltos y detalle. */
    public record Leg(String kind, String label, Ip target, int interfaceIndex, Ip source, List<Hop> hops, String detail) {
        /** Copia la lista de saltos para que el tramo sea inmutable. */
        public Leg { hops = List.copyOf(hops); }
        Leg measured(List<Hop> result) { return new Leg(kind, label, target, interfaceIndex, source, result, detail); }
    }

    /** Veredicto de un salto: estado y motivo del aviso (vacío sin aviso). */
    public record Verdict(State state, String reason) {}

    /** Planea los saltos hacia el destino desde el origen elegido, con el túnel VPN y su portadora cuando aplica. */
    public static List<Leg> plan(Adapter.Snapshot adapters, List<Ras.Connection> tunnels,
                                 InetAddress destination, int selectedIndex) {
        Diagnostics.Source source = Diagnostics.source(adapters, destination, selectedIndex);
        Adapter nic = adapters.nics().stream().filter(item -> item.ifIndex() == source.interfaceIndex()
                || item.ipv6IfIndex() == source.interfaceIndex()).findFirst().orElse(null);
        List<Leg> legs = new ArrayList<>();
        boolean vpn = nic != null && nic.category() == Adapter.Category.TUNNEL;
        if (vpn) {
            Ras.Connection tunnel = tunnels.stream().filter(item -> item.name().equalsIgnoreCase(nic.friendly())).findFirst().orElse(null);
            int carrier = tunnel == null ? -1 : NetworkMap.carrier(adapters, tunnel);
            Ip remote = tunnel == null ? null : tunnel.remoteEndpoint();
            if (carrier > 0 && remote != null) {
                try {
                    Diagnostics.Source outer = Diagnostics.source(adapters, remote.inet(), carrier);
                    legs.add(new Leg("carrier", "ONT / enlace físico → VPN", remote, outer.interfaceIndex(),
                            Ip.of(outer.address()), List.of(), "Traza al extremo exterior del túnel por el adaptador portador."));
                } catch (IllegalArgumentException unavailable) {
                    legs.add(new Leg("carrier", "ONT / enlace físico → VPN", remote, carrier, null, List.of(), unavailable.getMessage()));
                }
            } else legs.add(new Leg("carrier", "ONT / enlace físico → VPN", null, -1, null, List.of(),
                    "El proveedor VPN no expone su extremo exterior y adaptador portador mediante RAS."));
        }
        legs.add(new Leg(vpn ? "tunnel" : "direct", vpn ? "VPN → destino" : "Origen → destino",
                Ip.of(destination), source.interfaceIndex(), Ip.of(source.address()),
                List.of(), vpn ? "Continúa la traza del enlace físico dentro del túnel." : ""));
        return List.copyOf(legs);
    }

    /** Traza la ruta hacia el host por tramos y devuelve cada tramo con sus saltos. */
    public static List<Leg> path(String host, int maxHops, boolean resolveNames, boolean ipv6, int selectedIndex,
                                 Consumer<List<Leg>> progress) throws IOException, InterruptedException {
        if (!IcmpEcho.available()) throw new IOException("native ICMP (iphlpapi) is not available");
        InetAddress target = DnsCheck.resolve(host, ipv6, selectedIndex, TIMEOUTS.dnsMs);
        List<Leg> legs = new ArrayList<>(plan(AdapterFacts.capture(), Ras.connections(), target, selectedIndex));
        progress.accept(List.copyOf(legs));
        for (int index = 0; index < legs.size(); index++) {
            Leg leg = legs.get(index);
            if (leg.target() == null || leg.kind().equals("carrier") && leg.source() == null) continue;
            int position = index;
            InetAddress destination = leg.target().zoned(leg.interfaceIndex()).inet();
            InetAddress source = leg.source() == null ? null : leg.source().zoned(leg.interfaceIndex()).inet();
            if (!Diagnostics.selectedGuid().isBlank() && source != null)
                Diagnostics.requireRoute(leg.interfaceIndex(), source, destination);
            trace(leg.target().text(), maxHops, resolveNames, destination.getAddress().length == 16, TIMEOUTS.traceHopMs, hops -> {
                legs.set(position, leg.measured(hops));
                progress.accept(List.copyOf(legs));
            }, (name, v6) -> destination, (address, ttl, timeout) -> source == null
                    ? IcmpEcho.probe(address, ttl, timeout) : IcmpEcho.probe(source, address, ttl, timeout),
                    SystemInfo::reverseName);
            // LA FOTO FINAL DEL TRAMO CONSULTA Y ACTUALIZA LA MEMORIA: LOS SALTOS MUDOS DE UNA RUTA IGUAL MUESTRAN SU ULTIMO ROUTER
            Leg traced = legs.get(position);
            legs.set(position, traced.measured(MEMORY.remember(traced.interfaceIndex(), traced.source(), traced.target(), traced.hops(),
                    System.currentTimeMillis())));
            progress.accept(List.copyOf(legs));
        }
        return List.copyOf(legs);
    }

    /**
     * Veredicto por salto, alineado con {@code hops}: aviso por pérdida (una sola respuesta de tres que ningún salto
     * posterior desmiente) o por un salto de latencia que persiste hasta el destino; neutral mientras mide o sin
     * respuesta; correcto en el resto.
     */
    public static List<Verdict> assess(List<Hop> hops) {
        List<Verdict> verdicts = new ArrayList<>(hops.size());
        double previous = Double.NaN;
        for (int index = 0; index < hops.size(); index++) {
            Hop hop = hops.get(index);
            if (!hop.ok()) {
                verdicts.add(new Verdict(State.NEUTRAL, hop.remembered() ? REMEMBERED : ""));
                continue;
            }
            double mean = hop.mean(), added = Double.isNaN(previous) ? mean : Math.max(0, mean - previous);
            previous = mean;
            // UN ROUTER QUE LIMITA SUS RESPUESTAS ICMP PIERDE SONDAS QUE LOS SALTOS SIGUIENTES RECIBEN COMPLETAS:
            // LA PERDIDA SOLO CUENTA SI NINGUN SALTO POSTERIOR CONTESTO LAS TRES
            boolean lossy = hop.complete() && hop.lost() >= Hop.PROBES - 1;
            for (int later = index + 1; lossy && later < hops.size(); later++)
                if (hops.get(later).ok() && hops.get(later).complete() && hops.get(later).lost() == 0) lossy = false;
            if (lossy) {
                verdicts.add(new Verdict(State.AMBER, "posible pérdida de paquetes"));
                continue;
            }
            // UN SALTO LENTO QUE LOS SIGUIENTES NO ARRASTRAN SOLO DESPRIORIZA ICMP; EL AVISO EXIGE QUE PERSISTA
            boolean persists = added >= SPIKE_MS;
            for (int later = index + 1; persists && later < hops.size(); later++)
                if (hops.get(later).ok() && hops.get(later).mean() < mean - SPIKE_MS / 2.0) persists = false;
            verdicts.add(persists ? new Verdict(State.AMBER, "salto de latencia +" + Math.round(added) + " ms")
                    : new Verdict(hop.complete() ? State.GOOD : State.NEUTRAL, ""));
        }
        return List.copyOf(verdicts);
    }

    @FunctionalInterface
    interface Probe {
        IcmpEcho.Reply probe(InetAddress target, int ttl, int timeoutMs);
    }

    // CADA SONDA Y CADA NOMBRE RESUELTO REPUBLICAN LA LISTA COMPLETA (SALTOS LANZADOS, CON LOS PENDIENTES VACIOS)
    static void trace(String host, int maxHops, boolean resolveNames, boolean ipv6, int timeoutMs, Consumer<List<Hop>> onUpdate,
                      PingProbe.Resolver resolver, Probe probe, Function<String, String> reverse) throws IOException, InterruptedException {
        int dnsTimeout = TIMEOUTS.dnsMs;
        // UN SALTO POR HILO DE PLATAFORMA DEL ABANICO: EL ECO ICMP ES UNA LLAMADA NATIVA BLOQUEANTE Y FIJARIA UN VIRTUAL
        ExecutorService pool = Threads.fanout();
        InetAddress dest = DnsCheck.await(DnsCheck.lookup(() -> resolver.resolve(host, ipv6)), dnsTimeout);
        Hop[] hops = new Hop[maxHops];
        Future<?>[] probes = new Future<?>[maxHops];
        List<Future<?>> names = new ArrayList<>();
        Semaphore window = new Semaphore(WINDOW);
        Object lock = new Object();
        // limit: ULTIMO TTL DE LA TRAZA; launched: TTL LANZADOS; answered: ULTIMO TTL CON RESPUESTA; done: TRAZA CERRADA
        int[] state = {maxHops, 0, 0, 0};
        RuntimeException[] failure = {null};
        // LA FOTO SE ARMA Y SE ENTREGA BAJO EL MISMO CANDADO: DOS SONDAS NUNCA PUBLICAN SUS LISTAS EN ORDEN INVERSO,
        // Y NADA SE PUBLICA DESPUES DE LA FOTO FINAL. UN FALLO DEL CONSUMIDOR SE GUARDA Y ABORTA LA TRAZA
        Runnable publish = () -> {
            synchronized (lock) {
                if (state[3] != 0 || failure[0] != null) return;
                int shown = Math.min(state[0], state[1]);
                List<Hop> snapshot = new ArrayList<>(shown);
                for (int i = 0; i < shown; i++) snapshot.add(hops[i] == null ? new Hop(i + 1) : hops[i]);
                try {
                    onUpdate.accept(List.copyOf(snapshot));
                } catch (RuntimeException consumer) {
                    failure[0] = consumer;
                }
            }
        };
        long deadline = System.nanoTime() + ((maxHops + WINDOW - 1) / WINDOW) * (Hop.PROBES * timeoutMs + 250L) * 1_000_000L;
        try {
            for (int ttl = 1; ttl <= maxHops; ttl++) {
                if (!window.tryAcquire(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) break;
                int t = ttl;
                synchronized (lock) {
                    if (t > state[0] || failure[0] != null) break;
                    state[1] = t;
                    hops[t - 1] = new Hop(t);
                }
                publish.run();
                probes[t - 1] = pool.submit(() -> {
                    try {
                        for (int sample = 0; sample < Hop.PROBES; sample++) {
                            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                            IcmpEcho.Reply reply = probe.probe(dest, t, timeoutMs);
                            synchronized (lock) {
                                if (t > state[0] || state[3] != 0) return null;
                                hops[t - 1] = hops[t - 1].probed(reply.answered() ? Ip.of(reply.from()) : null,
                                        reply.answered() ? reply.ms() : -1, reply.reached());
                                if (reply.answered()) state[2] = Math.max(state[2], t);
                                // EL DESTINO ALCANZADO CIERRA LA TRAZA: LOS TTL POSTERIORES SE CANCELAN Y DESAPARECEN
                                if (reply.reached()) state[0] = Math.min(state[0], t);
                            }
                            publish.run();
                        }
                        Hop measured;
                        synchronized (lock) {
                            measured = hops[t - 1];
                            // UNA RACHA DE WINDOW TTL COMPLETOS Y MUDOS TRAS EL ULTIMO QUE RESPONDIO CIERRA LA TRAZA
                            int silent = 0;
                            for (int i = state[2]; i < maxHops && hops[i] != null && hops[i].complete() && !hops[i].ok(); i++) silent++;
                            if (silent >= WINDOW) state[0] = Math.min(state[0], state[2] + WINDOW);
                        }
                        if (resolveNames && measured.ok()) {
                            String address = measured.ip().text();
                            Future<?> name = pool.submit(() -> {
                                String resolved = reverse.apply(address);
                                if (resolved == null || resolved.isBlank()) return;
                                synchronized (lock) { hops[t - 1] = hops[t - 1].named(resolved); }
                                publish.run();
                            });
                            synchronized (names) { names.add(name); }
                        }
                        return null;
                    } finally {
                        window.release();
                    }
                });
            }
            // SE ESPERA CADA SALTO HASTA EL ULTIMO DE LA TRAZA; LOS QUE QUEDARON MAS ALLA SE CANCELAN
            for (int i = 0; i < maxHops; i++) {
                Future<?> pending;
                synchronized (lock) {
                    if (failure[0] != null) throw failure[0];
                    if (i >= Math.min(state[0], state[1])) break;
                    pending = probes[i];
                }
                try {
                    pending.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                } catch (TimeoutException | ExecutionException e) {
                    LOGGER.debug(IT, "hop {} probe failed", i + 1, e);
                }
            }
            // UN PTR LENTO NO DESCARTA EL ECO YA RECIBIDO NI BLOQUEA LA TRAZA INDEFINIDAMENTE
            long nameDeadline = System.nanoTime() + dnsTimeout * 1_000_000L;
            List<Future<?>> resolving;
            synchronized (names) { resolving = List.copyOf(names); }
            for (Future<?> name: resolving) {
                try {
                    name.get(Math.max(0, nameDeadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                } catch (TimeoutException | ExecutionException e) {
                    name.cancel(true);
                }
            }
        } finally {
            for (Future<?> future: probes) if (future != null) future.cancel(true);
            synchronized (names) { for (Future<?> name: names) name.cancel(true); }
        }
        // FOTO FINAL: LAS SONDAS QUE NO LLEGARON A ENVIARSE CUENTAN COMO PERDIDAS Y NADA SE PUBLICA DESPUES
        synchronized (lock) {
            if (failure[0] != null) throw failure[0];
            int shown = Math.min(state[0], state[1]);
            List<Hop> snapshot = new ArrayList<>(shown);
            for (int i = 0; i < shown; i++) snapshot.add((hops[i] == null ? new Hop(i + 1) : hops[i]).closed());
            state[3] = 1;
            onUpdate.accept(List.copyOf(snapshot));
        }
    }

    // MEMORIA ACOTADA DE LA ULTIMA RUTA POR INTERFAZ, ORIGEN Y DESTINO: LA IP Y LA HORA EN QUE RESPONDIO CADA TTL. UN SALTO
    // MUDO RECUPERA SU ULTIMO ROUTER SOLO SI CADA SALTO QUE RESPONDIO COINCIDE CON LA RUTA RECORDADA EN SU MISMO TTL
    static final class Memory {
        private final BoundedCache<Key, List<Seen>> routes;

        Memory(final int capacity) {
            this.routes = new BoundedCache<>(capacity);
        }

        // DEVUELVE LA TRAZA CON SUS MUDOS RECORDADOS Y GUARDA LO QUE RESPONDIO. UNA RUTA DISTINTA BORRA LO RECORDADO Y LOS
        // MUDOS DEL FINAL NUNCA SE RELLENAN: PUEDEN SER UNA CAIDA REAL Y NO UN ROUTER QUE DEJO DE RESPONDER ICMP
        synchronized List<Hop> remember(final int interfaceIndex, final Ip source, final Ip target, final List<Hop> hops, final long now) {
            if (target == null || hops.isEmpty()) return hops;
            final Key key = new Key(interfaceIndex, source == null ? null : source.identity(), target.identity());
            final List<Seen> previous = this.routes.get(key);
            int last = -1, matches = 0;
            boolean changed = false;
            for (int i = 0; i < hops.size(); i++) {
                final Hop hop = hops.get(i);
                if (!hop.ok()) continue;
                last = i;
                final Seen seen = previous == null || i >= previous.size() ? null : previous.get(i);
                if (seen == null) continue;
                if (seen.ip().same(hop.ip())) matches++;
                else changed = true;
            }
            // UNA TRAZA TODA MUDA NO PRUEBA NADA: CONSERVA LA RUTA RECORDADA PERO NO LA MUESTRA
            final boolean recall = previous != null && !changed && matches > 0;
            final List<Seen> next = previous == null || changed ? new ArrayList<>() : new ArrayList<>(previous);
            while (next.size() < hops.size()) next.add(null);
            final List<Hop> result = new ArrayList<>(hops.size());
            for (int i = 0; i < hops.size(); i++) {
                final Hop hop = hops.get(i);
                if (hop.ok()) next.set(i, new Seen(hop.ip().identity(), now));
                final Seen seen = recall && !hop.ok() && hop.complete() && i < last && i < previous.size() ? previous.get(i) : null;
                result.add(seen == null ? hop : hop.recalled(seen.ip(), seen.at()));
            }
            this.routes.put(key, next);
            return List.copyOf(result);
        }

        private record Key(int interfaceIndex, Ip source, Ip target) {}

        private record Seen(Ip ip, long at) {}
    }
}
