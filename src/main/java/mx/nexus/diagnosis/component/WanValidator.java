package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.IcmpListener;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.config.NexusConfig.TRACE;

/**
 * Validador WAN: en cada ronda mide, por cada conexión IPv4, la IP pública (STUN) y la ruta privada (traza TTL) de
 * los mismos flujos UDP, y conserva cada WAN mientras su rama privada exista en la topología.
 */
public final class WanValidator implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(WanValidator.class.getSimpleName());
    private static final int FLOWS = 24, HOPS = 12, BURST = 6, MAX_WANS = 64, AGREEMENTS = 8;
    // STUN (RFC 5389): EL SERVIDOR RESPONDE CON LA DIRECCION Y PUERTO DE ORIGEN QUE VIO, ES DECIR, LO QUE DEJO EL NAT
    private static final int MAGIC_COOKIE = 0x2112A442;
    private static final int BINDING_REQUEST = 0x0001, BINDING_SUCCESS = 0x0101, XOR_MAPPED_ADDRESS = 0x0020;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final ReentrantLock measuring = new ReentrantLock();
    // FLUJOS VIVOS POR CONEXION; SOLO LOS TOCA EL HILO QUE TIENE measuring
    private final Map<Wan.Connection, List<Flow>> sockets = new LinkedHashMap<>();
    private final Map<Wan.Connection, WanPath> paths = new LinkedHashMap<>();
    private final Map<Wan.Connection, List<Ip>> routes = new LinkedHashMap<>();
    // TRAZAS DE LA ULTIMA RONDA: PERMITEN ASOCIAR UNA SALIDA SIN RAMA CUANDO EL MAPA PUBLICA LA RAMA QUE RECORRIO
    private final Map<Wan.Connection, List<Trace>> traces = new LinkedHashMap<>();
    // RONDAS SEGUIDAS EN LAS QUE LA TRAZA UDP NO VIO NINGUN SALTO, POR CONEXION; SOLO LO TOCA EL HILO QUE TIENE measuring
    private final Map<Wan.Connection, Integer> silentTraces = new HashMap<>();
    // VEREDICTO POR CONEXION: true SI EL BALANCEADOR ELIGE LA WAN POR DESTINO, false SI POR FLUJO; AUSENTE SIN EVIDENCIA
    private final Map<Wan.Connection, Boolean> affinities = new HashMap<>();
    // POOL PROPIO PARA LAS RUTAS POR ECO: EN EL ABANICO COMPARTIDO ESPERARIAN DETRAS DE LOS BARRIDOS Y VENCERIA SU PLAZO
    private final ExecutorService routing = Threads.pool("nexus-wan-echo", 16);
    private volatile boolean closed;

    /**
     * Resultado de un flujo UDP en una ronda.
     *
     * @param port puerto local del flujo; cero en una ruta trazada por eco ICMP, que no tiene flujo
     * @param publicIp IP pública que STUN devolvió igual antes y después de la traza; null si cambió o no respondió
     * @param hops saltos privados (RFC 1918) contiguos desde el primer TTL que ambas pasadas repitieron sin huecos
     */
    public record Trace(int port, Ip publicIp, List<Ip> hops) {
        /** Copia la lista de saltos para que la traza sea inmutable. */
        public Trace {
            hops = List.copyOf(hops);
        }
    }

    /**
     * Ronda sobre una conexión: la traza de cada flujo y la cobertura STUN.
     *
     * @param connection conexión medida
     * @param traces flujos con mapeo público estable o con ruta privada observada
     * @param route saltos de la primera pasada hasta el primer salto público, para el análisis CGNAT
     * @param reachable IP locales de WAN conocidas que ninguna traza vio pero respondieron a un eco directo
     * @param attempted flujos intentados
     * @param answered flujos con mapeo público estable
     * @param destinations servidores STUN distintos que respondieron a esos flujos
     */
    public record Sample(Wan.Connection connection, List<Trace> traces, List<Ip> route, List<Ip> reachable,
                         int attempted, int answered, int destinations) {
        /** Copia las listas para que la muestra sea inmutable. */
        public Sample {
            traces = List.copyOf(traces);
            route = List.copyOf(route);
            reachable = List.copyOf(reachable);
        }
    }

    /**
     * Ronda completa del validador.
     *
     * @param present conexiones que existían al medir; vacía si Windows no entregó adaptadores o rutas
     * @param samples conexiones medidas en esta ronda
     */
    public record Round(List<Wan.Connection> present, List<Sample> samples) {
        /** Copia las listas para que la ronda sea inmutable. */
        public Round {
            present = List.copyOf(present);
            samples = List.copyOf(samples);
        }
    }

    // TRAMO PRIVADO DEL MAPA QUE RECORRIO UN FLUJO: LA DIRECCION DEL ROUTER Y EL NODO QUE LO REPRESENTA
    record Branch(Ip hop, String id) {}

    // RUTA POR ECO ICMP HACIA UN DESTINO: SALTOS PRIVADOS ESTABLES Y LA PRIMERA PASADA HASTA EL PRIMER SALTO PUBLICO
    record Echo(List<Ip> hops, List<Ip> raw) {}

    // CITA DE UN ICMP TIME-EXCEEDED: EL ROUTER QUE LO EMITIO Y LA CABECERA IP/UDP ORIGINAL QUE DESCARTO
    record Quote(Ip router, Ip source, Ip destination, int sourcePort, int destinationPort, int checksum, byte[] transaction) {}

    /** Conexiones IPv4 que hoy pueden enviar flujos a Internet: Windows no restringió su ruta predeterminada. */
    public static List<Wan.Connection> connections() {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        return usable(connections(snapshot.nics(), snapshot.routes()), snapshot);
    }

    // IGNOREDEFAULTROUTES DEJA LA INTERFAZ SIN SALIDA DIRECTA, SALVO QUE UN PAR DE RUTAS /1 CUBRA INTERNET
    private static List<Wan.Connection> usable(List<Wan.Connection> present, Adapter.Snapshot snapshot) {
        List<Route> internet = AdapterFacts.internetRoutes(snapshot.routes());
        return present.stream().filter(connection -> snapshot.nics().stream().noneMatch(adapter -> adapter.ifIndex() == connection.ifIndex()
                && adapter.defaultV4Disabled()) || internet.stream().anyMatch(route -> route.ifIndex() == connection.ifIndex()
                && route.destination().length() == 1 && !route.v6())).toList();
    }

    // UNA CONEXION POR ADAPTADOR ACTIVO CON RUTA IPV4 A INTERNET; DETERMINISTA Y SIN RED PARA LAS PRUEBAS
    static List<Wan.Connection> connections(List<Adapter> adapters, List<Route> routes) {
        if (adapters == null || routes == null) return List.of();
        Map<Integer, Adapter> byIndex = new LinkedHashMap<>();
        for (Adapter adapter: adapters) {
            if (adapter == null || !adapter.up() || adapter.category() == Adapter.Category.LOOPBACK
                    || adapter.unicastV4().isEmpty()) continue;
            byIndex.put(adapter.ifIndex(), adapter);
        }
        Map<Integer, Route> defaults = new LinkedHashMap<>();
        for (Route route: AdapterFacts.internetRoutes(routes)) {
            Adapter adapter = byIndex.get(route.ifIndex());
            if (route.v6() || adapter == null) continue;
            Route current = defaults.get(route.ifIndex());
            if (current == null || route.destination().length() > current.destination().length()
                    || route.destination().length() == current.destination().length() && route.metric() < current.metric())
                defaults.put(route.ifIndex(), route);
        }
        List<Wan.Connection> out = new ArrayList<>();
        for (Map.Entry<Integer, Route> entry: defaults.entrySet()) {
            Adapter adapter = byIndex.get(entry.getKey());
            // UN ENLACE PUNTO A PUNTO (PPP) NO TIENE PUERTA DE ENLACE: SU SIGUIENTE SALTO 0.0.0.0 QUEDA COMO null
            Ip gateway = entry.getValue().gateway() != null ? entry.getValue().gateway()
                    : adapter.gatewayV4() != null && adapter.gatewayV4().scope() != Ip.Scope.UNSPECIFIED ? adapter.gatewayV4() : null;
            Ip source = adapter.localV4(gateway);
            if (source != null) out.add(new Wan.Connection(adapter.friendly(), adapter.guid(), adapter.ifIndex(), source, gateway));
        }
        return List.copyOf(out);
    }

    /**
     * Mide una ronda: por cada conexión, veinticuatro flujos UDP piden su mapeo STUN, trazan su ruta por TTL y lo
     * vuelven a pedir. Un solo presupuesto acota todas las trazas de la ronda. No cambia las WAN vigentes;
     * {@link #ingest} aplica la ronda si sigue siendo actual. Una interrupción mientras espera otra ronda la cancela.
     */
    public Round measure(BooleanSupplier current) {
        try {
            measuring.lockInterruptibly();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return new Round(List.of(), List.of());
        }
        try {
            if (closed) return new Round(List.of(), List.of());
            long deadline = System.nanoTime() + LAN.wanTraceBudgetMs * 1_000_000L;
            Adapter.Snapshot snapshot = AdapterFacts.capture();
            if (snapshot.nics().isEmpty() || snapshot.routes().isEmpty()) return new Round(List.of(), List.of());
            List<Wan.Connection> present = connections(snapshot.nics(), snapshot.routes());
            Set<Wan.Connection> usable = Set.copyOf(usable(present, snapshot));
            sockets.entrySet().removeIf(entry -> {
                if (usable.contains(entry.getKey())) return false;
                for (Flow flow: entry.getValue()) flow.channel.close();
                return true;
            });
            silentTraces.keySet().retainAll(usable);
            affinities.keySet().retainAll(usable);
            String selection = Diagnostics.selectedGuid();
            int timeout = TIMEOUTS.stunMs;
            List<InetSocketAddress> endpoints = endpoints(timeout, current,
                    host -> selection.isBlank() ? InetAddress.getAllByName(host) : new InetAddress[]{DnsCheck.resolve(host, false)});
            List<Sample> samples = new ArrayList<>();
            for (Wan.Connection connection: present) {
                if (!selection.isBlank() && !connection.adapterId().equalsIgnoreCase(selection)) continue;
                if (Thread.currentThread().isInterrupted() || !current.getAsBoolean()) break;
                samples.add(usable.contains(connection) ? sample(connection, endpoints, timeout, deadline, current)
                        : new Sample(connection, List.of(), List.of(), List.of(), 0, 0, 0));
            }
            return new Round(present, samples);
        } finally {
            if (closed) {
                for (List<Flow> flows: sockets.values()) for (Flow flow: flows) flow.channel.close();
                sockets.clear();
            }
            measuring.unlock();
        }
    }

    // CONSERVA LOS FLUJOS ENTRE RONDAS PARA REVALIDAR SUS SALIDAS. SI NINGUNA TRAZA UDP PASO DEL PRIMER SALTO (SIN
    // ADMINISTRADOR, CORTAFUEGOS, LIMITE ICMP O NAT QUE NO TRADUCE EL ERROR), LA RUTA TAMBIEN SE TRAZA POR ECO ICMP
    Sample sample(Wan.Connection connection, List<InetSocketAddress> endpoints, int timeout, long deadline, BooleanSupplier current) {
        List<Flow> flows = sockets.computeIfAbsent(connection, ignored -> new ArrayList<>());
        // UNA TRAZA UDP SIN NINGUN SALTO (TUNEL O CORTAFUEGOS QUE NO DEVUELVE LAS CITAS) CONSUME MEDIO PRESUPUESTO EN VANO:
        // LAS CUATRO RONDAS SIGUIENTES SE LA SALTAN Y DEJAN ESE TIEMPO A LAS RUTAS POR ECO; LA QUINTA VUELVE A INTENTARLA
        int silent = silentTraces.getOrDefault(connection, 0);
        IcmpListener listener = null;
        if (silent % 5 == 0) try {
            listener = new IcmpListener(connection.source().inet());
        } catch (IOException unavailable) {
            LOGGER.debug(IT, "WAN trace if={} unavailable", connection.ifIndex(), unavailable);
        }
        try {
            // LA TRAZA RESERVA LA VENTANA DE LA SEGUNDA FASE STUN DENTRO DEL PRESUPUESTO DE LA RONDA
            Sample sample = probe(connection, endpoints, timeout, deadline - timeout * 1_000_000L, current, flows, listener);
            silentTraces.put(connection, sample.traces().stream().anyMatch(trace -> !trace.hops().isEmpty()) ? 0 : silent + 1);
            List<Trace> traced = new ArrayList<>(sample.traces());
            List<Ip> route = sample.route();
            // UNA RUTA POR ECO POR IP PUBLICA, HACIA UN DESTINO CUYOS FLUJOS SALEN SOLO POR ELLA: TRAZAR LOS DOCE DESTINOS A LA
            // VEZ DISPARA EL LIMITE ICMP DE LOS ROUTERS (RAFAGA CORTA Y LUEGO UNO POR SEGUNDO) Y NINGUNA RUTA SE CONFIRMA
            Map<InetAddress, Set<Ip>> exitsByAddress = new LinkedHashMap<>();
            for (Flow flow: flows) if (flow.stable) exitsByAddress.computeIfAbsent(flow.endpoint.getAddress(), ignored -> new HashSet<>()).add(flow.lastMapping);
            Map<Ip, InetAddress> representatives = new LinkedHashMap<>();
            exitsByAddress.forEach((address, exits) -> { if (exits.size() == 1) representatives.putIfAbsent(exits.iterator().next(), address); });
            List<InetAddress> targets = representatives.isEmpty() ? flows.stream().filter(flow -> !flow.closed && flow.first != null)
                    .map(flow -> flow.endpoint.getAddress()).distinct().limit(3).toList() : List.copyOf(representatives.values());
            Map<InetAddress, List<Ip>> echoes = new HashMap<>();
            if (traced.stream().noneMatch(trace -> trace.hops().size() > 1) && !targets.isEmpty() && current.getAsBoolean()) {
                int hops = Math.min(HOPS, TRACE.maxHops), hopTimeout = TIMEOUTS.traceHopMs, finished = 0, late = 0;
                long started = System.nanoTime();
                List<Future<Echo>> work = new ArrayList<>();
                try {
                    for (InetAddress target: targets) work.add(routing.submit(() -> echoRoute(connection, target, hops,
                            hopTimeout, deadline, current, IcmpEcho::probe)));
                    for (int index = 0; index < work.size(); index++) {
                        Future<Echo> pending = work.get(index);
                        try {
                            Echo echo = pending.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                            finished++;
                            if (!echo.hops().isEmpty()) {
                                traced.add(new Trace(0, null, echo.hops()));
                                echoes.put(targets.get(index), echo.hops());
                            }
                            route = deeper(route, echo.raw());
                        } catch (TimeoutException waiting) { late++; pending.cancel(true); }
                        catch (ExecutionException unavailable) { LOGGER.debug(IT, "WAN echo route unavailable", unavailable.getCause()); }
                    }
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                } finally {
                    for (Future<Echo> pending: work) pending.cancel(true);
                }
                LOGGER.debug(IT, "WAN echo routes if={}: targets={} finished={} late={} withHops={} budgetMs={} elapsedMs={}", connection.ifIndex(),
                        targets.size(), finished, late, echoes.size(), TimeUnit.NANOSECONDS.toMillis(deadline - started),
                        TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
            }
            Map<Integer, InetSocketAddress> destinations = new HashMap<>();
            Map<Integer, Long> born = new HashMap<>();
            for (Flow flow: flows) if (flow.stable) { destinations.put(flow.port, flow.endpoint); born.put(flow.port, flow.born); }
            Boolean affinity = associate(traced, destinations, born, echoes, affinities.get(connection));
            if (affinity != null) affinities.put(connection, affinity);
            // UNA WAN SIGUE VIVA MIENTRAS SU IP LOCAL ESTE DISPONIBLE: LA QUE NINGUNA TRAZA VIO SE COMPRUEBA CON UN ECO DIRECTO
            Set<Ip> seen = traced.stream().flatMap(trace -> trace.hops().stream()).map(Ip::identity).collect(Collectors.toSet());
            List<Ip> unseen;
            synchronized (this) {
                WanPath path = paths.get(connection);
                unseen = path == null ? List.of() : path.wans().stream().map(Wan::hop).filter(Objects::nonNull)
                        .filter(hop -> !seen.contains(hop.identity())).distinct().toList();
            }
            List<Ip> reachable = new ArrayList<>();
            for (Ip hop: unseen) {
                long left = deadline - System.nanoTime();
                if (left <= 0 || !current.getAsBoolean() || Thread.currentThread().isInterrupted()) break;
                IcmpEcho.Reply reply = IcmpEcho.probe(connection.source().inet(), hop.inet(), 64,
                        (int) Math.max(1, Math.min(TIMEOUTS.traceHopMs, TimeUnit.NANOSECONDS.toMillis(left))));
                if (reply != null && reply.reached()) reachable.add(hop);
            }
            sample = new Sample(connection, traced, route, reachable, sample.attempted(), sample.answered(), sample.destinations());
            LOGGER.debug(IT, "WAN validation if={}: stableFlows={} publics={} udpTrace={} routedFlows={} echoRoutes={} destinationAffinity={} reachable={}/{} udpErrors={}",
                    connection.ifIndex(), sample.answered(), traced.stream().map(Trace::publicIp).filter(Objects::nonNull).distinct().count(),
                    listener != null, traced.stream().filter(trace -> !trace.hops().isEmpty()).count(), echoes.size(), affinity, reachable.size(),
                    unseen.size(), flows.stream().mapToInt(flow -> flow.traceErrors).sum());
            return sample;
        } finally {
            if (listener != null) listener.close();
            rotate(flows);
        }
    }

    // AFINIDAD POR DESTINO: ENTRE FLUJOS NACIDOS EN LA MISMA RONDA HACIA EL MISMO DESTINO, UN BALANCEADOR POR DESTINO LOS SACA
    // POR LA MISMA IP PUBLICA (OCHO COINCIDENCIAS, A LO SUMO UNA DISCREPANCIA POR CADA CUATRO) Y UNO POR FLUJO LOS SEPARA
    // (TRES DISCREPANCIAS); LOS FLUJOS VIEJOS NO CUENTAN PORQUE SIGUEN FIJADOS A UNA WAN QUE EL ROUTER PUDO CAMBIAR DESPUES,
    // Y SIN EVIDENCIA NUEVA VALE EL VEREDICTO ANTERIOR. CON AFINIDAD, LA RUTA POR ECO HACIA UN DESTINO ES LA DE SUS FLUJOS
    // VIGENTES (LOS QUE SALEN POR LA IP PUBLICA DE SU FLUJO MAS RECIENTE) SIN TRAZA UDP
    static Boolean associate(List<Trace> traces, Map<Integer, InetSocketAddress> destinations, Map<Integer, Long> born,
                             Map<InetAddress, List<Ip>> echoes, Boolean previous) {
        Map<InetSocketAddress, Ip> current = new HashMap<>();
        Map<InetSocketAddress, Long> newest = new HashMap<>();
        Map<InetSocketAddress, Map<Long, Ip>> siblings = new HashMap<>();
        int agreements = 0, disagreements = 0;
        for (Trace trace: traces) {
            InetSocketAddress destination = trace.publicIp() == null ? null : destinations.get(trace.port());
            if (destination == null) continue;
            long age = born.getOrDefault(trace.port(), Long.MIN_VALUE);
            if (newest.getOrDefault(destination, Long.MIN_VALUE) <= age) { newest.put(destination, age); current.put(destination, trace.publicIp()); }
            Ip sibling = siblings.computeIfAbsent(destination, ignored -> new HashMap<>()).putIfAbsent(age, trace.publicIp());
            if (sibling == null) continue;
            if (sibling.equals(trace.publicIp())) agreements++;
            else disagreements++;
        }
        Boolean verdict = agreements >= AGREEMENTS && disagreements * 4 <= agreements ? Boolean.TRUE : disagreements >= 3 ? Boolean.FALSE : previous;
        if (!Boolean.TRUE.equals(verdict)) return verdict;
        // EL ECO NO DISTINGUE PUERTOS: UNA IP CUYOS PUERTOS SALEN HOY POR WAN DISTINTAS NO EMPAREJA SU RUTA CON NINGUNA
        Map<InetAddress, Set<Ip>> byAddress = new HashMap<>();
        current.forEach((destination, ip) -> byAddress.computeIfAbsent(destination.getAddress(), ignored -> new HashSet<>()).add(ip));
        traces.replaceAll(trace -> {
            InetSocketAddress destination = trace.publicIp() == null || !trace.hops().isEmpty() ? null : destinations.get(trace.port());
            if (destination == null) return trace;
            Set<Ip> exits = byAddress.get(destination.getAddress());
            List<Ip> hops = exits.size() == 1 && exits.contains(trace.publicIp()) ? echoes.get(destination.getAddress()) : null;
            return hops == null || hops.isEmpty() ? trace : new Trace(trace.port(), trace.publicIp(), hops);
        });
        return Boolean.TRUE;
    }

    // FASE 0: MAPEO STUN DE CADA FLUJO; TRAZA TTL SOBRE LOS MISMOS SOCKETS; FASE 1: EL MISMO MAPEO DEBE REPETIRSE.
    // SI EL NAT CONSERVO LA IP PUBLICA DURANTE LA TRAZA, LA RUTA TRAZADA ES LA DE ESA SALIDA PUBLICA
    static Sample probe(Wan.Connection connection, List<InetSocketAddress> endpoints, int timeoutMs, long traceDeadline,
                        BooleanSupplier current, List<Flow> flows, IcmpListener listener) {
        Sample cancelled = new Sample(connection, List.of(), List.of(), List.of(), 0, 0, 0);
        if (endpoints.isEmpty()) return cancelled;
        try {
            flows.removeIf(flow -> flow.closed);
            for (Flow flow: flows) {
                flow.first = null;
                flow.stable = false;
                flow.hops = new Ip[2][HOPS];
            }
            // CADA FLUJO NUEVO VA AL DESTINO CON MENOS FLUJOS VIVOS: LA RENOVACION REPARTE DESTINOS, NO SOLO PUERTOS
            long batch = System.nanoTime();
            for (int i = flows.size(); i < FLOWS; i++) {
                if (Thread.currentThread().isInterrupted() || !current.getAsBoolean()) return cancelled;
                InetSocketAddress endpoint = endpoints.getFirst();
                int fewest = Integer.MAX_VALUE;
                for (InetSocketAddress candidate: endpoints) {
                    int live = (int) flows.stream().filter(flow -> flow.endpoint.equals(candidate)).count();
                    if (live < fewest) { fewest = live; endpoint = candidate; }
                }
                try {
                    flows.add(new Flow(new InterfaceDatagram(connection.ifIndex(), connection.source().inet(), endpoint), endpoint, batch));
                } catch (IOException failure) {
                    LOGGER.debug(IT, "WAN flow on if={} could not open", connection.ifIndex(), failure);
                }
            }
            for (int phase = 0; phase < 2; phase++) {
                if (phase == 1 && listener != null) trace(connection, flows, listener, timeoutMs, traceDeadline, current);
                long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
                int pending = 0;
                for (Flow flow: flows) {
                    flow.pending = false;
                    if (flow.closed || phase == 1 && flow.first == null) continue;
                    RANDOM.nextBytes(flow.transaction);
                    try {
                        flow.channel.hopLimit(128);
                        // LOS ICMP Y RESPUESTAS TARDIAS DE LA TRAZA SE DESCARTAN ANTES DE PEDIR EL MAPEO
                        if (listener != null) for (int stale = 0; stale < 32; stale++) {
                            try { if (flow.channel.receive() == null) break; }
                            catch (IOException error) { if (!transientIcmp(error)) throw error; }
                        }
                        flow.channel.send(ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).putShort((short) BINDING_REQUEST)
                                .putShort((short) 0).putInt(MAGIC_COOKIE).put(flow.transaction).array());
                        flow.pending = true;
                        pending++;
                    } catch (IOException error) {
                        flow.channel.close();
                        flow.closed = true;
                    }
                }
                while (pending > 0 && System.nanoTime() < deadline) {
                    if (Thread.currentThread().isInterrupted() || !current.getAsBoolean()) return cancelled;
                    for (Flow flow: flows) {
                        if (!flow.pending) continue;
                        try {
                            byte[] packet = flow.channel.receive();
                            if (packet == null) continue;
                            Ip mapped = parseMappedAddress(packet, flow.transaction);
                            if (mapped == null) continue;
                            flow.pending = false;
                            pending--;
                            if (phase == 0) flow.first = mapped;
                            else if (flow.first.equals(mapped)) {
                                flow.lastMapping = mapped;
                                flow.failures = 0;
                                flow.stable = true;
                            }
                        } catch (IOException error) {
                            if (listener != null && transientIcmp(error)) continue;
                            flow.channel.close();
                            flow.closed = true;
                            flow.pending = false;
                            pending--;
                        }
                    }
                    if (pending > 0) Thread.sleep(10);
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return cancelled;
        }
        List<Trace> traces = new ArrayList<>();
        Set<InetAddress> responding = new HashSet<>();
        List<Ip> route = List.of();
        for (Flow flow: flows) {
            if (!flow.closed && !flow.stable) flow.failures++;
            if (flow.stable) responding.add(flow.endpoint.getAddress());
            List<Ip> hops = stableHops(flow.hops[0], flow.hops[1]);
            if (flow.stable || !hops.isEmpty()) traces.add(new Trace(flow.port, flow.stable ? flow.lastMapping : null, hops));
            route = deeper(route, Arrays.stream(flow.hops[0]).filter(Objects::nonNull).toList());
        }
        return new Sample(connection, traces, route, List.of(), FLOWS, (int) flows.stream().filter(flow -> flow.stable).count(),
                responding.size());
    }

    // PARA CGNAT SIRVE LA RUTA QUE LLEGO AL PRIMER SALTO PUBLICO; ENTRE DOS IGUALES, LA MAS LARGA
    static List<Ip> deeper(List<Ip> current, List<Ip> candidate) {
        if (candidate.isEmpty()) return current;
        if (current.isEmpty()) return candidate;
        boolean reached = !candidate.getLast().scope().internal(), known = !current.getLast().scope().internal();
        return reached && !known || reached == known && candidate.size() > current.size() ? candidate : current;
    }

    // ECO ICMP CON TTL CRECIENTE HACIA UN DESTINO STUN: EL BALANCEADOR LO REPARTE POR DESTINO Y NO POR FLUJO, ASI QUE
    // REVELA RAMAS PRIVADAS PERO NUNCA PRUEBA QUE IP PUBLICA LES CORRESPONDE
    static Echo echoRoute(Wan.Connection connection, InetAddress target, int hops, int timeout, long deadline,
                          BooleanSupplier current, Topology.EchoProbe echo) {
        InetAddress source = connection.source().inet();
        Ip[][] passes = new Ip[2][hops];
        List<Ip> raw = new ArrayList<>();
        int boundary = 0;
        for (int pass = 0; pass < 2; pass++) for (int ttl = 1; ttl <= hops; ttl++) {
            if (!current.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new CancellationException("WAN route superseded");
            long left = deadline - System.nanoTime();
            if (left <= 0) break;
            IcmpEcho.Reply reply = echo.probe(source, target, ttl, (int) Math.max(1, Math.min(timeout, TimeUnit.NANOSECONDS.toMillis(left))));
            // UN TTL SIN RESPUESTA EN LA SEGUNDA PASADA YA TERMINO LA RUTA ESTABLE; LA PRIMERA SIGUE PARA EL ANALISIS CGNAT
            if (reply == null || !reply.answered()) {
                if (pass == 1) break;
                continue;
            }
            Ip ip = Ip.of(reply.from());
            if (pass == 0) {
                raw.add(ip);
                boundary = ttl;
            }
            if (reply.reached() || ip.scope() != Ip.Scope.PRIVATE) break;
            passes[pass][ttl - 1] = ip;
            // EL PRIMER TRAMO PRIVADO DEL OPERADOR CIERRA LA RUTA DEL CLIENTE; NUNCA ABRE SU SUBRED
            if (!Prefix.HOME.contains(ip) && ttl > 1) break;
        }
        // LA COLA CGNAT HASTA EL PRIMER SALTO PUBLICO SOLO ALIMENTA EL ANALISIS CGNAT, NUNCA EL MAPA
        if (!raw.isEmpty() && raw.getLast().scope().internal()) for (int ttl = boundary + 1; ttl <= hops; ttl++) {
            if (!current.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new CancellationException("WAN route superseded");
            long left = deadline - System.nanoTime();
            if (left <= 0) break;
            IcmpEcho.Reply reply = echo.probe(source, target, ttl, (int) Math.max(1, Math.min(timeout, TimeUnit.NANOSECONDS.toMillis(left))));
            if (reply == null || !reply.answered()) continue;
            raw.add(Ip.of(reply.from()));
            if (reply.reached() || !raw.getLast().scope().internal()) break;
        }
        return new Echo(stableHops(passes[0], passes[1]), raw);
    }

    // TRAZA TTL: CADA ROUTER RESTA UNO AL TTL Y, AL LLEGAR A CERO, DESCARTA EL PAQUETE Y DEVUELVE UN ICMP TIME-EXCEEDED.
    // EL BALANCEADOR ELIGE LA WAN POR LA QUINTUPLA DEL FLUJO, ASI QUE ESTOS PAQUETES SIGUEN LA MISMA WAN QUE SU STUN
    private static void trace(Wan.Connection connection, List<Flow> flows, IcmpListener listener, int timeout,
                              long deadline, BooleanSupplier current) throws InterruptedException {
        int received = 0, quoted = 0, matched = 0;
        // LOS ROUTERS LIMITAN SUS ICMP (LINUX: RAFAGA DE SEIS Y LUEGO UNO POR SEGUNDO): CADA TTL SALE EN RAFAGAS DE SEIS
        // FLUJOS, SIEMPRE EN EL MISMO ORDEN, Y CADA RAFAGA ESPERA SUS CITAS ANTES DE LA SIGUIENTE
        long window = Math.max(50, Math.min(timeout, 250) / 2) * 1_000_000L;
        try {
            for (int pass = 0; pass < 2; pass++) {
                for (Flow flow: flows) flow.routeDone = flow.closed || flow.first == null;
                for (int ttl = 1; ttl <= HOPS && current.getAsBoolean() && System.nanoTime() < deadline; ttl++) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    while (listener.receive() != null) if (System.nanoTime() >= deadline) break;
                    // EL CHECKSUM UDP CODIFICA PASADA Y TTL: VIAJA CITADO EN EL ICMP Y NO CAMBIA LOS PUERTOS DEL FLUJO
                    int tag = 0x6200 + pass * 32 + ttl;
                    List<Flow> wave = new ArrayList<>();
                    for (Flow flow: flows) {
                        flow.pending = false;
                        // LA SEGUNDA PASADA SOLO CONFIRMA LOS TTL QUE LA PRIMERA RESPONDIO SIN HUECOS
                        if (pass == 1 && ttl > flow.reach) flow.routeDone = true;
                        if (!flow.routeDone) wave.add(flow);
                    }
                    for (int start = 0; start < wave.size() && System.nanoTime() < deadline; start += BURST) {
                        List<Flow> burst = wave.subList(start, Math.min(start + BURST, wave.size()));
                        for (Flow flow: burst) {
                            flow.pending = true;
                            try {
                                flow.channel.hopLimit(ttl);
                                flow.packet = packet(connection.source(), flow.endpoint, flow.port, tag);
                                flow.channel.send(flow.packet);
                            } catch (IOException failure) { flow.traceErrors++; }
                        }
                        long until = Math.min(deadline, System.nanoTime() + window);
                        while (System.nanoTime() < until && current.getAsBoolean()) {
                            byte[] bytes = listener.receive();
                            if (bytes != null) received++;
                            Quote quote = bytes == null ? null : quote(bytes);
                            if (quote != null) quoted++;
                            // LA CITA IDENTIFICA EL FLUJO POR SU QUINTUPLA Y EL TTL POR EL CHECKSUM (O EL NONCE SI LA CITA ES COMPLETA)
                            if (quote != null && quote.source().same(connection.source())) for (Flow flow: wave)
                                if (flow.pending && flow.port == quote.sourcePort() && flow.endpoint.getPort() == quote.destinationPort()
                                        && Ip.of(flow.endpoint.getAddress()).same(quote.destination())
                                        && (quote.checksum() == tag || quote.transaction().length == 12
                                        && Arrays.equals(quote.transaction(), Arrays.copyOfRange(flow.packet, 8, 20)))) {
                                    flow.hops[pass][ttl - 1] = quote.router();
                                    flow.pending = false;
                                    matched++;
                                    // LA TRAZA SIGUE POR SALTOS INTERNOS (RFC 1918 O CGNAT); EL PRIMER SALTO PUBLICO O UNA
                                    // DIVERGENCIA ENTRE PASADAS LA CIERRA
                                    flow.routeDone = !quote.router().scope().internal()
                                            || pass == 1 && !quote.router().equals(flow.hops[0][ttl - 1]);
                                    break;
                                }
                            for (Flow flow: wave) if (flow.pending) {
                                try {
                                    byte[] reply = flow.channel.receive();
                                    // UNA RESPUESTA STUN A LA SONDA SIGNIFICA QUE LLEGO AL SERVIDOR: YA NO QUEDAN SALTOS
                                    if (reply != null && flow.packet != null
                                            && parseMappedAddress(reply, Arrays.copyOfRange(flow.packet, 8, 20)) != null) {
                                        flow.pending = false;
                                        flow.routeDone = true;
                                    }
                                } catch (IOException failure) { flow.traceErrors++; }
                            }
                            if (burst.stream().noneMatch(flow -> flow.pending)) break;
                            if (bytes == null) Thread.sleep(2);
                        }
                    }
                    // EN LA SEGUNDA PASADA UN TTL SIN CITA ES UN HUECO: LA RUTA ESTABLE DE ESE FLUJO TERMINA AHI
                    if (pass == 1) for (Flow flow: wave) if (flow.pending) flow.routeDone = true;
                    if (flows.stream().allMatch(flow -> flow.routeDone)) break;
                }
                // LA SEGUNDA PASADA SOLO REPITE LOS SALTOS RFC 1918 CONTIGUOS: SON LOS UNICOS QUE PUEDEN FORMAR UNA RAMA
                for (Flow flow: flows) {
                    int reach = 0;
                    while (reach < HOPS && flow.hops[0][reach] != null && flow.hops[0][reach].scope() == Ip.Scope.PRIVATE) reach++;
                    flow.reach = reach;
                }
            }
        } catch (IOException unavailable) {
            LOGGER.warn(IT, "WAN ICMP capture if={} failed", connection.ifIndex(), unavailable);
        }
        LOGGER.debug(IT, "WAN ICMP capture if={}: received={} quoted={} matched={}", connection.ifIndex(), received, quoted, matched);
    }

    /**
     * Aplica una ronda vigente: cada flujo con mapeo estable se asocia a la rama privada del mapa que recorrió. Una ronda
     * con cobertura suficiente reemplaza las IP públicas de lo que observó; una ronda parcial o silenciosa solo agrega o
     * revalida, nunca retira ni degrada una WAN.
     */
    public synchronized List<WanPath> ingest(Round round, NetworkMap.Frame frame, long now) {
        if (closed) return List.of();
        if (!round.present().isEmpty()) {
            paths.keySet().retainAll(round.present());
            routes.keySet().retainAll(round.present());
            traces.keySet().retainAll(round.present());
        }
        Set<Ip> ambiguous = ambiguousSources(round);
        for (Sample sample: round.samples()) {
            Wan.Connection connection = sample.connection();
            WanPath measured = new WanPath(connection, List.of(), sample.attempted(), sample.answered(), sample.destinations());
            WanPath previous = paths.get(connection);
            List<Wan> wans = new ArrayList<>(previous == null ? List.of() : previous.wans());
            boolean scoped = !ambiguous.contains(connection.source());
            // EL PAR RAMA/IP PUBLICA SE OBSERVA EN UN MISMO FLUJO; NUNCA SE DEDUCE POR ORDEN NI POR COINCIDENCIA DE IP
            Map<String, Map<Ip, Set<Integer>>> branches = new LinkedHashMap<>();
            Map<String, Ip> hops = new HashMap<>();
            Map<Ip, Set<Integer>> branchless = new LinkedHashMap<>();
            for (Trace trace: sample.traces()) {
                if (trace.publicIp() == null) continue;
                Branch branch = scoped ? correlate(frame, connection, trace.hops()) : null;
                if (branch != null) hops.putIfAbsent(branch.id(), branch.hop());
                (branch == null ? branchless : branches.computeIfAbsent(branch.id(), ignored -> new LinkedHashMap<>()))
                        .computeIfAbsent(trace.publicIp(), ignored -> new HashSet<>()).add(trace.port());
            }
            if (scoped && sample.traces().stream().anyMatch(trace -> trace.publicIp() != null)) traces.put(connection, sample.traces());
            if (scoped && !sample.route().isEmpty()) routes.put(connection, sample.route());
            if (branches.isEmpty() && branchless.isEmpty()) {
                paths.put(connection, new WanPath(connection, wans, sample.attempted(), sample.answered(), sample.destinations()));
                continue;
            }
            // UNA RONDA SUFICIENTE REEMPLAZA EL CONJUNTO DE LO QUE OBSERVO; UNA PARCIAL SOLO REVALIDA LAS IP QUE VOLVIO A VER
            for (Map.Entry<String, Map<Ip, Set<Integer>>> branch: branches.entrySet()) {
                String id = branch.getKey();
                List<Wan> known = wans.stream().filter(wan -> wan.branchId().equals(id)).toList();
                List<Wan> replaced = known.stream().filter(wan -> measured.sufficient() || branch.getValue().containsKey(wan.publicIp())).toList();
                wans.removeAll(replaced);
                if (!known.isEmpty() && known.stream().noneMatch(wan -> branch.getValue().containsKey(wan.publicIp())))
                    LOGGER.info(IT, "WAN {} on if={} now exits through {} (was {})", hops.get(id), connection.ifIndex(),
                            branch.getValue().keySet(), known.stream().map(Wan::publicIp).toList());
                branch.getValue().forEach((ip, ports) -> wans.add(new Wan(connection, hops.get(id), id, ip, ports.size(),
                        replaced.stream().filter(wan -> wan.publicIp().equals(ip)).mapToInt(Wan::rounds).sum() + 1, now)));
            }
            // SIN RUTA OBSERVABLE EL MAPEO QUEDA EN LA CONEXION; UNA IP QUE YA TIENE RAMA NO SE REPITE COMO SALIDA SIN RUTA
            Set<Ip> routed = wans.stream().filter(wan -> !wan.branchId().isEmpty()).map(Wan::publicIp).collect(Collectors.toSet());
            List<Wan> replaced = wans.stream().filter(wan -> wan.branchId().isEmpty() && (measured.sufficient()
                    || branchless.containsKey(wan.publicIp()) || routed.contains(wan.publicIp()))).toList();
            wans.removeAll(replaced);
            branchless.forEach((ip, ports) -> {
                if (!routed.contains(ip)) wans.add(new Wan(connection, null, "", ip, ports.size(),
                        replaced.stream().filter(wan -> wan.publicIp().equals(ip)).mapToInt(Wan::rounds).sum() + 1, now));
            });
            // LAS RONDAS PARCIALES SOLO AGREGAN: EL CUPO CONSERVA LAS WAN VALIDADAS MAS RECIENTEMENTE, NUNCA CADUCA POR TIEMPO
            if (wans.size() > MAX_WANS) {
                wans.sort(Comparator.comparingLong(Wan::validatedAt).reversed());
                wans.subList(MAX_WANS, wans.size()).clear();
            }
            wans.sort(Comparator.comparing(Wan::branchId).thenComparing(Wan::publicIp));
            paths.put(connection, new WanPath(connection, wans, sample.attempted(), sample.answered(), sample.destinations()));
        }
        return List.copyOf(paths.values());
    }

    /**
     * Ajusta las WAN a la topología retenida: retira las que perdieron su rama y asocia a su rama las salidas sin rama
     * cuyo propio flujo ya recorrió un nodo que el mapa acaba de publicar.
     */
    public synchronized List<WanPath> retain(NetworkMap.Frame frame) {
        Set<String> nodes = frame.nodes().stream().map(Segment::id).collect(Collectors.toSet());
        paths.replaceAll((connection, path) -> {
            List<Wan> wans = new ArrayList<>(path.wans());
            boolean changed = wans.removeIf(wan -> !wan.branchId().isEmpty() && !nodes.contains(wan.branchId()));
            for (Wan wan: List.copyOf(wans)) {
                if (!wan.branchId().isEmpty()) continue;
                Map<Branch, Integer> found = new LinkedHashMap<>();
                for (Trace trace: traces.getOrDefault(connection, List.of())) {
                    Branch branch = wan.publicIp().equals(trace.publicIp()) ? correlate(frame, connection, trace.hops()) : null;
                    if (branch != null) found.merge(branch, 1, Integer::sum);
                }
                if (found.isEmpty()) continue;
                wans.remove(wan);
                changed = true;
                found.forEach((branch, flows) -> {
                    if (wans.stream().noneMatch(known -> known.branchId().equals(branch.id()) && known.publicIp().equals(wan.publicIp())))
                        wans.add(new Wan(connection, branch.hop(), branch.id(), wan.publicIp(), flows, wan.rounds(), wan.validatedAt()));
                });
            }
            if (!changed) return path;
            wans.sort(Comparator.comparing(Wan::branchId).thenComparing(Wan::publicIp));
            return new WanPath(connection, wans, path.attempted(), path.answered(), path.destinations());
        });
        return List.copyOf(paths.values());
    }

    /** Evidencia CGNAT de la conexión principal a partir de la última ruta trazada hasta el primer salto público. */
    public TopologyUpstream upstream(Adapter primary) {
        if (primary == null) return null;
        List<Ip> raw;
        synchronized (this) {
            raw = routes.entrySet().stream().filter(entry -> entry.getKey().ifIndex() == primary.ifIndex()
                    && entry.getKey().adapterId().equalsIgnoreCase(primary.guid())).map(Map.Entry::getValue).findFirst().orElse(List.of());
        }
        if (raw.isEmpty()) return null;
        // LAS REDES RFC 1918 ON-LINK DEL PRIMARIO DELIMITAN EL TRAMO DEL CLIENTE; EL RESTO DE LA TRAZA ES DEL OPERADOR
        TopologyUpstream plan = Topology.planUpstream(primary.gatewayV4(), raw, Topology.networks(primary)).evidence();
        Asn asn = plan.egress() == null ? null : IdentityProbe.asnOf(plan.egress());
        return new TopologyUpstream(plan.egress(), plan.cgnat(), plan.privateLevels(), asn, plan.reasons());
    }

    // EL PROPIO EQUIPO, SU GATEWAY, LAS REDES LOCALES Y EL ALIAS PPP NO SON RAMAS WAN. LAS COINCIDENCIAS DEBEN FORMAR UNA
    // SOLA CADENA; LA WAN ES SU NODO WAN MAS PROFUNDO (UN ROUTER COMPARTIDO ANTES DE LA BIFURCACION NO ES LA WAN)
    static Branch correlate(NetworkMap.Frame frame, Wan.Connection connection, List<Ip> hops) {
        if (frame == null) return null;
        Set<Ip> excluded = new HashSet<>();
        excluded.add(connection.source().identity());
        if (connection.gateway() != null) excluded.add(connection.gateway().identity());
        for (Segment node: frame.nodes()) if (node.interfaceIndex() == connection.ifIndex() && node.kind().local()) {
            if (node.anchor() instanceof Ip address) excluded.add(address.identity());
            for (Device host: node.devices()) excluded.add(host.ip().identity());
        }
        Ip peer = frame.peerAliases().get(connection.ifIndex());
        if (peer != null) excluded.add(peer.identity());
        Map<String, Segment> nodes = new HashMap<>();
        for (Segment node: frame.nodes()) nodes.put(node.id(), node);
        List<Branch> chain = new ArrayList<>();
        for (Ip hop: hops) {
            if (hop.scope() != Ip.Scope.PRIVATE || excluded.contains(hop.identity())) continue;
            for (Segment node: frame.nodes()) {
                if (node.interfaceIndex() != connection.ifIndex() || node.kind() != Segment.Kind.WAN
                        && node.kind() != Segment.Kind.ONT && node.kind() != Segment.Kind.UPSTREAM_ROUTER
                        || !(node.anchor() instanceof Ip address && hop.same(address)) && !hop.same(Ip.parse(node.detail()))
                        && node.devices().stream().noneMatch(host -> host.ip().same(hop))) continue;
                Branch match = new Branch(hop, node.id());
                if (chain.contains(match)) continue;
                // CADA COINCIDENCIA DEBE DESCENDER DE LA ANTERIOR; DOS RAMAS HERMANAS EN UNA MISMA RUTA SON AMBIGUAS
                if (!chain.isEmpty()) {
                    Set<String> seen = new HashSet<>();
                    Segment cursor = node;
                    while (cursor != null && !cursor.id().equals(chain.getLast().id()) && seen.add(cursor.id()))
                        cursor = nodes.get(cursor.parentId());
                    if (cursor == null || !cursor.id().equals(chain.getLast().id())) return null;
                }
                chain.add(match);
            }
        }
        if (!chain.isEmpty()) return chain.reversed().stream().filter(branch -> nodes.get(branch.id()).kind() == Segment.Kind.WAN)
                .findFirst().orElse(chain.getLast());
        // SIN SALTOS TRAS LA PUERTA NI RUTAS EN EL MAPA, EL ROUTER DE LA LAN ES LA SALIDA Y SU RAIZ LLEVA LA IP PUBLICA; UNA
        // TRAZA SIN SALTOS SOLO LO AFIRMA SI ESA PUERTA YA ES UN EQUIPO DE LA RAIZ
        Ip gateway = connection.gateway();
        boolean routed = frame.nodes().stream().anyMatch(node -> node.interfaceIndex() == connection.ifIndex()
                && (node.kind() == Segment.Kind.WAN || node.kind() == Segment.Kind.ONT || node.kind() == Segment.Kind.UPSTREAM_ROUTER));
        if (gateway == null || routed || !hops.stream().allMatch(gateway::same)) return null;
        return frame.nodes().stream().filter(node -> node.id().startsWith("lan:") && node.interfaceIndex() == connection.ifIndex()
                        && node.network() != null && node.network().contains(gateway)
                        && (!hops.isEmpty() || node.devices().stream().anyMatch(host -> host.ip().same(gateway))))
                .findFirst().map(node -> new Branch(gateway, node.id())).orElse(null);
    }

    /**
     * Orígenes que más de una conexión reclama en la ronda: sus citas ICMP llegan al mismo origen sin probar qué
     * interfaz recorrieron, así que sus rutas no se asocian a ninguna rama.
     */
    public static Set<Ip> ambiguousSources(Round round) {
        Map<Ip, Set<String>> owners = new HashMap<>();
        List<Wan.Connection> connections = new ArrayList<>(round.present());
        for (Sample sample: round.samples()) connections.add(sample.connection());
        for (Wan.Connection connection: connections) owners.computeIfAbsent(connection.source().identity(), ignored -> new HashSet<>())
                .add(connection.adapterId().toLowerCase(Locale.ROOT) + '|' + connection.ifIndex());
        return owners.entrySet().stream().filter(entry -> entry.getValue().size() > 1).map(Map.Entry::getKey)
                .collect(Collectors.toUnmodifiableSet());
    }

    /** Olvida las WAN y cierra los flujos: el contexto de red cambió y nada de lo medido sigue siendo válido. */
    public void reset() {
        synchronized (this) {
            paths.clear();
            routes.clear();
            traces.clear();
        }
        // UNA RONDA EN CURSO CONSERVA SUS FLUJOS; SU RESULTADO SE DESCARTA PORQUE YA NO ES DE ESTE CONTEXTO
        if (measuring.tryLock()) try {
            for (List<Flow> flows: sockets.values()) for (Flow flow: flows) flow.channel.close();
            sockets.clear();
            silentTraces.clear();
            affinities.clear();
        } finally { measuring.unlock(); }
    }

    @Override
    public void close() {
        closed = true;
        reset();
        routing.shutdownNow();
    }

    // LA RESPUESTA STUN DEVUELVE LA IP PUBLICA EN XOR-MAPPED-ADDRESS (CIFRADA CON LA COOKIE PARA QUE NINGUN NAT LA
    // REESCRIBA); SOLO VALE UNA IPV4 PUBLICA EN UNA RESPUESTA EXACTA A NUESTRA TRANSACCION
    static Ip parseMappedAddress(byte[] packet, byte[] transaction) {
        if (packet == null || packet.length < 20 || transaction == null || transaction.length != 12) return null;
        ByteBuffer header = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        if ((header.getShort(0) & 0xFFFF) != BINDING_SUCCESS || header.getInt(4) != MAGIC_COOKIE) return null;
        if (!Arrays.equals(transaction, Arrays.copyOfRange(packet, 8, 20))) return null;
        int messageLength = header.getShort(2) & 0xFFFF;
        if (messageLength != packet.length - 20 || (messageLength & 3) != 0) return null;
        int offset = 20, end = 20 + messageLength;
        Ip mapped = null;
        while (offset + 4 <= end) {
            int type = word(packet, offset), length = word(packet, offset + 2);
            offset += 4;
            if (((length + 3) & ~3) > end - offset) return null;
            if (type == XOR_MAPPED_ADDRESS) {
                if (length != 8 || packet[offset] != 0 || packet[offset + 1] != 1
                        || (word(packet, offset + 2) ^ (MAGIC_COOKIE >>> 16)) == 0) return null;
                Ip value = Ip.v4(header.getInt(offset + 4) ^ MAGIC_COOKIE);
                if (!value.global() || mapped != null && !mapped.equals(value)) return null;
                mapped = value;
            }
            offset += (length + 3) & ~3;
        }
        return offset == end ? mapped : null;
    }

    interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    // HASTA DOS IPV4 PUBLICAS POR SERVICIO STUN; EL DNS NATIVO PUEDE IGNORAR INTERRUPCIONES, ASI QUE CADA CONSULTA
    // CORRE EN LA VISTA DNS ACOTADA Y LA RONDA SOLO ESPERA SU PLAZO; LAS QUE NO TERMINAN SE CANCELAN AL SALIR
    static List<InetSocketAddress> endpoints(int timeoutMs, BooleanSupplier current, Resolver resolver) {
        Map<Endpoint, Future<InetAddress[]>> lookups = new LinkedHashMap<>();
        Map<Endpoint, List<InetSocketAddress>> found = new HashMap<>();
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        try {
            for (Endpoint service: Endpoint.STUN) {
                try {
                    lookups.put(service, DnsCheck.lookup(() -> resolver.resolve(service.host())));
                } catch (RejectedExecutionException ignored) {}
            }
            while (!lookups.isEmpty() && current.getAsBoolean() && !Thread.currentThread().isInterrupted()
                    && System.nanoTime() < deadline) {
                var iterator = lookups.entrySet().iterator();
                while (iterator.hasNext()) {
                    var lookup = iterator.next();
                    if (!lookup.getValue().isDone()) continue;
                    try {
                        List<InetSocketAddress> addresses = new ArrayList<>(2);
                        for (InetAddress address: lookup.getValue().get())
                            if (address instanceof Inet4Address && Ip.of(address).global()
                                    && addresses.stream().noneMatch(known -> known.getAddress().equals(address))) {
                                addresses.add(new InetSocketAddress(address, lookup.getKey().port()));
                                if (addresses.size() == 2) break;
                            }
                        found.put(lookup.getKey(), addresses);
                    } catch (ExecutionException ignored) {
                        // UN PROVEEDOR STUN INACCESIBLE NO INVALIDA LOS DEMAS DESTINOS
                    }
                    iterator.remove();
                }
                if (!lookups.isEmpty()) TimeUnit.MILLISECONDS.sleep(10);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            for (Future<InetAddress[]> lookup: lookups.values()) lookup.cancel(true);
        }
        // PRIMERO UNA DIRECCION POR SERVICIO Y DESPUES LAS SEGUNDAS, HASTA FLOWS/2 DESTINOS (IP:PUERTO) PARA QUE CADA UNO
        // RECIBA DOS FLUJOS: UN BALANCEADOR POR DESTINO SOLO DESCUBRE SUS SALIDAS CON DESTINOS DISTINTOS
        List<InetSocketAddress> out = new ArrayList<>();
        for (int rank = 0; rank < 2; rank++) for (Endpoint service: Endpoint.STUN) {
            List<InetSocketAddress> addresses = found.getOrDefault(service, List.of());
            if (rank < addresses.size() && !out.contains(addresses.get(rank)) && out.size() < FLOWS / 2) out.add(addresses.get(rank));
        }
        return List.copyOf(out);
    }

    // UN HUECO, UNA DIVERGENCIA ENTRE PASADAS O EL PRIMER SALTO NO RFC 1918 TERMINAN LA RUTA: UNIR SALTOS A AMBOS LADOS
    // DE UN HUECO INVENTARIA UNA ADYACENCIA, Y DESDE EL CGNAT O EL PRIMER SALTO PUBLICO TODO ES RED DEL OPERADOR
    static List<Ip> stableHops(Ip[] first, Ip[] second) {
        List<Ip> result = new ArrayList<>();
        for (int ttl = 0; ttl < Math.min(first.length, second.length); ttl++) {
            if (first[ttl] == null || !first[ttl].equals(second[ttl]) || first[ttl].scope() != Ip.Scope.PRIVATE) break;
            if (result.isEmpty() || !result.getLast().equals(first[ttl])) result.add(first[ttl]);
        }
        return List.copyOf(result);
    }

    // UN UDP CONECTADO RECIBE LOS ICMP DE ERROR COMO FALLOS DE recv: 10054 PUERTO INALCANZABLE, 10052 TTL AGOTADO,
    // 10065 HOST Y 10051 RED INALCANZABLES. SON RESPUESTAS DE LA RUTA, NO UN SOCKET ROTO, Y LA SONDA SIGUE ESCUCHANDO
    static boolean transientIcmp(IOException error) {
        return error instanceof InterfaceDatagram.Failure failure
                && (failure.code() == 10052 || failure.code() == 10054 || failure.code() == 10065 || failure.code() == 10051);
    }

    // SONDA DE TRAZA: UNA PETICION STUN CON UN ATRIBUTO DE RELLENO CUYO VALOR COMPENSA LA SUMA PARA QUE EL CHECKSUM UDP
    // SEA EL TAG; EL NONCE ALEATORIO DESCARTA RESPUESTAS STUN TARDIAS
    static byte[] packet(Ip source, InetSocketAddress endpoint, int port, int checksum) {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        ByteBuffer packet = ByteBuffer.allocate(28).order(ByteOrder.BIG_ENDIAN);
        packet.putShort((short) BINDING_REQUEST).putShort((short) 8).putInt(MAGIC_COOKIE).put(nonce);
        packet.putShort((short) 0xC001).putShort((short) 4).putInt(0);
        byte[] data = packet.array();
        int sum = udpSum(source, endpoint, port, data);
        int compensation = ((~checksum) & 0xFFFF) + ((~sum) & 0xFFFF);
        compensation = (compensation & 0xFFFF) + (compensation >>> 16);
        packet.putShort(24, (short) compensation);
        return data;
    }

    // SUMA EN COMPLEMENTO A UNO DEL PSEUDOENCABEZADO IPV4 (ORIGEN, DESTINO, PROTOCOLO 17, LONGITUD) Y DEL DATAGRAMA UDP
    static int udpSum(Ip source, InetSocketAddress endpoint, int port, byte[] packet) {
        int sum = 17 + 2 * (8 + packet.length) + port + endpoint.getPort();
        for (byte[] bytes: new byte[][]{source.bytes(), endpoint.getAddress().getAddress(), packet})
            for (int i = 0; i < bytes.length; i += 2) sum += ((bytes[i] & 255) << 8) | (bytes[i + 1] & 255);
        while ((sum >>> 16) != 0) sum = (sum & 0xFFFF) + (sum >>> 16);
        return sum;
    }

    // UN ICMP TIME-EXCEEDED (TIPO 11) CITA LA CABECERA IP DEL PAQUETE DESCARTADO Y AL MENOS SUS 8 PRIMEROS BYTES: LA
    // CABECERA UDP CON PUERTOS Y CHECKSUM; SI LA CITA ES MAS LARGA TAMBIEN TRAE EL NONCE STUN
    static Quote quote(byte[] packet) {
        if (packet == null || packet.length < 56 || (packet[0] >>> 4 & 15) != 4) return null;
        int outer = (packet[0] & 15) * 4;
        if (outer < 20 || outer + 8 + 28 > packet.length || word(packet, 2) > packet.length
                || word(packet, 2) < outer + 36 || (word(packet, 6) & 0x3FFF) != 0
                || packet[9] != 1 || (packet[outer] & 255) != 11 || packet[outer + 1] != 0) return null;
        int inner = outer + 8, length = (packet[inner] & 15) * 4;
        if ((packet[inner] >>> 4 & 15) != 4 || length < 20 || inner + length + 8 > packet.length || packet[inner + 9] != 17
                || (word(packet, inner + 6) & 0x3FFF) != 0 || word(packet, inner + 2) < length + 8) return null;
        int udp = inner + length;
        if (word(packet, udp + 4) < 8) return null;
        byte[] transaction = udp + 28 <= packet.length ? Arrays.copyOfRange(packet, udp + 16, udp + 28) : new byte[0];
        return new Quote(Ip.of(Arrays.copyOfRange(packet, 12, 16)), Ip.of(Arrays.copyOfRange(packet, inner + 12, inner + 16)),
                Ip.of(Arrays.copyOfRange(packet, inner + 16, inner + 20)), word(packet, udp), word(packet, udp + 2),
                word(packet, udp + 6), transaction);
    }

    private static int word(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    // CADA RONDA CIERRA LOS FLUJOS QUE FALLARON TRES VECES Y RENUEVA HASTA CUATRO PUERTOS; DOS FLUJOS POR IP PUBLICA
    // QUEDAN PROTEGIDOS PARA QUE UNA SALIDA POCO FRECUENTE SIGA REVALIDANDOSE
    private static void rotate(List<Flow> flows) {
        flows.removeIf(flow -> {
            if (!flow.closed && flow.failures < 3) return false;
            flow.channel.close();
            return true;
        });
        Map<Ip, Integer> retained = new HashMap<>();
        List<Flow> removable = new ArrayList<>();
        for (Flow flow: flows) {
            if (flow.lastMapping != null && retained.merge(flow.lastMapping, 1, Integer::sum) <= 2) continue;
            removable.add(flow);
        }
        removable.sort(Comparator.comparingInt((Flow flow) -> flow.failures).reversed());
        for (int index = 0; index < Math.min(4, removable.size()); index++) {
            Flow flow = removable.get(index);
            flow.channel.close();
            flows.remove(flow);
        }
    }

    // UN FLUJO ES UN SOCKET UDP ATADO A LA INTERFAZ Y A UN SERVIDOR STUN: SU QUINTUPLA NO CAMBIA ENTRE STUN Y TRAZA
    static final class Flow {
        final InterfaceDatagram channel;
        final InetSocketAddress endpoint;
        // RONDA EN LA QUE NACIO: SOLO LOS FLUJOS NACIDOS JUNTOS HACIA EL MISMO DESTINO PRUEBAN COMO REPARTE EL BALANCEADOR
        final long born;
        final byte[] transaction = new byte[12];
        final int port;
        Ip first, lastMapping;
        Ip[][] hops = new Ip[2][HOPS];
        int failures, traceErrors, reach;
        boolean pending, closed, stable, routeDone;
        byte[] packet;

        Flow(InterfaceDatagram channel, InetSocketAddress endpoint, long born) throws IOException {
            this.channel = channel;
            this.endpoint = endpoint;
            this.born = born;
            try { port = channel.localPort(); }
            catch (IOException unavailable) { channel.close(); throw unavailable; }
        }
    }
}
