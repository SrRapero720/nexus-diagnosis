package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.TopologyUpstream;
import mx.nexus.diagnosis.backend.result.Asn;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import mx.nexus.diagnosis.nativebridge.IcmpListener;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

import static mx.nexus.diagnosis.config.Timing.STUN_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.TRACE_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.WAN_TRACE_BUDGET;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import mx.nexus.diagnosis.model.Wan;

// BUSCA INDICIOS DE REPARTO WAN ENTRE FLUJOS DE UNA MISMA CONEXION IPV4.
public final class MultiWan {
    private static final Marker IT = MarkerManager.getMarker(MultiWan.class.getSimpleName());
    private static final List<Service> STUN_SERVICES = List.of(new Service("stun.cloudflare.com", 3478),
            new Service("stun.l.google.com", 19302), new Service("global.stun.twilio.com", 3478));
    private static final int FLOWS = 24;
    private static final int MAGIC_COOKIE = 0x2112A442;
    private static final int BINDING_REQUEST = 0x0001, BINDING_SUCCESS = 0x0101;
    private static final int XOR_MAPPED_ADDRESS = 0x0020;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ThreadPoolExecutor DNS = new ThreadPoolExecutor(3, 3, 0, TimeUnit.MILLISECONDS,
            new SynchronousQueue<>(), ThreadTool.daemon("nexus-multiwan-dns"));

    private MultiWan() {}

    // IP PUBLICA OBSERVADA Y NUMERO DE FLUJOS CUYO MAPEO SE MANTUVO ENTRE LAS DOS FASES.
    public record Exit(String publicIp, int flows, long seenAt, boolean revalidated) {}

    // EVIDENCIA DE UNA CONEXION; NO ENUMERA ENLACES FISICOS NI IDENTIFICA PROVEEDORES.
    public record Path(Candidate candidate, List<Exit> exits, int attempted, int answered, int destinations) {
        public Path {
            exits = List.copyOf(exits);
        }

        // NUMERO DE IP PUBLICAS RESPALDADAS POR AL MENOS DOS FLUJOS INDEPENDIENTES.
        public int confirmedCount() {
            return (int) exits.stream().filter(exit -> exit.flows() >= 2).count();
        }

        public int observedCount() { return exits.size(); }

        public int revalidatedCount() { return (int) exits.stream().filter(Exit::revalidated).count(); }

        public int provisionalCount() {
            return (int) exits.stream().filter(exit -> exit.revalidated() && exit.flows() < 2).count();
        }

        public boolean multipleEgress() {
            return confirmedCount() > 1;
        }

        // COBERTURA MINIMA PARA INFORMAR AUSENCIA DE INDICIOS; NO LIMITA LA EVIDENCIA POSITIVA.
        public boolean sufficient() {
            return answered >= 8 && destinations >= 2;
        }
    }

    // FOTO DE RESULTADOS INDEPENDIENTES: NUNCA COMBINA IP PUBLICAS DE DIFERENTES ADAPTADORES.
    public record Result(List<Path> paths) {
        public Result {
            paths = List.copyOf(paths);
        }
    }

    static List<Candidate> candidates() {
        List<IphlpRoute> routes = Iphlp.routes();
        List<Iphlp.IfRow> interfaces = Iphlp.interfaces();
        List<Candidate> found = new ArrayList<>(candidates(Iphlp.adapters(), routes));
        found.removeIf(candidate -> interfaces.stream().anyMatch(row -> row.family() == 2
                && row.ifIndex() == candidate.ifIndex() && row.defaultRoutesDisabled())
                && AdapterFacts.internetRoutes(routes).stream().noneMatch(route -> route.ifIndex() == candidate.ifIndex()
                && route.prefixLen() == 1 && route.destPrefix().indexOf(':') < 0));
        return List.copyOf(found);
    }

    // CONSTRUYE CANDIDATOS DETERMINISTAS SIN RED PARA PRUEBAS Y PARA EXPLICAR QUÉ INTERFACES SE SONDEAN.
    static List<Candidate> candidates(List<IphlpAdapter> adapters, List<IphlpRoute> routes) {
        if (adapters == null || routes == null) return List.of();
        Map<Integer, IphlpAdapter> byIndex = new LinkedHashMap<>();
        for (IphlpAdapter adapter: adapters) {
            if (adapter == null || !adapter.up() || AdapterFacts.category(adapter) == AdapterFacts.Category.LOOPBACK
                    || adapter.unicastV4().isEmpty())
                continue;
            byIndex.put(adapter.ifIndex(), adapter);
        }
        Map<Integer, IphlpRoute> defaults = new LinkedHashMap<>();
        for (IphlpRoute route: AdapterFacts.internetRoutes(routes)) {
            if (route.destPrefix().indexOf(':') >= 0)
                continue;
            IphlpAdapter adapter = byIndex.get(route.ifIndex());
            if (adapter == null) continue;
            IphlpRoute current = defaults.get(route.ifIndex());
            if (current == null || route.prefixLen() > current.prefixLen()
                    || route.prefixLen() == current.prefixLen() && route.metric() < current.metric()) defaults.put(route.ifIndex(), route);
        }
        List<Candidate> out = new ArrayList<>();
        for (Map.Entry<Integer, IphlpRoute> entry: defaults.entrySet()) {
            IphlpAdapter adapter = byIndex.get(entry.getKey());
            String gateway = entry.getValue().nextHop() == null ? "" : entry.getValue().nextHop().trim();
            if (gateway.isBlank()) gateway = adapter.gatewayV4() == null ? "" : adapter.gatewayV4().trim();
            String localIp = preferredAddress(adapter.unicastV4(), gateway);
            if (!localIp.isBlank())
                out.add(new Candidate(adapter.friendly(), adapter.guid(), adapter.ifIndex(), localIp, gateway));
        }
        return List.copyOf(out);
    }

    static String parseMappedAddress(byte[] packet, byte[] transaction) {
        if (packet == null || packet.length < 20 || transaction == null || transaction.length != 12) return "";
        ByteBuffer header = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        if ((header.getShort(0) & 0xFFFF) != BINDING_SUCCESS || header.getInt(4) != MAGIC_COOKIE) return "";
        if (!Arrays.equals(transaction, Arrays.copyOfRange(packet, 8, 20))) return "";
        int messageLength = header.getShort(2) & 0xFFFF;
        if (messageLength != packet.length - 20 || (messageLength & 3) != 0) return "";
        int offset = 20, end = 20 + messageLength;
        String mapped = "";
        while (offset + 4 <= end) {
            int type = unsignedShort(packet, offset), length = unsignedShort(packet, offset + 2);
            offset += 4;
            if (((length + 3) & ~3) > end - offset) return "";
            if (type == XOR_MAPPED_ADDRESS) {
                if (length != 8 || packet[offset] != 0 || packet[offset + 1] != 1
                        || (unsignedShort(packet, offset + 2) ^ (MAGIC_COOKIE >>> 16)) == 0) return "";
                int address = header.getInt(offset + 4) ^ MAGIC_COOKIE;
                String value = ((address >>> 24) & 255) + "." + ((address >>> 16) & 255) + "."
                        + ((address >>> 8) & 255) + "." + (address & 255);
                if (!publicV4(value) || !mapped.isBlank() && !mapped.equals(value)) return "";
                mapped = value;
            }
            offset += (length + 3) & ~3;
        }
        return offset == end ? mapped : "";
    }

    interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    static List<InetSocketAddress> endpoints(int timeoutMs, BooleanSupplier current, Resolver resolver) {
        Map<Service, Future<InetAddress[]>> lookups = new LinkedHashMap<>();
        Map<InetAddress, InetSocketAddress> found = new LinkedHashMap<>();
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        try {
            // EL DNS NATIVO PUEDE IGNORAR INTERRUPCIONES; TRES HILOS SIN COLA IMPIDEN ACUMULAR RONDAS BLOQUEADAS.
            for (Service service: STUN_SERVICES) {
                try {
                    lookups.put(service, DNS.submit(() -> resolver.resolve(service.host())));
                } catch (RejectedExecutionException ignored) {}
            }
            while (!lookups.isEmpty() && current.getAsBoolean() && !Thread.currentThread().isInterrupted()
                    && System.nanoTime() < deadline) {
                var iterator = lookups.entrySet().iterator();
                while (iterator.hasNext()) {
                    var lookup = iterator.next();
                    if (!lookup.getValue().isDone()) continue;
                    try {
                        int count = 0;
                        for (InetAddress address: lookup.getValue().get()) {
                            if (address instanceof Inet4Address && publicV4(address.getHostAddress())
                                    && !found.containsKey(address)) {
                                found.put(address, new InetSocketAddress(address, lookup.getKey().port()));
                                if (++count == 2) break;
                            }
                        }
                    } catch (ExecutionException ignored) {
                        // UN PROVEEDOR STUN INACCESIBLE NO INVALIDA LOS DEMAS DESTINOS.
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
        return List.copyOf(found.values());
    }

    // TODOS LOS PUERTOS PERMANECEN RESERVADOS; LA SEGUNDA FASE REVALIDA LOS MISMOS FLUJOS, NO OTRA RONDA.
    static Path probe(Candidate candidate, List<InetSocketAddress> endpoints, int timeoutMs, BooleanSupplier current) {
        List<Flow> flows = new ArrayList<>();
        try {
            return probe(candidate, endpoints, timeoutMs, current, flows);
        } finally {
            for (Flow flow: flows) flow.channel.close();
        }
    }

    private static Path probe(Candidate candidate, List<InetSocketAddress> endpoints, int timeoutMs,
                               BooleanSupplier current, List<Flow> flows) {
        return probe(candidate, endpoints, timeoutMs, current, flows, null, Long.MAX_VALUE);
    }

    private static Path probe(Candidate candidate, List<InetSocketAddress> endpoints, int timeoutMs,
                              BooleanSupplier current, List<Flow> flows, IcmpListener listener, long totalDeadline) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        Set<InetAddress> responding = new HashSet<>();
        int answered = 0;
        if (endpoints.isEmpty()) return new Path(candidate, List.of(), 0, 0, 0);
        try {
            flows.removeIf(flow -> flow.closed);
            for (Flow flow: flows) { flow.first = ""; flow.stable = false; }
            for (int i = flows.size(); i < FLOWS; i++) {
                if (Thread.currentThread().isInterrupted() || !current.getAsBoolean())
                    return new Path(candidate, List.of(), 0, 0, 0);
                InetSocketAddress endpoint = endpoints.get(i % endpoints.size());
                try {
                    flows.add(new Flow(new InterfaceDatagram(candidate.ifIndex(),
                            InetAddress.ofLiteral(candidate.localIp()), endpoint), endpoint));
                } catch (IOException failure) {
                    LOGGER.debug(IT, "STUN interface {} open failed", candidate.ifIndex(), failure);
                }
            }
            for (int phase = 0; phase < 2; phase++) {
                if (phase == 1 && listener != null) trace(candidate, flows, listener, timeoutMs, totalDeadline, current);
                long deadline = Math.min(totalDeadline, System.nanoTime() + timeoutMs * 1_000_000L);
                int pending = 0;
                for (Flow flow: flows) {
                    flow.pending = false;
                    if (flow.closed || phase == 1 && flow.first.isBlank()) continue;
                    RANDOM.nextBytes(flow.transaction);
                    try {
                        flow.channel.hopLimit(128);
                        if (listener != null) for (int stale = 0; stale < 32; stale++) {
                            try { if (flow.channel.receive() == null) break; }
                            catch (IOException error) { if (!transientIcmp(error)) throw error; }
                        }
                        flow.channel.send(request(flow.transaction));
                        flow.pending = true;
                        pending++;
                    } catch (IOException error) {
                        flow.channel.close();
                        flow.closed = true;
                    }
                }
                while (pending > 0 && System.nanoTime() < deadline) {
                    if (Thread.currentThread().isInterrupted() || !current.getAsBoolean())
                        return new Path(candidate, List.of(), FLOWS, 0, 0);
                    for (Flow flow: flows) {
                        if (!flow.pending) continue;
                        try {
                            byte[] packet = flow.channel.receive();
                            if (packet == null) continue;
                            String ip = parseMappedAddress(packet, flow.transaction);
                            if (ip.isBlank()) continue;
                            flow.pending = false;
                            pending--;
                            if (phase == 0) flow.first = ip;
                            else if (flow.first.equals(ip)) {
                                counts.merge(ip, 1, Integer::sum);
                                responding.add(flow.endpoint.getAddress());
                                answered++;
                                flow.lastMapping = ip;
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
            return new Path(candidate, List.of(), FLOWS, 0, 0);
        }
        for (Flow flow: flows) if (!flow.closed && !flow.stable) flow.failures++;
        long now = System.currentTimeMillis();
        List<Exit> exits = counts.entrySet().stream().map(entry -> new Exit(entry.getKey(), entry.getValue(), now, true))
                .sorted((first, second) -> IpTools.compareV4(first.publicIp(), second.publicIp())).toList();
        return new Path(candidate, exits, FLOWS, answered, responding.size());
    }

    static List<WanProbe.Observation> routes(Candidate candidate, int timeout, int budget, BooleanSupplier current) {
        List<Flow> flows = new ArrayList<>();
        List<WanProbe.Observation> result = new ArrayList<>();
        long deadline = System.nanoTime() + budget * 1_000_000L;
        try (IcmpListener listener = new IcmpListener(InetAddress.ofLiteral(candidate.localIp()))) {
            Path measured = probe(candidate, endpoints(timeout, current, InetAddress::getAllByName), timeout,
                    current, flows, listener, deadline);
            for (Flow flow: flows) if (flow.stable) {
                result.add(new WanProbe.Observation(candidate, flow.lastMapping,
                        stableHops(flow.hops[0], flow.hops[1]).stream().filter(ip -> IpTools.isPrivate(ip) && !IpTools.isCgnat(ip)).toList(), flow.endpoint.toString(), flow.port,
                        System.currentTimeMillis(), 2));
            }
            LOGGER.info(IT, "WAN unified probe if={}: exits={} stableFlows={} routedFlows={} udpErrors={}", candidate.ifIndex(),
                    measured.exits().size(), measured.answered(), result.stream().filter(row -> !row.privateHops().isEmpty()).count(),
                    flows.stream().mapToInt(flow -> flow.traceErrors).sum());
        } catch (IOException | RuntimeException unavailable) {
            LOGGER.warn(IT, "WAN route acquisition if={} unavailable: {}", candidate.ifIndex(), unavailable.toString());
        } finally { for (Flow flow: flows) flow.channel.close(); }
        return current.getAsBoolean() ? List.copyOf(result) : List.of();
    }

    // STUN ANTES/DESPUÉS Y TTL COMPARTEN SOCKETS, PUERTOS Y DESTINOS; LA RUTA NO ES OTRO DESCUBRIDOR.
    private static void trace(Candidate candidate, List<Flow> flows, IcmpListener listener, int timeout,
                              long deadline, BooleanSupplier current) throws InterruptedException {
        InetAddress source = InetAddress.ofLiteral(candidate.localIp());
        int received = 0, quoted = 0, matched = 0;
        try {
            for (int pass = 0; pass < 2; pass++) {
                for (Flow flow: flows) flow.routeDone = flow.closed || flow.first.isBlank();
                for (int ttl = 1; ttl <= 12 && current.getAsBoolean() && System.nanoTime() < deadline; ttl++) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    while (listener.receive() != null) if (System.nanoTime() >= deadline) break;
                    int tag = 0x6200 + pass * 32 + ttl;
                    for (Flow flow: flows) {
                        flow.pending = !flow.routeDone;
                        if (!flow.pending) continue;
                        try {
                            flow.channel.hopLimit(ttl);
                            flow.packet = WanProbe.packet(source, flow.endpoint, flow.port, tag);
                            flow.channel.send(flow.packet);
                        } catch (IOException failure) { flow.traceErrors++; }
                    }
                    long until = Math.min(deadline, System.nanoTime() + Math.min(timeout, 250) * 1_000_000L);
                    while (System.nanoTime() < until && current.getAsBoolean()) {
                        byte[] bytes = listener.receive();
                        if (bytes != null) received++;
                        WanProbe.Quote quote = bytes == null ? null : WanProbe.quote(bytes);
                        if (quote != null) quoted++;
                        if (quote != null && quote.source().equals(candidate.localIp())) for (Flow flow: flows)
                            if (flow.pending && flow.port == quote.sourcePort() && flow.endpoint.getPort() == quote.destinationPort()
                                    && flow.endpoint.getAddress().getHostAddress().equals(quote.destination())
                                    && (quote.checksum() == tag || quote.transaction().length == 12
                                    && Arrays.equals(quote.transaction(), Arrays.copyOfRange(flow.packet, 8, 20)))) {
                                flow.hops[pass][ttl - 1] = quote.router(); flow.pending = false;
                                matched++;
                                flow.routeDone = !IpTools.isPrivate(quote.router()) || IpTools.isCgnat(quote.router());
                                break;
                            }
                        boolean pending = false;
                        for (Flow flow: flows) if (flow.pending) {
                            try {
                                byte[] reply = flow.channel.receive();
                                if (reply != null && flow.packet != null && !parseMappedAddress(reply, Arrays.copyOfRange(flow.packet, 8, 20)).isBlank()) {
                                    flow.pending = false; flow.routeDone = true;
                                }
                            } catch (IOException failure) { flow.traceErrors++; }
                            pending |= flow.pending;
                        }
                        if (!pending) break;
                        if (bytes == null) Thread.sleep(2);
                    }
                    if (flows.stream().allMatch(flow -> flow.routeDone)) break;
                }
            }
        } catch (IOException unavailable) {
            LOGGER.warn(IT, "WAN ICMP capture if={} failed: {}", candidate.ifIndex(), unavailable.toString());
        }
        LOGGER.debug(IT, "WAN ICMP capture if={}: received={} quoted={} matched={}", candidate.ifIndex(), received, quoted, matched);
    }

    static boolean transientIcmp(IOException error) {
        return error instanceof InterfaceDatagram.Failure failure
                && (failure.code() == 10052 || failure.code() == 10054 || failure.code() == 10065 || failure.code() == 10051);
    }

    // LOS DESTINOS PROCEDEN DE LOS FLUJOS STUN REALES; ICMP DESCUBRE TRAMOS SIN INVENTAR SU ASOCIACIÓN PÚBLICA.
    record Route(WanProbe.Observation observation, List<String> raw) {
        Route { raw = List.copyOf(raw); }
    }

    static Route observeRoute(Candidate candidate, String target, int hops, int timeout, long deadline,
                                             BooleanSupplier current, Topology.EchoProbe echo) {
        InetAddress source = InetAddress.ofLiteral(candidate.localIp()), destination = InetAddress.ofLiteral(target);
        String[][] passes = new String[2][hops];
        List<String> raw = new ArrayList<>();
        int boundary = 0;
        for (int pass = 0; pass < 2; pass++) for (int ttl = 1; ttl <= hops; ttl++) {
            if (!current.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new CancellationException("WAN route superseded");
            long left = deadline - System.nanoTime();
            if (left <= 0) break;
            IcmpEcho.Reply reply = echo.probe(source, destination, ttl, (int) Math.max(1, Math.min(timeout, TimeUnit.NANOSECONDS.toMillis(left))));
            if (reply == null || !reply.answered()) continue;
            String ip = reply.from().getHostAddress();
            if (pass == 0) { raw.add(ip); boundary = ttl; }
            if (reply.reached() || !IpTools.isPrivate(ip) || IpTools.isCgnat(ip)) break;
            passes[pass][ttl - 1] = ip;
            // EL PRIMER TRAMO DEL OPERADOR DELIMITA LA TRAZA DE DISPOSITIVOS, NO ABRE SU SUBRED.
            if (!ip.startsWith("192.168.") && ttl > 1) break;
        }
        // LA COLA APORTA CGNAT Y EL PRIMER SALTO PÚBLICO AL REPORTE; NUNCA AMPLÍA EL BARRIDO DE DISPOSITIVOS.
        if (!raw.isEmpty() && IpTools.isPrivate(raw.getLast())) for (int ttl = boundary + 1; ttl <= hops; ttl++) {
            if (!current.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new CancellationException("WAN route superseded");
            long left = deadline - System.nanoTime();
            if (left <= 0) break;
            IcmpEcho.Reply reply = echo.probe(source, destination, ttl, (int) Math.max(1, Math.min(timeout, TimeUnit.NANOSECONDS.toMillis(left))));
            if (reply == null || !reply.answered()) continue;
            raw.add(reply.from().getHostAddress());
            if (reply.reached() || !IpTools.isPrivate(raw.getLast())) break;
        }
        return new Route(new WanProbe.Observation(candidate, "", stableHops(passes[0], passes[1]), target, 0,
                System.currentTimeMillis(), 2), raw);
    }

    static List<String> stableHops(String[] first, String[] second) {
        List<String> result = new ArrayList<>();
        for (int ttl = 0; ttl < Math.min(first.length, second.length); ttl++) {
            if (first[ttl] == null || second[ttl] == null) continue;
            if (!first[ttl].equals(second[ttl])) break;
            if (result.isEmpty() || !result.getLast().equals(first[ttl])) result.add(first[ttl]);
        }
        return List.copyOf(result);
    }
    private static byte[] request(byte[] transaction) {
        ByteBuffer buffer = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN);
        buffer.putShort((short) BINDING_REQUEST).putShort((short) 0).putInt(MAGIC_COOKIE).put(transaction);
        return buffer.array();
    }

    private static boolean publicV4(String ip) {
        long address = IpTools.v4Int(ip);
        return address >= 0 && !IpTools.isPrivate(ip) && !apipa(address) && !unusable(address)
                && (address & 0xFFFFFF00L) != 0xC0000200L && (address & 0xFFFFFF00L) != 0xC6336400L
                && (address & 0xFFFFFF00L) != 0xCB007100L && (address & 0xFFFE0000L) != 0xC6120000L
                && ((address & 0xFFFFFF00L) != 0xC0000000L || address == 0xC0000009L || address == 0xC000000AL);
    }

    private static int unsignedShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    // UNA NIC MULTIHOMED SIGUE SIENDO UNA SOLA SALIDA: EL GATEWAY DE LA RUTA ELIGE SU DIRECCION ON-LINK.
    public static String preferredAddress(List<IphlpUnicast> addresses, String gateway) {
        String best = "";
        int bestScore = -1;
        long gatewayValue = IpTools.v4Int(gateway);
        for (IphlpUnicast address: addresses) {
            if (address == null) continue;
            String ip = address.ip();
            long value = IpTools.v4Int(ip);
            if (value < 0 || apipa(value) || unusable(value)) continue;
            int score = IpTools.isPrivate(ip) && !IpTools.isCgnat(ip) ? 3 : IpTools.isCgnat(ip) ? 1 : 2;
            if (gatewayValue >= 0 && address.prefix() > 0 && address.prefix() <= 32
                    && (value & IpTools.maskOf(address.prefix())) == (gatewayValue & IpTools.maskOf(address.prefix())))
                score += 10;
            if (score > bestScore) {
                best = ip;
                bestScore = score;
            }
        }
        return best;
    }

    private static boolean apipa(long address) {
        return (address & 0xFFFF0000L) == 0xA9FE0000L;
    }

    private static boolean unusable(long address) {
        int first = (int) (address >>> 24);
        return first == 0 || first == 127 || first >= 224;
    }

    // CONEXION LOCAL SELECCIONADA; EL GATEWAY DESCRIBE LA TABLA Y NO FUERZA EL ENRUTAMIENTO DE WINDOWS.
    public record Candidate(String interfaceName, String guid, int ifIndex, String localIp, String gateway) {
        @Override
        public boolean equals(Object other) {
            return other instanceof Candidate candidate && ifIndex == candidate.ifIndex
                    && guid.equalsIgnoreCase(candidate.guid) && localIp.equals(candidate.localIp) && gateway.equals(candidate.gateway);
        }
        @Override
        public int hashCode() { return Objects.hash(guid.toLowerCase(Locale.ROOT), ifIndex, localIp, gateway); }
    }

    private record Service(String host, int port) {}

    // CONSERVA FLUJOS PARA REVALIDAR SUS SALIDAS; CUATRO PUERTOS NUEVOS POR RONDA AMPLIAN LA COBERTURA.
    public static final class Session implements AutoCloseable {
        private static final long RECENT_MS = 5 * 60_000L, RETENTION_MS = 30 * 60_000L;
        private final Map<Candidate, List<Flow>> sockets = new LinkedHashMap<>();
        private final Map<Candidate, Path> paths = new LinkedHashMap<>();
        private final Map<String, Wan> wans = new LinkedHashMap<>();
        private final Map<Candidate, List<String>> routeEvidence = new LinkedHashMap<>();
        private boolean closed;

        public List<WanProbe.Observation> routes(Settings settings, BooleanSupplier current) {
            Map<Candidate, List<String>> targets = new LinkedHashMap<>();
            synchronized (this) {
                if (closed) return List.of();
                sockets.forEach((candidate, flows) -> targets.put(candidate, flows.stream()
                        .filter(flow -> !flow.closed && !flow.lastMapping.isBlank()).map(flow -> flow.endpoint.getAddress().getHostAddress())
                        .distinct().limit(FLOWS).toList()));
            }
            ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
            List<Future<Route>> work = new ArrayList<>();
            List<WanProbe.Observation> result = new ArrayList<>();
            long deadline = System.nanoTime() + settings.millis(WAN_TRACE_BUDGET) * 1_000_000L;
            try {
                targets.forEach((candidate, endpoints) -> {
                    for (String target: endpoints) work.add(workers.submit(() -> observeRoute(candidate, target,
                            Math.min(12, settings.traceMaxHops), settings.timing(TRACE_TIMEOUT), deadline, current, IcmpEcho::probe)));
                });
                Map<Candidate, List<String>> evidence = new LinkedHashMap<>();
                for (Future<Route> pending: work) {
                    try {
                        Route route = pending.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                        WanProbe.Observation observed = route.observation();
                        if (!observed.privateHops().isEmpty()) result.add(observed);
                        if (!route.raw().isEmpty() && (!evidence.containsKey(observed.connection())
                                || !IpTools.isPrivate(route.raw().getLast()))) evidence.put(observed.connection(), route.raw());
                    } catch (TimeoutException unavailable) { pending.cancel(true); }
                    catch (ExecutionException unavailable) { LOGGER.debug(IT, "MultiWAN route unavailable", unavailable.getCause()); }
                }
                synchronized (this) { if (!closed && current.getAsBoolean()) routeEvidence.putAll(evidence); }
            } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
            finally { for (Future<?> pending: work) pending.cancel(true); workers.shutdownNow(); }
            return current.getAsBoolean() ? List.copyOf(result) : List.of();
        }

        public TopologyUpstream upstream(AdapterFacts.Nic primary, Settings settings) {
            if (primary == null) return null;
            List<String> raw;
            synchronized (this) {
                raw = routeEvidence.entrySet().stream().filter(entry -> entry.getKey().ifIndex() == primary.ifIndex()
                        && entry.getKey().guid().equalsIgnoreCase(primary.guid())).map(Map.Entry::getValue).findFirst().orElse(List.of());
            }
            if (raw.isEmpty()) return null;
            List<Topology.OnLink> links = primary.unicastV4().stream()
                    .map(ip -> new Topology.OnLink(primary.ifIndex(), ip.ip(), ip.prefix())).toList();
            Topology.UpstreamPlan plan = Topology.planUpstream(primary.gatewayV4(), raw, links);
            Asn asn = plan.egress() == null ? null : IdentityProbe.asnOf(plan.egress(), settings);
            return new TopologyUpstream(plan.egress(), plan.cgnat(), plan.privateLevels(), asn, plan.reasons());
        }

        public synchronized Result detect(Settings settings, BooleanSupplier current) {
            if (closed) return new Result(List.of());
            List<IphlpAdapter> adapters = Iphlp.adapters();
            List<IphlpRoute> routes = Iphlp.routes();
            if (adapters.isEmpty() || routes.isEmpty()) {
                for (Path path: List.copyOf(paths.values())) merge(new Path(path.candidate(), List.of(), 0, 0, 0));
                return snapshot();
            }
            List<Candidate> attached = candidates(adapters, routes);
            String selection = Diagnostics.selectedGuid();
            if (!selection.isBlank()) attached = attached.stream().filter(candidate -> candidate.guid().equalsIgnoreCase(selection)).toList();
            Set<Candidate> active = Set.copyOf(candidates());
            if (!selection.isBlank()) active = active.stream().filter(candidate -> candidate.guid().equalsIgnoreCase(selection)).collect(Collectors.toSet());
            for (var entry: sockets.entrySet())
                if (!active.contains(entry.getKey())) for (Flow flow: entry.getValue()) flow.channel.close();
            sockets.keySet().retainAll(active);
            routeEvidence.keySet().retainAll(active);
            paths.keySet().retainAll(attached);
            int timeout = settings.timing(STUN_TIMEOUT);
            List<InetSocketAddress> endpoints = endpoints(timeout, current,
                    host -> selection.isBlank() ? InetAddress.getAllByName(host) : new InetAddress[]{IpTools.resolve(host, false)});
            for (Candidate candidate: attached) {
                if (Thread.currentThread().isInterrupted() || !current.getAsBoolean()) return snapshot();
                if (active.contains(candidate)) sample(candidate, endpoints, timeout, current);
                else merge(new Path(candidate, List.of(), 0, 0, 0));
                if (!current.getAsBoolean() || Thread.currentThread().isInterrupted()) return snapshot();
            }
            adapters = Iphlp.adapters();
            routes = Iphlp.routes();
            if (!adapters.isEmpty() && !routes.isEmpty()) paths.keySet().retainAll(candidates(adapters, routes));
            return snapshot();
        }

        synchronized Path sample(Candidate candidate, List<InetSocketAddress> endpoints, int timeout, BooleanSupplier current) {
            if (closed) throw new IllegalStateException("Multi-WAN session closed");
            List<Flow> flows = sockets.computeIfAbsent(candidate, ignored -> new ArrayList<>());
            Path round = probe(candidate, endpoints, timeout, current, flows);
            if (current.getAsBoolean() && !Thread.currentThread().isInterrupted()) merge(round);
            rotate(flows);
            return paths.getOrDefault(candidate, round);
        }

        private static void rotate(List<Flow> flows) {
            flows.removeIf(flow -> {
                if (!flow.closed && flow.failures < 3) return false;
                flow.channel.close();
                return true;
            });
            Map<String, Integer> retained = new HashMap<>();
            List<Flow> removable = new ArrayList<>();
            for (Flow flow: flows) {
                if (!flow.lastMapping.isBlank() && retained.merge(flow.lastMapping, 1, Integer::sum) <= 2) continue;
                removable.add(flow);
            }
            removable.sort(Comparator.comparingInt((Flow flow) -> flow.failures).reversed());
            for (int index = 0; index < Math.min(4, removable.size()); index++) {
                Flow flow = removable.get(index);
                flow.channel.close();
                flows.remove(flow);
            }
        }

        synchronized void merge(Path round) {
            Map<String, Exit> combined = new LinkedHashMap<>();
            long now = System.currentTimeMillis();
            Path previous = paths.get(round.candidate());
            if (previous != null) for (Exit exit: previous.exits())
                if (now - exit.seenAt() < RETENTION_MS)
                    combined.put(exit.publicIp(), new Exit(exit.publicIp(), exit.flows(), exit.seenAt(),
                            now - exit.seenAt() < RECENT_MS));
            for (Exit exit: round.exits()) {
                Exit old = combined.get(exit.publicIp());
                combined.put(exit.publicIp(), new Exit(exit.publicIp(), Math.max(exit.flows(), old == null ? 0 : old.flows()),
                        exit.seenAt(), true));
            }
            // ACOTA LA RETENCION DE DIRECCIONES ROTATORIAS SIN CADUCAR UNA WAN POR UNA RONDA PARCIAL.
            List<Exit> exits = combined.values().stream().sorted(Comparator.comparingLong(Exit::seenAt).reversed())
                    .limit(64).sorted(Comparator.comparing(Exit::publicIp, IpTools::compareV4)).toList();
            paths.put(round.candidate(), new Path(round.candidate(), exits, round.attempted(), round.answered(), round.destinations()));
        }

        public synchronized Result observe(String guid, String localIp, String ip, long now) {
            if (closed || !publicV4(ip)) return snapshot();
            for (Candidate candidate: candidates(Iphlp.adapters(), Iphlp.routes())) {
                if (!candidate.guid().equalsIgnoreCase(guid) || !IpTools.sameIp(candidate.localIp(), localIp)) continue;
                Path previous = paths.getOrDefault(candidate, new Path(candidate, List.of(), 0, 0, 0));
                List<Exit> exits = new ArrayList<>(previous.exits());
                Exit old = exits.stream().filter(exit -> exit.publicIp().equals(ip)).findFirst().orElse(null);
                exits.removeIf(exit -> exit.publicIp().equals(ip));
                exits.add(new Exit(ip, old == null ? 0 : old.flows(), now, true));
                paths.put(candidate, new Path(candidate, exits, previous.attempted(), previous.answered(), previous.destinations()));
            }
            return snapshot();
        }

        public synchronized Result snapshot() {
            long now = System.currentTimeMillis();
            return new Result(paths.values().stream().map(path -> new Path(path.candidate(), path.exits().stream()
                    .filter(exit -> now - exit.seenAt() < RETENTION_MS)
                    .map(exit -> new Exit(exit.publicIp(), exit.flows(), exit.seenAt(), now - exit.seenAt() < RECENT_MS))
                    .toList(), path.attempted(), path.answered(), path.destinations())).toList());
        }

        public synchronized List<Wan> ingest(List<WanProbe.Observation> observations, NetworkMap.Frame frame, long now) {
            Set<String> seen = new HashSet<>();
            Set<String> measuredCandidates = new HashSet<>();
            Map<String, Set<Integer>> ports = new HashMap<>();
            List<WanProbe.Observation> incoming = observations == null ? List.of() : observations;
            Set<String> ambiguousSources = NetworkMap.ambiguousSources(incoming);
            Map<String, Set<NetworkMap.WanCorrelation>> correlations = new HashMap<>();
            for (WanProbe.Observation observation: incoming) {
                Candidate candidate = observation.connection();
                if (candidate == null || ambiguousSources.contains(candidate.localIp())) continue;
                NetworkMap.WanCorrelation correlation = NetworkMap.correlateWan(frame, candidate, observation.privateHops());
                if (!correlation.branchId().isBlank()) correlations.computeIfAbsent(candidateKey(candidate) + '|'
                        + observation.publicIp(), ignored -> new LinkedHashSet<>()).add(correlation);
            }
            for (WanProbe.Observation observation: incoming) {
                Candidate candidate = observation.connection();
                if (candidate == null || !publicV4(observation.publicIp())) continue;
                String key = candidateKey(candidate) + '|' + observation.publicIp();
                measuredCandidates.add(candidateKey(candidate));
                seen.add(key);
                ports.computeIfAbsent(key, ignored -> new HashSet<>()).add(observation.sourcePort());
                Wan old = wans.get(key);
                Set<NetworkMap.WanCorrelation> related = correlations.getOrDefault(key, Set.of());
                NetworkMap.WanCorrelation correlation = related.size() == 1 ? related.iterator().next()
                        : new NetworkMap.WanCorrelation("", "");
                String local = correlation.localIp();
                String branch = correlation.branchId();
                if (related.isEmpty() && old != null && frame.nodes().stream().anyMatch(node -> node.id().equals(old.branchId()))) {
                    local = old.localIp(); branch = old.branchId();
                }
                boolean correlated = !local.isBlank() && !branch.isBlank();
                long confirmed = observation.matchingPasses() >= 2
                        ? observation.observedAt() : old == null ? 0 : old.lastConfirmedAt();
                wans.put(key, new Wan(key, candidate.guid(), candidate.localIp(), branch, correlated ? local : "",
                        observation.publicIp(), correlated ? Wan.Knowledge.CORRELATED : Wan.Knowledge.UNKNOWN,
                        Wan.Freshness.RECENT, Math.max(old == null ? 0 : old.flows(), ports.get(key).size()),
                        (old == null ? 0 : old.observations()) + 1, old == null ? observation.observedAt() : old.firstObservedAt(),
                        observation.observedAt(), confirmed));
            }
            Map<Candidate, List<Exit>> measured = new LinkedHashMap<>();
            for (WanProbe.Observation observation: incoming) if (observation.connection() != null && publicV4(observation.publicIp()))
                measured.computeIfAbsent(observation.connection(), ignored -> new ArrayList<>()).add(new Exit(observation.publicIp(),
                        ports.get(candidateKey(observation.connection()) + '|' + observation.publicIp()).size(), observation.observedAt(), true));
            measured.forEach((candidate, exits) -> {
                Path prior = paths.get(candidate);
                merge(new Path(candidate, exits, prior == null ? 0 : prior.attempted(), prior == null ? 0 : prior.answered(),
                        prior == null ? 0 : prior.destinations()));
            });
            wans.replaceAll((key, wan) -> seen.contains(key) || measuredCandidates.stream().noneMatch(prefix -> key.startsWith(prefix + '|'))
                    ? wan : new Wan(wan.id(), wan.adapterId(), wan.connectionSource(),
                    wan.branchId(), wan.localIp(), wan.publicIp(), wan.knowledge(), Wan.Freshness.HISTORICAL,
                    wan.flows(), wan.observations(), wan.firstObservedAt(), wan.lastObservedAt(), wan.lastConfirmedAt()));
            wans.values().removeIf(wan -> now - wan.lastObservedAt() >= RETENTION_MS);
            return List.copyOf(wans.values());
        }

        public synchronized List<Wan> ingest(Result result, long now) {
            Set<String> seen = new HashSet<>();
            if (result != null) for (Path path: result.paths()) for (Exit exit: path.exits()) {
                String key = candidateKey(path.candidate()) + '|' + exit.publicIp();
                seen.add(key);
                Wan old = wans.get(key);
                long confirmed = exit.flows() >= 2 ? exit.seenAt() : old == null ? 0 : old.lastConfirmedAt();
                wans.put(key, new Wan(key, path.candidate().guid(), path.candidate().localIp(),
                        old == null ? "" : old.branchId(), old == null ? "" : old.localIp(), exit.publicIp(),
                        old == null ? Wan.Knowledge.UNKNOWN : old.knowledge(), exit.revalidated()
                        ? Wan.Freshness.RECENT : Wan.Freshness.HISTORICAL,
                        Math.max(exit.flows(), old == null ? 0 : old.flows()), old == null ? 1 : old.observations() + 1,
                        old == null ? exit.seenAt() : old.firstObservedAt(), exit.revalidated() || old == null
                        ? exit.seenAt() : old.lastObservedAt(), confirmed));
            }
            wans.values().removeIf(wan -> now - wan.lastObservedAt() >= RETENTION_MS);
            return wans(now);
        }

        public synchronized List<Wan> wans(long now) {
            List<Wan> result = new ArrayList<>();
            for (Wan wan: wans.values()) result.add(now - wan.lastObservedAt() < RECENT_MS ? wan
                    : new Wan(wan.id(), wan.adapterId(), wan.connectionSource(), wan.branchId(), wan.localIp(), wan.publicIp(),
                    wan.knowledge(), Wan.Freshness.HISTORICAL, wan.flows(), wan.observations(), wan.firstObservedAt(),
                    wan.lastObservedAt(), wan.lastConfirmedAt()));
            return List.copyOf(result);
        }

        public synchronized void clearWans() { wans.clear(); }

        public synchronized void reset() {
            for (List<Flow> flows: sockets.values()) for (Flow flow: flows) flow.channel.close();
            sockets.clear();
            paths.clear();
            wans.clear();
            routeEvidence.clear();
        }

        public synchronized List<Wan> reanchor(NetworkMap.Frame frame, long now) {
            Set<String> branches = frame == null ? Set.of() : frame.nodes().stream().map(TopologySubnet::id).collect(Collectors.toSet());
            wans.replaceAll((key, wan) -> wan.branchId().isBlank() || branches.contains(wan.branchId()) ? wan
                    : new Wan(wan.id(), wan.adapterId(), wan.connectionSource(), "", "", wan.publicIp(),
                    Wan.Knowledge.UNKNOWN, now - wan.lastObservedAt() < RECENT_MS ? Wan.Freshness.RECENT : Wan.Freshness.HISTORICAL,
                    wan.flows(), wan.observations(), wan.firstObservedAt(), wan.lastObservedAt(), wan.lastConfirmedAt()));
            return wans(now);
        }

        private static String candidateKey(Candidate candidate) {
            return candidate.guid().toLowerCase(Locale.ROOT) + '|' + candidate.ifIndex() + '|'
                    + candidate.localIp() + '|' + candidate.gateway();
        }

        @Override
        public synchronized void close() {
            closed = true;
            for (List<Flow> flows: sockets.values()) for (Flow flow: flows) flow.channel.close();
            sockets.clear();
            paths.clear();
            wans.clear();
            routeEvidence.clear();
        }
    }

    private static final class Flow {
        final InterfaceDatagram channel;
        final InetSocketAddress endpoint;
        final byte[] transaction = new byte[12];
        String first = "";
        String lastMapping = "";
        int failures;
        boolean pending, closed, stable;
        int port, traceErrors;
        boolean routeDone;
        byte[] packet;
        final String[][] hops = new String[2][12];

        Flow(InterfaceDatagram channel, InetSocketAddress endpoint) throws IOException {
            this.channel = channel;
            this.endpoint = endpoint;
            try { port = channel.localPort(); }
            catch (IOException unavailable) { channel.close(); throw unavailable; }
        }
    }
}
