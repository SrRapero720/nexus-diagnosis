package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.InterfaceDatagram;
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

import static com.nexus.diagnosis.config.Timing.STUN_TIMEOUT;
import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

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
        Map<String, Integer> counts = new LinkedHashMap<>();
        Set<InetAddress> responding = new HashSet<>();
        int answered = 0;
        if (endpoints.isEmpty()) return new Path(candidate, List.of(), 0, 0, 0);
        try {
            flows.removeIf(flow -> flow.closed);
            for (Flow flow: flows) flow.first = "";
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
                long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
                int pending = 0;
                for (Flow flow: flows) {
                    flow.pending = false;
                    if (flow.closed || phase == 1 && flow.first.isBlank()) continue;
                    RANDOM.nextBytes(flow.transaction);
                    try {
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
                            }
                        } catch (IOException error) {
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
        long now = System.currentTimeMillis();
        List<Exit> exits = counts.entrySet().stream().map(entry -> new Exit(entry.getKey(), entry.getValue(), now, true))
                .sorted((first, second) -> IpTools.compareV4(first.publicIp(), second.publicIp())).toList();
        return new Path(candidate, exits, FLOWS, answered, responding.size());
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
        private final Map<Candidate, List<Flow>> sockets = new LinkedHashMap<>();
        private final Map<Candidate, Path> paths = new LinkedHashMap<>();
        private boolean closed;

        public synchronized Result detect(Settings settings, BooleanSupplier current) {
            if (closed) return new Result(List.of());
            List<IphlpAdapter> adapters = Iphlp.adapters();
            List<IphlpRoute> routes = Iphlp.routes();
            if (adapters.isEmpty() || routes.isEmpty()) {
                for (Path path: List.copyOf(paths.values())) merge(new Path(path.candidate(), List.of(), 0, 0, 0));
                return snapshot();
            }
            List<Candidate> attached = candidates(adapters, routes);
            Set<Candidate> active = Set.copyOf(candidates());
            for (var entry: sockets.entrySet())
                if (!active.contains(entry.getKey())) for (Flow flow: entry.getValue()) flow.channel.close();
            sockets.keySet().retainAll(active);
            paths.keySet().retainAll(attached);
            int timeout = settings.timing(STUN_TIMEOUT);
            List<InetSocketAddress> endpoints = endpoints(timeout, current, InetAddress::getAllByName);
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
            for (int count = 0; count < 4 && !flows.isEmpty(); count++) flows.removeFirst().channel.close();
            return paths.getOrDefault(candidate, round);
        }

        synchronized void merge(Path round) {
            Map<String, Exit> combined = new LinkedHashMap<>();
            Path previous = paths.get(round.candidate());
            if (previous != null) for (Exit exit: previous.exits())
                combined.put(exit.publicIp(), new Exit(exit.publicIp(), exit.flows(), exit.seenAt(), false));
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
            return new Result(List.copyOf(paths.values()));
        }

        @Override
        public synchronized void close() {
            closed = true;
            for (List<Flow> flows: sockets.values()) for (Flow flow: flows) flow.channel.close();
            sockets.clear();
            paths.clear();
        }
    }

    private static final class Flow {
        final InterfaceDatagram channel;
        final InetSocketAddress endpoint;
        final byte[] transaction = new byte[12];
        String first = "";
        boolean pending, closed;

        Flow(InterfaceDatagram channel, InetSocketAddress endpoint) {
            this.channel = channel;
            this.endpoint = endpoint;
        }
    }
}
