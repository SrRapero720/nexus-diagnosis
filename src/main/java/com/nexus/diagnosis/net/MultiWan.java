package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.STUN_TIMEOUT;

import com.nexus.diagnosis.config.Settings;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.win.Iphlp;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/** Busca indicios de reparto WAN entre flujos de una misma conexion IPv4. */
public final class MultiWan {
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

    /** IP publica observada y numero de flujos cuyo mapeo se mantuvo entre las dos fases. */
    public record Exit(String publicIp, int flows) {}

    /** Evidencia de una conexion; no enumera enlaces fisicos ni identifica proveedores. */
    public record Path(Candidate candidate, List<Exit> exits, int attempted, int answered, int destinations) {
        public Path {
            exits = List.copyOf(exits);
        }

        /** Numero de IP publicas respaldadas por al menos dos flujos independientes. */
        public int confirmedCount() {
            return (int) exits.stream().filter(exit -> exit.flows() >= 2).count();
        }

        public boolean multipleEgress() {
            return confirmedCount() > 1;
        }

        /** Cobertura minima para informar ausencia de indicios; no limita la evidencia positiva. */
        public boolean sufficient() {
            return answered >= 8 && destinations >= 2;
        }
    }

    /** Foto de resultados independientes: nunca combina IP publicas de diferentes adaptadores. */
    public record Result(List<Path> paths) {
        public Result { paths = List.copyOf(paths); }
    }

    /** Sondea flujos por conexion y descarta las conexiones que cambian durante la ronda. */
    public static Result detect(Settings settings, BooleanSupplier current) {
        List<Candidate> before = candidates(Iphlp.adapters(), Iphlp.routes());
        if (before.isEmpty()) return new Result(List.of());
        int timeout = settings.timing(STUN_TIMEOUT);
        List<InetSocketAddress> endpoints = endpoints(timeout, current, InetAddress::getAllByName);
        List<Path> paths = new ArrayList<>();
        for (Candidate candidate: before) {
            if (Thread.currentThread().isInterrupted() || !current.getAsBoolean()) return new Result(List.of());
            paths.add(probe(candidate, endpoints, timeout, current));
        }
        List<Candidate> after = candidates(Iphlp.adapters(), Iphlp.routes());
        paths.removeIf(path -> !after.contains(path.candidate()));
        return new Result(paths);
    }

    /** Construye candidatos deterministas sin red para pruebas y para explicar qué interfaces se sondean. */
    static List<Candidate> candidates(List<IphlpAdapter> adapters, List<IphlpRoute> routes) {
        if (adapters == null || routes == null) return List.of();
        Map<Integer, IphlpAdapter> byIndex = new LinkedHashMap<>();
        for (IphlpAdapter adapter: adapters) {
            if (adapter == null || !adapter.up() || !physical(adapter.ifType()) || adapter.unicastV4().isEmpty()) continue;
            byIndex.put(adapter.ifIndex(), adapter);
        }
        Map<Integer, IphlpRoute> defaults = new LinkedHashMap<>();
        for (IphlpRoute route: routes) {
            if (route == null || !route.isDefault() || route.loopback() || route.destPrefix().indexOf(':') >= 0) continue;
            IphlpAdapter adapter = byIndex.get(route.ifIndex());
            if (adapter == null) continue;
            IphlpRoute current = defaults.get(route.ifIndex());
            if (current == null || route.metric() < current.metric()) defaults.put(route.ifIndex(), route);
        }
        List<Candidate> out = new ArrayList<>();
        for (Map.Entry<Integer, IphlpRoute> entry: defaults.entrySet()) {
            IphlpAdapter adapter = byIndex.get(entry.getKey());
            String gateway = entry.getValue().nextHop() == null ? "" : entry.getValue().nextHop().trim();
            if (gateway.isBlank()) gateway = adapter.gatewayV4() == null ? "" : adapter.gatewayV4().trim();
            String localIp = preferredAddress(adapter.unicastV4(), gateway);
            if (!localIp.isBlank()) out.add(new Candidate(adapter.friendly(), adapter.guid(), adapter.ifIndex(), localIp, gateway));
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
                try { lookups.put(service, DNS.submit(() -> resolver.resolve(service.host()))); }
                catch (RejectedExecutionException ignored) { }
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
        Map<String, Integer> counts = new LinkedHashMap<>();
        Set<InetAddress> responding = new HashSet<>();
        int answered = 0;
        if (endpoints.isEmpty()) return new Path(candidate, List.of(), 0, 0, 0);
        try (Selector selector = Selector.open()) {
            for (int i = 0; i < FLOWS; i++) {
                if (Thread.currentThread().isInterrupted() || !current.getAsBoolean())
                    return new Path(candidate, List.of(), 0, 0, 0);
                DatagramChannel channel = DatagramChannel.open(StandardProtocolFamily.INET);
                Flow flow = new Flow(channel, endpoints.get(i % endpoints.size()));
                flows.add(flow);
                try {
                    channel.bind(new InetSocketAddress(InetAddress.ofLiteral(candidate.localIp()), 0));
                    channel.connect(flow.endpoint);
                    channel.configureBlocking(false);
                    channel.register(selector, 0, flow);
                } catch (IOException | RuntimeException e) {
                    channel.close();
                }
            }
            ByteBuffer response = ByteBuffer.allocate(2048);
            for (int phase = 0; phase < 2; phase++) {
                long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
                int pending = 0;
                for (Flow flow: flows) {
                    if (!flow.channel.isOpen() || phase == 1 && flow.first.isBlank()) continue;
                    RANDOM.nextBytes(flow.transaction);
                    try {
                        flow.channel.write(ByteBuffer.wrap(request(flow.transaction)));
                        flow.channel.keyFor(selector).interestOps(SelectionKey.OP_READ);
                        pending++;
                    } catch (IOException e) {
                        flow.channel.close();
                    }
                }
                while (pending > 0 && System.nanoTime() < deadline) {
                    if (Thread.currentThread().isInterrupted() || !current.getAsBoolean())
                        return new Path(candidate, List.of(), FLOWS, 0, 0);
                    long remainingMs = Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
                    selector.select(Math.min(100, remainingMs));
                    var ready = selector.selectedKeys().iterator();
                    while (ready.hasNext()) {
                        SelectionKey key = ready.next();
                        ready.remove();
                        if (!key.isValid() || !key.isReadable()) continue;
                        Flow flow = (Flow) key.attachment();
                        try {
                            response.clear();
                            if (flow.channel.read(response) <= 0) continue;
                            String ip = parseMappedAddress(Arrays.copyOf(response.array(), response.position()), flow.transaction);
                            if (ip.isBlank()) continue;
                            key.interestOps(0);
                            pending--;
                            if (phase == 0) flow.first = ip;
                            else if (flow.first.equals(ip)) {
                                counts.merge(ip, 1, Integer::sum);
                                responding.add(flow.endpoint.getAddress());
                                answered++;
                            }
                        } catch (IOException e) {
                            key.cancel();
                            flow.channel.close();
                            pending--;
                        }
                    }
                }
                for (SelectionKey key: selector.keys()) if (key.isValid()) key.interestOps(0);
            }
        } catch (IOException e) {
            // SIN TRANSPORTE UTILIZABLE SE CONSERVA SOLO LA EVIDENCIA YA REVALIDADA.
        } finally {
            for (Flow flow: flows) {
                try { flow.channel.close(); } catch (IOException ignored) {}
            }
        }
        List<Exit> exits = counts.entrySet().stream().map(entry -> new Exit(entry.getKey(), entry.getValue()))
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

    private static boolean physical(int ifType) {
        return ifType == 6 || ifType == 71;
    }

    // UNA NIC MULTIHOMED SIGUE SIENDO UNA SOLA SALIDA: EL GATEWAY DE LA RUTA ELIGE SU DIRECCION ON-LINK.
    private static String preferredAddress(List<IphlpUnicast> addresses, String gateway) {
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

    /** Conexion local seleccionada; el gateway describe la tabla y no fuerza el enrutamiento de Windows. */
    public record Candidate(String interfaceName, String guid, int ifIndex, String localIp, String gateway) {}

    private record Service(String host, int port) {}

    private static final class Flow {
        final DatagramChannel channel;
        final InetSocketAddress endpoint;
        final byte[] transaction = new byte[12];
        String first = "";

        Flow(DatagramChannel channel, InetSocketAddress endpoint) {
            this.channel = channel;
            this.endpoint = endpoint;
        }
    }
}
