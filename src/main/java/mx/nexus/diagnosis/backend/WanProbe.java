package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import static mx.nexus.diagnosis.config.Timing.STUN_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.WAN_TRACE_BUDGET;

// EVIDENCIA DE UN MISMO FLUJO UDP: MAPEO STUN ANTES/DESPUÉS Y DOS RUTAS CON EL MISMO PUERTO.
public final class WanProbe {
    private static final Map<Request, Job> JOBS = new LinkedHashMap<>();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int FLOWS = 24, HOPS = 12;
    private WanProbe() {}

    public record Observation(MultiWan.Candidate connection, String publicIp, List<String> privateHops,
                              String endpoint, int sourcePort, long observedAt, int matchingPasses) {
        public Observation { privateHops = List.copyOf(privateHops); }
    }

    public static CompletableFuture<List<Observation>> request(Object owner, MultiWan.Candidate candidate, Settings settings, BooleanSupplier current) {
        synchronized (JOBS) {
            JOBS.values().removeIf(job -> job.result.isDone());
            Request key = new Request(owner, candidate);
            Job previous = JOBS.get(key);
            if (previous != null) return previous.result.copy();
            if (JOBS.size() >= 8) return CompletableFuture.completedFuture(List.of());
            Job job = new Job(candidate, Math.clamp(settings.timing(STUN_TIMEOUT), 100, 600),
                    (int) Math.clamp(settings.millis(WAN_TRACE_BUDGET), 1000, 12000), current);
            JOBS.put(key, job);
            job.result.completeOnTimeout(List.of(), 60, TimeUnit.SECONDS);
            return job.result.copy();
        }
    }

    public static void cancel(Object owner) {
        List<Job> cancelled = new ArrayList<>();
        synchronized (JOBS) {
            JOBS.entrySet().removeIf(entry -> {
                if (entry.getKey().owner() != owner) return false;
                cancelled.add(entry.getValue());
                return true;
            });
        }
        for (Job job: cancelled) job.result.complete(List.of());
    }

    private record Request(Object owner, MultiWan.Candidate candidate) {}

    // EL CANAL ELEVADO SOLO LO USA SU HILO PROPIETARIO; NUNCA ABRE OTRA SESIÓN UAC PARA REVALIDAR.
    public static void service(HelperProtocol.Channel peer) throws IOException {
        Job job = null;
        synchronized (JOBS) {
            JOBS.values().removeIf(value -> value.result.isDone());
            for (Job value: JOBS.values()) if (!value.running) { value.running = true; job = value; break; }
        }
        if (job == null) return;
        try {
            if (!job.valid()) { job.result.complete(List.of()); return; }
            List<Observation> observed;
            if (peer == null) observed = scan(job.candidate, job.timeout, job.budget, job::valid);
            else {
                HelperProtocol.writeRequest(peer, HelperProtocol.Op.WAN_ROUTE, encodeRequest(job));
                HelperProtocol.Response response = HelperProtocol.readResponse(peer);
                observed = response != null && response.status() == HelperProtocol.Status.OK ? decode(response.payload()) : List.of();
            }
            MultiWan.Candidate requested = job.candidate;
            job.result.complete(job.valid() ? observed.stream().filter(row -> row.connection().equals(requested)).toList() : List.of());
        } catch (RuntimeException | IOException failed) {
            job.result.complete(List.of());
            if (failed instanceof IOException io) throw io;
        }
    }

    public static byte[] serve(byte[] request) {
        Map<String, Object> body = Json.object(new String(request, StandardCharsets.UTF_8));
        if (body == null) return encode(List.of());
        MultiWan.Candidate candidate = new MultiWan.Candidate(Json.str(body, "name"), Json.str(body, "guid"),
                number(body, "index"), Json.str(body, "source"), Json.str(body, "gateway"));
        int timeout = number(body, "timeout"), budget = number(body, "budget");
        if (timeout < 100 || timeout > 600 || budget < 1000 || budget > 12000
                || !MultiWan.candidates().contains(candidate)) return encode(List.of());
        return encode(scan(candidate, timeout, budget, () -> !Thread.currentThread().isInterrupted()));
    }

    static List<Observation> scan(MultiWan.Candidate candidate, int timeout, int budget, BooleanSupplier current) {
        return MultiWan.routes(candidate, timeout, budget, current);
    }
    // EL CHECKSUM IDENTIFICA LA ONDA SIN CAMBIAR LA QUÍNTUPLA UDP; EL NONCE DESCARTA RESPUESTAS STUN TARDÍAS.
    static byte[] packet(InetAddress source, InetSocketAddress endpoint, int port, int checksum) {
        byte[] nonce = new byte[12]; RANDOM.nextBytes(nonce);
        ByteBuffer packet = ByteBuffer.allocate(28).order(ByteOrder.BIG_ENDIAN);
        packet.putShort((short) 1).putShort((short) 8).putInt(0x2112A442).put(nonce);
        packet.putShort((short) 0xC001).putShort((short) 4).putInt(0);
        byte[] data = packet.array();
        int sum = udpSum(source, endpoint, port, data);
        int compensation = ((~checksum) & 0xFFFF) + ((~sum) & 0xFFFF);
        compensation = (compensation & 0xFFFF) + (compensation >>> 16);
        packet.putShort(24, (short) compensation);
        return data;
    }

    static int udpSum(InetAddress source, InetSocketAddress endpoint, int port, byte[] packet) {
        int sum = 17 + 2 * (8 + packet.length) + port + endpoint.getPort();
        for (byte[] bytes: new byte[][]{source.getAddress(), endpoint.getAddress().getAddress(), packet})
            for (int i = 0; i < bytes.length; i += 2) sum += ((bytes[i] & 255) << 8) | (bytes[i + 1] & 255);
        while ((sum >>> 16) != 0) sum = (sum & 0xFFFF) + (sum >>> 16);
        return sum;
    }

    record Quote(String router, String source, String destination, int sourcePort, int destinationPort, int checksum, byte[] transaction) {}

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
        return new Quote(ip(packet, 12), ip(packet, inner + 12), ip(packet, inner + 16), word(packet, udp), word(packet, udp + 2), word(packet, udp + 6), transaction);
    }

    private static String ip(byte[] packet, int offset) {
        return (packet[offset] & 255) + "." + (packet[offset + 1] & 255) + "." + (packet[offset + 2] & 255) + "." + (packet[offset + 3] & 255);
    }
    private static int word(byte[] packet, int offset) { return ((packet[offset] & 255) << 8) | (packet[offset + 1] & 255); }
    private static int number(Map<String, Object> data, String key) { return data.get(key) instanceof Number n ? n.intValue() : -1; }

    private static byte[] encodeRequest(Job job) {
        MultiWan.Candidate c = job.candidate;
        return Json.write(Map.of("name", c.interfaceName(), "guid", c.guid(), "index", c.ifIndex(), "source", c.localIp(),
                "gateway", c.gateway(), "timeout", job.timeout, "budget", job.budget)).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] encode(List<Observation> observations) {
        return Json.write(Map.of("observations", observations.stream().map(o -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", o.connection().interfaceName()); row.put("guid", o.connection().guid());
            row.put("index", o.connection().ifIndex()); row.put("source", o.connection().localIp());
            row.put("gateway", o.connection().gateway()); row.put("public", o.publicIp()); row.put("hops", o.privateHops());
            row.put("endpoint", o.endpoint()); row.put("port", o.sourcePort()); row.put("at", o.observedAt());
            row.put("passes", o.matchingPasses());
            return row;
        }).toList())).getBytes(StandardCharsets.UTF_8);
    }

    static List<Observation> decode(byte[] bytes) {
        Map<String, Object> data = Json.object(new String(bytes, StandardCharsets.UTF_8));
        if (data == null || !(data.get("observations") instanceof List<?> rows) || rows.size() > FLOWS) return List.of();
        List<Observation> observations = new ArrayList<>();
        for (Object row: rows) {
            if (!(row instanceof Map<?, ?> raw)) return List.of();
            @SuppressWarnings("unchecked") Map<String, Object> value = (Map<String, Object>) raw;
            if (!(value.get("hops") instanceof List<?> hops) || hops.size() > HOPS) return List.of();
            List<String> route = new ArrayList<>();
            for (Object hop: hops) if (hop instanceof String ip && IpTools.parseIp(ip) != null && IpTools.isPrivate(ip) && !IpTools.isCgnat(ip)) route.add(ip);
            else return List.of();
            String publicIp = Json.str(value, "public"), source = Json.str(value, "source");
            InetAddress address = IpTools.parseIp(publicIp);
            if (address == null || address.getAddress().length != 4 || address.isMulticastAddress() || address.isAnyLocalAddress()
                    || address.isLoopbackAddress() || address.isLinkLocalAddress() || IpTools.isPrivate(publicIp)
                    || IpTools.parseIp(source) == null || number(value, "passes") != 2) return List.of();
            MultiWan.Candidate candidate = new MultiWan.Candidate(Json.str(value, "name"), Json.str(value, "guid"), number(value, "index"), source, Json.str(value, "gateway"));
            if (candidate.ifIndex() <= 0 || number(value, "port") <= 0 || number(value, "port") > 65535) return List.of();
            if (!(value.get("at") instanceof Number at) || at.longValue() <= 0) return List.of();
            observations.add(new Observation(candidate, publicIp, route, Json.str(value, "endpoint"), number(value, "port"), at.longValue(), 2));
        }
        return List.copyOf(observations);
    }

    private static final class Job {
        final MultiWan.Candidate candidate;
        final int timeout, budget;
        final BooleanSupplier current;
        final CompletableFuture<List<Observation>> result = new CompletableFuture<>();
        boolean running;
        boolean valid() { return !result.isDone() && current.getAsBoolean(); }
        Job(MultiWan.Candidate candidate, int timeout, int budget, BooleanSupplier current) {
            this.candidate = candidate; this.timeout = timeout; this.budget = budget; this.current = current;
        }
    }
}
