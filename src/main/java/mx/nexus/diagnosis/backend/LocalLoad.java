package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.model.IpPrefix;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.function.Supplier;

// CARGA LOCAL ACOTADA: BROADCAST DEL PREFIJO ASIGNADO, NIC FIJA, TTL UNO Y VELOCIDAD ACOTADA.
public final class LocalLoad implements AutoCloseable {
    public static final int PACKET_BYTES = 1024;
    public static final int PORT = 49999;
    private final Supplier<AdapterFacts.Snapshot> adapters;
    private final TransportFactory transport;
    private volatile boolean running;
    private volatile boolean closed;
    private volatile Level level = Level.MAX;
    private Thread worker;

    // EL TOPE ES 2 MiB/S TOTAL: PRUEBA CONTINUA, NUNCA INUNDACION SIN LIMITE.
    public enum Level {
        LOW("Bajo", 256 * 1024), MEDIUM("Medio", 512 * 1024), HIGH("Alto", 1024 * 1024), MAX("Máximo", 2048 * 1024);
        private final String label;
        private final int bytesPerSecond;
        Level(String label, int bytesPerSecond) { this.label = label; this.bytesPerSecond = bytesPerSecond; }
        public String label() { return label; }
        public int bytesPerSecond() { return bytesPerSecond; }
        public int packetsPerSecond() { return bytesPerSecond / PACKET_BYTES; }
        @Override public String toString() { return label + " · " + bytesPerSecond / 1024 + " KiB/s"; }
    }

    public record Plan(String guid, int interfaceIndex, String adapter, String source, IpPrefix prefix, String broadcast) {
        @Override public String toString() { return adapter + " · " + source + "/" + prefix.length(); }
    }
    public record Progress(long packets, long bytes, double seconds, boolean running, String detail) {}
    interface Transport extends AutoCloseable {
        void send(byte[] data) throws IOException;
        @Override void close();
    }
    interface TransportFactory { Transport open(Plan plan) throws IOException; }

    public LocalLoad() {
        this(LocalLoad::capture, plan -> {
            InterfaceDatagram datagram = new InterfaceDatagram(plan.interfaceIndex(), InetAddress.ofLiteral(plan.source()),
                    new InetSocketAddress(InetAddress.ofLiteral(plan.broadcast()), PORT), true, 1);
            return new Transport() {
                public void send(byte[] data) throws IOException { datagram.send(data); }
                public void close() { datagram.close(); }
            };
        });
    }

    LocalLoad(Supplier<AdapterFacts.Snapshot> adapters, TransportFactory transport) {
        this.adapters = adapters;
        this.transport = transport;
    }

    public static AdapterFacts.Snapshot capture() {
        AdapterFacts.Snapshot facts = AdapterFacts.captureFresh();
        Set<Integer> hardware = Iphlp.ifStats().stream().filter(row -> (row.statusFlags() & 1) != 0)
                .map(Iphlp.IfStats::ifIndex).collect(Collectors.toUnmodifiableSet());
        return physical(facts, hardware);
    }

    static AdapterFacts.Snapshot physical(AdapterFacts.Snapshot facts, Set<Integer> hardware) {
        List<AdapterFacts.Nic> physical = facts.nics().stream().filter(nic -> hardware.contains(nic.ifIndex())).toList();
        return new AdapterFacts.Snapshot(physical, facts.primary() != null && hardware.contains(facts.primary().ifIndex()) ? facts.primary() : null,
                facts.routes().stream().filter(route -> hardware.contains(route.ifIndex())).toList());
    }

    public static List<Plan> plans(AdapterFacts.Snapshot snapshot) {
        List<Plan> plans = new ArrayList<>();
        if (snapshot == null) return List.of();
        for (AdapterFacts.Nic nic: snapshot.nics()) {
            if (!nic.up() || nic.ifIndex() <= 0 || nic.ifType() != 6 && nic.ifType() != 71
                    || nic.category() != AdapterFacts.Category.ETHERNET && nic.category() != AdapterFacts.Category.WIFI) continue;
            for (var assigned: nic.unicastV4()) {
                if (assigned.duplicate() || assigned.dadState() != 4 || assigned.prefix() < 8 || assigned.prefix() > 30
                        || !IpTools.isPrivate(assigned.ip()) || IpTools.isCgnat(assigned.ip())) continue;
                IpPrefix prefix = new IpPrefix(assigned.ip(), assigned.prefix());
                boolean onLink = snapshot.routes().stream().anyMatch(route -> route.ifIndex() == nic.ifIndex()
                        && route.prefixLen() == prefix.length() && IpTools.sameIp(route.destPrefix(), prefix.address())
                        && (route.nextHop() == null || route.nextHop().isBlank() || "0.0.0.0".equals(route.nextHop())));
                if (!onLink) continue;
                long mask = (0xFFFFFFFFL << (32 - assigned.prefix())) & 0xFFFFFFFFL;
                long value = IpTools.v4Int(prefix.address()) | (~mask & 0xFFFFFFFFL);
                String broadcast = (value >>> 24) + "." + ((value >>> 16) & 255) + "." + ((value >>> 8) & 255) + "." + (value & 255);
                if (assigned.ip().equals(prefix.address()) || assigned.ip().equals(broadcast)) continue;
                plans.add(new Plan(nic.guid(), nic.ifIndex(), nic.friendly(), assigned.ip(), prefix, broadcast));
            }
        }
        return List.copyOf(plans);
    }

    public synchronized CompletableFuture<Progress> start(Plan plan, Consumer<Progress> progress) {
        return start(plan, level, progress);
    }

    public synchronized CompletableFuture<Progress> start(Plan plan, Level level, Consumer<Progress> progress) {
        if (closed || worker != null) throw new IllegalStateException("Load test is not idle");
        if (plan == null || !plans(adapters.get()).contains(plan)) throw new IllegalArgumentException("Local adapter or subnet changed");
        this.level = level == null ? Level.LOW : level;
        Diagnostics.invalidate();
        running = true;
        CompletableFuture<Progress> result = new CompletableFuture<>();
        worker = Thread.ofVirtual().name("nexus-local-load").unstarted(() -> {
            long sent = 0, start = System.nanoTime();
            String detail = "Prueba finalizada";
            try (Transport socket = transport.open(plan)) {
                byte[] packet = new byte[PACKET_BYTES];
                new SecureRandom().nextBytes(packet);
                long next = start, nextCheck = start, nextReport = start;
                for (long i = 0; running && !Thread.currentThread().isInterrupted(); i++) {
                    long now = System.nanoTime();
                    Level current = this.level;
                    if (now >= nextCheck) {
                        nextCheck = now + 100_000_000L;
                        if (!plans(adapters.get()).contains(plan)) throw new IOException("El adaptador o su subred cambió; prueba detenida");
                    }
                    if (now >= nextReport) {
                        nextReport = now + 1_000_000_000L;
                        progress.accept(new Progress(sent, sent * PACKET_BYTES, (now - start) / 1e9, true,
                                "Enviando " + current.bytesPerSecond() / 1024 + " KiB/s"));
                    }
                    socket.send(packet);
                    sent++;
                    // NO RECUPERA PAQUETES ATRASADOS EN RÁFAGA SI EL PLANIFICADOR O EL DRIVER SE DEMORAN.
                    next = Math.max(next, System.nanoTime()) + 1_000_000_000L / current.packetsPerSecond();
                    LockSupport.parkNanos(Math.max(0, next - System.nanoTime()));
                }
                if (!running || Thread.currentThread().isInterrupted()) detail = "Prueba detenida";
            } catch (IOException | RuntimeException failure) {
                detail = failure.getMessage() == null ? "No se pudo enviar el tráfico local" : failure.getMessage();
            } finally {
                synchronized (this) { running = false; worker = null; }
                Diagnostics.invalidate();
                Progress finished = new Progress(sent, sent * PACKET_BYTES, (System.nanoTime() - start) / 1e9, false, detail);
                result.complete(finished);
            }
        });
        worker.start();
        return result;
    }

    public synchronized void stop() {
        running = false;
        if (worker != null) worker.interrupt();
    }

    public boolean running() { return running; }

    public void level(Level level) { this.level = level == null ? Level.MAX : level; }
    public Level level() { return level; }

    @Override public synchronized void close() { closed = true; stop(); }
}
