package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.component.DeviceInventory;
import mx.nexus.diagnosis.component.DeviceOverrides;
import mx.nexus.diagnosis.component.HostIdentity;
import mx.nexus.diagnosis.component.LanName;
import mx.nexus.diagnosis.component.NetworkMap;
import mx.nexus.diagnosis.component.ServiceProbe;
import mx.nexus.diagnosis.component.SweepSchedule;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.Topology;
import mx.nexus.diagnosis.component.WanValidator;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Oui;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;

import java.util.List;
import java.util.ArrayList;
import java.util.Objects;
import java.util.Set;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/** Sesión canónica que compone, retiene y publica una única foto inmutable de red. */
public final class NetworkDiagnosis implements AutoCloseable {
    private volatile Computer computer = new Computer(0, 0, List.of());
    private final DeviceOverrides overrides;
    private final DeviceInventory inventory;
    private final MetadataRetries retries = new MetadataRetries();
    // RITMO DEL BARRIDO LOCAL: LO COMPARTEN EL MONITOREO Y MCP PARA QUE NINGUNO REPITA LA VENTANA COMPLETA EN CADA RONDA
    private final SweepSchedule sweeps = new SweepSchedule();
    private final NetworkMap map = new NetworkMap();
    private final WanValidator validator = new WanValidator();
    private final List<Consumer<Computer>> listeners = new CopyOnWriteArrayList<>();
    private final List<Batch> batches = new CopyOnWriteArrayList<>();
    private final MetadataInspector inspector;
    private volatile Adapter.Snapshot facts;
    private volatile NetworkMap.Frame frame = new NetworkMap.Frame(List.of(), Set.of());
    private volatile List<WanPath> wanPaths = List.of();
    private volatile boolean closed;
    private volatile long generation;
    private volatile String networkContext = "";

    /** Crea la sesión con el inspector de metadatos por defecto. */
    public NetworkDiagnosis() { this(null); }

    NetworkDiagnosis(MetadataInspector inspector) { this(inspector, DeviceOverrides.shared()); }

    NetworkDiagnosis(MetadataInspector inspector, DeviceOverrides overrides) {
        this.inspector = inspector == null ? this::inspectFields : inspector;
        this.overrides = overrides;
        this.inventory = new DeviceInventory(overrides);
    }

    /** Devuelve la última foto de red publicada. */
    public Computer snapshot() { return computer; }
    /** Devuelve la generación vigente, que avanza al limpiar los metadatos. */
    public long generation() { return generation; }

    /** Devuelve los tipos elegidos por el usuario y el orden manual de cada red (el orden lo aplica la interfaz). */
    public DeviceOverrides overrides() { return overrides; }

    /**
     * Fija el tipo que eligió el usuario para un equipo de la red {@code segmentId} (null vuelve al automático), lo
     * guarda y publica la foto ya corregida sin esperar la siguiente ronda.
     */
    public Computer kind(String segmentId, Device device, DeviceKind kind) {
        overrides.kind(segmentId, device, kind);
        Computer snapshot;
        synchronized (this) {
            if (closed) return computer;
            snapshot = compose();
        }
        notify(snapshot);
        return snapshot;
    }

    /** Resultado de un descubrimiento: tramos, topología ascendente, adaptadores y contexto de red. */
    public record Discovery(List<Segment> subnets, TopologyUpstream upstream,
                            Adapter.Snapshot adapters, String context) {
        /** Copia defensivamente los tramos. */
        public Discovery { subnets = List.copyOf(subnets); }
    }

    /** Metadatos medidos de un equipo, con la utilidad del nombre y de los servicios para el reintento. */
    public record Metadata(String name, DeviceKind kind, String vendor, String hostname, ServiceInfo services,
                           boolean nameUseful, boolean serviceUseful, Mac reportedMac, List<Ip> addresses) {
        /** Copia defensivamente las direcciones. */
        public Metadata { addresses = List.copyOf(addresses); }
    }

    interface MetadataInspector {
        Metadata inspect(Segment subnet, Device host, Adapter.Snapshot adapters, Set<MetadataRetries.Field> fields);
    }

    /** Inspecciona todos los campos de metadatos de un equipo. */
    public Metadata inspect(Segment subnet, Device host, Adapter.Snapshot adapters) {
        return inspectFields(subnet, host, adapters, EnumSet.allOf(MetadataRetries.Field.class));
    }

    private Metadata inspectFields(Segment subnet, Device host, Adapter.Snapshot adapters,
                                   Set<MetadataRetries.Field> fields) {
        boolean resolveName = fields.contains(MetadataRetries.Field.NAME);
        boolean resolveService = fields.contains(MetadataRetries.Field.SERVICE);
        String vendor = resolveName && host.mac() != null ? Oui.vendor(host.mac()) : null;
        Adapter owner = adapters == null ? null : adapters.nics().stream()
                .filter(nic -> nic.ifIndex() == subnet.interfaceIndex() && nic.up()).findFirst().orElse(null);
        String ptr = resolveName ? HostIdentity.resolve(subnet.id() + '|' + networkContext + '|' + generation,
                owner, host.ip(), host.mac()) : null;
        LanName.Identity node = LanName.Identity.NONE;
        if (resolveName && owner != null && host.mac() == null && !host.ip().v6()) {
            Ip source = owner.localV4();
            node = LanName.nodeStatus(host.ip(), source, owner.ifIndex(), LAN.nameMs);
            if (node.mac() != null) vendor = Oui.vendor(node.mac());
            if ((ptr == null || ptr.isBlank()) && !node.name().isBlank()) ptr = node.name();
        }
        String announced = "";
        ServiceInfo services = ServiceInfo.NONE;
        ServiceProbe.InterfaceIdentity network = ServiceProbe.InterfaceIdentity.NONE;
        // LOS SERVICIOS SOLO SE PREGUNTAN A EQUIPOS INTERNOS: IPV4 PRIVADA O CGNAT, O CUALQUIER IPV6 OBSERVADA
        if (resolveService && (host.ip().v6() || host.ip().scope() == Ip.Scope.PRIVATE || host.ip().scope() == Ip.Scope.SHARED) && owner != null) {
            Diagnostics.Source source = Diagnostics.source(adapters, host.ip().inet(), owner.ifIndex());
            Ip origin = Ip.of(source.address());
            if (!host.ip().same(origin))
                services = ServiceProbe.inspect(host.ip(), origin, source.interfaceIndex());
            if (services.source().contains("SNMP")) network = ServiceProbe.interfaceIdentity(host.ip(), origin,
                    source.interfaceIndex(), LAN.serviceMs);
        }
        if (!services.vendor().isBlank()) vendor = services.vendor();
        if (!services.hostname().isBlank()) announced = services.hostname();
        // EL NOMBRE QUE ANUNCIA UN MOVIL (ADB, QUICK SHARE, CONTINUITY) PESA COMO UN HOSTNAME
        String mobile = resolveName ? host.evidence().announcedName() : "";
        String identity = (ptr == null ? "" : ptr) + ' ' + announced + ' ' + mobile + ' ' + host.evidence().model();
        DeviceKind kind = DeviceKind.classify(vendor, identity, host.router(), host.evidence(), services);
        String name = resolveName && host.router() ? (subnet.label().isBlank() ? "Router" : subnet.label())
                : !services.name().isBlank() ? services.name() : !services.model().isBlank() ? services.model()
                : ptr != null && !ptr.isBlank() ? ptr : !mobile.isEmpty() ? mobile : resolveName && !host.evidence().model().isEmpty() ? host.evidence().model() : "";
        String hostname = !announced.isEmpty() ? announced : !mobile.isEmpty() ? mobile : ptr == null ? "" : ptr;
        boolean named = ptr != null && !ptr.isBlank() || !hostname.isEmpty() || !mobile.isEmpty();
        Mac reportedMac = network.mac() == null ? node.mac() : network.mac();
        if ((vendor == null || vendor.isBlank()) && reportedMac != null) vendor = Oui.vendor(reportedMac);
        return new Metadata(name, kind, vendor, hostname, services, named, !services.equals(ServiceInfo.NONE), reportedMac, network.addresses());
    }

    /** Completa los metadatos vencidos de los equipos del tramo dentro del presupuesto y publica la foto resultante. */
    public void enrich(Segment subnet, Adapter.Snapshot adapters,
                       ExecutorService executor, ScheduledExecutorService scheduler, long budgetMs,
                       BooleanSupplier current, Consumer<Computer> published) {
        record Work(Device host, String key, EnumMap<MetadataRetries.Field, Long> tokens) {}
        if (closed || !current.getAsBoolean()) return;
        long now = System.currentTimeMillis();
        long batchGeneration;
        synchronized (this) { batchGeneration = generation; }
        List<Work> due = new ArrayList<>();
        for (Device host: subnet.devices()) {
            String key = subnet.id() + '|' + host.ip() + '|' + (host.mac() == null ? "" : host.mac());
            EnumMap<MetadataRetries.Field, Long> tokens = new EnumMap<>(MetadataRetries.Field.class);
            for (MetadataRetries.Field field: MetadataRetries.Field.values()) {
                long token = retries.claim(key, field, now);
                if (token != 0) tokens.put(field, token);
            }
            if (!tokens.isEmpty()) due.add(new Work(host, key, tokens));
        }
        if (due.isEmpty()) return;
        Batch batch = new Batch(batchGeneration, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1, budgetMs)));
        batches.add(batch);
        AtomicInteger pending = new AtomicInteger(due.size());
        Runnable abandonAll = () -> {
            for (Work work: due) for (var token: work.tokens().entrySet())
                retries.abandon(work.key(), token.getKey(), token.getValue());
        };
        batch.abandon = abandonAll;
        try {
            batch.cutoff = scheduler.schedule(() -> {
                if (!batch.active.compareAndSet(true, false)) return;
                for (Future<?> future: batch.futures) future.cancel(true);
                abandonAll.run();
                batches.remove(batch);
            }, Math.max(1, budgetMs), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException rejected) {
            batch.active.set(false);
            abandonAll.run();
            batches.remove(batch);
            return;
        }
        for (Work work: due) {
            try {
                Future<?> future = executor.submit(() -> {
                    Metadata metadata = null;
                    try {
                        if (current.getAsBoolean() && batchValid(batch))
                            metadata = inspector.inspect(subnet, work.host(), adapters, work.tokens().keySet());
                        boolean callerCurrent = current.getAsBoolean();
                        if (metadata != null) {
                            Computer update = applyBatch(batch, callerCurrent, subnet.id(), work.host(), metadata);
                            if (update != null) notify(update);
                        }
                    } finally {
                        long completed = System.currentTimeMillis();
                        boolean callerCurrent = current.getAsBoolean();
                        if (callerCurrent && batchValid(batch)) for (var token: work.tokens().entrySet()) {
                            boolean useful = metadata != null && (token.getKey() == MetadataRetries.Field.NAME
                                    ? metadata.nameUseful() : metadata.serviceUseful());
                            retries.complete(work.key(), token.getKey(), token.getValue(), useful, completed);
                        }
                        else for (var token: work.tokens().entrySet())
                            retries.abandon(work.key(), token.getKey(), token.getValue());
                        if (pending.decrementAndGet() == 0 && batch.active.compareAndSet(true, false)) {
                            batch.cutoff.cancel(false);
                            batches.remove(batch);
                            if (!closed && generation == batch.generation && current.getAsBoolean()) {
                                Computer completedSnapshot = snapshot();
                                notify(completedSnapshot);
                                published.accept(completedSnapshot);
                            }
                        }
                    }
                });
                batch.futures.add(future);
                if (!batch.active.get()) future.cancel(true);
            } catch (RejectedExecutionException rejected) {
                for (var token: work.tokens().entrySet())
                    retries.abandon(work.key(), token.getKey(), token.getValue());
                if (pending.decrementAndGet() == 0 && batch.active.compareAndSet(true, false)) {
                    batch.cutoff.cancel(false);
                    batches.remove(batch);
                }
            }
        }
    }

    private boolean batchValid(Batch batch) {
        return batch.active.get() && !closed && generation == batch.generation
                && System.nanoTime() <= batch.deadline;
    }

    private Computer applyBatch(Batch batch, boolean callerCurrent, String scope, Device host,
                                         Metadata metadata) {
        if (!callerCurrent) return null;
        synchronized (this) {
            if (!batchValid(batch) || !inventory.interfaceIdentity(scope, host.ip(), host.mac(), metadata.reportedMac(), metadata.addresses())
                    || !inventory.enrich(scope, host.ip(), host.mac(),
                    metadata.name().equals(host.ip().text()) ? null : metadata.name(), metadata.kind(), metadata.vendor(),
                    metadata.hostname(), metadata.services(), System.currentTimeMillis())) return null;
            return compose();
        }
    }
    /** Descubre los tramos locales o ascendentes y devuelve null si la ronda dejó de ser vigente o la red cambió. */
    public Discovery discover(boolean local, BooleanSupplier current) {
        if (closed || !current.getAsBoolean()) throw new CancellationException("Network discovery cancelled");
        Adapter.Snapshot before = AdapterFacts.capture();
        String context = AdapterFacts.context(before);
        List<Segment> subnets;
        TopologyUpstream upstream = null;
        if (local) {
            subnets = new ArrayList<>();
            Topology.discoverAll(subnets::add, () -> !closed && current.getAsBoolean(), this.sweeps);
        } else {
            subnets = Topology.discoverUpstream(current, retained());
            upstream = validator.upstream(before.primary());
        }
        Adapter.Snapshot after = AdapterFacts.capture();
        if (closed || !current.getAsBoolean() || !context.equals(AdapterFacts.context(after))) return null;
        return new Discovery(subnets, upstream, after, context);
    }

    /** Registra un oyente que recibe cada foto publicada. */
    public void listen(Consumer<Computer> listener) { listeners.add(Objects.requireNonNull(listener)); }

    /**
     * Compone y publica una ronda de topología. {@code hostName} nombra la fila del propio equipo; el llamador lo lee
     * fuera de cualquier bloqueo porque puede consultar DNS.
     */
    public Computer publish(List<Segment> round, Adapter.Snapshot adapters, List<Ras.Connection> tunnels, String hostName) {
        Computer snapshot;
        synchronized (this) {
            if (closed) return computer;
            String nextContext = AdapterFacts.context(adapters);
            if (facts != null && !networkContext.equals(nextContext)) {
                generation++;
                for (Batch batch: batches) batch.cancel();
                batches.clear();
                validator.reset();
                inventory.clear();
                retries.clear();
                wanPaths = List.of();
            }
            networkContext = nextContext;
            facts = Objects.requireNonNull(adapters);
            frame = map.update(round, adapters, tunnels == null ? List.of() : tunnels);
            // UNA WAN VIVE MIENTRAS SU RAMA PRIVADA SIGA EN EL MAPA; EL PASO DEL TIEMPO NO LA ENVEJECE
            wanPaths = validator.retain(frame);
            // LA FILA DEL ROUTER DE UNA RAMA WAN VIENE DE SU TRAZA: SOLO UNA TRAZA O UN ECO A ESA IP LOCAL LO MANTIENEN
            // PRESENTE; LA PUERTA DE UNA LAN PROPIA QUE LLEVA LA IP PUBLICA SIGUE EN EL BARRIDO DE SU LAN
            Set<String> wanRouters = wanPaths.stream().flatMap(path -> path.wans().stream()).filter(wan -> wan.hop() != null)
                    .map(wan -> wan.branchId() + '|' + wan.hop().identity()).collect(Collectors.toSet());
            inventory.retainScopes(frame.nodes().stream().map(Segment::id).collect(Collectors.toUnmodifiableSet()));
            retries.retain(frame.nodes().stream().flatMap(node -> node.devices().stream().map(host -> node.id() + '|'
                    + host.ip() + '|' + (host.mac() == null ? "" : host.mac()))).collect(Collectors.toUnmodifiableSet()));
            long now = System.currentTimeMillis();
            for (Segment node: frame.nodes()) {
                Adapter owner = adapters.nics().stream().filter(nic -> nic.ifIndex() == node.interfaceIndex()).findFirst().orElse(null);
                List<Device> seeds = new ArrayList<>();
                for (Device host: node.devices()) {
                    if (host.router() && !node.kind().local() && wanRouters.contains(node.id() + '|' + host.ip().identity())) continue;
                    boolean self = node.kind().local() && owner != null && owner.unicastV4().stream()
                            .anyMatch(address -> address.ip().same(host.ip()));
                    Mac mac = self && host.mac() == null ? owner.mac() : host.mac();
                    seeds.add(mac == host.mac() ? host : new Device(host.ip(), mac, host.router(), host.v6(), host.v6Local(), host.evidence()));
                }
                inventory.update(node.id(), seeds, frame.measured().contains(node.id()), now);
                if (!hostName.isBlank() && owner != null) for (Device host: node.devices())
                    if (node.kind().local() && owner.unicastV4().stream().anyMatch(address -> address.ip().same(host.ip())))
                        inventory.enrich(node.id(), host.ip(), owner.mac(), hostName, DeviceKind.DESKTOP,
                                Oui.vendor(owner.mac()), hostName, ServiceInfo.NONE, now);
            }
            // UNA WAN VIVE MIENTRAS SU IP LOCAL ESTE DISPONIBLE: CUANDO SU ROUTER QUEDA SIN RESPUESTA TRAS VARIAS RONDAS
            // MEDIDAS SE RETIRAN LA WAN Y SU RAMA, NUNCA POR TIEMPO; UNA NUEVA TRAZA QUE LO VEA LAS RECONSTRUYE
            boolean retired = false;
            for (WanPath path: wanPaths) for (Wan wan: path.wans())
                if (wan.hop() != null && inventory.snapshot(wan.branchId()).stream().anyMatch(device -> device.router()
                        && wan.hop().same(device.ip()) && device.presence() == Device.Presence.UNRESPONSIVE)) {
                    LOGGER.info("WAN {} on if={} retired: its private route hop stopped answering", wan.hop(), path.connection().ifIndex());
                    map.forget(path.connection().ifIndex(), wan.hop());
                    retired = true;
                }
            if (retired) {
                frame = map.update(List.of(), adapters, tunnels == null ? List.of() : tunnels);
                wanPaths = validator.retain(frame);
                inventory.retainScopes(frame.nodes().stream().map(Segment::id).collect(Collectors.toUnmodifiableSet()));
            }
            snapshot = compose();
        }
        notify(snapshot);
        return snapshot;
    }

    /** Cancela los lotes en curso y descarta los reintentos de metadatos. */
    public synchronized void clearMetadata() {
        generation++;
        for (Batch batch: batches) batch.cancel();
        batches.clear();
        retries.clear();
    }

    /**
     * Ejecuta una ronda del validador WAN sobre las conexiones vigentes y publica sus WAN en la foto canónica.
     *
     * @return las conexiones con sus WAN vigentes tras la ronda; sin cambios si la ronda dejó de ser actual
     */
    public List<WanPath> validateWans(BooleanSupplier current) {
        if (facts == null) publish(List.of(), AdapterFacts.capture(), Ras.connections(), SystemInfo.hostName());
        long capturedGeneration = generation, epoch = Diagnostics.selectionEpoch();
        WanValidator.Round round = validator.measure(() -> !closed && capturedGeneration == generation && current.getAsBoolean());
        // COMPROBAR Y CONSUMIR LA RONDA ES ATOMICO FRENTE A UN CAMBIO DE INTERFAZ DE PRUEBAS: SIN EL BLOQUEO DE
        // PUBLICACION, UNA RONDA MEDIDA POR LA INTERFAZ ANTERIOR PODIA ENTRAR JUSTO DESPUES DEL CAMBIO
        Orchestrator.publish(epoch, () -> {
            if (!closed && capturedGeneration == generation && current.getAsBoolean()) ingest(capturedGeneration, round);
        });
        return wanPaths;
    }

    /** Devuelve el marco de red vigente. */
    public NetworkMap.Frame frame() { return frame; }
    /** Devuelve los tramos retenidos del mapa. */
    public List<Segment> retained() { return map.retained(); }

    // UNA FOTO INMUTABLE POR PUBLICACION: CADA ADAPTADOR CON SUS TRAMOS, SUS EQUIPOS RETENIDOS Y SUS WAN. UNA WAN SOLO SE
    // DIBUJA EN EL TRAMO DE SU RAMA PRIVADA; SIN RAMA QUEDA EN LA CONEXION DEL ADAPTADOR
    private Computer compose() {
        if (facts == null) return computer;
        List<Computer.Link> adapters = new ArrayList<>();
        for (Adapter nic: facts.nics()) {
            List<WanPath> paths = wanPaths.stream().filter(path -> path.connection().ifIndex() == nic.ifIndex()
                    && path.connection().adapterId().equalsIgnoreCase(nic.guid())).toList();
            List<Segment> networks = new ArrayList<>();
            for (Segment node: frame.nodes()) if (node.interfaceIndex() == nic.ifIndex())
                networks.add(new Segment(node.id(), node.parentId(), node.anchor(), node.label(), node.kind(), node.layout(),
                        node.order(), inventory.snapshot(node.id()), paths.stream().flatMap(path -> path.wans().stream())
                        .filter(wan -> wan.branchId().equals(node.id())).toList(), node.coverage(), node.detail()));
            adapters.add(new Computer.Link(nic, networks, paths));
        }
        computer = new Computer(computer.revision() + 1, System.currentTimeMillis(), adapters);
        return computer;
    }

    // LAS RUTAS TRAZADAS CREAN LAS RAMAS WAN DEL MAPA Y, CON ESE MISMO MAPA, EL VALIDADOR ASOCIA CADA IP PUBLICA A SU RAMA
    Computer ingest(long expectedGeneration, WanValidator.Round round) {
        Computer snapshot;
        synchronized (this) {
            if (closed || expectedGeneration != generation) return computer;
            Set<String> before = frame.nodes().stream().map(Segment::id).collect(Collectors.toSet());
            frame = map.observeWanBranches(round);
            long now = System.currentTimeMillis();
            for (Segment node: frame.nodes()) if (!before.contains(node.id())) {
                inventory.update(node.id(), node.devices(), true, now);
            }
            // UNA TRAZA O UN ECO DIRECTO QUE VUELVE A VER EL ROUTER DE UNA RAMA PRUEBA QUE SU IP LOCAL SIGUE DISPONIBLE; UN
            // ORIGEN QUE DOS ADAPTADORES COMPARTEN NO PRUEBA POR CUAL VOLVIO CADA RESPUESTA
            Set<Ip> ambiguous = WanValidator.ambiguousSources(round);
            for (WanValidator.Sample sample: round.samples()) {
                if (ambiguous.contains(sample.connection().source().identity())) continue;
                List<Ip> answered = new ArrayList<>(sample.reachable());
                for (WanValidator.Trace trace: sample.traces()) answered.addAll(trace.hops());
                for (Segment node: frame.nodes()) if (node.interfaceIndex() == sample.connection().ifIndex())
                    for (Ip hop: answered) if (node.devices().stream().anyMatch(host -> host.router() && host.ip().same(hop))
                            || hop.same(Ip.parse(node.detail()))) inventory.seen(node.id(), hop, now);
            }
            wanPaths = validator.ingest(round, frame, now);
            snapshot = compose();
        }
        notify(snapshot);
        return snapshot;
    }

    private void notify(Computer snapshot) {
        if (closed) return;
        for (Consumer<Computer> listener: listeners) listener.accept(snapshot);
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        generation++;
        for (Batch batch: batches) batch.cancel();
        batches.clear();
        listeners.clear();
        retries.clear();
        validator.close();
    }

    private static final class Batch {
        final long generation, deadline;
        final AtomicBoolean active = new AtomicBoolean(true);
        final List<Future<?>> futures = new CopyOnWriteArrayList<>();
        volatile ScheduledFuture<?> cutoff;
        volatile Runnable abandon = () -> {};

        Batch(long generation, long deadline) { this.generation = generation; this.deadline = deadline; }

        void cancel() {
            if (!active.compareAndSet(true, false)) return;
            if (cutoff != null) cutoff.cancel(false);
            for (Future<?> future: futures) future.cancel(true);
            abandon.run();
        }
    }
}
