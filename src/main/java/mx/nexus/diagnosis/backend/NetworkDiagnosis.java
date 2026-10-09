package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.config.Timing;
import mx.nexus.diagnosis.backend.result.ServiceInfo;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.nativebridge.Ras;

import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ConcurrentHashMap;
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
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.TopologyUpstream;
import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.model.Wan;

// SESIÓN CANÓNICA: COMPONE, RETIENE Y PUBLICA UNA ÚNICA FOTO INMUTABLE DE RED.
public final class NetworkDiagnosis implements AutoCloseable {
    private final Computer computer = new Computer();
    private final DeviceInventory inventory = new DeviceInventory();
    private final MetadataRetries retries = new MetadataRetries();
    private final NetworkMap map = new NetworkMap();
    private final MultiWan.Session multiWan = new MultiWan.Session();
    private final Map<MultiWan.Candidate, Long> wanRequestedAt = new ConcurrentHashMap<>();
    private final List<Consumer<Computer.Snapshot>> listeners = new CopyOnWriteArrayList<>();
    private final List<Batch> batches = new CopyOnWriteArrayList<>();
    private final MetadataInspector inspector;
    private volatile AdapterFacts.Snapshot facts;
    private volatile NetworkMap.Frame frame = new NetworkMap.Frame(List.of(), Set.of());
    private volatile MultiWan.Result exits = new MultiWan.Result(List.of());
    private volatile List<Wan> wans = List.of();
    private volatile boolean closed;
    private volatile long generation;
    private volatile String networkContext = "";

    public NetworkDiagnosis() { this(null); }

    NetworkDiagnosis(MetadataInspector inspector) { this.inspector = inspector == null ? this::inspectFields : inspector; }

    public Computer.Snapshot snapshot() { return computer.snapshot(); }
    public long generation() { return generation; }

    public record Discovery(List<TopologySubnet> subnets, TopologyUpstream upstream,
                            AdapterFacts.Snapshot adapters, String context) {
        public Discovery { subnets = List.copyOf(subnets); }
    }

    public record Metadata(String name, String kind, String vendor, String hostname, ServiceInfo services,
                           boolean nameUseful, boolean serviceUseful, String reportedMac, List<String> addresses) {
        public Metadata { addresses = List.copyOf(addresses); }
    }

    interface MetadataInspector {
        Metadata inspect(TopologySubnet subnet, TopologyHost host, Settings settings,
                         AdapterFacts.Snapshot adapters, Set<MetadataRetries.Field> fields);
    }

    public Metadata inspect(TopologySubnet subnet, TopologyHost host, Settings settings,
                            AdapterFacts.Snapshot adapters) {
        return inspectFields(subnet, host, settings, adapters, EnumSet.allOf(MetadataRetries.Field.class));
    }

    private Metadata inspectFields(TopologySubnet subnet, TopologyHost host, Settings settings,
                                   AdapterFacts.Snapshot adapters, Set<MetadataRetries.Field> fields) {
        boolean resolveName = fields.contains(MetadataRetries.Field.NAME);
        boolean resolveService = fields.contains(MetadataRetries.Field.SERVICE);
        String vendor = resolveName && host.mac() != null && !host.mac().isBlank() ? Oui.vendor(host.mac()) : null;
        AdapterFacts.Nic owner = adapters == null ? null : adapters.nics().stream()
                .filter(nic -> nic.ifIndex() == subnet.interfaceIndex() && nic.up()).findFirst().orElse(null);
        String ptr = resolveName ? HostIdentity.resolve(subnet.id() + '|' + networkContext + '|' + generation,
                owner, host.ip(), host.mac(), settings) : null;
        LanName.Identity node = LanName.Identity.NONE;
        if (resolveName && owner != null && (host.mac() == null || host.mac().isBlank()) && IpTools.isV4Literal(host.ip())) {
            String source = MultiWan.preferredAddress(owner.unicastV4(), owner.gatewayV4());
            node = LanName.nodeStatus(host.ip(), source, owner.ifIndex(), settings.timing(Timing.NAME_TIMEOUT));
            if (!node.mac().isBlank()) vendor = Oui.vendor(node.mac());
            if ((ptr == null || ptr.isBlank()) && !node.name().isBlank()) ptr = node.name();
        }
        String announced = "";
        ServiceInfo services = ServiceInfo.NONE;
        ServiceProbe.InterfaceIdentity network = ServiceProbe.InterfaceIdentity.NONE;
        if (resolveService && (IpTools.isPrivate(host.ip()) || IpTools.isV6Literal(host.ip())) && owner != null) {
            Diagnostics.Source source = Diagnostics.source(adapters, IpTools.parseIp(host.ip()), owner.ifIndex());
            if (!IpTools.sameIp(host.ip(), source.address().getHostAddress()))
                services = ServiceProbe.inspect(host.ip(), source.address().getHostAddress(), source.interfaceIndex(), settings);
            if (services.source().contains("SNMP")) network = ServiceProbe.interfaceIdentity(host.ip(),
                    source.address().getHostAddress(), source.interfaceIndex(), settings.timing(Timing.DEVICE_SERVICE_TIMEOUT));
        }
        if (!services.vendor().isBlank()) vendor = services.vendor();
        if (!services.hostname().isBlank()) announced = services.hostname();
        String adb = resolveName ? host.evidence().announcedName() : "";
        String identity = (ptr == null ? "" : ptr) + ' ' + announced + ' ' + adb + ' ' + host.evidence().model();
        DeviceKind kind = DeviceKind.classify(vendor, identity, host.router(), host.evidence().android(), services);
        String name = resolveName && host.router() ? (subnet.label().isBlank() ? "Router" : subnet.label())
                : !services.name().isBlank() ? services.name() : !services.model().isBlank() ? services.model()
                : ptr != null && !ptr.isBlank() ? ptr : !adb.isEmpty() ? adb : resolveName && !host.evidence().model().isEmpty() ? host.evidence().model() : "";
        String hostname = !announced.isEmpty() ? announced : !adb.isEmpty() ? adb : ptr == null ? "" : ptr;
        boolean named = ptr != null && !ptr.isBlank() || !hostname.isEmpty() || !adb.isEmpty();
        String reportedMac = network.mac().isBlank() ? node.mac() : network.mac();
        if ((vendor == null || vendor.isBlank()) && !reportedMac.isBlank()) vendor = Oui.vendor(reportedMac);
        return new Metadata(name, kind.label(), vendor, hostname, services, named, !services.equals(ServiceInfo.NONE), reportedMac, network.addresses());
    }

    public void enrich(TopologySubnet subnet, Settings settings, AdapterFacts.Snapshot adapters,
                       ExecutorService executor, ScheduledExecutorService scheduler, long budgetMs,
                       BooleanSupplier current, Consumer<Computer.Snapshot> published) {
        record Work(TopologyHost host, String key, EnumMap<MetadataRetries.Field, Long> tokens) {}
        if (closed || !current.getAsBoolean()) return;
        long now = System.currentTimeMillis();
        long batchGeneration;
        synchronized (this) { batchGeneration = generation; }
        List<Work> due = new ArrayList<>();
        for (TopologyHost host: subnet.hosts()) {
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
                if (!batch.expire()) return;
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
                            metadata = inspector.inspect(subnet, work.host(), settings, adapters, work.tokens().keySet());
                        boolean callerCurrent = current.getAsBoolean();
                        if (metadata != null) {
                            Computer.Snapshot update = applyBatch(batch, callerCurrent, subnet.id(), work.host(), metadata);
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
                                Computer.Snapshot completedSnapshot = snapshot();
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

    private Computer.Snapshot applyBatch(Batch batch, boolean callerCurrent, String scope, TopologyHost host,
                                         Metadata metadata) {
        if (!callerCurrent) return null;
        synchronized (this) {
            if (!batchValid(batch) || !inventory.interfaceIdentity(scope, host.ip(), host.mac(), metadata.reportedMac(), metadata.addresses())
                    || !inventory.enrich(scope, host.ip(), host.mac(),
                    metadata.name().equals(host.ip()) ? null : metadata.name(), metadata.kind(), metadata.vendor(),
                    metadata.hostname(), metadata.services(), System.currentTimeMillis())) return null;
            return compose();
        }
    }
    public Discovery discover(boolean local, Settings settings, BooleanSupplier current) {
        if (closed || !current.getAsBoolean()) throw new CancellationException("Network discovery cancelled");
        AdapterFacts.Snapshot before = AdapterFacts.capture();
        String context = context(before);
        List<TopologySubnet> subnets;
        TopologyUpstream upstream = null;
        if (local) {
            subnets = new ArrayList<>();
            Topology.discoverAll(subnets::add, settings);
        } else {
            subnets = Topology.discoverUpstream(settings, current, retained());
            upstream = multiWan.upstream(before.primary(), settings);
        }
        AdapterFacts.Snapshot after = AdapterFacts.capture();
        if (closed || !current.getAsBoolean() || !context.equals(context(after))) return null;
        return new Discovery(subnets, upstream, after, context);
    }

    public static String context(AdapterFacts.Snapshot adapters) {
        if (adapters == null) return "";
        List<String> paths = new ArrayList<>();
        Set<Integer> interfaces = new HashSet<>();
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (nic.category() != AdapterFacts.Category.ETHERNET && nic.category() != AdapterFacts.Category.WIFI
                    && nic.category() != AdapterFacts.Category.TUNNEL) continue;
            interfaces.add(nic.ifIndex());
            paths.add(nic.guid() + "|" + nic.ifIndex() + "|" + nic.up() + "|" + nic.gatewayV4() + "|" + nic.unicastV4()
                    + "|" + nic.unicastV6() + "|" + nic.defaultV4Disabled() + "|" + nic.defaultV6Disabled()
                    + "|" + nic.ipv6IfIndex() + "|" + nic.gatewayV6() + "|" + nic.mac() + "|" + nic.dnsV4() + "|" + nic.dnsV6()
                    + "|" + nic.dnsSuffix() + "|" + nic.dhcpV4Enabled() + "|" + nic.dhcpV4());
        }
        for (IphlpRoute route: adapters.routes()) if (interfaces.contains(route.ifIndex()))
            paths.add(route.toString());
        paths.sort(String::compareTo);
        return String.join(";", paths);
    }

    public void listen(Consumer<Computer.Snapshot> listener) { listeners.add(Objects.requireNonNull(listener)); }
    public void unlisten(Consumer<Computer.Snapshot> listener) { listeners.remove(listener); }

    public Computer.Snapshot publish(List<TopologySubnet> round, AdapterFacts.Snapshot adapters,
                                     List<Ras.Connection> tunnels) {
        boolean hasSelf = round.stream().anyMatch(node -> node.kind().local() && adapters.nics().stream()
                .filter(nic -> nic.ifIndex() == node.interfaceIndex()).anyMatch(nic -> node.hosts().stream()
                .anyMatch(host -> nic.unicastV4().stream().anyMatch(address -> IpTools.sameIp(address.ip(), host.ip())))));
        String hostName = hasSelf ? SystemInfo.facts().hostName() : "";
        Computer.Snapshot snapshot;
        synchronized (this) {
            if (closed) return computer.snapshot();
            String nextContext = context(adapters);
            if (facts != null && !networkContext.equals(nextContext)) {
                generation++;
                for (Batch batch: batches) batch.cancel();
                batches.clear();
                multiWan.reset();
                inventory.clear();
                retries.clear();
                exits = new MultiWan.Result(List.of());
                wans = List.of();
                wanRequestedAt.clear();
                WanProbe.cancel(this);
            }
            networkContext = nextContext;
            facts = Objects.requireNonNull(adapters);
            frame = map.update(round, adapters, tunnels == null ? List.of() : tunnels);
            wans = multiWan.reanchor(frame, System.currentTimeMillis());
            inventory.retainScopes(frame.nodes().stream().map(TopologySubnet::id).collect(Collectors.toUnmodifiableSet()));
            retries.retain(frame.nodes().stream().flatMap(node -> node.hosts().stream().map(host -> node.id() + '|'
                    + host.ip() + '|' + (host.mac() == null ? "" : host.mac()))).collect(Collectors.toUnmodifiableSet()));
            long now = System.currentTimeMillis();
            for (TopologySubnet node: frame.nodes()) {
                AdapterFacts.Nic owner = adapters.nics().stream().filter(nic -> nic.ifIndex() == node.interfaceIndex()).findFirst().orElse(null);
                List<DeviceInventory.Seed> seeds = new ArrayList<>();
                for (TopologyHost host: node.hosts()) {
                    boolean self = node.kind().local() && owner != null && owner.unicastV4().stream()
                            .anyMatch(address -> IpTools.sameIp(address.ip(), host.ip()));
                    String mac = self && (host.mac() == null || host.mac().isBlank()) ? owner.mac() : host.mac();
                    seeds.add(new DeviceInventory.Seed(host.ip(), mac, host.router(), DeviceKind.classify(null,
                            host.evidence().model() + ' ' + host.evidence().announcedName(), host.router(),
                            host.evidence().android()).label(), host.v6(), host.v6Local(), host.evidence()));
                }
                inventory.update(node.id(), seeds, frame.measured().contains(node.id()), now);
                if (!hostName.isBlank() && owner != null) for (TopologyHost host: node.hosts())
                    if (node.kind().local() && owner.unicastV4().stream().anyMatch(address -> IpTools.sameIp(address.ip(), host.ip())))
                        inventory.enrich(node.id(), host.ip(), owner.mac(), hostName, DeviceKind.DESKTOP.label(),
                                Oui.vendor(owner.mac()), hostName, ServiceInfo.NONE, now);
            }
            snapshot = compose();
        }
        notify(snapshot);
        return snapshot;
    }

    public boolean enrich(String scope, String ip, String mac, String name, String kind, String vendor,
                          String hostname, ServiceInfo services) {
        Computer.Snapshot snapshot;
        synchronized (this) {
            if (closed) return false;
            if (!inventory.enrich(scope, ip, mac, name, kind, vendor, hostname, services, System.currentTimeMillis())) return false;
            snapshot = compose();
        }
        notify(snapshot);
        return true;
    }

    public synchronized void clearMetadata() {
        generation++;
        for (Batch batch: batches) batch.cancel();
        batches.clear();
        retries.clear();
    }

    public MultiWan.Result detectMultiWan(Settings settings, BooleanSupplier current) {
        if (facts == null) publish(List.of(), AdapterFacts.capture(), Ras.connections());
        long capturedGeneration = generation;
        MultiWan.Result measured = multiWan.detect(settings,
                () -> !closed && capturedGeneration == generation && current.getAsBoolean());
        Computer.Snapshot snapshot;
        synchronized (this) {
            if (closed || capturedGeneration != generation || !current.getAsBoolean()) return exits;
            exits = measured;
            wans = multiWan.ingest(exits, System.currentTimeMillis());
            snapshot = compose();
        }
        notify(snapshot);
        List<WanProbe.Observation> routes = multiWan.routes(settings,
                () -> !closed && capturedGeneration == generation && current.getAsBoolean());
        if (!routes.isEmpty() && !closed && capturedGeneration == generation && current.getAsBoolean())
            ingestWan(capturedGeneration, routes);
        requestWanAssociations(settings, current, exits);
        return exits;
    }

    private void requestWanAssociations(Settings settings, BooleanSupplier current, MultiWan.Result result) {
        long now = System.currentTimeMillis(), capturedGeneration = generation;
        for (MultiWan.Path path: result.paths()) {
            if (path.exits().size() < 2) continue;
            boolean due = wans.stream().filter(wan -> wan.adapterId().equalsIgnoreCase(path.candidate().guid())
                    && wan.connectionSource().equals(path.candidate().localIp())).anyMatch(wan ->
                    wan.knowledge() == Wan.Knowledge.UNKNOWN || wan.freshness() == Wan.Freshness.HISTORICAL);
            long cooldown = due ? 60_000L : 5 * 60_000L;
            long previous = wanRequestedAt.getOrDefault(path.candidate(), 0L);
            if (now - previous < cooldown || !wanRequestedAt.replace(path.candidate(), previous, now)
                    && wanRequestedAt.putIfAbsent(path.candidate(), now) != null) continue;
            WanProbe.request(this, path.candidate(), settings, () -> !closed && capturedGeneration == generation
                    && current.getAsBoolean()).thenAccept(observations -> {
                if (!observations.isEmpty() && !closed && capturedGeneration == generation && current.getAsBoolean())
                    ingestWan(capturedGeneration, observations);
            });
        }
    }

    public MultiWan.Result observeExit(String guid, String localIp, String ip, long now) {
        exits = multiWan.observe(guid, localIp, ip, now);
        wans = multiWan.ingest(exits, now);
        Computer.Snapshot snapshot;
        synchronized (this) { snapshot = compose(); }
        notify(snapshot);
        return exits;
    }

    public NetworkMap.Frame frame() { return frame; }
    public List<TopologySubnet> retained() { return map.retained(); }

    private Computer.Snapshot compose() {
        if (facts == null) return computer.snapshot();
        return computer.update(facts, frame, exits, inventory, wans);
    }

    public Computer.Snapshot ingestWan(long expectedGeneration, List<WanProbe.Observation> observations) {
        Computer.Snapshot snapshot;
        synchronized (this) {
            if (closed || expectedGeneration != generation) return computer.snapshot();
            List<WanProbe.Observation> scoped = observations.stream().map(observation -> ambiguousSource(observation.connection())
                    ? new WanProbe.Observation(observation.connection(), observation.publicIp(), List.of(), observation.endpoint(),
                    observation.sourcePort(), observation.observedAt(), observation.matchingPasses()) : observation).toList();
            Set<String> before = frame.nodes().stream().map(TopologySubnet::id).collect(Collectors.toSet());
            frame = map.observeWanBranches(scoped);
            long now = System.currentTimeMillis();
            for (TopologySubnet node: frame.nodes()) if (!before.contains(node.id())) {
                List<DeviceInventory.Seed> seeds = node.hosts().stream().map(host -> new DeviceInventory.Seed(host.ip(), host.mac(),
                        host.router(), DeviceKind.ROUTER.label(), host.v6(), host.v6Local(), host.evidence())).toList();
                inventory.update(node.id(), seeds, true, now);
            }
            for (WanProbe.Observation observation: scoped) for (TopologySubnet node: frame.nodes())
                if (observation.connection() != null && observation.matchingPasses() >= 2
                        && node.interfaceIndex() == observation.connection().ifIndex())
                    for (String hop: observation.privateHops()) if (node.hosts().stream().anyMatch(host -> host.router() && IpTools.sameIp(host.ip(), hop))
                            || IpTools.sameIp(node.detail(), hop)) inventory.seen(node.id(), hop, now);
            wans = multiWan.ingest(scoped, frame, now);
            exits = multiWan.snapshot();
            snapshot = compose();
        }
        notify(snapshot);
        return snapshot;
    }

    private boolean ambiguousSource(MultiWan.Candidate candidate) {
        if (candidate == null || facts == null) return true;
        return facts.nics().stream().filter(nic -> nic.up() && nic.unicastV4().stream()
                .anyMatch(address -> IpTools.sameIp(address.ip(), candidate.localIp())))
                .map(nic -> nic.guid().toLowerCase(Locale.ROOT) + '|' + nic.ifIndex()).distinct().count() > 1;
    }

    public Computer.Snapshot refreshLocal(int ifIndex, Settings settings, BooleanSupplier current) {
        List<TopologySubnet> selected = new ArrayList<>();
        Topology.discoverLocal(ifIndex, selected::add, settings, () -> !closed && current.getAsBoolean());
        if (closed || !current.getAsBoolean()) return snapshot();
        List<TopologySubnet> combined = new ArrayList<>();
        for (TopologySubnet node: retained()) if (node.interfaceIndex() != ifIndex || !node.kind().local()) combined.add(node);
        combined.addAll(selected);
        return publish(combined, AdapterFacts.capture(), Ras.connections());
    }

    private void notify(Computer.Snapshot snapshot) {
        if (closed) return;
        for (Consumer<Computer.Snapshot> listener: listeners) listener.accept(snapshot);
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        generation++;
        for (Batch batch: batches) batch.cancel();
        batches.clear();
        listeners.clear();
        wanRequestedAt.clear();
        WanProbe.cancel(this);
        retries.clear();
        multiWan.close();
    }

    private static final class Batch {
        final long generation, deadline;
        final AtomicBoolean active = new AtomicBoolean(true);
        final List<Future<?>> futures = new CopyOnWriteArrayList<>();
        volatile ScheduledFuture<?> cutoff;
        volatile Runnable abandon = () -> {};

        Batch(long generation, long deadline) { this.generation = generation; this.deadline = deadline; }

        boolean expire() { return active.compareAndSet(true, false); }

        void cancel() {
            if (!active.compareAndSet(true, false)) return;
            if (cutoff != null) cutoff.cancel(false);
            for (Future<?> future: futures) future.cancel(true);
            abandon.run();
        }
    }
}
