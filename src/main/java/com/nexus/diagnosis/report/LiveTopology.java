package com.nexus.diagnosis.report;

import com.nexus.diagnosis.data.HostEvidence;
import com.nexus.diagnosis.data.ServiceInfo;
import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.net.DevicePresence;
import com.nexus.diagnosis.net.DeviceKind;
import com.nexus.diagnosis.report.DiagnosisReport.SubnetNode;
import com.nexus.diagnosis.report.DiagnosisReport.TopologyDevice;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

// ACUMULA IDENTIDADES Y RAMAS ESTABLES SIN CONFUNDIR REDES QUE COMPARTEN CIDR O DIRECCIONES.
// CADA RAMA SINCRONIZA SUS CAMBIOS PARA QUE EL REPORTE NO MEZCLE DOS ESTADOS DE UN DISPOSITIVO.
public final class LiveTopology {
    private static final int SUBNET_MISSES = 2;
    private final Map<String, SubnetState> subnets = new ConcurrentHashMap<>();
    private final Map<String, Integer> subnetMisses = new ConcurrentHashMap<>();
    private volatile long updatedAt;

    public void upsert(String id, String parentId, String cidr, String label, String glyph,
                       Topology.Kind kind, Topology.Layout layout, int order, List<TopoSeed> seeds, String coverage, boolean measured) {
        Objects.requireNonNull(id, "Topology identity is required");
        long now = System.currentTimeMillis();
        // UNA RAMA NUEVA SE PUBLICA DESPUÉS DE COMPLETAR SU CABECERA Y SUS FILAS.
        subnets.compute(id, (key, existing) -> {
            SubnetState subnet = existing == null ? new SubnetState() : existing;
            synchronized (subnet) {
                subnet.parentId = parentId == null ? "" : parentId;
                subnet.cidr = cidr == null ? "" : cidr;
                subnet.label = label;
                subnet.glyph = glyph;
                subnet.coverage = coverage == null ? "" : coverage;
                subnet.kind = kind;
                subnet.layout = layout;
                subnet.order = order;
                if (!measured && existing != null) return subnet;
                Map<String, String> moved = subnet.presence.update(seeds, TopoSeed::ip, TopoSeed::mac, now);
                for (var move: moved.entrySet()) {
                    DeviceState device = subnet.devices.remove(move.getKey());
                    if (device != null) {
                        if (Objects.equals(device.name, device.ip)) device.name = move.getValue();
                        device.ip = move.getValue();
                        subnet.devices.put(device.ip, device);
                    }
                }
                for (TopoSeed seed: seeds) {
                    DeviceState device = subnet.devices.computeIfAbsent(seed.ip(), DeviceState::new);
                    String mac = seed.mac() == null ? "" : seed.mac();
                    if (!device.mac.isEmpty() && !mac.isEmpty() && !device.mac.equalsIgnoreCase(mac)) {
                        device.name = seed.ip();
                        device.kindLabel = seed.baseKind();
                        device.vendor = null;
                        device.hostname = "";
                        device.v6 = "";
                        device.v6Local = "";
                        device.evidence = HostEvidence.NONE;
                    }
                    if (!mac.isEmpty()) device.mac = mac;
                    device.router = seed.router();
                    device.online = true;
                    if (device.kindLabel == null) device.kindLabel = seed.baseKind();
                    if (device.name == null) device.name = seed.ip();
                    // UNA RONDA SIN NDP NO BORRA LAS DIRECCIONES IPV6 QUE YA FUERON OBSERVADAS.
                    if (device.v6.isEmpty() && seed.v6() != null && !seed.v6().isEmpty()) device.v6 = seed.v6();
                    if (device.v6Local.isEmpty() && seed.v6Local() != null && !seed.v6Local().isEmpty()) device.v6Local = seed.v6Local();
                    device.evidence = device.evidence.merge(seed.evidence());
                }
                subnet.devices.values().removeIf(device -> !subnet.presence.retained(device.ip));
                for (DeviceState device: subnet.devices.values()) device.online = subnet.presence.online(device.ip);
            }
            return subnet;
        });
        updatedAt = now;
    }

    public void enrich(String id, String ip, String expectedMac, String name, String kindLabel, String vendor,
                       String hostname, ServiceInfo services) {
        SubnetState subnet = subnets.get(id);
        if (subnet == null) return;
        synchronized (subnet) {
            DeviceState device = subnet.devices.get(ip);
            if (device == null) return;
            boolean currentMac = !device.mac.isEmpty();
            boolean sourceMac = expectedMac != null && !expectedMac.isEmpty();
            if (currentMac != sourceMac || currentMac && !device.mac.equalsIgnoreCase(expectedMac)) return;
            if (name != null) device.name = name;
            if (kindLabel != null && (!DeviceKind.GENERIC.label().equals(kindLabel) || device.kindLabel == null)) device.kindLabel = kindLabel;
            if (vendor != null) device.vendor = vendor;
            if (hostname != null && !hostname.isEmpty()) device.hostname = hostname;
            device.evidence = device.evidence.withServices(services);
            ServiceInfo known = device.evidence.services();
            if (known.printer() && !device.router) {
                device.kindLabel = DeviceKind.PRINTER.label();
                if (!known.name().isBlank()) device.name = known.name();
                else if (!known.model().isBlank()) device.name = known.model();
                if (!known.vendor().isBlank()) device.vendor = known.vendor();
            }
        }
        updatedAt = System.currentTimeMillis();
    }

    // SOLO ENVEJECE EL ÁMBITO MEDIDO: UNA RONDA LAN NO CUENTA COMO AUSENCIA DE UNA RUTA WAN.
    public void reconcile(Set<String> seenIds, boolean localRound) {
        Set<String> seen = seenIds == null ? Set.of() : Set.copyOf(seenIds);
        for (Map.Entry<String, SubnetState> entry: subnets.entrySet()) {
            String id = entry.getKey();
            SubnetState subnet = entry.getValue();
            Topology.Kind kind;
            synchronized (subnet) {
                kind = subnet.kind;
            }
            boolean local = kind.local();
            if (local != localRound) continue;
            if (seen.contains(id)) {
                subnetMisses.remove(id);
                continue;
            }
            int misses = subnetMisses.merge(id, 1, Integer::sum);
            if (misses >= SUBNET_MISSES) {
                subnets.remove(id, subnet);
                subnetMisses.remove(id);
            }
        }
        subnetMisses.keySet().retainAll(subnets.keySet());
        updatedAt = System.currentTimeMillis();
    }

    public boolean isEmpty() {
        return subnets.isEmpty();
    }

    public long updatedAt() {
        return updatedAt;
    }

    public List<SubnetNode> snapshot() {
        List<SubnetNode> captured = new ArrayList<>(subnets.size());
        for (Map.Entry<String, SubnetState> entry: subnets.entrySet()) {
            SubnetState subnet = entry.getValue();
            synchronized (subnet) {
                List<TopologyDevice> devices = new ArrayList<>(subnet.devices.size());
                for (DeviceState device: subnet.devices.values())
                    devices.add(new TopologyDevice(device.ip, device.mac, device.router, device.online, device.name,
                            device.kindLabel, device.vendor, device.v6.isEmpty() ? null : device.v6,
                            device.v6Local.isEmpty() ? null : device.v6Local,
                            device.hostname.isEmpty() ? null : device.hostname, device.evidence));
                devices.sort((first, second) -> IpTools.compareV4(first.ip(), second.ip()));
                captured.add(new SubnetNode(entry.getKey(), subnet.parentId, subnet.cidr, subnet.label, subnet.glyph,
                        subnet.kind, subnet.layout, subnet.order, devices, subnet.coverage));
            }
        }
        captured.sort(Comparator.comparingInt(LiveTopology::topologyOrder).thenComparingInt(SubnetNode::order)
                .thenComparing(SubnetNode::id));
        Map<String, List<SubnetNode>> children = new HashMap<>();
        Set<String> known = new HashSet<>();
        for (SubnetNode subnet: captured) {
            known.add(subnet.id());
            children.computeIfAbsent(subnet.parentId(), ignored -> new ArrayList<>()).add(subnet);
        }
        List<SubnetNode> starts = new ArrayList<>();
        for (SubnetNode subnet: captured)
            if (subnet.parentId().isBlank() || !known.contains(subnet.parentId())) starts.add(subnet);
        starts.addAll(captured);
        List<SubnetNode> ordered = new ArrayList<>(captured.size());
        Set<String> visited = new HashSet<>();
        Deque<SubnetNode> pending = new ArrayDeque<>();
        // EL RECORRIDO AGRUPA CADA RAMA BAJO SU PADRE; HUÉRFANOS Y CICLOS NO PIERDEN FILAS NI BLOQUEAN EL REPORTE.
        for (SubnetNode start: starts) {
            pending.push(start);
            while (!pending.isEmpty()) {
                SubnetNode subnet = pending.pop();
                if (!visited.add(subnet.id())) continue;
                ordered.add(subnet);
                List<SubnetNode> descendants = children.getOrDefault(subnet.id(), List.of());
                for (int index = descendants.size() - 1; index >= 0; index--) pending.push(descendants.get(index));
            }
        }
        return List.copyOf(ordered);
    }

    private static int topologyOrder(SubnetNode subnet) {
        if (subnet.layout() == Topology.Layout.BRANCH) return 1;
        return switch (subnet.kind()) {
            case PRIMARY_DHCP -> 0;
            case SECONDARY_ROUTER -> 1;
            case WAN -> 2;
            case UPSTREAM_ROUTER -> 3;
            case ONT -> 4;
            case LAN -> -1;
            case VPN, TRANSIT -> 5;
        };
    }

    // TIPOS DEL ACUMULADOR
    public record TopoSeed(String ip, String mac, boolean router, String baseKind, String v6, String v6Local,
                           HostEvidence evidence) {
        public TopoSeed {
            evidence = evidence == null ? HostEvidence.NONE : evidence;
        }

        public TopoSeed(String ip, String mac, boolean router, String baseKind, String v6, String v6Local) {
            this(ip, mac, router, baseKind, v6, v6Local, HostEvidence.NONE);
        }
    }

    private static final class DeviceState {
        String ip;
        String mac = "";
        boolean router;
        boolean online = true;
        String name;
        String kindLabel;
        String vendor;
        String hostname = "";
        String v6 = "";
        String v6Local = "";
        HostEvidence evidence = HostEvidence.NONE;

        DeviceState(String ip) {
            this.ip = ip;
        }
    }

    private static final class SubnetState {
        String parentId = "";
        String cidr = "";
        String label = "";
        String glyph = "";
        String coverage = "";
        Topology.Kind kind = Topology.Kind.PRIMARY_DHCP;
        Topology.Layout layout = Topology.Layout.CHAIN;
        int order;
        final Map<String, DeviceState> devices = new LinkedHashMap<>();
        final DevicePresence presence = new DevicePresence();
    }
}
