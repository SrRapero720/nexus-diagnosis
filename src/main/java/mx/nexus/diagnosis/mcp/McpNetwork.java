package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.backend.Topology;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Ras;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// CONSULTAS ACOTADAS SOBRE LA MISMA FOTO CANÓNICA; NINGUNA LECTURA INICIA UN BARRIDO.
public final class McpNetwork {
    private McpNetwork() {}

    static Map<String, Object> read(Computer.Snapshot snapshot, AdapterFacts.Snapshot facts, String view,
                                   String guid, String networkId, String address, String family, boolean upOnly,
                                   boolean detail, int offset, int limit) {
        var adapters = snapshot.adapters().stream().filter(adapter -> guid.isBlank() || adapter.id().equalsIgnoreCase(guid))
                .filter(adapter -> !upOnly || adapter.up()).toList();
        List<Object> rows = new ArrayList<>();
        boolean available = true;
        switch (view) {
            case "summary" -> {
                for (var adapter: adapters) rows.add(Map.of("guid", adapter.id(), "name", adapter.name(), "index", adapter.index(),
                        "medium", adapter.medium(), "up", adapter.up(), "networks", adapter.networks().size(),
                        "devices", adapter.networks().stream().mapToInt(network -> network.devices().size()).sum(),
                        "publicExits", adapter.wanPaths().stream().mapToInt(path -> path.exits().size()).sum(),
                        "privateWanBranches", adapter.networks().stream().filter(network -> network.kind() == Topology.Kind.WAN).count()));
            }
            case "adapters" -> {
                for (var adapter: adapters) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("guid", adapter.id()); row.put("index", adapter.index()); row.put("ipv6Index", adapter.ipv6Index());
                    row.put("name", adapter.name()); row.put("medium", adapter.medium()); row.put("up", adapter.up()); row.put("mac", adapter.mac());
                    row.put("addresses", adapter.addresses().stream().filter(ip -> matches(ip.value(), address, family)).toList());
                    row.put("dns", adapter.dns()); row.put("defaultV4Disabled", adapter.defaultV4Disabled()); row.put("defaultV6Disabled", adapter.defaultV6Disabled());
                    if (detail) row.put("facts", adapter.facts());
                    rows.add(row);
                }
            }
            case "routes" -> {
                for (var route: facts.routes()) if (adapters.stream().anyMatch(adapter -> adapter.index() == route.ifIndex()
                        || adapter.ipv6Index() == route.ifIndex()) && matches(route.destPrefix(), address, family)) rows.add(route);
            }
            case "neighbors" -> {
                for (var neighbor: Iphlp.neighbors()) if (adapters.stream().anyMatch(adapter -> adapter.index() == neighbor.ifIndex()
                        || adapter.ipv6Index() == neighbor.ifIndex()) && matches(neighbor.ip(), address, family)) rows.add(neighbor);
            }
            case "tunnels" -> {
                for (var tunnel: Ras.connections()) if (adapters.stream().anyMatch(adapter -> adapter.name().equalsIgnoreCase(tunnel.name()))) rows.add(tunnel);
            }
            case "paths" -> {
                var paths = Iphlp.pathSnapshot();
                available = paths.ok();
                for (var path: paths.paths()) if (adapters.stream().anyMatch(adapter -> adapter.index() == path.ifIndex()
                        || adapter.ipv6Index() == path.ifIndex()) && matches(path.destination(), address, family)) rows.add(path);
            }
            case "interfaces" -> {
                for (var nic: Iphlp.interfaces()) if (adapters.stream().anyMatch(adapter -> adapter.index() == nic.ifIndex()
                        || adapter.ipv6Index() == nic.ifIndex()) && (family.equals("any") || family.equals("ipv6") == (nic.family() == 23))) rows.add(nic);
            }
            case "counters" -> {
                for (var counters: Iphlp.ifStats()) if (adapters.stream().anyMatch(adapter -> adapter.index() == counters.ifIndex()
                        || adapter.ipv6Index() == counters.ifIndex())) rows.add(counters);
            }
            case "networks", "devices", "wans" -> {
                for (var adapter: adapters) {
                    if (view.equals("wans")) {
                        for (var path: adapter.wanPaths()) for (var wan: path.exits())
                            if ((networkId.isBlank() || networkId.equals(wan.branchId())) && matches(wan.publicIp(), address, family)) rows.add(wan);
                        continue;
                    }
                    for (var network: adapter.networks()) {
                        if (!networkId.isBlank() && !networkId.equals(network.id())) continue;
                        if (view.equals("networks")) {
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("id", network.id()); row.put("guid", adapter.id()); row.put("parentId", network.parentId());
                            row.put("label", network.label()); row.put("cidr", network.cidr()); row.put("kind", network.kind());
                            row.put("devices", network.devices().size()); row.put("coverage", network.coverage()); row.put("detail", network.detail());
                            rows.add(row);
                        } else for (var device: network.devices()) {
                            if (device.addresses().stream().noneMatch(ip -> matches(ip.value(), address, family))) continue;
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("networkId", network.id()); row.put("guid", adapter.id()); row.put("interfaceIndex", adapter.index());
                            row.put("id", device.id()); row.put("name", device.name()); row.put("hostname", device.hostname()); row.put("vendor", device.vendor());
                            row.put("mac", device.mac()); row.put("addresses", device.addresses()); row.put("presence", device.presence());
                            row.put("seenAt", device.seenAt()); row.put("metadataAt", device.metadataAt());
                            if (detail) row.put("evidence", device.evidence());
                            rows.add(row);
                        }
                    }
                }
            }
            default -> throw new IllegalArgumentException("Unknown network view");
        }
        int start = Math.min(offset, rows.size()), end = Math.min(start + limit, rows.size());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("view", view); result.put("revision", snapshot.revision()); result.put("observedAt", snapshot.observedAt()); result.put("available", available);
        result.put("total", rows.size()); result.put("offset", start); result.put("nextOffset", end < rows.size() ? end : null);
        result.put("items", List.copyOf(rows.subList(start, end)));
        return result;
    }

    private static boolean matches(String ip, String address, String family) {
        return (address.isBlank() || IpTools.sameIp(ip, address))
                && (family.equals("any") || family.equals("ipv6") == ip.contains(":"));
    }
}
