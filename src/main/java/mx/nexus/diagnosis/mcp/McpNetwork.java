package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Segment;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// CONSULTAS ACOTADAS SOBRE LA MISMA FOTO CANÓNICA; NINGUNA LECTURA INICIA UN BARRIDO.
public final class McpNetwork {
    private McpNetwork() {}

    static Map<String, Object> read(Computer snapshot, Adapter.Snapshot facts, String view,
                                   String guid, String networkId, String address, String family, boolean upOnly,
                                   boolean detail, int offset, int limit) {
        var adapters = snapshot.adapters().stream().filter(link -> guid.isBlank() || link.adapter().guid().equalsIgnoreCase(guid))
                .filter(link -> !upOnly || link.adapter().up()).toList();
        List<Object> rows = new ArrayList<>();
        boolean available = true;
        switch (view) {
            case "summary" -> {
                for (var link: adapters) rows.add(Map.of("guid", link.adapter().guid(), "name", link.adapter().friendly(), "index", link.adapter().ifIndex(),
                        "medium", link.adapter().category(), "up", link.adapter().up(), "networks", link.networks().size(),
                        "devices", link.networks().stream().mapToInt(network -> network.devices().size()).sum(),
                        "publicExits", link.wanPaths().stream().mapToInt(path -> path.publics().size()).sum(),
                        "multipleEgress", link.wanPaths().stream().anyMatch(path -> path.multipleEgress()),
                        "privateWanBranches", link.networks().stream().filter(network -> network.kind() == Segment.Kind.WAN).count()));
            }
            case "adapters" -> {
                for (var link: adapters) {
                    Adapter adapter = link.adapter();
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("guid", adapter.guid()); row.put("index", adapter.ifIndex()); row.put("ipv6Index", adapter.ipv6IfIndex());
                    row.put("name", adapter.friendly()); row.put("medium", adapter.category()); row.put("up", adapter.up()); row.put("mac", adapter.mac());
                    // CADA DIRECCION LLEVA YA DERIVADOS SU ALCANCE, ORIGEN, DAD Y LA MTU DE SU FAMILIA, ADEMAS DE LOS CODIGOS CRUDOS
                    List<Map<String, Object>> assigned = new ArrayList<>();
                    for (AssignedIp ip: adapter.addresses()) {
                        if (!matches(ip.ip(), address, family)) continue;
                        Map<String, Object> entry = new LinkedHashMap<>();
                        entry.put("ip", ip.ip()); entry.put("prefixLength", ip.prefixLength()); entry.put("scope", ip.ip().scope());
                        entry.put("origin", ip.origin()); entry.put("duplicate", ip.duplicate()); entry.put("preferred", ip.preferred());
                        entry.put("interfaceMtu", ip.ip().v6() ? adapter.mtuV6() : adapter.mtuV4());
                        entry.put("dadState", ip.dadState()); entry.put("prefixOrigin", ip.prefixOrigin()); entry.put("suffixOrigin", ip.suffixOrigin());
                        assigned.add(entry);
                    }
                    row.put("addresses", assigned);
                    row.put("dns", adapter.dns()); row.put("defaultV4Disabled", adapter.defaultV4Disabled()); row.put("defaultV6Disabled", adapter.defaultV6Disabled());
                    if (detail) row.put("facts", adapter);
                    rows.add(row);
                }
            }
            case "routes" -> {
                for (var route: facts.routes()) if (adapters.stream().anyMatch(link -> link.adapter().ifIndex() == route.ifIndex()
                        || link.adapter().ipv6IfIndex() == route.ifIndex()) && matches(route.destination().network(), address, family)) rows.add(route);
            }
            case "neighbors" -> {
                for (var neighbor: Iphlp.neighbors()) if (adapters.stream().anyMatch(link -> link.adapter().ifIndex() == neighbor.ifIndex()
                        || link.adapter().ipv6IfIndex() == neighbor.ifIndex()) && matches(neighbor.ip(), address, family)) rows.add(neighbor);
            }
            case "tunnels" -> {
                for (var tunnel: Ras.connections()) if (adapters.stream().anyMatch(link -> link.adapter().friendly().equalsIgnoreCase(tunnel.name()))) rows.add(tunnel);
            }
            case "paths" -> {
                var paths = Iphlp.pathSnapshot();
                available = paths.ok();
                for (var path: paths.paths()) if (adapters.stream().anyMatch(link -> link.adapter().ifIndex() == path.ifIndex()
                        || link.adapter().ipv6IfIndex() == path.ifIndex()) && matches(path.destination(), address, family)) rows.add(path);
            }
            case "interfaces" -> {
                for (var nic: Iphlp.interfaces()) if (adapters.stream().anyMatch(link -> link.adapter().ifIndex() == nic.ifIndex()
                        || link.adapter().ipv6IfIndex() == nic.ifIndex()) && (family.equals("any") || family.equals("ipv6") == (nic.family() == 23))) rows.add(nic);
            }
            case "counters" -> {
                for (var counters: Iphlp.ifStats()) if (adapters.stream().anyMatch(link -> link.adapter().ifIndex() == counters.ifIndex()
                        || link.adapter().ipv6IfIndex() == counters.ifIndex())) rows.add(counters);
            }
            case "networks", "devices", "wans" -> {
                for (var link: adapters) {
                    if (view.equals("wans")) {
                        for (var path: link.wanPaths()) for (var wan: path.wans())
                            if ((networkId.isBlank() || networkId.equals(wan.branchId())) && matches(wan.publicIp(), address, family)) rows.add(wan);
                        continue;
                    }
                    for (var network: link.networks()) {
                        if (!networkId.isBlank() && !networkId.equals(network.id())) continue;
                        if (view.equals("networks")) {
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("id", network.id()); row.put("guid", link.adapter().guid()); row.put("parentId", network.parentId());
                            row.put("label", network.label()); row.put("anchor", network.anchor()); row.put("kind", network.kind());
                            row.put("devices", network.devices().size()); row.put("coverage", network.coverage()); row.put("detail", network.detail());
                            rows.add(row);
                        } else for (var device: network.devices()) {
                            if (device.addresses().stream().noneMatch(ip -> matches(ip, address, family))) continue;
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("networkId", network.id()); row.put("guid", link.adapter().guid()); row.put("interfaceIndex", link.adapter().ifIndex());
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

    private static boolean matches(Ip ip, String address, String family) {
        return ip != null && (address.isBlank() || ip.same(Ip.parse(address)))
                && (family.equals("any") || family.equals("ipv6") == ip.v6());
    }
}
