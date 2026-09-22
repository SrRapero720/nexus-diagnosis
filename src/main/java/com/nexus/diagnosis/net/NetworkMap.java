package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.TopologyHost;
import com.nexus.diagnosis.win.Ras;
import java.util.*;

// EL MAPA REPRESENTA REDES OPERABLES; LAS IP PUBLICAS PERMANECEN EN EL INVENTARIO DE ADAPTADORES.
public final class NetworkMap {
    private final Map<String, TopologySubnet> observed = new LinkedHashMap<>();
    private final Map<Integer, String> contexts = new HashMap<>();
    private final Map<String, Integer> wanNumbers = new LinkedHashMap<>();
    private final Map<String, Ras.Connection> knownTunnels = new HashMap<>();
    private Frame last = new Frame(List.of(), Set.of());

    public record Frame(List<TopologySubnet> nodes, Set<String> measured) {}

    public synchronized List<TopologySubnet> retained() { return List.copyOf(observed.values()); }

    public synchronized Frame update(List<TopologySubnet> round, AdapterFacts.Snapshot adapters, List<Ras.Connection> tunnels) {
        if (adapters == null || adapters.nics().isEmpty()) return new Frame(last.nodes(), Set.of());
        Map<Integer, AdapterFacts.Nic> nics = new LinkedHashMap<>();
        Map<Integer, String> current = new HashMap<>();
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (!nic.up() || nic.category() == AdapterFacts.Category.LOOPBACK) continue;
            nics.put(nic.ifIndex(), nic);
            current.put(nic.ifIndex(), nic.guid() + '|' + nic.unicastV4() + '|' + nic.gatewayV4());
        }
        Set<Integer> changed = new HashSet<>(contexts.keySet());
        changed.removeIf(index -> Objects.equals(contexts.get(index), current.get(index)));
        wanNumbers.keySet().removeIf(key -> changed.stream().anyMatch(index -> key.startsWith(index + "|")));
        knownTunnels.keySet().removeIf(guid -> nics.values().stream().noneMatch(nic -> nic.guid().equals(guid)));
        for (AdapterFacts.Nic nic: nics.values()) for (Ras.Connection tunnel: tunnels)
            if (nic.category() == AdapterFacts.Category.TUNNEL && nic.friendly().equalsIgnoreCase(tunnel.name())) {
                Ras.Connection prior = knownTunnels.put(nic.guid(), tunnel);
                if (prior != null && !IpTools.sameIp(prior.remoteEndpoint(), tunnel.remoteEndpoint()))
                    observed.values().removeIf(node -> node.kind() == Topology.Kind.TRANSIT && node.interfaceIndex() == nic.ifIndex());
            }
        observed.values().removeIf(node -> !current.containsKey(node.interfaceIndex())
                || contexts.containsKey(node.interfaceIndex()) && !contexts.get(node.interfaceIndex()).equals(current.get(node.interfaceIndex())));
        contexts.clear(); contexts.putAll(current);
        Set<String> measured = new HashSet<>();
        Set<Integer> traced = new HashSet<>();
        for (TopologySubnet node: round) if (node.kind() == Topology.Kind.TRANSIT) traced.add(node.interfaceIndex());
        observed.values().removeIf(node -> node.kind() == Topology.Kind.TRANSIT && traced.contains(node.interfaceIndex()));
        for (TopologySubnet node: round) {
            if (!current.containsKey(node.interfaceIndex())) continue;
            observed.put(node.id(), node);
            measured.add(node.id());
        }
        Map<String, TopologySubnet> graph = new LinkedHashMap<>(observed);
        graph.values().removeIf(node -> node.kind() == Topology.Kind.TRANSIT);
        Map<Integer, String> roots = new HashMap<>();
        for (TopologySubnet node: observed.values()) {
            if (node.id().startsWith("lan:") || node.kind() == Topology.Kind.VPN) roots.putIfAbsent(node.interfaceIndex(), node.id());
        }
        // UNA VPN QUE ASIGNA IP DENTRO DE SU LAN NO AÑADE OTRA RED ENTRE EL CLIENTE Y EL ROUTER REMOTO.
        for (AdapterFacts.Nic nic: nics.values()) {
            if (nic.category() != AdapterFacts.Category.TUNNEL || !roots.containsKey(nic.ifIndex())) continue;
            String root = roots.get(nic.ifIndex());
            TopologySubnet vpn = graph.get(root);
            List<TopologySubnet> lans = graph.values().stream().filter(node -> node.id().startsWith(root + ":net:")
                    && node.kind() == Topology.Kind.LAN).sorted(Comparator.comparingInt(TopologySubnet::order)).toList();
            TopologySubnet main = lans.stream().filter(node -> nic.unicastV4().stream().anyMatch(ip -> contains(node.cidr(), ip.ip())))
                    .findFirst().orElse(lans.isEmpty() ? null : lans.getFirst());
            String cidr = vpn.cidr(), detail = vpn.detail(), coverage = vpn.coverage();
            Map<String, TopologyHost> hosts = new LinkedHashMap<>();
            for (TopologyHost host: vpn.hosts()) hosts.put(host.ip(), host);
            if (main != null) {
                for (TopologyHost host: main.hosts()) hosts.put(host.ip(), host);
                cidr = main.cidr(); detail = main.detail().isBlank() ? main.cidr() : main.detail();
                coverage = "VPN " + nic.friendly() + ". " + main.coverage();
                graph.remove(main.id());
                measured.remove(root);
                if (measured.remove(main.id())) measured.add(root);
                for (TopologySubnet node: List.copyOf(graph.values()))
                    if (node.parentId().equals(main.id())) graph.put(node.id(), node.withRoute(root, node.label(), node.layout(), node.order()));
            }
            Ras.Connection tunnel = knownTunnels.get(nic.guid());
            if (tunnel != null && IpTools.isV4Literal(tunnel.peerIp()) && !tunnel.peerIp().equals("0.0.0.0")) {
                detail += (detail.isBlank() ? "" : "\n") + "Alias PPP: " + tunnel.peerIp();
                coverage += " Extremo PPP negociado: " + tunnel.peerIp() + "; esta dirección no declara una subred ni identifica otra LAN.";
            }
            graph.put(root, new TopologySubnet(root, "", cidr, "VPN", Topology.Kind.VPN, Topology.Layout.CHAIN,
                    vpn.order(), List.copyOf(hosts.values()), coverage, detail));
        }
        // EL PRIMER HIJO CONTINUA EN X; LOS HERMANOS COMPARTEN COLUMNA Y ABREN OTRAS RUTAS EN Y.
        Map<String, List<TopologySubnet>> branches = new LinkedHashMap<>();
        for (TopologySubnet node: graph.values()) if (node.kind() == Topology.Kind.WAN)
            branches.computeIfAbsent(node.parentId(), ignored -> new ArrayList<>()).add(node);
        for (List<TopologySubnet> group: branches.values()) {
            group.sort(Comparator.comparing(TopologySubnet::id));
            boolean first = true;
            for (TopologySubnet node: group) {
                String prefix = node.interfaceIndex() + "|";
                int number = wanNumbers.computeIfAbsent(prefix + node.id(), key -> (int) wanNumbers.keySet().stream().filter(old -> old.startsWith(prefix)).count());
                AdapterFacts.Nic nic = nics.get(node.interfaceIndex());
                String label = (nic.category() == AdapterFacts.Category.TUNNEL ? "VPN-WAN" : "WAN") + number;
                graph.put(node.id(), node.withRoute(node.parentId(), label, first ? Topology.Layout.CHAIN : Topology.Layout.BRANCH, node.order()));
                first = false;
            }
        }
        for (TopologySubnet node: List.copyOf(graph.values())) if (node.id().startsWith("lan:") && node.label().equals("Router")) {
            boolean upstream = graph.values().stream().anyMatch(child -> child.parentId().equals(node.id())
                    && (child.kind() == Topology.Kind.WAN || child.kind() == Topology.Kind.ONT || child.kind() == Topology.Kind.UPSTREAM_ROUTER));
            if (!upstream) graph.put(node.id(), node.withRoute(node.parentId(), "ONT", node.layout(), node.order()));
        }
        // SOLO LOS SALTOS DE LA TRAZA AL ENDPOINT EXTERIOR ASOCIAN UNA VPN CON UNA WAN CONCRETA.
        for (AdapterFacts.Nic nic: nics.values()) {
            if (nic.category() != AdapterFacts.Category.TUNNEL || !roots.containsKey(nic.ifIndex())) continue;
            Ras.Connection tunnel = knownTunnels.get(nic.guid());
            if (tunnel == null) continue;
            int carrier = carrier(adapters, tunnel);
            String parent = roots.get(carrier);
            if (parent == null) continue;
            int parentTtl = 0, lastTtl = 0, endpointTtl = 0;
            List<TopologySubnet> transit = observed.values().stream().filter(node -> node.kind() == Topology.Kind.TRANSIT
                    && node.interfaceIndex() == nic.ifIndex()).sorted(Comparator.comparingInt(TopologySubnet::order)).toList();
            for (TopologySubnet hop: transit) {
                lastTtl = Math.max(lastTtl, hop.order());
                if (IpTools.sameIp(hop.cidr(), tunnel.remoteEndpoint())) endpointTtl = hop.order();
                TopologySubnet known = graph.values().stream().filter(node -> node.interfaceIndex() == carrier
                        && node.hosts().stream().anyMatch(host -> host.router() && IpTools.sameIp(host.ip(), hop.cidr())))
                        .findFirst().orElse(null);
                if (known != null) { parent = known.id(); parentTtl = hop.order(); }
            }
            TopologySubnet vpn = graph.get(roots.get(nic.ifIndex()));
            String gap = "transport:" + nic.ifIndex() + ':' + nic.guid();
            int hops = Math.max(0, (endpointTtl > 0 ? endpointTtl : lastTtl) - parentTtl);
            String label = hops == 0 ? "[...]" : "[" + (endpointTtl > 0 ? "" : "≥") + hops + "]";
            String coverage = endpointTtl > 0 ? hops + " saltos IP hasta el extremo exterior de la VPN."
                    : "Traza exterior incompleta; no se conoce la distancia completa hasta la VPN.";
            graph.put(gap, new TopologySubnet(gap, parent, "", label, Topology.Kind.TRANSIT,
                    Topology.Layout.CHAIN, vpn.order(), List.of(), coverage, ""));
            graph.put(vpn.id(), vpn.withRoute(gap, vpn.label(), Topology.Layout.CHAIN, vpn.order()));
        }
        measured.retainAll(graph.keySet());
        last = new Frame(List.copyOf(graph.values()), Set.copyOf(measured));
        return last;
    }

    static boolean contains(String cidr, String ip) {
        String[] parts = cidr.split("/");
        if (parts.length != 2 || !IpTools.isV4Literal(parts[0]) || !IpTools.isV4Literal(ip)) return false;
        try {
            int prefix = Integer.parseInt(parts[1]);
            if (prefix < 0 || prefix > 32) return false;
            long mask = IpTools.maskOf(prefix);
            return (IpTools.v4Int(parts[0]) & mask) == (IpTools.v4Int(ip) & mask);
        } catch (NumberFormatException invalid) { return false; }
    }

    public static int carrier(AdapterFacts.Snapshot adapters, Ras.Connection tunnel) {
        for (AdapterFacts.Nic nic: adapters.nics())
            if (nic.up() && nic.category() != AdapterFacts.Category.TUNNEL
                    && nic.unicastV4().stream().anyMatch(ip -> IpTools.sameIp(ip.ip(), tunnel.localEndpoint()))) return nic.ifIndex();
        List<AdapterFacts.Nic> physical = adapters.nics().stream().filter(nic -> nic.category() != AdapterFacts.Category.TUNNEL).toList();
        return AdapterFacts.routeIfIndex(new AdapterFacts.Snapshot(physical, null, adapters.routes()), tunnel.remoteEndpoint(), -1);
    }
}
