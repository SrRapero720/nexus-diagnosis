package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.model.IpPrefix;
import java.util.*;

// EL MAPA REPRESENTA REDES OPERABLES; LAS IP PUBLICAS PERMANECEN EN EL INVENTARIO DE ADAPTADORES.
public final class NetworkMap {
    private final Map<String, TopologySubnet> observed = new LinkedHashMap<>();
    private final Map<Integer, String> contexts = new HashMap<>();
    private final Map<String, Integer> wanNumbers = new LinkedHashMap<>();
    private final Map<String, Ras.Connection> knownTunnels = new HashMap<>();
    private final Map<String, Integer> misses = new HashMap<>();
    private final Map<MultiWan.Candidate, Map<List<String>, WanProbe.Observation>> wanRoutes = new LinkedHashMap<>();
    private Frame last = new Frame(List.of(), Set.of());

    public record Frame(List<TopologySubnet> nodes, Set<String> measured, Map<Integer, String> peerAliases) {
        public Frame { nodes = List.copyOf(nodes); measured = Set.copyOf(measured); peerAliases = Map.copyOf(peerAliases); }
        public Frame(List<TopologySubnet> nodes, Set<String> measured) { this(nodes, measured, Map.of()); }
    }

    public synchronized List<TopologySubnet> retained() { return List.copyOf(observed.values()); }

    public synchronized Frame observeWanBranches(List<WanProbe.Observation> observations) {
        Map<String, TopologySubnet> graph = new LinkedHashMap<>();
        for (TopologySubnet node: last.nodes()) graph.put(node.id(), node);
        Set<String> measured = new HashSet<>(last.measured());
        List<WanProbe.Observation> supplied = observations == null ? List.of() : observations;
        Set<String> ambiguousSources = ambiguousSources(supplied);
        for (WanProbe.Observation observation: supplied) {
            if (observation.connection() == null || observation.matchingPasses() < 2 || observation.privateHops().isEmpty()
                    || ambiguousSources.contains(observation.connection().localIp())) continue;
            Map<List<String>, WanProbe.Observation> routes = wanRoutes.computeIfAbsent(observation.connection(), ignored -> new LinkedHashMap<>());
            routes.put(observation.privateHops(), observation);
            if (routes.size() > 64) routes.remove(routes.keySet().iterator().next());
        }
        List<WanProbe.Observation> incoming = wanRoutes.values().stream().flatMap(routes -> routes.values().stream()).toList();
        Set<MultiWan.Candidate> planned = new HashSet<>();
        for (WanProbe.Observation observation: incoming) {
            MultiWan.Candidate candidate = observation.connection();
            if (candidate == null || observation.matchingPasses() < 2 || ambiguousSources.contains(candidate.localIp())) continue;
            TopologySubnet root = graph.values().stream().filter(node -> node.interfaceIndex() == candidate.ifIndex()
                    && (node.id().startsWith("lan:") || node.kind() == Topology.Kind.VPN)).findFirst().orElse(null);
            if (root == null) continue;
            if (root.kind() != Topology.Kind.VPN) {
                if (!planned.add(candidate)) continue;
                String[] prefix = root.cidr().split("/");
                if (prefix.length != 2) continue;
                List<Topology.OnLink> links = List.of(new Topology.OnLink(candidate.ifIndex(), candidate.localIp(), Integer.parseInt(prefix[1])));
                List<List<String>> paths = incoming.stream().filter(row -> candidate.equals(row.connection()) && row.matchingPasses() >= 2)
                        .map(WanProbe.Observation::privateHops).toList();
                for (TopologySubnet node: Topology.planPaths(candidate, paths, links)) {
                    TopologySubnet previous = graph.get(node.id());
                    if (previous != null) node = new TopologySubnet(node.id(), node.parentId(), node.cidr(), node.label(), node.kind(),
                            node.layout(), node.order(), previous.hosts(), node.coverage(), node.detail());
                    graph.put(node.id(), node); observed.put(node.id(), node);
                    if (previous == null) measured.add(node.id());
                }
                continue;
            }
            String parent = root.id();
            String route = "path:" + candidate.ifIndex() + ':' + candidate.localIp() + ':' + candidate.gateway();
            for (String hop: observation.privateHops()) {
                if (IpTools.sameIp(hop, candidate.localIp()) || IpTools.sameIp(hop, candidate.gateway())
                        || IpTools.sameIp(hop, last.peerAliases().get(candidate.ifIndex())) || contains(root.cidr(), hop)) continue;
                if (!hop.startsWith("192.168.") || !IpTools.isPrivate(hop) || IpTools.isCgnat(hop)) break;
                route += '/' + hop;
                String id = route;
                TopologySubnet previous = graph.get(id);
                String prefix = candidate.ifIndex() + "|";
                int number = wanNumbers.computeIfAbsent(prefix + id, key -> (int) wanNumbers.keySet().stream()
                        .filter(old -> old.startsWith(prefix)).count());
                String cidr = new IpPrefix(hop, 24).cidr();
                TopologySubnet branch = new TopologySubnet(id, parent, cidr, "VPN-WAN" + number, Topology.Kind.WAN,
                        previous == null ? Topology.Layout.BRANCH : previous.layout(), 10 + number,
                        previous == null ? List.of(new TopologyHost(hop, "", true, "", "")) : previous.hosts(),
                        previous == null ? "Ruta privada confirmada por MultiWAN en dos pasadas. Ventana CPE /24; máscara remota sin confirmar."
                                : previous.coverage(), hop);
                graph.put(id, branch);
                observed.put(id, branch);
                if (previous == null) measured.add(id);
                parent = id;
            }
        }
        last = new Frame(List.copyOf(graph.values()), Set.copyOf(measured), last.peerAliases());
        return last;
    }

    public record WanCorrelation(String localIp, String branchId) {}

    public static WanCorrelation correlateWan(Frame frame, MultiWan.Candidate candidate, List<String> hops) {
        if (frame == null || candidate == null || hops == null) return new WanCorrelation("", "");
        Set<String> excluded = new HashSet<>(List.of(candidate.localIp(), candidate.gateway()));
        for (TopologySubnet node: frame.nodes()) if (node.interfaceIndex() == candidate.ifIndex() && node.kind().local()) {
            excluded.add(node.cidr());
            for (TopologyHost host: node.hosts()) excluded.add(host.ip());
        }
        String peer = frame.peerAliases().get(candidate.ifIndex());
        if (peer != null && IpTools.parseIp(peer) != null) excluded.add(peer);
        List<String> relevant = hops.stream().filter(hop -> IpTools.isPrivate(hop) && !IpTools.isCgnat(hop)
                && excluded.stream().noneMatch(ip -> IpTools.sameIp(ip, hop))).toList();
        List<WanCorrelation> known = new ArrayList<>();
        for (String hop: relevant) for (TopologySubnet node: frame.nodes())
            if (node.interfaceIndex() == candidate.ifIndex() && (node.kind() == Topology.Kind.WAN
                    || node.kind() == Topology.Kind.ONT || node.kind() == Topology.Kind.UPSTREAM_ROUTER)
                    && (IpTools.sameIp(node.cidr(), hop) || IpTools.sameIp(node.detail(), hop)
                    || node.hosts().stream().anyMatch(host -> IpTools.sameIp(host.ip(), hop))))
                known.add(new WanCorrelation(hop, node.id()));
        List<WanCorrelation> distinct = known.stream().distinct().toList();
        if (!distinct.isEmpty()) {
            Map<String, TopologySubnet> nodes = new HashMap<>();
            for (TopologySubnet node: frame.nodes()) nodes.put(node.id(), node);
            for (WanCorrelation next: distinct.subList(1, distinct.size())) {
                Set<String> seen = new HashSet<>();
                TopologySubnet cursor = nodes.get(next.branchId());
                while (cursor != null && !cursor.id().equals(distinct.getFirst().branchId()) && seen.add(cursor.id()))
                    cursor = nodes.get(cursor.parentId());
                if (cursor == null || !cursor.id().equals(distinct.getFirst().branchId())) return new WanCorrelation("", "");
            }
            return distinct.getFirst();
        }
        return relevant.isEmpty() ? new WanCorrelation("", "") : new WanCorrelation(relevant.getFirst(), "");
    }

    public static Set<String> ambiguousSources(List<WanProbe.Observation> observations) {
        Map<String, Set<String>> owners = new HashMap<>();
        for (WanProbe.Observation observation: observations) if (observation.connection() != null)
            owners.computeIfAbsent(observation.connection().localIp(), ignored -> new HashSet<>())
                    .add(observation.connection().guid().toLowerCase(Locale.ROOT) + '|' + observation.connection().ifIndex());
        Set<String> ambiguous = new HashSet<>();
        owners.forEach((source, candidates) -> { if (candidates.size() > 1) ambiguous.add(source); });
        return Set.copyOf(ambiguous);
    }

    public synchronized Frame update(List<TopologySubnet> round, AdapterFacts.Snapshot adapters, List<Ras.Connection> tunnels) {
        if (adapters == null || adapters.nics().isEmpty()) return new Frame(last.nodes(), Set.of(), last.peerAliases());
        Map<Integer, AdapterFacts.Nic> nics = new LinkedHashMap<>();
        Map<Integer, String> current = new HashMap<>();
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (!nic.up() || nic.category() == AdapterFacts.Category.LOOPBACK) continue;
            nics.put(nic.ifIndex(), nic);
            current.put(nic.ifIndex(), nic.guid() + '|' + nic.unicastV4() + '|' + nic.unicastV6() + '|' + nic.gatewayV4() + '|'
                    + adapters.routes().stream().filter(route -> route.ifIndex() == nic.ifIndex()
                    || route.ifIndex() == nic.ipv6IfIndex()).toList());
        }
        Set<Integer> changed = new HashSet<>(contexts.keySet());
        changed.removeIf(index -> Objects.equals(contexts.get(index), current.get(index)));
        wanNumbers.keySet().removeIf(key -> changed.stream().anyMatch(index -> key.startsWith(index + "|")));
        knownTunnels.keySet().removeIf(guid -> nics.values().stream().noneMatch(nic -> nic.guid().equals(guid)));
        wanRoutes.keySet().removeIf(candidate -> changed.contains(candidate.ifIndex()) || !current.containsKey(candidate.ifIndex()));
        for (AdapterFacts.Nic nic: nics.values()) for (Ras.Connection tunnel: tunnels)
            if (nic.category() == AdapterFacts.Category.TUNNEL && nic.friendly().equalsIgnoreCase(tunnel.name())) {
                Ras.Connection prior = knownTunnels.put(nic.guid(), tunnel);
                if (prior != null && !IpTools.sameIp(prior.remoteEndpoint(), tunnel.remoteEndpoint()))
                    observed.values().removeIf(node -> node.kind() == Topology.Kind.TRANSIT && node.interfaceIndex() == nic.ifIndex());
            }
        observed.values().removeIf(node -> !current.containsKey(node.interfaceIndex())
                || contexts.containsKey(node.interfaceIndex()) && !contexts.get(node.interfaceIndex()).equals(current.get(node.interfaceIndex())));
        contexts.clear(); contexts.putAll(current);
        Map<Integer, String> peerAliases = new HashMap<>();
        for (AdapterFacts.Nic nic: nics.values()) {
            Ras.Connection tunnel = knownTunnels.get(nic.guid());
            if (tunnel != null && IpTools.isV4Literal(tunnel.peerIp()) && !tunnel.peerIp().equals("0.0.0.0"))
                peerAliases.put(nic.ifIndex(), tunnel.peerIp());
        }
        Set<String> measured = new HashSet<>();
        Set<Integer> traced = new HashSet<>();
        for (TopologySubnet node: round) if (node.kind() == Topology.Kind.TRANSIT) traced.add(node.interfaceIndex());
        observed.values().removeIf(node -> node.kind() == Topology.Kind.TRANSIT && traced.contains(node.interfaceIndex()));
        for (TopologySubnet node: round) {
            if (!current.containsKey(node.interfaceIndex())) continue;
            observed.put(node.id(), node);
            measured.add(node.id());
            misses.remove(node.id());
        }
        if (!round.isEmpty()) {
            Set<String> domains = new HashSet<>();
            for (TopologySubnet node: round) domains.add(discoveryScope(node));
            observed.entrySet().removeIf(entry -> {
                if (!domains.contains(discoveryScope(entry.getValue())) || measured.contains(entry.getKey())) return false;
                if (misses.merge(entry.getKey(), 1, Integer::sum) < 2) return false;
                misses.remove(entry.getKey());
                return true;
            });
            misses.keySet().retainAll(observed.keySet());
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
            TopologySubnet main = lans.stream().filter(node -> nic.unicastV4().stream().anyMatch(ip -> contains(node.cidr(), ip.ip()))
                    || nic.unicastV6().stream().anyMatch(ip -> contains(node.cidr(), ip.ip())))
                    .findFirst().orElse(lans.size() == 1 ? lans.getFirst() : null);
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
        last = new Frame(List.copyOf(graph.values()), Set.copyOf(measured), peerAliases);
        return wanRoutes.isEmpty() ? last : observeWanBranches(List.of());
    }

    // INVENTARIAR LA ASIGNACIÓN PPP NO ES VOLVER A SONDEAR SU LAN REMOTA NI LAS OTRAS INTERFACES.
    private static String discoveryScope(TopologySubnet node) {
        String domain = node.id().startsWith("vpn:") ? node.id().contains(":net:") ? "vpn-network" : "vpn-assignment"
                : node.kind() == Topology.Kind.TRANSIT ? "transport" : node.kind().local() ? "local" : "upstream";
        return domain + ':' + node.interfaceIndex();
    }

    static boolean contains(String cidr, String ip) {
        String[] parts = cidr.split("/");
        if (parts.length != 2) return false;
        try {
            return new IpPrefix(parts[0], Integer.parseInt(parts[1])).contains(ip);
        } catch (IllegalArgumentException invalid) { return false; }
    }

    public static int carrier(AdapterFacts.Snapshot adapters, Ras.Connection tunnel) {
        for (AdapterFacts.Nic nic: adapters.nics())
            if (nic.up() && nic.category() != AdapterFacts.Category.TUNNEL
                    && nic.unicastV4().stream().anyMatch(ip -> IpTools.sameIp(ip.ip(), tunnel.localEndpoint()))) return nic.ifIndex();
        List<AdapterFacts.Nic> physical = adapters.nics().stream().filter(nic -> nic.category() != AdapterFacts.Category.TUNNEL).toList();
        return AdapterFacts.routeIfIndex(new AdapterFacts.Snapshot(physical, null, adapters.routes()), tunnel.remoteEndpoint(), -1);
    }
}
