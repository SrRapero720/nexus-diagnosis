package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Anchor;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;
import java.util.*;

/** El mapa representa redes operables, las IP públicas permanecen en el inventario de adaptadores. */
public final class NetworkMap {
    private final Map<String, Segment> observed = new LinkedHashMap<>();
    private final Map<Integer, String> contexts = new HashMap<>();
    private final Map<String, Integer> wanNumbers = new LinkedHashMap<>();
    private final Map<String, Ras.Connection> knownTunnels = new HashMap<>();
    private final Map<String, Integer> misses = new HashMap<>();
    private final Map<Wan.Connection, Set<List<Ip>>> wanRoutes = new LinkedHashMap<>();
    private Frame last = new Frame(List.of(), Set.of());

    /**
     * Cuadro del mapa: nodos, ids medidos y {@code peerAliases}, la IP del extremo PPP negociado por cada interfaz VPN.
     * Es un alias del servidor y no un salto nuevo.
     */
    public record Frame(List<Segment> nodes, Set<String> measured, Map<Integer, Ip> peerAliases) {
        /** Copia las colecciones para que el cuadro sea inmutable. */
        public Frame { nodes = List.copyOf(nodes); measured = Set.copyOf(measured); peerAliases = Map.copyOf(peerAliases); }
        /** Crea un cuadro sin alias de extremos. */
        public Frame(List<Segment> nodes, Set<String> measured) { this(nodes, measured, Map.of()); }
    }

    /** Devuelve los tramos conservados de observaciones anteriores. */
    public synchronized List<Segment> retained() { return List.copyOf(observed.values()); }

    /** Conserva cada ruta privada que el validador WAN trazó por conexión y recompone el mapa con todas ellas. */
    public synchronized Frame observeWanBranches(WanValidator.Round round) {
        Map<String, Segment> graph = new LinkedHashMap<>();
        for (Segment node: last.nodes()) graph.put(node.id(), node);
        Set<String> measured = new HashSet<>(last.measured());
        Set<Ip> ambiguous = WanValidator.ambiguousSources(round);
        for (WanValidator.Sample sample: round.samples()) {
            if (ambiguous.contains(sample.connection().source().identity())) continue;
            Set<List<Ip>> routes = wanRoutes.computeIfAbsent(sample.connection(), ignored -> new LinkedHashSet<>());
            for (WanValidator.Trace trace: sample.traces()) {
                if (trace.hops().isEmpty()) continue;
                routes.add(trace.hops());
                if (routes.size() > 64) routes.remove(routes.iterator().next());
            }
        }
        for (Map.Entry<Wan.Connection, Set<List<Ip>>> entry: wanRoutes.entrySet()) {
            Wan.Connection connection = entry.getKey();
            if (ambiguous.contains(connection.source().identity())) continue;
            Segment root = graph.values().stream().filter(node -> node.interfaceIndex() == connection.ifIndex()
                    && (node.id().startsWith("lan:") || node.kind() == Segment.Kind.VPN)).findFirst().orElse(null);
            if (root == null) continue;
            if (root.kind() != Segment.Kind.VPN) {
                Prefix network = root.network();
                if (network == null) continue;
                for (Segment node: Topology.planPaths(connection, List.copyOf(entry.getValue()), new Prefix(connection.source(), network.length()))) {
                    Segment previous = graph.get(node.id());
                    if (previous != null) node = new Segment(node.id(), node.parentId(), node.anchor(), node.label(), node.kind(),
                            node.layout(), node.order(), previous.devices(), node.coverage(), node.detail());
                    graph.put(node.id(), node); observed.put(node.id(), node);
                    if (previous == null) measured.add(node.id());
                }
                continue;
            }
            // TEJIDO LOCAL DE LA VPN: SU LAN, LAS REDES DECLARADAS, EL ORIGEN, LA PUERTA Y EL ALIAS PPP NO SON SALTOS WAN
            List<Segment> lans = graph.values().stream().filter(node -> node.interfaceIndex() == connection.ifIndex()
                    && node.kind() == Segment.Kind.LAN).toList();
            Ip alias = last.peerAliases().get(connection.ifIndex());
            List<List<Ip>> routes = new ArrayList<>();
            Map<String, Set<Ip>> siblings = new HashMap<>();
            for (List<Ip> hops: entry.getValue()) {
                List<Ip> route = new ArrayList<>();
                for (Ip address: hops) {
                    if (address.same(connection.source()) || address.same(connection.gateway()) || address.same(alias)
                            || contains(root, address) || lans.stream().anyMatch(lan -> contains(lan, address))) continue;
                    route.add(address);
                    // UN CPE 10/8 O 172.16/12 CIERRA SU RUTA: A PARTIR DE AHI PUEDE SER LA RED DEL OPERADOR
                    if (!Prefix.HOME.contains(address)) break;
                }
                String key = "";
                for (Ip address: route) {
                    siblings.computeIfAbsent(key, ignored -> new HashSet<>()).add(address);
                    key += "/" + address;
                }
                routes.add(route);
            }
            for (List<Ip> route: routes) {
                String parent = root.id(), key = "";
                for (Ip address: route) {
                    // UN CPE FUERA DE 192.168/16 SOLO SE DIBUJA SI SU PADRE BIFURCA; SIN HERMANOS SERIA LA RED DEL OPERADOR
                    boolean unknown = !Prefix.HOME.contains(address);
                    if (unknown && siblings.get(key).size() < 2) break;
                    key += "/" + address;
                    String id = connection.routeScope() + key;
                    Segment previous = graph.get(id);
                    String prefix = connection.ifIndex() + "|";
                    int number = wanNumbers.computeIfAbsent(prefix + id, ignored -> (int) wanNumbers.keySet().stream()
                            .filter(old -> old.startsWith(prefix)).count());
                    Anchor anchor = unknown ? address : new Prefix(address, 24);
                    Segment branch = new Segment(id, parent, anchor, "VPN-WAN" + number,
                            Segment.Kind.WAN, previous == null ? Segment.Layout.BRANCH : previous.layout(), 10 + number,
                            previous == null ? List.of(new Device(address, null, true, null, null)) : previous.devices(),
                            previous != null ? previous.coverage() : unknown
                                    ? "Tramo privado observado en dos pasadas; no se verificó la pertenencia del CPE ni su máscara. No se sondeó el bloque privado."
                                    : "Ruta privada confirmada por el validador WAN en dos pasadas. Ventana CPE /24; máscara remota sin confirmar.", address.text());
                    graph.put(id, branch);
                    observed.put(id, branch);
                    if (previous == null) measured.add(id);
                    parent = id;
                }
            }
        }
        last = new Frame(List.copyOf(graph.values()), Set.copyOf(measured), last.peerAliases());
        return last;
    }

    /**
     * Olvida una rama cuyo router ya no responde, con las rutas que la atraviesan y los tramos que cuelgan de ella.
     * Solo una nueva traza que vuelva a verlo la reconstruye.
     */
    public synchronized void forget(int ifIndex, Ip hop) {
        for (Map.Entry<Wan.Connection, Set<List<Ip>>> entry: wanRoutes.entrySet())
            if (entry.getKey().ifIndex() == ifIndex) entry.getValue().removeIf(route -> route.stream().anyMatch(hop::same));
        Set<String> gone = new HashSet<>();
        for (Segment node: observed.values())
            if (node.interfaceIndex() == ifIndex && node.id().startsWith("path:")
                    && node.devices().stream().anyMatch(host -> host.router() && host.ip().same(hop))) gone.add(node.id());
        observed.keySet().removeIf(id -> gone.stream().anyMatch(root -> id.equals(root) || id.startsWith(root + "/")));
        misses.keySet().retainAll(observed.keySet());
    }

    /** Actualiza el mapa con una ronda de tramos, los adaptadores y los túneles actuales. */
    public synchronized Frame update(List<Segment> round, Adapter.Snapshot adapters, List<Ras.Connection> tunnels) {
        if (adapters == null || adapters.nics().isEmpty()) return new Frame(last.nodes(), Set.of(), last.peerAliases());
        Map<Integer, Adapter> nics = new LinkedHashMap<>();
        Map<Integer, String> current = new HashMap<>();
        for (Adapter nic: adapters.nics()) {
            if (!nic.up() || nic.category() == Adapter.Category.LOOPBACK) continue;
            nics.put(nic.ifIndex(), nic);
            current.put(nic.ifIndex(), nic.guid() + '|' + nic.unicastV4() + '|' + nic.unicastV6() + '|' + nic.gatewayV4() + '|'
                    + adapters.routes().stream().filter(route -> route.ifIndex() == nic.ifIndex()
                    || route.ifIndex() == nic.ipv6IfIndex()).toList());
        }
        Set<Integer> changed = new HashSet<>(contexts.keySet());
        changed.removeIf(index -> Objects.equals(contexts.get(index), current.get(index)));
        wanNumbers.keySet().removeIf(key -> changed.stream().anyMatch(index -> key.startsWith(index + "|")));
        knownTunnels.keySet().removeIf(guid -> nics.values().stream().noneMatch(nic -> nic.guid().equals(guid)));
        wanRoutes.keySet().removeIf(connection -> changed.contains(connection.ifIndex()) || !current.containsKey(connection.ifIndex()));
        for (Adapter nic: nics.values()) for (Ras.Connection tunnel: tunnels)
            if (nic.category() == Adapter.Category.TUNNEL && nic.friendly().equalsIgnoreCase(tunnel.name())) {
                Ras.Connection prior = knownTunnels.put(nic.guid(), tunnel);
                if (prior != null && !Objects.equals(prior.remoteEndpoint(), tunnel.remoteEndpoint()))
                    observed.values().removeIf(node -> node.kind() == Segment.Kind.TRANSIT && node.interfaceIndex() == nic.ifIndex());
            }
        observed.values().removeIf(node -> !current.containsKey(node.interfaceIndex())
                || contexts.containsKey(node.interfaceIndex()) && !contexts.get(node.interfaceIndex()).equals(current.get(node.interfaceIndex())));
        contexts.clear(); contexts.putAll(current);
        Map<Integer, Ip> peerAliases = new HashMap<>();
        for (Adapter nic: nics.values()) {
            Ras.Connection tunnel = knownTunnels.get(nic.guid());
            if (tunnel != null && tunnel.peerIp() != null && !tunnel.peerIp().v6() && tunnel.peerIp().scope() != Ip.Scope.UNSPECIFIED)
                peerAliases.put(nic.ifIndex(), tunnel.peerIp());
        }
        Set<String> measured = new HashSet<>();
        Set<Integer> traced = new HashSet<>();
        for (Segment node: round) if (node.kind() == Segment.Kind.TRANSIT) traced.add(node.interfaceIndex());
        observed.values().removeIf(node -> node.kind() == Segment.Kind.TRANSIT && traced.contains(node.interfaceIndex()));
        for (Segment node: round) {
            if (!current.containsKey(node.interfaceIndex())) continue;
            observed.put(node.id(), node);
            measured.add(node.id());
            misses.remove(node.id());
        }
        if (!round.isEmpty()) {
            Set<String> domains = new HashSet<>();
            for (Segment node: round) domains.add(discoveryScope(node));
            observed.entrySet().removeIf(entry -> {
                if (!domains.contains(discoveryScope(entry.getValue())) || measured.contains(entry.getKey())) return false;
                if (misses.merge(entry.getKey(), 1, Integer::sum) < 2) return false;
                misses.remove(entry.getKey());
                return true;
            });
            misses.keySet().retainAll(observed.keySet());
        }
        Map<String, Segment> graph = new LinkedHashMap<>(observed);
        graph.values().removeIf(node -> node.kind() == Segment.Kind.TRANSIT);
        Map<Integer, String> roots = new HashMap<>();
        for (Segment node: observed.values()) {
            if (node.id().startsWith("lan:") || node.kind() == Segment.Kind.VPN) roots.putIfAbsent(node.interfaceIndex(), node.id());
        }
        // UNA VPN QUE ASIGNA IP DENTRO DE SU LAN NO AÑADE OTRA RED ENTRE EL CLIENTE Y EL ROUTER REMOTO.
        for (Adapter nic: nics.values()) {
            if (nic.category() != Adapter.Category.TUNNEL || !roots.containsKey(nic.ifIndex())) continue;
            String root = roots.get(nic.ifIndex());
            Segment vpn = graph.get(root);
            List<Segment> lans = graph.values().stream().filter(node -> node.id().startsWith(root + ":net:")
                    && node.kind() == Segment.Kind.LAN).sorted(Comparator.comparingInt(Segment::order)).toList();
            Segment main = lans.stream().filter(node -> nic.unicastV4().stream().anyMatch(ip -> contains(node, ip.ip()))
                    || nic.unicastV6().stream().anyMatch(ip -> contains(node, ip.ip())))
                    .findFirst().orElse(lans.size() == 1 ? lans.getFirst() : null);
            // ANTES DEL PRIMER BARRIDO LA VENTANA INFERIDA YA HACE DE LA LAN REMOTA TEJIDO LOCAL, NO UNA RAMA VPN-WAN
            Anchor anchor = vpn.anchor() != null ? vpn.anchor() : Topology.vpnWindow(nic, knownTunnels.get(nic.guid()), adapters.routes());
            String detail = vpn.detail(), coverage = vpn.coverage();
            Map<Ip, Device> hosts = new LinkedHashMap<>();
            for (Device host: vpn.devices()) hosts.put(host.ip(), host);
            if (main != null) {
                for (Device host: main.devices()) hosts.put(host.ip(), host);
                anchor = main.anchor();
                detail = main.detail().isBlank() ? main.anchor() == null ? "" : main.anchor().text() : main.detail();
                coverage = "VPN " + nic.friendly() + ". " + main.coverage();
                graph.remove(main.id());
                measured.remove(root);
                if (measured.remove(main.id())) measured.add(root);
                for (Segment node: List.copyOf(graph.values()))
                    if (node.parentId().equals(main.id())) graph.put(node.id(), node.withRoute(root, node.label(), node.layout(), node.order()));
            }
            Ras.Connection tunnel = knownTunnels.get(nic.guid());
            if (tunnel != null && tunnel.peerIp() != null && !tunnel.peerIp().v6() && tunnel.peerIp().scope() != Ip.Scope.UNSPECIFIED) {
                detail += (detail.isBlank() ? "" : "\n") + "Alias PPP: " + tunnel.peerIp();
                coverage += " Extremo PPP negociado: " + tunnel.peerIp() + "; esta dirección no declara una subred ni identifica otra LAN.";
            }
            graph.put(root, new Segment(root, "", anchor, "VPN", Segment.Kind.VPN, Segment.Layout.CHAIN,
                    vpn.order(), List.copyOf(hosts.values()), coverage, detail));
        }
        // EL PRIMER HIJO CONTINUA EN X; LOS HERMANOS COMPARTEN COLUMNA Y ABREN OTRAS RUTAS EN Y.
        Map<String, List<Segment>> branches = new LinkedHashMap<>();
        for (Segment node: graph.values()) if (node.kind() == Segment.Kind.WAN)
            branches.computeIfAbsent(node.parentId(), ignored -> new ArrayList<>()).add(node);
        for (List<Segment> group: branches.values()) {
            group.sort(Comparator.comparing(Segment::id));
            boolean first = true;
            for (Segment node: group) {
                String prefix = node.interfaceIndex() + "|";
                int number = wanNumbers.computeIfAbsent(prefix + node.id(), key -> (int) wanNumbers.keySet().stream().filter(old -> old.startsWith(prefix)).count());
                Adapter nic = nics.get(node.interfaceIndex());
                String label = (nic.category() == Adapter.Category.TUNNEL ? "VPN-WAN" : "WAN") + number;
                graph.put(node.id(), node.withRoute(node.parentId(), label, first ? Segment.Layout.CHAIN : Segment.Layout.BRANCH, node.order()));
                first = false;
            }
        }
        for (Segment node: List.copyOf(graph.values())) if (node.id().startsWith("lan:") && node.label().equals("Router")) {
            boolean upstream = graph.values().stream().anyMatch(child -> child.parentId().equals(node.id())
                    && (child.kind() == Segment.Kind.WAN || child.kind() == Segment.Kind.ONT || child.kind() == Segment.Kind.UPSTREAM_ROUTER));
            if (!upstream) graph.put(node.id(), node.withRoute(node.parentId(), "ONT", node.layout(), node.order()));
        }
        // SOLO LOS SALTOS DE LA TRAZA AL ENDPOINT EXTERIOR ASOCIAN UNA VPN CON UNA WAN CONCRETA.
        for (Adapter nic: nics.values()) {
            if (nic.category() != Adapter.Category.TUNNEL || !roots.containsKey(nic.ifIndex())) continue;
            Ras.Connection tunnel = knownTunnels.get(nic.guid());
            if (tunnel == null) continue;
            int carrier = carrier(adapters, tunnel);
            String parent = roots.get(carrier);
            if (parent == null) continue;
            int parentTtl = 0, lastTtl = 0, endpointTtl = 0;
            List<Segment> transit = observed.values().stream().filter(node -> node.kind() == Segment.Kind.TRANSIT
                    && node.interfaceIndex() == nic.ifIndex()).sorted(Comparator.comparingInt(Segment::order)).toList();
            for (Segment hop: transit) {
                lastTtl = Math.max(lastTtl, hop.order());
                Ip address = hop.anchor() instanceof Ip ip ? ip : null;
                if (tunnel.remoteEndpoint() != null && tunnel.remoteEndpoint().same(address)) endpointTtl = hop.order();
                Segment known = graph.values().stream().filter(node -> node.interfaceIndex() == carrier
                        && node.devices().stream().anyMatch(host -> host.router() && host.ip().same(address)))
                        .findFirst().orElse(null);
                if (known != null) { parent = known.id(); parentTtl = hop.order(); }
            }
            Segment vpn = graph.get(roots.get(nic.ifIndex()));
            String gap = "transport:" + nic.ifIndex() + ':' + nic.guid();
            int hops = Math.max(0, (endpointTtl > 0 ? endpointTtl : lastTtl) - parentTtl);
            String label = hops == 0 ? "[...]" : "[" + (endpointTtl > 0 ? "" : "≥") + hops + "]";
            String coverage = endpointTtl > 0 ? hops + " saltos IP hasta el extremo exterior de la VPN."
                    : "Traza exterior incompleta; no se conoce la distancia completa hasta la VPN.";
            graph.put(gap, new Segment(gap, parent, null, label, Segment.Kind.TRANSIT,
                    Segment.Layout.CHAIN, vpn.order(), List.of(), coverage, ""));
            graph.put(vpn.id(), vpn.withRoute(gap, vpn.label(), Segment.Layout.CHAIN, vpn.order()));
        }
        measured.retainAll(graph.keySet());
        last = new Frame(List.copyOf(graph.values()), Set.copyOf(measured), peerAliases);
        return wanRoutes.isEmpty() ? last : observeWanBranches(new WanValidator.Round(List.of(), List.of()));
    }

    // INVENTARIAR LA ASIGNACIÓN PPP NO ES VOLVER A SONDEAR SU LAN REMOTA NI LAS OTRAS INTERFACES.
    private static String discoveryScope(Segment node) {
        String domain = node.id().startsWith("vpn:") ? node.id().contains(":net:") ? "vpn-network" : "vpn-assignment"
                : node.kind() == Segment.Kind.TRANSIT ? "transport" : node.kind().local() ? "local" : "upstream";
        return domain + ':' + node.interfaceIndex();
    }

    // VERDADERO SI LA RED DEL TRAMO CONTIENE LA DIRECCION; UN TRAMO ANCLADO EN UNA DIRECCION O SIN ANCLA NO CONTIENE NADA
    static boolean contains(Segment node, Ip ip) {
        return node.network() != null && node.network().contains(ip);
    }

    /** Devuelve el índice del adaptador físico que transporta el túnel. */
    public static int carrier(Adapter.Snapshot adapters, Ras.Connection tunnel) {
        for (Adapter nic: adapters.nics())
            if (nic.up() && nic.category() != Adapter.Category.TUNNEL
                    && nic.unicastV4().stream().anyMatch(ip -> ip.ip().same(tunnel.localEndpoint()))) return nic.ifIndex();
        List<Adapter> physical = adapters.nics().stream().filter(nic -> nic.category() != Adapter.Category.TUNNEL).toList();
        return AdapterFacts.routeIfIndex(new Adapter.Snapshot(physical, null, adapters.routes()), tunnel.remoteEndpoint(), -1);
    }
}
