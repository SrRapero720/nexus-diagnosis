package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.*;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.model.IpPrefix;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InputStream;
import java.net.*;
import java.net.http.HttpResponse;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.channels.SelectionKey;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.*;

// DESCUBRIMIENTO DE TOPOLOGIA SIN PRIVILEGIOS: BARRE UN SEGMENTO IPV4
// ON-LINK Y CONSERVA UNA CADENA SOLO CUANDO CADA NODO ES LOCALMENTE VERIFICABLE.
public final class Topology {
    private static final Marker IT = MarkerManager.getMarker(Topology.class.getSimpleName());
    private static final int MAX_SWEEP_HOSTS = 254;
    private static final int MAX_UPSTREAM_WINDOWS = 8;
    private static final int ROUTER_PAGE_CAP = 16 * 1024;
    private static final int[] UPSTREAM_TCP_PORTS = {80, 443, 631, 5357, 5985, 8006, 5001};
    private static final Semaphore TCP_WINDOWS = new Semaphore(16);
    private static final long ROUTER_NAME_TTL_MS = 10 * 60_000L;
    private static final Pattern HTML_TITLE = Pattern.compile("(?is)<title[^>]*>(.*?)</title>");
    private static final BoundedCache<String, String[]> ROUTER_LABEL_CACHE = new BoundedCache<>(1024);

    private Topology() {}

    public static void invalidateNames() {
        ROUTER_LABEL_CACHE.clear();
    }

    // MULTIWAN DESCUBRE LAS RUTAS; ESTE PASO SOLO INVENTARIA SUS DISPOSITIVOS.
    public static List<TopologySubnet> discoverUpstream(Settings settings, BooleanSupplier current, List<TopologySubnet> retained) {
        List<IphlpAdapter> adapters = Iphlp.adapters();
        List<IphlpRoute> routes = Iphlp.routes();
        List<OnLink> links = localNetworks(adapters, routes).stream().flatMap(network -> network.links().stream()).distinct().toList();
        List<TopologySubnet> subnets = new ArrayList<>();
        List<MultiWan.Candidate> candidates = MultiWan.candidates();
        for (MultiWan.Candidate candidate: candidates) {
            if (!Diagnostics.selectedGuid().isBlank() && !candidate.guid().equalsIgnoreCase(Diagnostics.selectedGuid())) continue;
            requireCurrent(current);
            IphlpAdapter owner = adapter(adapters, candidate.ifIndex());
            if (owner == null || AdapterFacts.category(owner) == AdapterFacts.Category.TUNNEL
                    || candidates.stream().filter(other -> other.localIp().equals(candidate.localIp())).count() != 1) continue;
            List<TopologySubnet> nodes = retained.stream().filter(node -> node.interfaceIndex() == candidate.ifIndex()
                    && node.id().startsWith("path:")).toList();
            List<TopologySubnet> scanned = scanUpstream(candidate.localIp(), candidate.gateway(), nodes, links,
                    (source, destination, ttl, timeout) -> { requireCurrent(current); return IcmpEcho.probe(source, destination, ttl, timeout); },
                    (source, destination, timeout) -> { requireCurrent(current); return IcmpEcho.route(source, destination, timeout); },
                    (source, destination, port, timeout) -> { requireCurrent(current); return tcpConnect(source, destination, port, timeout); },
                    ThreadTool.sweep(), settings.timing(DEVICE_ICMP_TIMEOUT), settings.timing(DEVICE_TCP_TIMEOUT));
            requireCurrent(current);
            if (MultiWan.candidates().contains(candidate)) subnets.addAll(withLocalMacs(scanned, candidate, links, Iphlp.neighbors()));
        }
        subnets.addAll(discoverVpns(adapters, routes, retained, settings, current));
        return List.copyOf(subnets);
    }

    private static void requireCurrent(BooleanSupplier current) {
        if (!current.getAsBoolean() || Thread.currentThread().isInterrupted())
            throw new CancellationException("WAN discovery interrupted");
    }

    // SOLO LAS REDES DECLARADAS Y LOS TRAMOS CPE PRIVADOS OBSERVADOS SE CONVIERTEN EN VENTANAS DE DISPOSITIVOS.
    private static List<TopologySubnet> discoverVpns(List<IphlpAdapter> adapters, List<IphlpRoute> routes,
                                                     List<TopologySubnet> retained, Settings config, BooleanSupplier current) {
        List<TopologySubnet> result = new ArrayList<>();
        AdapterFacts.Snapshot snapshot = AdapterFacts.capture();
        List<Ras.Connection> connections = Ras.connections();
        for (IphlpAdapter vpn: adapters) {
            if (!Diagnostics.selectedGuid().isBlank() && !vpn.guid().equalsIgnoreCase(Diagnostics.selectedGuid())) continue;
            if (!vpn.up() || AdapterFacts.category(vpn) != AdapterFacts.Category.TUNNEL) continue;
            requireCurrent(current);
            result.addAll(discoverVpnV6(vpn, routes, retained, config, current));
            if (vpn.unicastV4().isEmpty()) continue;
            String source = MultiWan.preferredAddress(vpn.unicastV4(), vpn.gatewayV4());
            Ras.Connection connection = connections.stream().filter(item -> item.name().equalsIgnoreCase(vpn.friendly())).findFirst().orElse(null);
            List<Future<List<Traceroute.Hop>>> pending = new ArrayList<>();
            ExecutorService traces = Executors.newVirtualThreadPerTaskExecutor();
            Future<List<Traceroute.Hop>> transport = null;
            if (connection != null) {
                IphlpAdapter carrier = adapter(adapters, NetworkMap.carrier(snapshot, connection));
                if (carrier != null && !connection.remoteEndpoint().isBlank()) {
                    String origin = MultiWan.preferredAddress(carrier.unicastV4(), carrier.gatewayV4());
                    transport = traces.submit(() -> traceFrom(origin, connection.remoteEndpoint(), config.traceMaxHops, config, current));
                }
            }
            long deadline = System.nanoTime() + config.millis(WAN_TRACE_BUDGET) * 1_000_000L;
            try {
                if (transport != null) pending.add(transport);
                for (Future<List<Traceroute.Hop>> task: pending) {
                    requireCurrent(current);
                    try {
                        List<Traceroute.Hop> hops = task.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                        for (Traceroute.Hop hop: hops) if (hop.ok())
                            result.add(new TopologySubnet("transport:" + vpn.ifIndex() + ':' + vpn.guid() + ':' + hop.n(), "", hop.ip(),
                                    "Salto " + hop.n(), Kind.TRANSIT, Layout.CHAIN, hop.n(), List.of(), "Tránsito exterior VPN; " + hop.ms(), ""));
                    } catch (ExecutionException | TimeoutException unavailable) { task.cancel(true); }
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt(); throw new CancellationException("VPN trace interrupted");
            } finally {
                for (Future<?> task: pending) task.cancel(true);
                if (transport != null) transport.cancel(true);
                traces.shutdownNow();
            }
            List<TopologySubnet> plans = vpnPlans(vpn, routes, config.vpnCidrs(), retained, connection == null ? "" : connection.peerIp());
            for (TopologySubnet plan: plans.stream().limit(MAX_UPSTREAM_WINDOWS).toList()) {
                requireCurrent(current);
                if (plans.stream().filter(other -> other.cidr().equals(plan.cidr())).count() > 1) {
                    result.add(new TopologySubnet(plan.id(), plan.parentId(), plan.cidr(), plan.label(), plan.kind(), plan.layout(),
                            plan.order(), plan.hosts().stream().filter(TopologyHost::router).toList(),
                            "Ventana compartida por varias rutas; no se atribuyen dispositivos sin poder seleccionar la salida.", plan.detail()));
                    continue;
                }
                String[] parts = plan.cidr().split("/");
                OnLink window = new OnLink(vpn.ifIndex(), parts[0], Integer.parseInt(parts[1]));
                List<String> targets = scanIps(window).stream().filter(ip -> !IpTools.sameIp(ip, source)).toList();
                List<String> echo = pingAll(source, targets, (origin, destination, ttl, timeout) -> {
                    requireCurrent(current); return IcmpEcho.probe(origin, destination, ttl, timeout);
                }, ThreadTool.sweep(), config.timing(DEVICE_ICMP_TIMEOUT));
                Set<String> live = new LinkedHashSet<>(echo);
                live.addAll(tcpAll(source, targets.stream().filter(ip -> !live.contains(ip)).toList(),
                        (origin, destination, port, timeout) -> {
                            requireCurrent(current); return tcpConnect(origin, destination, port, timeout);
                        }, ThreadTool.sweep(), config.timing(DEVICE_TCP_TIMEOUT)));
                String router = plan.hosts().stream().filter(TopologyHost::router).map(TopologyHost::ip)
                        .findFirst().orElse(IpTools.isV4Literal(plan.detail()) ? plan.detail() : "");
                List<Iphlp.Neighbor> neighbors = Iphlp.neighbors();
                Map<String, String[]> v6 = v6ByMac(v6IfIndex(vpn, vpn.ifIndex()), neighbors);
                List<TopologyHost> hosts = live.stream().sorted(IpTools::compareV4).map(ip -> {
                    String mac = neighbors.stream().filter(neighbor -> neighbor.ifIndex() == vpn.ifIndex()
                            && IpTools.sameIp(neighbor.ip(), ip) && validNeighbor(neighbor)
                            && vpn.unicastV4().stream().anyMatch(address -> address.prefix() < 32
                            && new IpPrefix(address.ip(), address.prefix()).contains(ip)))
                            .map(Iphlp.Neighbor::mac).findFirst().orElse("");
                    return host(ip, mac, IpTools.sameIp(ip, router), v6);
                }).toList();
                String base = plan.kind() == Kind.WAN ? "Ventana CPE /24 de MultiWAN; máscara remota sin confirmar." : plan.coverage();
                String coverage = base + " " + targets.size() + " destinos sondeados desde " + source + ". "
                        + "La MAC remota no se deduce de ARP local. " + (hosts.isEmpty() ? "Sin respuesta en esta ronda; se conserva la red observada." : "");
                result.add(new TopologySubnet(plan.id(), plan.parentId(), plan.cidr(), plan.label(), plan.kind(), plan.layout(),
                        plan.order(), hosts, coverage, plan.detail()));
            }
        }
        return List.copyOf(result);
    }

    // IPV6 SOLO SONDEA DESTINOS CONOCIDOS: /128, VECINOS Y HOSTS RETENIDOS; NUNCA ENUMERA UN /64.
    private static List<TopologySubnet> discoverVpnV6(IphlpAdapter vpn, List<IphlpRoute> routes, List<TopologySubnet> retained,
                                                    Settings config, BooleanSupplier current) {
        if (vpn.unicastV6().isEmpty() || vpn.ipv6IfIndex() <= 0) return List.of();
        List<TopologySubnet> plans = vpnV6Plans(vpn, routes, config.vpnCidrs(), retained, Iphlp.neighbors());
        List<TopologySubnet> result = new ArrayList<>();
        AdapterFacts.Snapshot facts = AdapterFacts.capture();
        for (TopologySubnet plan: plans) {
            List<TopologyHost> live = new ArrayList<>();
            List<Future<TopologyHost>> probes = new ArrayList<>();
            try {
                for (TopologyHost host: plan.hosts()) probes.add(ThreadTool.sweep().submit(() -> {
                    requireCurrent(current);
                    InetAddress target = Diagnostics.scoped(IpTools.parseIp(host.ip()), vpn.ipv6IfIndex());
                    Diagnostics.Source origin = Diagnostics.source(facts, target, vpn.ifIndex());
                    IcmpEcho.Reply reply = Diagnostics.echo(origin.interfaceIndex(), origin.address(), target, 128, config.timing(DEVICE_ICMP_TIMEOUT));
                    if (reply.reached()) return host;
                    if (tcpConnect(origin.address(), target, UPSTREAM_TCP_PORTS, config.timing(DEVICE_TCP_TIMEOUT))) return host;
                    return null;
                }));
                for (Future<TopologyHost> probe: probes) {
                    try { TopologyHost host = probe.get(); if (host != null) live.add(host); }
                    catch (ExecutionException unavailable) { LOGGER.debug(IT, "VPN IPv6 target unavailable", unavailable.getCause()); }
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt(); throw new CancellationException("VPN IPv6 discovery interrupted");
            } finally { for (Future<?> probe: probes) probe.cancel(true); }
            result.add(new TopologySubnet(plan.id(), plan.parentId(), plan.cidr(), plan.label(), plan.kind(), plan.layout(),
                    plan.order(), live, plan.coverage(), plan.detail()));
        }
        return List.copyOf(result);
    }

    static List<TopologySubnet> vpnV6Plans(IphlpAdapter vpn, List<IphlpRoute> routes, List<String> declared,
                                          List<TopologySubnet> retained, List<Iphlp.Neighbor> neighbors) {
        String root = "vpn:" + vpn.ifIndex() + ':' + vpn.guid();
        Set<String> targets = new LinkedHashSet<>();
        List<IpPrefix> prefixes = new ArrayList<>();
        for (String cidr: declared) if (cidr.contains(":")) {
            String[] parts = cidr.split("/");
            IpPrefix prefix = new IpPrefix(parts[0], Integer.parseInt(parts[1]));
            prefixes.add(prefix);
            if (prefix.length() == 128) targets.add(prefix.address());
        }
        for (IphlpRoute route: routes) if (route.ifIndex() == vpn.ipv6IfIndex() && !route.loopback()
                && IpTools.isV6Literal(route.destPrefix()) && route.prefixLen() > 0 && !IpTools.parseIp(route.destPrefix()).isMulticastAddress()) {
            prefixes.add(new IpPrefix(route.destPrefix(), route.prefixLen()));
            if (route.prefixLen() == 128) targets.add(route.destPrefix());
        }
        for (Iphlp.Neighbor neighbor: neighbors) if (neighbor.ifIndex() == vpn.ipv6IfIndex()
                && IpTools.isV6Literal(neighbor.ip()) && validNeighbor(neighbor)) targets.add(neighbor.ip());
        for (TopologySubnet node: retained) if (node.id().startsWith(root + ":net:"))
            for (TopologyHost host: node.hosts()) if (IpTools.isV6Literal(host.ip())) targets.add(host.ip());
        Map<String, List<TopologyHost>> windows = new LinkedHashMap<>();
        for (String ip: targets.stream().limit(MAX_SWEEP_HOSTS).toList()) {
            InetAddress parsed = IpTools.parseIp(ip);
            if (parsed == null || parsed.isAnyLocalAddress() || parsed.isMulticastAddress() || parsed.isLoopbackAddress()
                    || vpn.unicastV6().stream().anyMatch(local -> IpTools.sameIp(local.ip(), ip))) continue;
            IpPrefix prefix = prefixes.stream().filter(item -> item.contains(ip)).max(Comparator.comparingInt(IpPrefix::length))
                    .orElse(new IpPrefix(ip, 128));
            if (!windows.containsKey(prefix.cidr()) && windows.size() >= MAX_UPSTREAM_WINDOWS) continue;
            String mac = neighbors.stream().filter(neighbor -> neighbor.ifIndex() == vpn.ipv6IfIndex()
                    && IpTools.sameIp(neighbor.ip(), ip) && validNeighbor(neighbor)).map(Iphlp.Neighbor::mac).findFirst().orElse("");
            windows.computeIfAbsent(prefix.cidr(), ignored -> new ArrayList<>()).add(new TopologyHost(ip, mac, false,
                    parsed.isLinkLocalAddress() ? "" : ip, parsed.isLinkLocalAddress() ? ip : ""));
        }
        List<TopologySubnet> plans = new ArrayList<>();
        for (var window: windows.entrySet()) plans.add(new TopologySubnet(root + ":net:" + window.getKey(), root,
                window.getKey(), "IPv6 VPN", Kind.LAN, Layout.BRANCH, 20 + plans.size(), window.getValue(),
                "Destinos IPv6 conocidos; no se enumera el prefijo. La ausencia de respuesta no confirma desconexión.", ""));
        return List.copyOf(plans);
    }

    static List<TopologySubnet> vpnPlans(IphlpAdapter vpn, List<IphlpRoute> routes, List<String> declaredNetworks,
                                        List<TopologySubnet> retained, String peerIp) {
        String root = "vpn:" + vpn.ifIndex() + ':' + vpn.guid();
        String source = MultiWan.preferredAddress(vpn.unicastV4(), vpn.gatewayV4());
        Map<String, OnLink> windows = new LinkedHashMap<>();
        Set<String> declared = new HashSet<>();
        List<OnLink> configured = new ArrayList<>();
        for (String cidr: declaredNetworks) {
            if (cidr.contains(":")) continue;
            String[] parts = cidr.split("/");
            configured.add(new OnLink(vpn.ifIndex(), parts[0], Integer.parseInt(parts[1])));
        }
        for (IphlpRoute route: routes) {
            if (route.ifIndex() != vpn.ifIndex() || route.prefixLen() < 8 || route.loopback()
                    || !IpTools.isV4Literal(route.destPrefix()) || !IpTools.isPrivate(route.destPrefix()) || IpTools.isCgnat(route.destPrefix())
                    || route.prefixLen() == 32 && (IpTools.sameIp(source, route.destPrefix()) || IpTools.sameIp(peerIp, route.destPrefix()))) continue;
            configured.add(new OnLink(vpn.ifIndex(), route.destPrefix(), route.prefixLen()));
        }
        for (IphlpUnicast ip: vpn.unicastV4()) if (ip.prefix() >= 8 && ip.prefix() < 32 && IpTools.isPrivate(ip.ip()))
            configured.add(new OnLink(vpn.ifIndex(), ip.ip(), ip.prefix()));
        for (OnLink window: configured) { windows.put(scanCidr(window), window); declared.add(scanCidr(window)); }
        List<TopologySubnet> plans = new ArrayList<>();
        for (var entry: windows.entrySet()) {
            String cidr = entry.getKey();
            String access = entry.getValue().contains(vpn.gatewayV4()) ? vpn.gatewayV4()
                    : vpn.dnsV4().stream().filter(entry.getValue()::contains).findFirst().orElse("");
            plans.add(new TopologySubnet(root + ":net:" + cidr, root, cidr, "LAN VPN", Kind.LAN, Layout.BRANCH,
                    10 + plans.size(), List.of(), "Red remota declarada " + cidr + ".", access.isBlank() ? cidr : access));
        }
        for (TopologySubnet node: retained) {
            if (node.interfaceIndex() != vpn.ifIndex() || node.kind() != Kind.WAN || !node.cidr().contains("/")) continue;
            // EL NUCLEO ENTREGA LA VENTANA, SU IDENTIDAD Y SU PADRE; EL INVENTARIO NO REDESCUBRE LA WAN.
            if (!node.cidr().startsWith("192.168.") && !declared.contains(node.cidr())) continue;
            plans.add(node);
        }
        return List.copyOf(plans);
    }

    private static List<Traceroute.Hop> traceFrom(String source, String target, int maxHops, Settings config, BooleanSupplier current) {
        List<Traceroute.Hop> hops = new ArrayList<>();
        InetAddress origin = IpTools.parseIp(source), destination = IpTools.parseIp(target);
        if (origin == null || destination == null || origin.getAddress().length != destination.getAddress().length) return List.of();
        try {
            Traceroute.trace(target, maxHops, false, false, config, hop -> {
                requireCurrent(current); hops.add(hop);
            }, (host, v6) -> destination, (address, ttl, timeout) -> {
                requireCurrent(current); return IcmpEcho.probe(origin, address, ttl, timeout);
            }, ip -> "");
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (IOException error) { LOGGER.debug(IT, "Source-bound topology trace failed", error); }
        return List.copyOf(hops);
    }

    // CONSERVA UN TERMINAL PRIVADO 10/8 O 172.16/12 SOLO JUNTO A UN TRAMO CLIENTE YA CONFIRMADO.
    private static List<String> customerPath(String gateway, List<String> hops, List<OnLink> links) {
        List<String> visible = planUpstream(gateway, hops, links).visible().stream()
                .map(Topology::routerIp).toList();
        String last = visible.isEmpty() ? gateway : visible.getLast();
        int gatewayIndex = -1;
        if (visible.isEmpty() && gateway != null) {
            for (int index = 0; index < hops.size(); index++) {
                if (gateway.equals(hops.get(index))) {
                    gatewayIndex = index;
                    break;
                }
            }
            if (gatewayIndex < 0) return List.of();
        }
        boolean after = false;
        for (int index = 0; index < hops.size(); index++) {
            String ip = hops.get(index);
            if (visible.isEmpty() && index < gatewayIndex) continue;
            if (ip.equals(last)) {
                after = true;
                continue;
            }
            if (after && (!IpTools.isPrivate(ip) || IpTools.isCgnat(ip))) break;
            if (after && unknownPrivate(ip, links)) {
                List<String> result = new ArrayList<>(visible);
                if (visible.isEmpty()) result.add(gateway);
                result.add(ip);
                return List.copyOf(result);
            }
        }
        return visible.isEmpty() ? List.of() : visible;
    }

    private static boolean unknownPrivate(String ip, List<OnLink> links) {
        return IpTools.isPrivate(ip) && !IpTools.isCgnat(ip)
                && !ip.startsWith("192.168.") && !onLocalAddress(ip, links);
    }

    // UN PREFIJO COMÚN SIGUE SIENDO CADENA; SOLO LA DIVERGENCIA GENERA RAMAS WAN INDEPENDIENTES.
    static List<TopologySubnet> planPaths(MultiWan.Candidate candidate, List<List<String>> paths, List<OnLink> links) {
        OnLink source = activeLink(links.stream().filter(link -> link.ifIndex() == candidate.ifIndex()).toList(), candidate.localIp());
        if (source == null || !source.trusted()) return List.of();
        String root = "lan:" + source.ifIndex() + ':' + scanCidr(source);
        String scope = "path:" + candidate.ifIndex() + ':' + candidate.localIp() + ':' + candidate.gateway();
        Map<String, String> ips = new LinkedHashMap<>(), parents = new LinkedHashMap<>();
        Map<String, Set<String>> children = new LinkedHashMap<>();
        Map<String, Set<String>> routeChildren = new LinkedHashMap<>();
        Set<String> unknownKeys = new HashSet<>();
        List<OnLink> ownLinks = links.stream().filter(link -> link.ifIndex() == candidate.ifIndex()).toList();
        List<List<String>> routes = new ArrayList<>();
        for (List<String> path: paths) {
            String parent = "";
            List<String> route = customerPath(candidate.gateway(), path, ownLinks);
            if (!route.isEmpty() && route.getFirst().equals(candidate.gateway()))
                route = route.subList(1, route.size());
            routes.add(route);
            String unknown = !route.isEmpty() && unknownPrivate(route.getLast(), ownLinks) ? route.getLast() : "";
            for (String ip: route) {
                String key = parent + '/' + ip;
                if (ip.equals(unknown)) unknownKeys.add(key);
                routeChildren.computeIfAbsent(parent, ignored -> new HashSet<>()).add(key);
                parent = key;
            }
        }
        Set<String> eligibleUnknown = new HashSet<>();
        for (String key: unknownKeys) {
            String parent = key.substring(0, key.lastIndexOf('/'));
            if (routeChildren.getOrDefault(parent, Set.of()).size() >= 2) eligibleUnknown.add(key);
        }
        for (List<String> route: routes) {
            String parent = "";
            for (String ip: route) {
                String key = parent + '/' + ip;
                if (unknownKeys.contains(key) && !eligibleUnknown.contains(key)) break;
                ips.put(key, ip);
                parents.put(key, parent);
                children.computeIfAbsent(parent, ignored -> new TreeSet<>(
                        (left, right) -> IpTools.compareV4(left.substring(left.lastIndexOf('/') + 1),
                                right.substring(right.lastIndexOf('/') + 1)))).add(key);
                parent = key;
            }
        }
        List<TopologySubnet> out = new ArrayList<>();
        Deque<String> pending = new ArrayDeque<>(children.getOrDefault("", Set.of()));
        while (!pending.isEmpty()) {
            String key = pending.removeFirst(), parent = parents.get(key), ip = ips.get(key);
            List<String> siblings = new ArrayList<>(children.get(parent));
            boolean fork = siblings.size() > 1;
            Set<String> next = children.getOrDefault(key, Set.of());
            boolean unknown = eligibleUnknown.contains(key);
            Kind kind = unknown || fork ? Kind.WAN : next.isEmpty() ? Kind.ONT : Kind.UPSTREAM_ROUTER;
            String label = fork ? "WAN " + siblings.indexOf(key) : next.isEmpty() ? "ONT" : "Router " + (key.split("/").length);
            OnLink connected = ownLinks.stream().filter(link -> link.contains(ip))
                    .max(Comparator.comparingInt(OnLink::prefix)).orElse(null);
            String cidr = unknown ? ip : connected == null ? scanCidr(new OnLink(source.ifIndex(), ip, 24))
                    : formatV4(IpTools.v4Int(ip) & IpTools.maskOf(connected.prefix())) + '/' + connected.prefix();
            String coverage = unknown
                    ? "Tramo privado observado en dos pasadas; no se verificó la pertenencia del CPE ni su máscara. No se sondeó el bloque privado."
                    : "Ruta privada repetida en dos sondeos ICMP; WAN n identifica una ruta observada, no un puerto físico. "
                            + "No se asocia a una IP pública STUN ni a una MAC remota.";
            out.add(new TopologySubnet(scope + key, parent.isEmpty() ? root : scope + parent, cidr, label,
                    kind, fork ? Layout.BRANCH : Layout.CHAIN, out.size() + 1,
                    List.of(new TopologyHost(ip, "", true, "", "")),
                    coverage, ""));
            pending.addAll(next);
        }
        return List.copyOf(out);
    }

    static List<TopologySubnet> withLocalMacs(List<TopologySubnet> nodes, MultiWan.Candidate candidate,
                                              List<OnLink> links, List<Iphlp.Neighbor> neighbors) {
        List<OnLink> ownLinks = links.stream().filter(link -> link.ifIndex() == candidate.ifIndex()).toList();
        Map<String, String> macs = new HashMap<>();
        for (Iphlp.Neighbor neighbor: neighbors)
            if (onLocalLink(neighbor, ownLinks)) macs.put(neighbor.ip(), neighbor.mac());
        String gatewayMac = macs.get(candidate.gateway());
        List<TopologySubnet> out = new ArrayList<>();
        for (TopologySubnet node: nodes) {
            List<TopologyHost> hosts = new ArrayList<>();
            boolean related = false;
            for (TopologyHost host: node.hosts()) {
                String mac = macs.getOrDefault(host.ip(), "");
                related |= IpTools.relatedMac(gatewayMac, mac);
                hosts.add(new TopologyHost(host.ip(), mac, host.router(), host.v6(), host.v6Local(), host.evidence()));
            }
            String detail = node.coverage() + " Las MAC solo se muestran si fueron observadas en el enlace local; proxy ARP puede ocultar al equipo real.";
            if (related) detail += " Hay una MAC con los mismos primeros cuatro octetos que el router: indicio de familia, no identidad confirmada.";
            out.add(new TopologySubnet(node.id(), node.parentId(), node.cidr(), node.label(), node.kind(),
                    node.layout(), node.order(), hosts, detail, node.detail()));
        }
        return List.copyOf(out);
    }

    // ROL DE CADA NODO LOCAL VISIBLE EN EL DIAGRAMA DE LA CADENA.
    public enum Kind {PRIMARY_DHCP, SECONDARY_ROUTER, UPSTREAM_ROUTER, ONT, WAN, LAN, VPN, TRANSIT;
        public boolean local() { return this == PRIMARY_DHCP || this == SECONDARY_ROUTER || this == LAN || this == VPN; }
    }

    // LA RUTA AL ONT ES HORIZONTAL; LOS DHCP SECUNDARIOS SON RAMAS VERTICALES DEL ROUTER ACTUAL.
    public enum Layout {CHAIN, BRANCH}

    // UNA RED IPV4 REALMENTE CONECTADA A LA INTERFAZ ACTIVA, NUNCA UN SALTO DEDUCIDO DE TRACEROUTE.
    record OnLink(int ifIndex, String address, int prefix) {
        boolean trusted() {
            return IpTools.v4Int(address) >= 0 && IpTools.isPrivate(address) && !IpTools.isCgnat(address)
                    && prefix > 0 && prefix <= 32;
        }

        boolean contains(String ip) {
            long candidate = IpTools.v4Int(ip), local = IpTools.v4Int(address);
            return candidate >= 0 && local >= 0 && (candidate & IpTools.maskOf(prefix)) == (local & IpTools.maskOf(prefix));
        }
    }

    // UNA SUBRED IPV4 PRIVADA DE UN NIC FÍSICO, PRIORIZADA POR SU RUTA PREDETERMINADA EFECTIVA.
    record LocalNetwork(OnLink active, List<OnLink> links, String adapter, String gateway, boolean primary,
                               int order) {}

    // RESULTADO PURO DEL FILTRADO DE LA TRAZA: LOS SALTOS DEL ISP SE CONSERVAN PARA EL VEREDICTO, NO PARA EL MAPA LOCAL
    record UpstreamPlan(List<TopologySubnet> visible, String egress, boolean cgnat, int privateLevels,
                               Set<TopologyUpstream.CgnatCriterion> reasons) {}

    // BARRE TODAS LAS SUBREDES PRIVADAS ON-LINK DE NICS FISICOS; LA PRIMARIA SIGUE LA RUTA DEFAULT Y LAS DEMAS SON RAMAS

    // BARRE LA LAN CON LOS TIMEOUTS CAPTURADOS CUANDO EMPEZO LA RONDA.
    public static void discoverAll(Consumer<TopologySubnet> onSubnet, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        List<IphlpAdapter> adapters = Iphlp.adapters();
        List<LocalNetwork> networks = localNetworks(adapters, Iphlp.routes());
        List<String> networkIds = networkIds(networks);
        Set<String> emitted = new HashSet<>();
        Set<Integer> warmed = new HashSet<>();
        Map<Integer, List<AdbDiscovery.Evidence>> adbByInterface = new LinkedHashMap<>();
        int branchOrder = 1;
        for (int i = 0; i < networks.size(); i++) {
            LocalNetwork network = networks.get(i);
            OnLink active = network.active();
            String cidr = scanCidr(active);
            emitted.add(cidr);
            IphlpAdapter adapter = adapter(adapters, active.ifIndex());
            if (!Diagnostics.selectedGuid().isBlank()
                    && (adapter == null || !adapter.guid().equalsIgnoreCase(Diagnostics.selectedGuid()))) continue;
            List<AdbDiscovery.Evidence> adb = adbByInterface.computeIfAbsent(active.ifIndex(), ignored ->
                    adapter == null ? List.of() : AdbDiscovery.discover(adapter, settings.timing(DEVICE_MDNS_TIMEOUT)));
            // CACHE NDP CALIENTE: SOLICITA VECINOS v6 ANTES DEL BARRIDO PARA QUE v6ByMac TENGA DATOS QUE CORRELAR POR MAC
            if (warmed.add(active.ifIndex())) warmV6(adapter, settings.timing(DEVICE_ICMP_TIMEOUT));
            List<TopologyHost> hosts = applyAdb(sweep(active, network.gateway(), adapter, settings), adb, adapter,
                    Iphlp.neighbors());
            String mac = macOf(hosts, network.gateway());
            boolean gatewayLocal = active.contains(network.gateway()) && IpTools.isPrivate(network.gateway())
                    && !IpTools.isCgnat(network.gateway());
            String fallback = gatewayLocal ? "Router" : "LAN · " + network.adapter();
            String label = routerLabel(fallback, network.gateway(), mac, gatewayLocal, active.address(), active.ifIndex(), settings);
            Kind kind = network.primary() ? Kind.PRIMARY_DHCP : Kind.SECONDARY_ROUTER;
            Layout layout = network.primary() ? Layout.CHAIN : Layout.BRANCH;
            int order = network.primary() ? 0 : branchOrder++;
            onSubnet.accept(new TopologySubnet(networkIds.get(i), "", cidr, label, kind, layout, order, hosts,
                    "Ventana de sondeo del enlace local " + cidr + "; ICMP, vecinos válidos de la misma interfaz, "
                            + "validación GUA EUI-64 y ADB mDNS no intrusivo; el descubrimiento es incompleto.", ""));
        }
        // LAS REDES FISICAS OBSERVADAS GANAN A UNA HEURISTICA DE DOBLE NAT: ASI NO SE ETIQUETA COMO DHCP 2 UN SEGUNDO NIC REAL
        for (LocalNetwork network: networks) {
            if (!emitted.contains(scanCidr(network.active()))) continue;
            IphlpAdapter adapter = adapter(adapters, network.active().ifIndex());
            if (!Diagnostics.selectedGuid().isBlank()
                    && (adapter == null || !adapter.guid().equalsIgnoreCase(Diagnostics.selectedGuid()))) continue;
            branchOrder = emitSecondaryPools(network.active().address(), network.gateway(), network.links(),
                    adapter, adbByInterface.getOrDefault(network.active().ifIndex(), List.of()), branchOrder,
                    emitted, onSubnet, settings);
        }
        for (TopologySubnet vpn: vpnConnections(adapters)) onSubnet.accept(vpn);
    }

    // INVENTARIO ACOTADO PARA PRUEBAS DE CARGA: NO ABRE RUTAS WAN, VPN NI SUBREDES SECUNDARIAS.
    public static void discoverLocal(int ifIndex, Consumer<TopologySubnet> onSubnet, Settings settings,
                                     BooleanSupplier current) {
        Objects.requireNonNull(onSubnet, "onSubnet");
        Objects.requireNonNull(settings, "settings");
        Objects.requireNonNull(current, "current");
        List<IphlpAdapter> adapters = Iphlp.adapters();
        List<LocalNetwork> networks = localNetworks(adapters, Iphlp.routes()).stream()
                .filter(network -> network.active().ifIndex() == ifIndex).toList();
        List<String> ids = networkIds(networks);
        for (int index = 0; index < networks.size(); index++) {
            requireCurrent(current);
            LocalNetwork network = networks.get(index);
            OnLink active = network.active();
            IphlpAdapter adapter = adapter(adapters, ifIndex);
            List<AdbDiscovery.Evidence> adb = adapter == null ? List.of()
                    : AdbDiscovery.discover(adapter, settings.timing(DEVICE_MDNS_TIMEOUT));
            warmV6(adapter, settings.timing(DEVICE_ICMP_TIMEOUT));
            requireCurrent(current);
            List<TopologyHost> hosts = applyAdb(sweep(active, network.gateway(), adapter, settings), adb, adapter,
                    Iphlp.neighbors());
            requireCurrent(current);
            String cidr = scanCidr(active);
            String mac = macOf(hosts, network.gateway());
            boolean gatewayLocal = active.contains(network.gateway()) && IpTools.isPrivate(network.gateway())
                    && !IpTools.isCgnat(network.gateway());
            String fallback = gatewayLocal ? "Router" : "LAN · " + network.adapter();
            String label = routerLabel(fallback, network.gateway(), mac, gatewayLocal, active.address(), active.ifIndex(), settings);
            Kind kind = network.primary() ? Kind.PRIMARY_DHCP : Kind.SECONDARY_ROUTER;
            onSubnet.accept(new TopologySubnet(ids.get(index), "", cidr, label, kind,
                    network.primary() ? Layout.CHAIN : Layout.BRANCH, network.primary() ? 0 : index + 1, hosts,
                    "Ventana de sondeo del enlace local " + cidr + "; inventario acotado a la interfaz seleccionada.", ""));
        }
    }

    // EL TUNEL NO ES UNA LAN ETHERNET: /32 Y /128 SON ASIGNACIONES, NO VENTANAS DE BARRIDO.
    static List<TopologySubnet> vpnConnections(List<IphlpAdapter> adapters) {
        List<TopologySubnet> connections = new ArrayList<>();
        for (IphlpAdapter adapter: adapters) {
            if (!adapter.up() || AdapterFacts.category(adapter) != AdapterFacts.Category.TUNNEL) continue;
            List<TopologyHost> hosts = new ArrayList<>();
            String global = "", local = "";
            for (IphlpUnicast address: adapter.unicastV6()) {
                if (IpTools.isGlobalV6(address.ip())) global = address.ip();
                else local = address.ip();
            }
            for (IphlpUnicast address: adapter.unicastV4())
                hosts.add(new TopologyHost(address.ip(), adapter.mac(), false, global, local));
            if (hosts.isEmpty() && !global.isBlank()) hosts.add(new TopologyHost(global, adapter.mac(), false, global, local));
            if (hosts.isEmpty()) continue;
            connections.add(new TopologySubnet("vpn:" + adapter.ifIndex() + ':' + adapter.guid(), "", "",
                    "VPN · " + adapter.friendly(), Kind.VPN, Layout.CHAIN, connections.size() + 100,
                    hosts, "Asignaciones locales del túnel; las IP públicas y Multi-WAN se validan por conexión en el panel de adaptadores.", ""));
        }
        return List.copyOf(connections);
    }

    private static IphlpAdapter adapter(List<IphlpAdapter> adapters, int ifIndex) {
        if (adapters == null) return null;
        for (IphlpAdapter adapter: adapters) if (adapter.ifIndex() == ifIndex) return adapter;
        return null;
    }

    // CLASIFICACION PURA PARA PRUEBAS Y PARA EVITAR QUE EL ORDEN DE GetAdaptersAddresses ESCOJA UNA RED SECUNDARIA COMO ACTIVA
    static List<LocalNetwork> localNetworks(List<IphlpAdapter> adapters, List<IphlpRoute> routes) {
        List<LocalNetwork> unsorted = new ArrayList<>();
        if (adapters == null) return List.of();
        Map<Integer, Integer> interfaceMetrics = new LinkedHashMap<>();
        for (IphlpAdapter adapter: adapters)
            interfaceMetrics.put(adapter.ifIndex(), Math.max(0, adapter.ipv4Metric()));
        Map<Integer, Long> metrics = new LinkedHashMap<>();
        if (routes != null) for (IphlpRoute route : routes) {
            if (!route.isDefault() || route.destPrefix().indexOf(':') >= 0 || route.loopback()) continue;
            metrics.merge(route.ifIndex(), route.metric() + interfaceMetrics.getOrDefault(route.ifIndex(), 0), Math::min);
        }
        for (IphlpAdapter adapter: adapters) {
            if (!adapter.up() || AdapterFacts.category(adapter) != AdapterFacts.Category.ETHERNET
                    && AdapterFacts.category(adapter) != AdapterFacts.Category.WIFI) continue;
            List<OnLink> links = new ArrayList<>();
            for (IphlpUnicast address: adapter.unicastV4()) {
                OnLink link = new OnLink(adapter.ifIndex(), address.ip(), address.prefix());
                if (link.trusted()) links.add(link);
            }
            if (links.isEmpty()) continue;
            String adapterName = adapter.friendly() == null || adapter.friendly().isBlank() ? adapter.description() : adapter.friendly();
            if (adapterName == null || adapterName.isBlank()) adapterName = "interfaz " + adapter.ifIndex();
            String gateway = adapter.gatewayV4() == null ? "" : adapter.gatewayV4();
            Set<String> segments = new HashSet<>();
            for (OnLink active: links)
                if (segments.add(scanCidr(active)))
                    unsorted.add(new LocalNetwork(active, List.copyOf(links), adapterName, gateway, false, 0));
        }
        unsorted.sort(Comparator.comparingLong((LocalNetwork network) -> metrics.getOrDefault(network.active().ifIndex(), Long.MAX_VALUE))
                .thenComparingInt(network -> network.active().ifIndex()).thenComparing(network -> network.active().address()));
        List<LocalNetwork> out = new ArrayList<>(unsorted.size());
        for (int i = 0; i < unsorted.size(); i++) {
            LocalNetwork network = unsorted.get(i);
            out.add(new LocalNetwork(network.active(), network.links(), network.adapter(), network.gateway(), i == 0, i));
        }
        return List.copyOf(out);
    }

    // DOS NICS PUEDEN USAR EL MISMO CIDR/GATEWAY (P. EJ. ETHERNET Y WIFI EN ROUTERS 192.168.0.1): EL ID DEBE CONSERVAR AMBOS
    static List<String> networkIds(List<LocalNetwork> networks) {
        if (networks == null || networks.isEmpty()) return List.of();
        List<String> ids = new ArrayList<>(networks.size());
        for (LocalNetwork network: networks) {
            String cidr = scanCidr(network.active());
            ids.add("lan:" + network.active().ifIndex() + ':' + cidr);
        }
        return List.copyOf(ids);
    }

    // DETECTA ROUTERS SECUNDARIOS OBSERVADOS DIRECTAMENTE EN LA LAN (DOBLE NAT). UNA MISMA MAC EN DOS /24
    // ON-LINK ES LA EVIDENCIA DE SUS PATAS LAN/WAN; NO SE PRUEBAN BLOQUES DEDUCIDOS DESDE RUTAS DEL OPERADOR.
    public static List<SecondaryPool> secondaryPools(String localV4, String gateway) {
        List<OnLink> links = localLinks(localV4);
        return secondaryPools(localV4, gateway, links, Iphlp.neighbors());
    }

    // SOLO LOS VECINOS EN LA INTERFAZ Y SUBREDES ON-LINK ACTIVAS PUEDEN SER RAMAS LOCALES; NUNCA SE SONDEAN BLOQUES AJENOS
    static List<SecondaryPool> secondaryPools(String localV4, String gateway, List<OnLink> links, List<Iphlp.Neighbor> neigh) {
        OnLink active = activeLink(links, localV4);
        if (active == null || !active.trusted() || neigh == null || neigh.isEmpty()) return List.of();

        // AGRUPA SOLO VECINOS PRIVADOS ON-LINK POR MAC: DOS /24 VISTOS CON LA MISMA MAC ES EVIDENCIA DE UN ROUTER MULTI-HOMED
        Map<String, List<String>> macToIps = new LinkedHashMap<>();
        for (Iphlp.Neighbor n: neigh) {
            if (!onLocalLink(n, links) || !IpTools.isPrivate(n.ip()) || IpTools.isCgnat(n.ip())) continue;
            long ipv = IpTools.v4Int(n.ip());
            if (ipv < 0) continue;
            String mac = n.mac();
            macToIps.computeIfAbsent(mac.toUpperCase(Locale.ROOT), k -> new ArrayList<>()).add(n.ip());
        }

        Map<String, SecondaryPool> pools = new LinkedHashMap<>();
        // MISMA MAC EN >=2 /24: LA PATA FUERA DEL SEGMENTO QUE CONTIENE AL EQUIPO ES LA PUERTA DEL POOL SECUNDARIO
        for (Map.Entry<String, List<String>> e: macToIps.entrySet()) {
            Set<String> blocks = new HashSet<>();
            for (String ip: e.getValue()) blocks.add(IpTools.block24(ip));
            if (blocks.size() < 2) continue;
            for (String ip: e.getValue()) {
                if (!sameScanSegment(ip, active)) {
                    pools.putIfAbsent(IpTools.block24(ip), new SecondaryPool(IpTools.block24(ip) + ".0/24", 24, ip, e.getKey()));
                }
            }
        }
        return new ArrayList<>(pools.values());
    }

    // CONSTRUYE Y EMITE SOLO LA CADENA LOCAL POR ENCIMA DEL GATEWAY A PARTIR DE LOS SALTOS DE UN TRACEROUTE (IPS EN ORDEN DE TTL).
    public static TopologyUpstream emitUpstream(String localV4, String gateway, List<String> hopIps,
                                                Consumer<TopologySubnet> onSubnet, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        UpstreamPlan plan = planUpstream(gateway, hopIps, localLinks(localV4));
        for (TopologySubnet node: plan.visible()) onSubnet.accept(node);
        // ASN DEL PRIMER SALTO PUBLICO (CACHEADO): ALIMENTA EL CRITERIO CGNAT (c), PERO ESE SALTO NO SE PINTA COMO EQUIPO LOCAL
        Asn egressAsn = plan.egress() == null ? null : IdentityProbe.asnOf(plan.egress(), settings);
        return new TopologyUpstream(plan.egress(), plan.cgnat(), plan.privateLevels(), egressAsn, plan.reasons());
    }

    @FunctionalInterface
    interface EchoProbe {
        IcmpEcho.Reply probe(InetAddress source, InetAddress destination, int ttl, int timeout);
    }

    @FunctionalInterface
    interface RouteProbe {
        IcmpEcho.RouteReply probe(InetAddress source, InetAddress destination, int timeout);
    }

    @FunctionalInterface
    interface TcpProbe {
        boolean probe(InetAddress source, InetAddress destination, int[] ports, int timeout);
    }

    @FunctionalInterface
    interface NeighborProbe {
        Iphlp.NeighborResolution resolve(int ifIndex, String ip);
    }

    private record V6Candidate(String mac, String ip) {}

    static List<TopologySubnet> scanUpstream(String localV4, String gateway, List<TopologySubnet> nodes,
                                             List<OnLink> allLinks, EchoProbe probe, RouteProbe routeProbe,
                                             TcpProbe tcpProbe, ExecutorService pool, int icmpTimeoutMs, int tcpTimeoutMs) {
        List<TopologySubnet> ordered = nodes.stream().filter(node -> node.kind() == Kind.UPSTREAM_ROUTER
                        || node.kind() == Kind.ONT || node.kind() == Kind.WAN)
                .sorted(Comparator.comparingInt(TopologySubnet::order)).toList();
        if (ordered.isEmpty()) return List.of();
        OnLink source = activeLink(allLinks, localV4);
        if (source == null || !source.trusted()) throw new IllegalArgumentException("Missing trusted source interface");
        List<OnLink> ownLinks = allLinks.stream().filter(link -> link.ifIndex() == source.ifIndex()).toList();
        Map<String, TopologySubnet> byId = new HashMap<>();
        for (TopologySubnet node: ordered) byId.put(node.id(), node);
        Set<String> allowed = new HashSet<>();
        // CADA RAMA VALIDA SUS ANCESTROS; UNA FRONTERA PRIVADA NO INVALIDA LAS RUTAS HERMANAS.
        for (TopologySubnet node: ordered) {
            Deque<String> path = new ArrayDeque<>();
            Set<String> seen = new HashSet<>();
            for (TopologySubnet cursor = node; cursor != null && seen.add(cursor.id()); cursor = byId.get(cursor.parentId()))
                path.addFirst(routerIp(cursor));
            String hop = routerIp(node);
            if (planUpstream(gateway, List.copyOf(path), ownLinks).visible().stream()
                    .anyMatch(visible -> routerIp(visible).equals(hop))) allowed.add(node.id());
        }
        Set<String> claimed = new HashSet<>();
        Set<String> routers = new HashSet<>(ordered.stream().map(Topology::routerIp).toList());
        Map<String, Set<String>> windowBranches = new HashMap<>();
        for (TopologySubnet node: ordered) {
            TopologySubnet branch = node;
            Set<String> seen = new HashSet<>();
            while (branch.kind() != Kind.WAN && byId.containsKey(branch.parentId()) && seen.add(branch.id()))
                branch = byId.get(branch.parentId());
            if (branch.kind() == Kind.WAN)
                windowBranches.computeIfAbsent(IpTools.block24(routerIp(node)), ignored -> new HashSet<>()).add(branch.id());
        }
        // LOS BARRIDOS LOCALES YA CUBREN ESTAS IP; LAS OTRAS NIC NO SON PARTE DE ESTA CADENA.
        for (OnLink link: allLinks) claimed.addAll(scanIps(link));
        List<TopologySubnet> result = new ArrayList<>();
        int windows = 0;
        for (TopologySubnet node: ordered) {
            if (Thread.currentThread().isInterrupted()) throw new CancellationException("Topology sweep interrupted");
            String hop = routerIp(node);
            if (!allowed.contains(node.id())) {
                if (node.kind() == Kind.WAN && unknownPrivate(hop, ownLinks)) result.add(node);
                continue;
            }
            OnLink connected = ownLinks.stream().filter(link -> link.contains(hop))
                    .max(Comparator.comparingInt(OnLink::prefix)).orElse(null);
            OnLink window = new OnLink(source.ifIndex(), hop, connected == null ? 24 : Math.max(24, connected.prefix()));
            String coverage = "Ruta observada hacia " + hop + ". "
                    + (connected == null ? "Ventana de sondeo /24 inferida " : "Ventana de sondeo de la red conectada ")
                    + scanCidr(window) + (connected == null ? "; se desconoce la máscara remota. " : ". ")
                    + "Respuestas ICMP y sondas TCP acotadas; NAT y los firewalls aún pueden ocultar dispositivos. "
                    + "No se verificaron la MAC ni la conexión directa.";
            List<String> targets = new ArrayList<>();
            boolean ambiguous = windowBranches.getOrDefault(IpTools.block24(hop), Set.of()).size() > 1;
            boolean limited = windows >= MAX_UPSTREAM_WINDOWS;
            for (String ip: scanIps(window)) {
                boolean otherNic = allLinks.stream().anyMatch(link -> link.ifIndex() != source.ifIndex() && link.contains(ip));
                if (!ambiguous && !limited && !otherNic && claimed.add(ip)) targets.add(ip);
            }
            if (ambiguous)
                coverage += " Rango compartido por varias rutas WAN: no se atribuyen dispositivos a una rama sin poder seleccionar su salida.";
            else if (limited)
                coverage += " Se alcanzó el límite de " + MAX_UPSTREAM_WINDOWS + " ventanas por conexión; este tramo no se sondeó.";
            else if (targets.isEmpty())
                coverage += " Ventana cubierta localmente, aguas abajo o por otra NIC; no se repite la lista de hosts.";
            else if (targets.size() < scanIps(window).size())
                coverage += " Se omitieron solapamientos; los hosts compartidos aparecen una sola vez aguas abajo.";
            Map<String, TopologyHost> hosts = new LinkedHashMap<>();
            // LA FILA DEL ROUTER PROCEDE DE LA TRAZA; ARP REMOTO SOLO MOSTRARIA LA MAC DEL SIGUIENTE SALTO.
            hosts.put(hop, new TopologyHost(hop, "", true, "", ""));
            List<String> recorded = ambiguous || limited ? List.of()
                    : recordedInterfaces(localV4, hop, window, routers, allLinks, routeProbe, icmpTimeoutMs);
            for (String ip: recorded) hosts.put(ip, new TopologyHost(ip, "", true, "", ""));
            List<String> echo = pingAll(localV4, targets, probe, pool, icmpTimeoutMs);
            if (!targets.isEmpty()) windows++;
            for (String ip: echo)
                if (!routers.contains(ip)) hosts.putIfAbsent(ip, new TopologyHost(ip, "", false, "", ""));
            Set<String> echoed = new HashSet<>(echo);
            List<String> silent = targets.stream().filter(ip -> !echoed.contains(ip)).toList();
            for (String ip: tcpAll(localV4, silent, tcpProbe, pool, tcpTimeoutMs))
                if (!routers.contains(ip)) hosts.putIfAbsent(ip, new TopologyHost(ip, "", false, "", ""));
            if (!recorded.isEmpty()) coverage += " Interfaces del router confirmadas mediante Record Route de IPv4.";
            result.add(new TopologySubnet(node.id(), node.parentId(), node.cidr(), node.label(), node.kind(), node.layout(), node.order(),
                    List.copyOf(hosts.values()), coverage + " El router se conserva desde traceroute incluso sin respuesta de eco.", node.detail()));
        }
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("Topology sweep interrupted");
        return List.copyOf(result);
    }

    private static String routerIp(TopologySubnet node) {
        return node.hosts().stream().filter(TopologyHost::router).map(TopologyHost::ip).findFirst().orElse("");
    }

    // RECORD ROUTE REVELA INTERFACES QUE FILTRAN ECO DIRECTO; SOLO SE ACEPTAN LAS QUE PERTENECEN A ESTA VENTANA.
    private static List<String> recordedInterfaces(String source, String hop, OnLink window, Set<String> routers,
                                                   List<OnLink> allLinks, RouteProbe probe, int timeoutMs) {
        try {
            InetAddress origin = InetAddress.getByName(source);
            InetAddress destination = InetAddress.getByName(hop);
            IcmpEcho.RouteReply reply = probe.probe(origin, destination, timeoutMs);
            if (reply == null || reply.reply() == null || !reply.reply().reached()
                    || !destination.equals(reply.reply().from())) return List.of();
            Set<String> found = new LinkedHashSet<>();
            for (InetAddress address: reply.route()) {
                String ip = address == null ? "" : address.getHostAddress();
                if (!IpTools.isV4Literal(ip) || !window.contains(ip) || ip.equals(hop) || routers.contains(ip)
                        || IpTools.isCgnat(ip)) continue;
                boolean otherNic = allLinks.stream().anyMatch(link -> link.ifIndex() != window.ifIndex() && link.contains(ip));
                if (!otherNic) found.add(ip);
            }
            return List.copyOf(found);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "IPv4 Record Route probe failed for {}", hop, e);
            return List.of();
        }
    }

    // CLASIFICA LA TRAZA SIN E/S PARA VERIFICAR EL ORDEN DE LA CADENA Y EL FILTRADO DE LA RED DEL OPERADOR
    static UpstreamPlan planUpstream(String gateway, List<String> hopIps, List<OnLink> links) {
        // SALTOS ASCENDENTES: PRIVADOS FUERA DEL /24 DEL GATEWAY HASTA EL PRIMER PUBLICO (LA SALIDA)
        List<String> privates = new ArrayList<>();
        String egress = null;
        for (String ip: hopIps) {
            if (!IpTools.isV4Literal(ip) || IpTools.v4Int(ip) < 0 || ip.equals(gateway)) continue;
            if (IpTools.isPrivate(ip)) {
                privates.add(ip);
            } else {
                egress = ip;   // PRIMER PUBLICO = SALIDA ONT
                break;
            }
        }

        // CGNAT POR TRAZA: (a) ALGUN SALTO EN 100.64/10 O (b) >=2 CAPAS PRIVADAS. (c) LO AÑADE cgnatByAsn CON EL ASN
        EnumSet<TopologyUpstream.CgnatCriterion> reasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
        if (privates.size() >= 2) reasons.add(TopologyUpstream.CgnatCriterion.PRIVATE_LAYERS);
        for (String ip: privates) if (IpTools.isCgnat(ip)) reasons.add(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
        boolean cgnat = !reasons.isEmpty();

        int p = privates.size();

        // LA CADENA ADMITE DIRECCIONES ON-LINK Y EL TRAMO 192.168/16 CONTIGUO HASTA LA ONT. EL PRIMER SALTO 10/8,
        // 172.16/12 O 100.64/10 FUERA DEL ON-LINK MARCA LA RED DEL OPERADOR; NADA POSTERIOR VUELVE AL MAPA LOCAL.
        List<String> local = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        if (gateway != null && !gateway.isBlank()) seen.add(gateway);
        boolean carrier = false;
        for (String ip: privates) {
            if (carrier) continue;
            if (IpTools.isCgnat(ip)) {
                carrier = true;
                continue;
            }
            boolean customerEdge = onLocalAddress(ip, links) || ip.startsWith("192.168.");
            if (!customerEdge) {
                carrier = true;
                continue;
            }
            if (seen.add(ip)) local.add(ip);
        }

        // LOCALES: EL ULTIMO ES LA ONT (FRONTERA CON EL ISP), LOS ANTERIORES SON ROUTERS INTERMEDIOS.
        // EL INDICE TTL ES LA FUENTE DEL ORDEN, NO EL MOMENTO EN QUE TERMINA CADA TAREA ASINCRONA.
        List<TopologySubnet> visible = new ArrayList<>(local.size());
        int nl = local.size();
        for (int i = 0; i < nl; i++) {
            boolean ont = i == nl - 1;
            String label = ont ? "ONT" : "Router " + (i + 2);
            String id = "hop:" + gateway + ':' + local.get(i);
            String parentId = i == 0 ? "" : "hop:" + gateway + ':' + local.get(i - 1);
            visible.add(new TopologySubnet(id, parentId, local.get(i), label, ont ? Kind.ONT : Kind.UPSTREAM_ROUTER,
                    Layout.CHAIN, i + 1, List.of(new TopologyHost(local.get(i), "", true, "", "")),
                    "Router observado mediante traceroute; no se exploró la ventana de hosts.", ""));
        }
        return new UpstreamPlan(List.copyOf(visible), egress, cgnat, p, Set.copyOf(reasons));
    }

    // CRITERIO (C) DE CGNAT AFINADO CON ASN: HAY CGNAT SI EXISTE AL MENOS UNA CAPA PRIVADA SOBRE EL GATEWAY Y EL PRIMER
    // SALTO PUBLICO PERTENECE AL MISMO AS QUE LA IP PUBLICA (LA RED DEL ISP ARRANCA SOLO TRAS LAS CAPAS DE NAT DEL OPERADOR).
    public static boolean cgnatByAsn(int privateLevels, Asn firstPublic, Asn publicIp) {
        return privateLevels >= 1 && firstPublic != null && publicIp != null
                && firstPublic.number() > 0 && firstPublic.number() == publicIp.number();
    }

    // BARRIDO PING ACOTADO AL SEGMENTO ON-LINK DEL EQUIPO; UNA RED /16 NO DISPARA 65 MIL ECOS
    private static List<TopologyHost> sweep(OnLink active, String gateway, IphlpAdapter adapter, Settings settings) {
        int timeoutMs = settings.timing(DEVICE_ICMP_TIMEOUT);
        List<String> live = pingAll(active.address(), scanIps(active), Diagnostics::echo, ThreadTool.sweep(), timeoutMs);
        Map<String, String> arp = new LinkedHashMap<>();
        List<Iphlp.Neighbor> neighbors = Iphlp.neighbors();
        for (Iphlp.Neighbor neighbor: neighbors)
            if (localScanNeighbor(neighbor, active) && neighbor.mac() != null && !neighbor.mac().isBlank())
                arp.putIfAbsent(neighbor.ip(), neighbor.mac());
        // EL HOST LOCAL NO APARECE COMO VECINO ARP; SU MAC PERMITE CORRELACIONAR SUS PROPIAS IPv6.
        String localMac = adapter == null || adapter.mac() == null ? "" : adapter.mac();
        if (!localMac.isBlank()) arp.putIfAbsent(active.address(), localMac);
        int v6IfIndex = v6IfIndex(adapter, active.ifIndex());
        Map<String, String[]> v6 = v6ByMac(v6IfIndex, neighbors);
        addLocalV6(v6, adapter);
        Map<String, HostEvidence.Ipv6Source> v6Evidence = validateEui64(adapter, v6, Diagnostics::echo,
                Iphlp::resolveNeighbor, ThreadTool.sweep(), timeoutMs);
        List<TopologyHost> hosts = new ArrayList<>();
        boolean gatewayLocal = active.contains(gateway) && IpTools.isPrivate(gateway) && !IpTools.isCgnat(gateway);
        boolean hasGw = false;
        for (String ip: observedIps(live, neighbors, active)) {
            boolean isGw = ip.equals(gateway);
            hasGw |= isGw;
            hosts.add(host(ip, arp.getOrDefault(ip, ""), isGw, v6, v6Evidence));
        }
        // EL GATEWAY SE INCLUYE AUNQUE NO CONTESTE AL PING
        if (gatewayLocal && !hasGw) {
            hosts.add(0, host(gateway, arp.getOrDefault(gateway, ""), true, v6, v6Evidence));
        }
        hosts.sort((first, second) -> IpTools.compareV4(first.ip(), second.ip()));
        return hosts;
    }

    // ARP/NDP YA CONFIRMA QUE EL EQUIPO EXISTE EN EL ENLACE; NO EXIGIR ICMP EVITA OCULTAR MOVILES, IOT Y CORTAFUEGOS NUEVOS
    static List<String> observedIps(List<String> live, List<Iphlp.Neighbor> neighbors, OnLink active) {
        Set<String> ips = new LinkedHashSet<>();
        if (live != null) ips.addAll(live);
        if (neighbors != null) for (Iphlp.Neighbor neighbor : neighbors)
            if (localScanNeighbor(neighbor, active)) ips.add(neighbor.ip());
        List<String> ordered = new ArrayList<>(ips);
        ordered.sort(IpTools::compareV4);
        return List.copyOf(ordered);
    }

    private static boolean localScanNeighbor(Iphlp.Neighbor neighbor, OnLink active) {
        return validNeighbor(neighbor) && active != null && neighbor.ifIndex() == active.ifIndex()
                && IpTools.v4Int(neighbor.ip()) >= 0 && active.contains(neighbor.ip()) && sameScanSegment(neighbor.ip(), active)
                && !IpTools.isCgnat(neighbor.ip());
    }

    private static boolean validNeighbor(Iphlp.Neighbor neighbor) {
        if (neighbor == null || neighbor.state() < 5 || neighbor.state() > 6) return false;
        String mac = neighbor.mac();
        return mac != null && mac.matches("(?i)([0-9A-F]{2}:){5}[0-9A-F]{2}")
                && !"00:00:00:00:00:00".equals(mac) && (Integer.parseInt(mac.substring(0, 2), 16) & 1) == 0;
    }

    // LA MISMA MAC E INTERFAZ UNE LA FILA v4 CON SUS IPv6: [0] GUA/ULA, [1] LINK-LOCAL.
    static Map<String, String[]> v6ByMac(int ifIndex, List<Iphlp.Neighbor> neighbors) {
        Map<String, String[]> map = new LinkedHashMap<>();
        if (neighbors == null) return map;
        for (Iphlp.Neighbor n: neighbors) {
            if (!validNeighbor(n) || n.ifIndex() != ifIndex) continue;
            String ip = n.ip();
            if (ip.indexOf(':') < 0) continue;
            addV6(map, n.mac(), ip);
        }
        return map;
    }

    private static void addLocalV6(Map<String, String[]> map, IphlpAdapter adapter) {
        if (adapter == null || adapter.mac() == null || adapter.mac().isBlank()) return;
        for (IphlpUnicast address: adapter.unicastV6()) addV6(map, adapter.mac(), address.ip());
    }

    private static void addV6(Map<String, String[]> map, String mac, String ip) {
        if (mac == null || mac.isBlank() || ip == null || ip.indexOf(':') < 0) return;
        String[] slot = map.computeIfAbsent(mac.toUpperCase(Locale.ROOT), k -> new String[]{"", ""});
        if (ip.regionMatches(true, 0, "fe80:", 0, 5)) {
            if (slot[1].isEmpty()) slot[1] = ip;
        } else if (IpTools.isGlobalV6(ip)) {
            // SI ANTES LLEGO UNA ULA, UNA GUA REAL DEBE GANAR EL SLOT "PUBLICO".
            slot[0] = slot[0].isEmpty() || !IpTools.isGlobalV6(slot[0]) ? ip : slot[0];
        } else if (slot[0].isEmpty()) {
            // UNA ULA ES ENRUTABLE PERO NO PUBLICA; SE CONSERVA COMO FALLBACK SI NO HAY GUA.
            slot[0] = ip;
        }
    }

    // UN GUA INFERIDO SOLO SE PUBLICA SI EL IID COINCIDE CON LA MAC, EL ECO RESPONDE Y NDP DEVUELVE ESA MISMA MAC.
    static Map<String, HostEvidence.Ipv6Source> validateEui64(IphlpAdapter adapter, Map<String, String[]> v6,
                                                              EchoProbe probe, NeighborProbe neighborProbe,
                                                              ExecutorService pool, int timeoutMs) {
        Map<String, HostEvidence.Ipv6Source> evidence = new LinkedHashMap<>();
        if (v6 == null || v6.isEmpty()) return evidence;
        for (Map.Entry<String, String[]> entry: v6.entrySet())
            if (entry.getValue() != null && entry.getValue().length > 0 && !entry.getValue()[0].isEmpty())
                evidence.put(entry.getKey(), HostEvidence.Ipv6Source.OBSERVED);
        if (adapter != null && adapter.mac() != null) {
            String localMac = adapter.mac().toUpperCase(Locale.ROOT);
            String[] local = v6.get(localMac);
            if (local != null && local.length > 0 && !local[0].isEmpty())
                evidence.put(localMac, HostEvidence.Ipv6Source.ADAPTER);
        }
        IphlpUnicast source = preferredGua64(adapter);
        if (source == null || probe == null || neighborProbe == null || pool == null) return evidence;
        InetAddress origin = IpTools.parseIp(source.ip());
        if (!(origin instanceof Inet6Address)) return evidence;
        int ifIndex = v6IfIndex(adapter, adapter.ifIndex());
        List<Future<V6Candidate>> futures = new ArrayList<>();
        for (Map.Entry<String, String[]> entry: v6.entrySet()) {
            String[] addresses = entry.getValue();
            if (addresses == null || addresses.length < 2 || IpTools.isGlobalV6(addresses[0])) continue;
            String candidate = eui64Candidate(source.ip(), source.prefix(), addresses[1], entry.getKey());
            if (candidate.isEmpty()) continue;
            String mac = entry.getKey();
            futures.add(pool.submit(() -> {
                InetAddress destination = IpTools.parseIp(candidate);
                if (!(destination instanceof Inet6Address)) return null;
                IcmpEcho.Reply reply = probe.probe(origin, destination, 1, timeoutMs);
                if (reply == null || !reply.reached() || reply.from() == null
                        || !IpTools.sameIp(candidate, reply.from().getHostAddress())) return null;
                Iphlp.NeighborResolution resolved = neighborProbe.resolve(ifIndex, candidate);
                return resolved != null && resolved.checked() && mac.equalsIgnoreCase(resolved.mac())
                        ? new V6Candidate(mac, candidate) : null;
            }));
        }
        for (Future<V6Candidate> future: futures) {
            try {
                V6Candidate candidate = future.get();
                if (candidate == null) continue;
                String[] addresses = v6.get(candidate.mac());
                if (addresses != null && addresses.length > 0) addresses[0] = candidate.ip();
                evidence.put(candidate.mac(), HostEvidence.Ipv6Source.EUI64_ICMP);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                for (Future<V6Candidate> pending: futures) if (!pending.isDone()) pending.cancel(true);
                break;
            } catch (ExecutionException e) {
                LOGGER.debug(IT, "EUI-64 IPv6 candidate probe failed", e.getCause());
            }
        }
        return Map.copyOf(evidence);
    }

    static String eui64Candidate(String globalSource, int prefix, String linkLocal, String mac) {
        if (prefix != 64 || !IpTools.isGlobalV6(globalSource) || linkLocal == null || mac == null
                || !mac.matches("(?i)([0-9A-F]{2}:){5}[0-9A-F]{2}")) return "";
        InetAddress source = IpTools.parseIp(globalSource), local = IpTools.parseIp(linkLocal);
        if (!(source instanceof Inet6Address) || !(local instanceof Inet6Address v6) || !v6.isLinkLocalAddress())
            return "";
        byte[] iid = local.getAddress();
        String[] octets = mac.split(":");
        byte[] expected = new byte[8];
        expected[0] = (byte) (Integer.parseInt(octets[0], 16) ^ 0x02);
        expected[1] = (byte) Integer.parseInt(octets[1], 16);
        expected[2] = (byte) Integer.parseInt(octets[2], 16);
        expected[3] = (byte) 0xFF;
        expected[4] = (byte) 0xFE;
        expected[5] = (byte) Integer.parseInt(octets[3], 16);
        expected[6] = (byte) Integer.parseInt(octets[4], 16);
        expected[7] = (byte) Integer.parseInt(octets[5], 16);
        for (int i = 0; i < expected.length; i++) if (iid[8 + i] != expected[i]) return "";
        byte[] candidate = source.getAddress().clone();
        System.arraycopy(iid, 8, candidate, 8, 8);
        try {
            return InetAddress.getByAddress(candidate).getHostAddress();
        } catch (UnknownHostException e) {
            return "";
        }
    }

    private static IphlpUnicast preferredGua64(IphlpAdapter adapter) {
        if (adapter == null) return null;
        for (IphlpUnicast address: adapter.unicastV6())
            if (address.prefix() == 64 && address.dadState() == 4 && IpTools.isGlobalV6(address.ip())) return address;
        return null;
    }

    private static int v6IfIndex(IphlpAdapter adapter, int fallback) {
        return adapter != null && adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : fallback;
    }

    private static TopologyHost host(String ip, String mac, boolean router, Map<String, String[]> v6ByMac) {
        return host(ip, mac, router, v6ByMac, Map.of());
    }

    private static TopologyHost host(String ip, String mac, boolean router, Map<String, String[]> v6ByMac,
                                     Map<String, HostEvidence.Ipv6Source> evidenceByMac) {
        String[] v6 = mac.isEmpty() ? null : v6ByMac.get(mac.toUpperCase(Locale.ROOT));
        String key = mac.toUpperCase(Locale.ROOT);
        HostEvidence.Ipv6Source source = evidenceByMac.getOrDefault(key,
                v6 == null || v6[0].isEmpty() ? HostEvidence.Ipv6Source.NONE : HostEvidence.Ipv6Source.OBSERVED);
        return new TopologyHost(ip, mac, router, v6 == null ? "" : v6[0], v6 == null ? "" : v6[1],
                HostEvidence.NONE.withIpv6(source));
    }

    static List<TopologyHost> applyAdb(List<TopologyHost> hosts, List<AdbDiscovery.Evidence> adb,
                                       IphlpAdapter adapter, List<Iphlp.Neighbor> neighbors) {
        if (hosts == null || hosts.isEmpty() || adb == null || adb.isEmpty() || adapter == null) return hosts;
        int v6Index = v6IfIndex(adapter, adapter.ifIndex());
        Map<String, String> macByAddress = new LinkedHashMap<>();
        if (neighbors != null) for (Iphlp.Neighbor neighbor : neighbors) {
            if (!validNeighbor(neighbor) || neighbor.ifIndex() != adapter.ifIndex() && neighbor.ifIndex() != v6Index)
                continue;
            macByAddress.put(IpTools.stripZone(neighbor.ip()), neighbor.mac());
        }
        List<TopologyHost> enriched = new ArrayList<>(hosts.size());
        for (TopologyHost host: hosts) {
            HostEvidence evidence = host.evidence();
            for (AdbDiscovery.Evidence found: adb) {
                if (!adbMatches(host, found, macByAddress)) continue;
                String model = evidence.model().isEmpty() ? found.model() : evidence.model();
                String name = evidence.announcedName().isEmpty() ? found.name() : evidence.announcedName();
                evidence = evidence.withAdb(evidence.adbConnect() || found.connect(),
                        evidence.adbPairing() || found.pairing(), evidence.adbLegacy() || found.legacy(), model, name);
            }
            enriched.add(evidence.equals(host.evidence()) ? host
                    : new TopologyHost(host.ip(), host.mac(), host.router(), host.v6(), host.v6Local(), evidence));
        }
        return List.copyOf(enriched);
    }

    private static boolean adbMatches(TopologyHost host, AdbDiscovery.Evidence evidence,
                                      Map<String, String> macByAddress) {
        if (evidence == null || !evidence.android()) return false;
        for (String address: evidence.addresses()) {
            if (IpTools.sameIp(address, host.ip()) || IpTools.sameIp(address, host.v6())
                    || IpTools.sameIp(address, host.v6Local())) return true;
            String mac = macByAddress.get(IpTools.stripZone(address));
            if (mac != null && host.mac() != null && mac.equalsIgnoreCase(host.mac())) return true;
        }
        return false;
    }

    // TODAS LAS DIRECCIONES DEL ADAPTADOR ACTIVO DEFINEN EL LIMITE DE CONFIANZA PARA LOS VECINOS; NO LA TABLA DE TRAZAS
    private static List<OnLink> localLinks(String localV4) {
        if (!IpTools.isPrivate(localV4) || IpTools.isCgnat(localV4)) return List.of();
        for (IphlpAdapter a: Iphlp.adapters()) {
            if (!a.up()) continue;
            boolean ownsLocal = false;
            for (IphlpUnicast u: a.unicastV4())
                if (localV4.equals(u.ip())) {
                    ownsLocal = true;
                    break;
                }
            if (!ownsLocal) continue;
            List<OnLink> out = new ArrayList<>();
            for (IphlpUnicast u: a.unicastV4()) {
                OnLink link = new OnLink(a.ifIndex(), u.ip(), u.prefix());
                if (link.trusted()) out.add(link);
            }
            return List.copyOf(out);
        }
        return List.of();
    }

    private static OnLink activeLink(List<OnLink> links, String localV4) {
        if (links == null) return null;
        for (OnLink link: links) if (link.address().equals(localV4)) return link;
        return null;
    }

    private static boolean onLocalLink(Iphlp.Neighbor neighbor, List<OnLink> links) {
        if (!validNeighbor(neighbor) || links == null) return false;
        for (OnLink link: links)
            if (neighbor.ifIndex() == link.ifIndex() && link.trusted() && link.contains(neighbor.ip())) return true;
        return false;
    }

    private static boolean onLocalAddress(String ip, List<OnLink> links) {
        if (links == null) return false;
        for (OnLink link: links) if (link.trusted() && link.contains(ip)) return true;
        return false;
    }

    // EL SEGMENTO DE BARRIDO ES EL /24 QUE CONTIENE AL EQUIPO SI LA RED ON-LINK ES MAYOR; PARA /25-/32 ES EL PREFIJO REAL
    private static boolean sameScanSegment(String ip, OnLink active) {
        if (active.prefix() >= 24) return active.contains(ip);
        return IpTools.block24(active.address()).equals(IpTools.block24(ip));
    }

    private static String scanCidr(OnLink active) {
        long local = IpTools.v4Int(active.address());
        int prefix = active.prefix() < 24 ? 24 : active.prefix();
        long mask = IpTools.maskOf(prefix);
        return formatV4(local & mask) + '/' + prefix;
    }

    static List<String> scanIps(OnLink active) {
        long local = IpTools.v4Int(active.address());
        int prefix = active.prefix();
        long start, end;
        if (prefix < 24) {
            start = local & IpTools.maskOf(24);
            end = start + MAX_SWEEP_HOSTS + 1L;
            start++;
            end--;
        } else {
            long mask = IpTools.maskOf(prefix);
            start = local & mask;
            end = start | (~mask & 0xFFFFFFFFL);
            if (prefix < 31) {
                start++;
                end--;
            }
        }
        List<String> out = new ArrayList<>((int) Math.min(MAX_SWEEP_HOSTS, Math.max(0, end - start + 1)));
        for (long ip = start; ip <= end && out.size() < MAX_SWEEP_HOSTS; ip++) out.add(formatV4(ip));
        return out;
    }

    private static String formatV4(long ip) {
        return ((ip >>> 24) & 0xFF) + "." + ((ip >>> 16) & 0xFF) + "." + ((ip >>> 8) & 0xFF) + "." + (ip & 0xFF);
    }

    // NOMBRE DE EQUIPO LOCAL, OUI Y TITULO HTTP DEL GATEWAY: SOLO SE CONSULTA HTTP UNA VEZ CADA DIEZ MINUTOS Y SOLO AL GATEWAY RFC1918
    private static String routerLabel(String fallback, String ip, String mac, boolean allowHttp, String source, int ifIndex, Settings config) {
        if (!IpTools.isPrivate(ip) || IpTools.isCgnat(ip)) return fallback;
        String key = ifIndex + "|" + source + '|' + ip + '|' + mac;
        String[] hit = ROUTER_LABEL_CACHE.get(key);
        long now = System.currentTimeMillis();
        if (allowHttp && hit != null && now < Long.parseLong(hit[1])) return mergeRouterLabel(fallback, hit[0]);
        String hostname = "";
        if (allowHttp) {
            AdapterFacts.Snapshot facts = AdapterFacts.capture();
            AdapterFacts.Nic nic = facts.nics().stream().filter(candidate -> candidate.ifIndex() == ifIndex).findFirst().orElse(null);
            hostname = HostIdentity.resolve("router|" + NetworkDiagnosis.context(facts), nic, ip, mac, config);
        }
        String vendor = mac == null || mac.isBlank() ? "" : Oui.vendor(mac);
        String landing = allowHttp ? routerLandingName(ip, source, config.timing(ROUTER_HTTP_TIMEOUT)) : "";
        String evidence = usefulRouterName(landing) ? landing : usefulRouterName(hostname) ? hostname : compactVendor(vendor);
        if (allowHttp) ROUTER_LABEL_CACHE.put(key, new String[]{evidence, Long.toString(now + ROUTER_NAME_TTL_MS)});
        return mergeRouterLabel(fallback, evidence);
    }

    static String mergeRouterLabel(String fallback, String evidence) {
        if (!usefulRouterName(evidence)) return fallback;
        return "Router".equals(fallback) ? evidence : fallback + " · " + evidence;
    }

    static String titleFromLanding(String page) {
        if (page == null || page.isBlank()) return "";
        Matcher title = HTML_TITLE.matcher(page);
        if (!title.find()) return "";
        String clean = title.group(1).replaceAll("(?is)<[^>]+>", " ")
                .replace("&nbsp;", " ").replace("&amp;", "&").replaceAll("\\s+", " ").trim();
        return usefulRouterName(clean) ? clean : "";
    }

    static String routerLandingName(String ip, String source, int timeoutMs) {
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        ExecutorService reader = Executors.newVirtualThreadPerTaskExecutor();
        try (HttpClient http = HttpClient.newBuilder().localAddress(IpTools.parseIp(source)).connectTimeout(Duration.ofMillis(timeoutMs)).build()) {
            HttpResponse<InputStream> response = http.send(Http.request("http://" + ip + '/')
                    .timeout(Duration.ofMillis(timeoutMs)).GET().build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream body = response.body()) {
                if (response.statusCode() < 200 || response.statusCode() >= 300 || body == null) return "";
                Future<byte[]> page = reader.submit(() -> body.readNBytes(ROUTER_PAGE_CAP));
                try {
                    byte[] bytes = page.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                    return titleFromLanding(new String(bytes, StandardCharsets.UTF_8));
                } finally {
                    page.cancel(true);
                }
            }
        } catch (IOException | InterruptedException | RuntimeException | TimeoutException | ExecutionException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return "";
        } finally {
            reader.shutdownNow();
        }
    }

    private static String compactVendor(String vendor) {
        if (vendor == null || vendor.isBlank()) return "";
        String clean = vendor.replaceAll("\\s+", " ").trim();
        return clean.length() <= 42 ? clean : clean.substring(0, 42).trim();
    }

    private static boolean usefulRouterName(String value) {
        if (value == null || value.isBlank()) return false;
        String clean = value.trim();
        if (clean.length() < 3 || clean.length() > 80 || clean.chars().anyMatch(c -> Character.isISOControl(c)
                || Character.getType(c) == Character.FORMAT)) return false;
        String lower = clean.toLowerCase();
        return !lower.equals("router") && !lower.equals("login") && !lower.equals("home") && !lower.equals("dashboard")
                && !lower.equals("administration") && !lower.equals("wireless router");
    }

    private static String macOf(List<TopologyHost> hosts, String ip) {
        if (hosts == null || ip == null) return "";
        for (TopologyHost host: hosts) if (ip.equals(host.ip())) return host.mac();
        return "";
    }

    // SOLICITUD DE VECINOS v6: UN ECO A ff02::1 EN LA INTERFAZ ACTIVA PUEBLA LA TABLA NDP CON LOS LINK-LOCAL DE LA LAN.
    // BEST-EFFORT Y ASINCRONA: SIN v6 O SIN INTERFAZ NO HACE NADA; LAS RESPUESTAS LLEGAN MIENTRAS CORRE EL BARRIDO v4
    private static void warmV6(IphlpAdapter adapter, int timeoutMs) {
        if (!IcmpEcho.available() || adapter == null) return;
        int scope = v6IfIndex(adapter, adapter.ifIndex());
        if (scope <= 0) return;
        try {
            byte[] all = new byte[16];
            all[0] = (byte) 0xFF;
            all[1] = 0x02;
            all[15] = 0x01;   // ff02::1 — TODOS LOS NODOS DEL ENLACE
            InetAddress dst = Inet6Address.getByAddress(null, all, scope);
            InetAddress src = linkLocalSource(adapter, scope);
            // HILO DEDICADO, NO LA POZA DEL BARRIDO v4 (QUE LO ENCOLARIA TRAS 254 PINGS): ASI NDP SE PUEBLA MIENTRAS CORRE EL BARRIDO
            Thread t = new Thread(() -> {
                if (src == null) IcmpEcho.probe(dst, 1, timeoutMs);
                else IcmpEcho.probe(src, dst, 1, timeoutMs);
            }, "nexus-v6-warm");
            t.setDaemon(true);
            t.start();
        } catch (UnknownHostException e) {
            LOGGER.debug(IT, "v6 neighbor solicitation failed", e);
        }
    }

    private static InetAddress linkLocalSource(IphlpAdapter adapter, int scope) throws UnknownHostException {
        for (IphlpUnicast address: adapter.unicastV6()) {
            InetAddress parsed = IpTools.parseIp(address.ip());
            if (parsed instanceof Inet6Address v6 && v6.isLinkLocalAddress())
                return Inet6Address.getByAddress(null, v6.getAddress(), scope);
        }
        return null;
    }

    // ===================== BARRIDO PARALELO =====================

    // TODAS LAS SONDAS USAN EL ORIGEN EXPLICITO; UNA CANCELACION DESCARTA LA RONDA COMPLETA.
    static List<String> pingAll(String source, List<String> ips, EchoProbe probe, ExecutorService pool, int timeoutMs) {
        List<Future<String>> futures = new ArrayList<>(ips.size());
        List<String> live = new ArrayList<>();
        try {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            InetAddress origin = InetAddress.getByName(source);
            for (String ip: ips)
                futures.add(pool.submit(() -> {
                    InetAddress destination = InetAddress.getByName(ip);
                    IcmpEcho.Reply reply = probe.probe(origin, destination, 128, timeoutMs);
                    return reply != null && reply.reached() && destination.equals(reply.from()) ? ip : null;
                }));
            for (Future<String> future: futures) {
                String ip = future.get();
                if (ip != null) live.add(ip);
            }
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            return List.copyOf(live);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CancellationException("Topology sweep interrupted");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof CancellationException cancelled) throw cancelled;
            throw new IllegalStateException("Topology sweep failed", e);
        } catch (IOException e) {
            throw new IllegalStateException("Topology sweep failed", e);
        } finally {
            for (Future<String> future: futures) if (!future.isDone()) future.cancel(true);
        }
    }

    // WSD Y WS-MAN CONFIRMAN WINDOWS QUE BLOQUEA ICMP; NO SE ENVIA DATO DE APLICACION NI SE PRUEBAN MAS PUERTOS.
    static List<String> tcpAll(String source, List<String> ips, TcpProbe probe, ExecutorService pool, int timeoutMs) {
        List<Future<String>> futures = new ArrayList<>(ips.size());
        List<String> live = new ArrayList<>();
        try {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            InetAddress origin = InetAddress.getByName(source);
            for (String ip: ips)
                futures.add(pool.submit(() -> {
                    InetAddress destination = InetAddress.getByName(ip);
                    return probe.probe(origin, destination, UPSTREAM_TCP_PORTS, timeoutMs) ? ip : null;
                }));
            for (Future<String> future: futures) {
                String ip = future.get();
                if (ip != null) live.add(ip);
            }
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            return List.copyOf(live);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CancellationException("Topology TCP sweep interrupted");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof CancellationException cancelled) throw cancelled;
            throw new IllegalStateException("Topology TCP sweep failed", e);
        } catch (IOException e) {
            throw new IllegalStateException("Topology TCP sweep failed", e);
        } finally {
            for (Future<String> future: futures) if (!future.isDone()) future.cancel(true);
        }
    }

    static boolean tcpConnect(InetAddress source, InetAddress destination, int[] ports, int timeout) {
        boolean acquired = false;
        List<SocketChannel> channels = new ArrayList<>();
        try {
            TCP_WINDOWS.acquire(); acquired = true;
            long deadline = System.nanoTime() + timeout * 1_000_000L;
            try (Selector selector = Selector.open()) {
                // LOS PUERTOS COMPARTEN UN PRESUPUESTO POR HOST; 16 GRUPOS LIMITAN LOS SOCKETS SIMULTÁNEOS.
                for (int port: ports) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    try {
                        SocketChannel channel = SocketChannel.open();
                        channels.add(channel);
                        channel.configureBlocking(false);
                        channel.bind(new InetSocketAddress(source, 0));
                        if (channel.connect(new InetSocketAddress(destination, port))) return true;
                        channel.register(selector, SelectionKey.OP_CONNECT);
                    } catch (IOException unavailable) { /* OTRO SERVICIO DEL MISMO EQUIPO PUEDE RESPONDER. */ }
                }
                while (!selector.keys().isEmpty() && System.nanoTime() < deadline) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    selector.select(Math.max(1, Math.min(50, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()))));
                    for (var iterator = selector.selectedKeys().iterator(); iterator.hasNext();) {
                        SelectionKey key = iterator.next(); iterator.remove();
                        SocketChannel channel = (SocketChannel) key.channel();
                        try { if (channel.finishConnect()) return true; }
                        catch (IOException refused) { key.cancel(); channel.close(); }
                    }
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt(); throw new CancellationException("Topology TCP sweep interrupted");
        } catch (IOException unavailable) { return false; }
        finally {
            for (SocketChannel channel: channels) try { channel.close(); } catch (IOException ignored) {}
            if (acquired) TCP_WINDOWS.release();
        }
        return false;
    }

    // ===================== DHCP SECUNDARIO / DOBLE NAT =====================

    // EMITE CADA POOL SECUNDARIO COMO RAMA; EL SET EVITA DUPLICARLA CUANDO UN NIC TIENE VARIAS DIRECCIONES ON-LINK
    private static int emitSecondaryPools(String localV4, String gateway, List<OnLink> links, IphlpAdapter adapter,
                                          List<AdbDiscovery.Evidence> adb,
                                          int branchOrder,
                                          Set<String> emitted, Consumer<TopologySubnet> onSubnet, Settings settings) {
        List<SecondaryPool> found = secondaryPools(localV4, gateway, links, Iphlp.neighbors());
        if (found.isEmpty()) return branchOrder;
        List<Iphlp.Neighbor> neigh = Iphlp.neighbors();
        OnLink active = activeLink(links, localV4);
        int v6IfIndex = active == null ? 0 : v6IfIndex(adapter, active.ifIndex());
        Map<String, String[]> v6 = active == null ? new LinkedHashMap<>() : v6ByMac(v6IfIndex, neigh);
        if (active != null) addLocalV6(v6, adapter);
        Map<String, HostEvidence.Ipv6Source> v6Evidence = validateEui64(adapter, v6, Diagnostics::echo,
                Iphlp::resolveNeighbor, ThreadTool.sweep(), settings.timing(DEVICE_ICMP_TIMEOUT));
        found.sort((a, b) -> IpTools.compareV4(a.routerIp(), b.routerIp()));
        for (SecondaryPool p: found) {
            if (!emitted.add(p.prefix())) continue;
            String blk = IpTools.block24(p.routerIp());
            List<TopologyHost> hosts = new ArrayList<>();
            hosts.add(host(p.routerIp(), p.routerMac(), true, v6, v6Evidence));
            for (Iphlp.Neighbor n: neigh) {
                if (onLocalLink(n, links) && IpTools.block24(n.ip()).equals(blk) && !n.ip().equals(p.routerIp())) {
                    hosts.add(host(n.ip(), n.mac(), false, v6, v6Evidence));
                }
            }
            hosts.sort((first, second) -> IpTools.compareV4(first.ip(), second.ip()));
            hosts = new ArrayList<>(applyAdb(hosts, adb, adapter, neigh));
            String label = routerLabel("Router (DHCP " + (branchOrder + 1) + ")", p.routerIp(), p.routerMac(), false,
                    localV4, active == null ? -1 : active.ifIndex(), settings);
            String parent = active == null ? "" : "lan:" + active.ifIndex() + ':' + scanCidr(active);
            onSubnet.accept(new TopologySubnet("secondary:" + (active == null ? 0 : active.ifIndex()) + ':' + p.prefix(),
                    parent, p.prefix(), label, Kind.SECONDARY_ROUTER,
                    Layout.BRANCH, branchOrder++, hosts,
                    "Vecinos observados en la misma interfaz; no se determinaron la conexión del router ni la integridad del descubrimiento.", ""));
        }
        return branchOrder;
    }

}
