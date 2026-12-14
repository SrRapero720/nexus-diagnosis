package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Anchor;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Neighbor;
import mx.nexus.diagnosis.data.Oui;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.SecondaryPool;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Segment.Kind;
import mx.nexus.diagnosis.data.Segment.Layout;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.BoundedCache;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Ras;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.*;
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
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.config.NexusConfig.TRACE;
import static mx.nexus.diagnosis.config.NexusConfig.VPN;

/** Descubrimiento de topología sin privilegios: barre un segmento IPv4 on-link y conserva una cadena solo cuando cada nodo es localmente verificable. */
public final class Topology {
    private static final Marker IT = MarkerManager.getMarker(Topology.class.getSimpleName());
    private static final int MAX_SWEEP_HOSTS = 254;
    private static final int MAX_UPSTREAM_WINDOWS = 8;
    // ECO DE SEGUNDA OPORTUNIDAD A UN EQUIPO CONOCIDO: LOS CLIENTES WI-FI EN AHORRO DE ENERGIA MIDIERON 300-1350 MS
    private static final int KNOWN_ECHO_MS = 1_500;
    private static final int ROUTER_PAGE_CAP = 16 * 1024;
    private static final int[] UPSTREAM_TCP_PORTS = {80, 443, 631, 5357, 5985, 8006, 5001};
    // ESPERA POR SONDA DE LA TRAZA DE TRANSITO VPN: SEIS TTL MUDOS DEBEN CABER EN EL PRESUPUESTO DE LA RONDA
    private static final int TRANSIT_HOP_MS = 1000;
    private static final Semaphore TCP_WINDOWS = new Semaphore(16);
    // CUPO DE LOS BARRIDOS SOBRE EL ABANICO COMPARTIDO: 64 ECOS EN VUELO RECORREN UN /24 EN ~4 TIEMPOS DE ESPERA
    private static final ExecutorService SWEEP = Threads.fanout(64);
    private static final long ROUTER_NAME_TTL_MS = 10 * 60_000L;
    private static final Pattern HTML_TITLE = Pattern.compile("(?is)<title[^>]*>(.*?)</title>");
    private static final BoundedCache<String, String[]> ROUTER_LABEL_CACHE = new BoundedCache<>(1024);

    private Topology() {}

    /** Vacía la caché de etiquetas de routers. */
    public static void invalidateNames() {
        ROUTER_LABEL_CACHE.clear();
    }

    /** Inventaría los dispositivos de las rutas que descubre el validador WAN. */
    public static List<Segment> discoverUpstream(BooleanSupplier current, List<Segment> retained) {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Adapter> adapters = snapshot.nics();
        List<Route> routes = snapshot.routes();
        List<Adapter> physical = adapters.stream().filter(adapter -> adapter.up() && adapter.physical()).toList();
        List<Segment> subnets = new ArrayList<>();
        List<Wan.Connection> connections = WanValidator.connections();
        for (Wan.Connection connection: connections) {
            if (!Diagnostics.selectedGuid().isBlank() && !connection.adapterId().equalsIgnoreCase(Diagnostics.selectedGuid())) continue;
            requireCurrent(current);
            Adapter owner = adapter(adapters, connection.ifIndex());
            Ip local = connection.source();
            if (owner == null || owner.category() == Adapter.Category.TUNNEL
                    || connections.stream().filter(other -> other.source().equals(local)).count() != 1) continue;
            List<Segment> nodes = retained.stream().filter(node -> node.interfaceIndex() == connection.ifIndex()
                    && node.id().startsWith("path:")).toList();
            List<Segment> scanned = scanUpstream(local, connection.gateway(), nodes, physical,
                    (source, destination, ttl, timeout) -> { requireCurrent(current); return IcmpEcho.probe(source, destination, ttl, timeout); },
                    (source, destination, timeout) -> { requireCurrent(current); return IcmpEcho.route(source, destination, timeout); },
                    (source, destination, port, timeout) -> { requireCurrent(current); return tcpConnect(source, destination, port, timeout); },
                    SWEEP, LAN.icmpMs, LAN.tcpMs);
            requireCurrent(current);
            if (WanValidator.connections().contains(connection))
                subnets.addAll(withLocalMacs(scanned, connection, owner.physical() ? networks(owner) : List.of(), Iphlp.neighbors()));
        }
        subnets.addAll(discoverVpns(adapters, routes, retained, current));
        return List.copyOf(subnets);
    }

    private static void requireCurrent(BooleanSupplier current) {
        if (!current.getAsBoolean() || Thread.currentThread().isInterrupted())
            throw new CancellationException("WAN discovery interrupted");
    }

    // SOLO LAS REDES DECLARADAS O ENRUTADAS, LA LAN INFERIDA DEL TUNEL Y LOS TRAMOS CPE PRIVADOS OBSERVADOS SON VENTANAS.
    private static List<Segment> discoverVpns(List<Adapter> adapters, List<Route> routes,
                                              List<Segment> retained, BooleanSupplier current) {
        List<Segment> result = new ArrayList<>();
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Ras.Connection> connections = Ras.connections();
        for (Adapter vpn: adapters) {
            if (!vpn.up() || vpn.category() != Adapter.Category.TUNNEL) continue;
            Ras.Connection connection = connections.stream().filter(item -> item.name().equalsIgnoreCase(vpn.friendly())).findFirst().orElse(null);
            Adapter carrier = connection == null ? null : adapter(adapters, NetworkMap.carrier(snapshot, connection));
            // LA INTERFAZ DE PRUEBAS TAMBIEN CUBRE LA VPN QUE VIAJA ENCAPSULADA POR ELLA: SU PORTADORA ES ESA MISMA SALIDA
            String selected = Diagnostics.selectedGuid();
            if (!selected.isBlank() && !vpn.guid().equalsIgnoreCase(selected) && (carrier == null || !carrier.guid().equalsIgnoreCase(selected))) continue;
            requireCurrent(current);
            result.addAll(discoverVpnV6(vpn, routes, retained, current));
            if (vpn.unicastV4().isEmpty()) continue;
            Ip source = vpn.localV4();
            if (source == null) continue;
            List<Future<List<Hop>>> pending = new ArrayList<>();
            Future<List<Hop>> transport = null;
            if (carrier != null && connection.remoteEndpoint() != null) {
                Ip origin = carrier.localV4();
                transport = Threads.fanout().submit(() -> traceFrom(origin, connection.remoteEndpoint(), TRACE.maxHops, current));
            }
            long deadline = System.nanoTime() + LAN.wanTraceBudgetMs * 1_000_000L;
            try {
                if (transport != null) pending.add(transport);
                for (Future<List<Hop>> task: pending) {
                    requireCurrent(current);
                    try {
                        List<Hop> hops = task.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                        for (Hop hop: hops) if (hop.ok())
                            result.add(new Segment("transport:" + vpn.ifIndex() + ':' + vpn.guid() + ':' + hop.n(), "", hop.ip(),
                                    "Salto " + hop.n(), Kind.TRANSIT, Layout.CHAIN, hop.n(), List.of(), "Tránsito exterior VPN; " + hop.ms(), ""));
                    } catch (ExecutionException | TimeoutException unavailable) { task.cancel(true); }
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt(); throw new CancellationException("VPN trace interrupted");
            } finally {
                for (Future<?> task: pending) task.cancel(true);
                if (transport != null) transport.cancel(true);
            }
            List<Segment> plans = vpnPlans(vpn, routes, VPN.cidrs(), retained, connection);
            for (Segment plan: plans.stream().limit(MAX_UPSTREAM_WINDOWS).toList()) {
                requireCurrent(current);
                Prefix network = plan.network();
                // UN CPE SIN MASCARA CONOCIDA SE CONSERVA COMO EVIDENCIA DE RUTA; SU BLOQUE PRIVADO NO SE SONDEA
                if (network == null) { result.add(plan); continue; }
                if (plans.stream().filter(other -> network.equals(other.network())).count() > 1) {
                    result.add(new Segment(plan.id(), plan.parentId(), plan.anchor(), plan.label(), plan.kind(), plan.layout(),
                            plan.order(), plan.devices().stream().filter(Device::router).toList(),
                            "Ventana compartida por varias rutas; no se atribuyen dispositivos sin poder seleccionar la salida.", plan.detail()));
                    continue;
                }
                List<Ip> targets = scanIps(window(network.network(), network.length())).stream().filter(ip -> !ip.equals(source)).toList();
                List<Ip> echo = pingAll(source, targets, (origin, destination, ttl, timeout) -> {
                    requireCurrent(current); return IcmpEcho.probe(origin, destination, ttl, timeout);
                }, SWEEP, LAN.icmpMs);
                Set<Ip> live = new LinkedHashSet<>(echo);
                live.addAll(tcpAll(source, targets.stream().filter(ip -> !live.contains(ip)).toList(),
                        (origin, destination, port, timeout) -> {
                            requireCurrent(current); return tcpConnect(origin, destination, port, timeout);
                        }, SWEEP, LAN.tcpMs));
                Ip detail = Ip.parse(plan.detail());
                Ip router = plan.router() != null ? plan.router() : detail != null && !detail.v6() ? detail : null;
                List<Neighbor> neighbors = Iphlp.neighbors();
                Map<Mac, Ip[]> v6 = v6ByMac(vpn.index(true), neighbors);
                // UNA MAC SOLO SE ATRIBUYE SI EL VECINO ESTA EN UNA RED DIRECTA DEL TUNEL; LA DE UN SALTO REMOTO SERIA DEL ROUTER
                List<Device> hosts = live.stream().sorted().map(ip -> {
                    Mac mac = neighbors.stream().filter(neighbor -> neighbor.ifIndex() == vpn.ifIndex()
                            && neighbor.ip().equals(ip) && neighbor.reliable()
                            && vpn.unicastV4().stream().anyMatch(address -> address.prefixLength() < 32 && address.network().contains(ip)))
                            .map(Neighbor::mac).findFirst().orElse(null);
                    return host(ip, mac, ip.equals(router), v6, Map.of());
                }).toList();
                String base = plan.kind() == Kind.WAN ? "Ventana CPE /24 de una ruta del validador WAN; máscara remota sin confirmar." : plan.coverage();
                String coverage = base + " " + targets.size() + " destinos sondeados desde " + source + ". "
                        + "La MAC remota no se deduce de ARP local. " + (hosts.isEmpty() ? "Sin respuesta en esta ronda; se conserva la red observada." : "");
                result.add(new Segment(plan.id(), plan.parentId(), plan.anchor(), plan.label(), plan.kind(), plan.layout(),
                        plan.order(), hosts, coverage, plan.detail()));
            }
        }
        return List.copyOf(result);
    }

    // IPV6 SOLO SONDEA DESTINOS CONOCIDOS: /128, VECINOS Y HOSTS RETENIDOS; NUNCA ENUMERA UN /64.
    private static List<Segment> discoverVpnV6(Adapter vpn, List<Route> routes, List<Segment> retained,
                                               BooleanSupplier current) {
        if (vpn.unicastV6().isEmpty() || vpn.ipv6IfIndex() <= 0) return List.of();
        List<Segment> plans = vpnV6Plans(vpn, routes, VPN.cidrs(), retained, Iphlp.neighbors());
        List<Segment> result = new ArrayList<>();
        Adapter.Snapshot facts = AdapterFacts.capture();
        for (Segment plan: plans) {
            List<Device> live = new ArrayList<>();
            List<Future<Device>> probes = new ArrayList<>();
            try {
                for (Device host: plan.devices()) probes.add(SWEEP.submit(() -> {
                    requireCurrent(current);
                    InetAddress target = host.ip().zoned(vpn.ipv6IfIndex()).inet();
                    Diagnostics.Source origin = Diagnostics.source(facts, target, vpn.ifIndex());
                    IcmpEcho.Reply reply = Diagnostics.echo(origin.interfaceIndex(), origin.address(), target, 128, LAN.icmpMs);
                    if (reply.reached()) return host;
                    if (tcpConnect(origin.address(), target, UPSTREAM_TCP_PORTS, LAN.tcpMs)) return host;
                    return null;
                }));
                for (Future<Device> probe: probes) {
                    try { Device host = probe.get(); if (host != null) live.add(host); }
                    catch (ExecutionException unavailable) { LOGGER.debug(IT, "VPN IPv6 target unavailable", unavailable.getCause()); }
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt(); throw new CancellationException("VPN IPv6 discovery interrupted");
            } finally { for (Future<?> probe: probes) probe.cancel(true); }
            result.add(new Segment(plan.id(), plan.parentId(), plan.anchor(), plan.label(), plan.kind(), plan.layout(),
                    plan.order(), live, plan.coverage(), plan.detail()));
        }
        return List.copyOf(result);
    }

    static List<Segment> vpnV6Plans(Adapter vpn, List<Route> routes, List<Prefix> declared,
                                    List<Segment> retained, List<Neighbor> neighbors) {
        String root = "vpn:" + vpn.ifIndex() + ':' + vpn.guid();
        Set<Ip> targets = new LinkedHashSet<>();
        List<Prefix> prefixes = new ArrayList<>();
        for (Prefix prefix: declared) if (prefix.network().v6()) {
            prefixes.add(prefix);
            if (prefix.length() == 128) targets.add(prefix.network());
        }
        for (Route route: routes) if (route.ifIndex() == vpn.ipv6IfIndex() && !route.loopback() && route.v6()
                && route.destination().length() > 0 && route.destination().network().scope() != Ip.Scope.MULTICAST) {
            prefixes.add(route.destination());
            if (route.destination().length() == 128) targets.add(route.destination().network());
        }
        for (Neighbor neighbor: neighbors) if (neighbor.ifIndex() == vpn.ipv6IfIndex()
                && neighbor.ip().v6() && neighbor.reliable()) targets.add(neighbor.ip());
        for (Segment node: retained) if (node.id().startsWith(root + ":net:"))
            for (Device host: node.devices()) if (host.ip().v6()) targets.add(host.ip());
        Map<Prefix, List<Device>> windows = new LinkedHashMap<>();
        for (Ip ip: targets.stream().limit(MAX_SWEEP_HOSTS).toList()) {
            Ip.Scope scope = ip.scope();
            if (scope == Ip.Scope.UNSPECIFIED || scope == Ip.Scope.MULTICAST || scope == Ip.Scope.LOOPBACK
                    || vpn.unicastV6().stream().anyMatch(local -> local.ip().same(ip))) continue;
            Prefix prefix = prefixes.stream().filter(item -> item.contains(ip)).max(Comparator.comparingInt(Prefix::length))
                    .orElse(new Prefix(ip, 128));
            if (!windows.containsKey(prefix) && windows.size() >= MAX_UPSTREAM_WINDOWS) continue;
            Mac mac = neighbors.stream().filter(neighbor -> neighbor.ifIndex() == vpn.ipv6IfIndex()
                    && neighbor.ip().same(ip) && neighbor.reliable()).map(Neighbor::mac).findFirst().orElse(null);
            boolean link = scope == Ip.Scope.LINK;
            windows.computeIfAbsent(prefix, ignored -> new ArrayList<>()).add(new Device(ip, mac, false,
                    link ? null : ip, link ? ip : null));
        }
        List<Segment> plans = new ArrayList<>();
        for (var window: windows.entrySet()) plans.add(new Segment(root + ":net:" + window.getKey(), root,
                window.getKey(), "IPv6 VPN", Kind.LAN, Layout.BRANCH, 20 + plans.size(), window.getValue(),
                "Destinos IPv6 conocidos; no se enumera el prefijo. La ausencia de respuesta no confirma desconexión.", ""));
        return List.copyOf(plans);
    }

    static List<Segment> vpnPlans(Adapter vpn, List<Route> routes, List<Prefix> declaredNetworks,
                                  List<Segment> retained, Ras.Connection connection) {
        Ip peerIp = connection == null ? null : connection.peerIp();
        String root = "vpn:" + vpn.ifIndex() + ':' + vpn.guid();
        Ip source = vpn.localV4();
        // CADA VENTANA DE BARRIDO GUARDA LA RED DECLARADA, ENRUTADA, ASIGNADA O INFERIDA QUE LA ORIGINO
        Map<Prefix, Prefix> windows = new LinkedHashMap<>();
        for (Prefix network: declaredNetworks)
            if (!network.network().v6()) windows.put(window(network.network(), network.length()), network);
        // UNA RUTA /32 HACIA EL PROPIO ORIGEN O AL EXTREMO PPP NO DESCRIBE UNA RED REMOTA
        for (Route route: routes) {
            Prefix destination = route.destination();
            if (route.ifIndex() != vpn.ifIndex() || destination.length() < 8 || route.loopback() || route.v6()
                    || destination.network().scope() != Ip.Scope.PRIVATE
                    || destination.length() == 32 && (destination.network().same(source) || destination.network().same(peerIp))) continue;
            windows.put(window(destination.network(), destination.length()), destination);
        }
        // LAS VPN COMO TAILSCALE ASIGNAN DESDE EL ESPACIO CGNAT: SU RED INTERNA TAMBIEN ES UNA VENTANA VALIDA
        for (AssignedIp ip: vpn.unicastV4()) if (ip.prefixLength() >= 8 && ip.prefixLength() < 32 && ip.ip().scope().internal())
            windows.put(window(ip.ip(), ip.prefixLength()), ip.network());
        Prefix inferred = vpnWindow(vpn, connection, routes);
        boolean guessed = inferred != null && windows.putIfAbsent(inferred, inferred) == null;
        List<Segment> plans = new ArrayList<>();
        for (var entry: windows.entrySet()) {
            Prefix window = entry.getKey(), network = entry.getValue();
            Ip access = network.contains(vpn.gatewayV4()) ? vpn.gatewayV4()
                    : vpn.dnsV4().stream().filter(network::contains).findFirst().orElse(null);
            plans.add(new Segment(root + ":net:" + window, root, window, "LAN VPN", Kind.LAN, Layout.BRANCH, 10 + plans.size(), List.of(),
                    guessed && window.equals(inferred) ? "Ventana /24 inferida de la dirección " + source + " que asigna la VPN; máscara remota sin confirmar."
                            : "Red remota declarada " + window + ".", access == null ? window.text() : access.text()));
        }
        for (Segment node: retained) {
            if (node.interfaceIndex() != vpn.ifIndex() || node.kind() != Kind.WAN) continue;
            // EL NUCLEO ENTREGA LA VENTANA, SU IDENTIDAD Y SU PADRE; EL INVENTARIO NO REDESCUBRE LA WAN. UN CPE ANCLADO
            // EN SU DIRECCION (SIN MASCARA) SE CONSERVA COMO EVIDENCIA DE RUTA Y NO ABRE UNA VENTANA
            Prefix network = node.network();
            if (network == null ? !(node.anchor() instanceof Ip) : !Prefix.HOME.contains(network.network()) && !windows.containsKey(network)) continue;
            plans.add(node);
        }
        return List.copyOf(plans);
    }

    // UNA VPN QUE ASIGNA UNA /32 PRIVADA SIN DECLARAR SU RED (L2TP O PPTP CON SALIDA POR EL TUNEL) ENTREGA UNA DIRECCION DE
    // SU LAN REMOTA: SU /24 ES LA VENTANA SI UNA RUTA DEL TUNEL LA CUBRE, PORQUE STRONG HOST ATA AHI LAS SONDAS DE ESE ORIGEN
    static Prefix vpnWindow(Adapter vpn, Ras.Connection connection, List<Route> routes) {
        Ip source = vpn.localV4();
        // SOLO LAS VPN DE WINDOWS (RAS) ENLAZAN SITIOS: EL /32 DE UN PROVEEDOR WIREGUARD NO ES UNA LAN REMOTA
        if (connection == null || source == null || source.scope() != Ip.Scope.PRIVATE
                || vpn.unicastV4().stream().noneMatch(address -> address.ip().same(source) && address.prefixLength() == 32)) return null;
        Prefix window = window(source, 24);
        return routes.stream().anyMatch(route -> route.ifIndex() == vpn.ifIndex() && !route.loopback() && !route.v6()
                && route.destination().length() <= 24 && route.destination().contains(window.network())
                && !(route.isDefault() && vpn.defaultV4Disabled())) ? window : null;
    }

    // TRAZA ICMP ATADA AL ORIGEN DEL ADAPTADOR (NO A LA RUTA POR DEFECTO); EL DESTINO YA ES LITERAL Y NO SE RESUELVE
    // NOMBRE, Y CADA SALTO COMPRUEBA QUE EL MAPA SIGA VIGENTE ANTES DE SEGUIR SONDEANDO
    private static List<Hop> traceFrom(Ip source, Ip target, int maxHops, BooleanSupplier current) {
        List<Hop> hops = new ArrayList<>();
        if (source == null || target == null || source.v6() != target.v6()) return List.of();
        InetAddress origin = source.inet(), destination = target.inet();
        try {
            // EL TRANSITO CABE EN EL PRESUPUESTO DE LA RONDA: LA ESPERA LARGA DE LA TRAZA PRINCIPAL NO APLICA AQUI
            Traceroute.trace(target.text(), maxHops, false, false, Math.min(TIMEOUTS.traceHopMs, TRANSIT_HOP_MS), snapshot -> {
                requireCurrent(current);
                hops.clear();
                hops.addAll(snapshot);
            }, (host, v6) -> destination, (address, ttl, timeout) -> {
                requireCurrent(current); return IcmpEcho.probe(origin, address, ttl, timeout);
            }, ip -> "");
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (IOException error) { LOGGER.debug(IT, "Source-bound topology trace failed", error); }
        return List.copyOf(hops);
    }

    // CONSERVA UN TERMINAL PRIVADO 10/8 O 172.16/12 SOLO JUNTO A UN TRAMO CLIENTE YA CONFIRMADO.
    private static List<Ip> customerPath(Ip gateway, List<Ip> hops, List<Prefix> networks) {
        List<Ip> visible = planUpstream(gateway, hops, networks).visible().stream().map(Segment::router).toList();
        Ip last = visible.isEmpty() ? gateway : visible.getLast();
        int gatewayIndex = -1;
        if (visible.isEmpty() && gateway != null) {
            gatewayIndex = hops.indexOf(gateway);
            if (gatewayIndex < 0) return List.of();
        }
        boolean after = false;
        for (int index = 0; index < hops.size(); index++) {
            Ip ip = hops.get(index);
            if (visible.isEmpty() && index < gatewayIndex) continue;
            if (ip.equals(last)) {
                after = true;
                continue;
            }
            if (after && ip.scope() != Ip.Scope.PRIVATE) break;
            if (after && unknownPrivate(ip, networks)) {
                List<Ip> result = new ArrayList<>(visible);
                if (visible.isEmpty()) result.add(gateway);
                result.add(ip);
                return List.copyOf(result);
            }
        }
        return visible.isEmpty() ? List.of() : visible;
    }

    // RFC 1918 FUERA DE 192.168/16 Y DE TODA RED PROPIA: UN TRAMO PRIVADO DEL OPERADOR O UN CPE AUN SIN IDENTIFICAR
    private static boolean unknownPrivate(Ip ip, List<Prefix> networks) {
        return ip != null && ip.scope() == Ip.Scope.PRIVATE && !ip.v6() && !Prefix.HOME.contains(ip)
                && networks.stream().noneMatch(network -> network.contains(ip));
    }

    // UN PREFIJO COMÚN SIGUE SIENDO CADENA; SOLO LA DIVERGENCIA GENERA RAMAS WAN INDEPENDIENTES. network ES LA RED
    // ON-LINK DE LA CONEXION QUE CONTIENE SU ORIGEN; SIN ELLA LAS RUTAS NO TIENEN UNA LAN DE PARTIDA
    static List<Segment> planPaths(Wan.Connection connection, List<List<Ip>> paths, Prefix network) {
        Ip local = connection.source();
        if (network == null || !network.contains(local) || local.scope() != Ip.Scope.PRIVATE || network.length() == 0) return List.of();
        String root = "lan:" + connection.ifIndex() + ':' + window(local, network.length());
        String scope = connection.routeScope();
        Ip gateway = connection.gateway();
        Map<String, Ip> ips = new LinkedHashMap<>();
        Map<String, String> parents = new LinkedHashMap<>();
        Map<String, Set<String>> children = new LinkedHashMap<>();
        Map<String, Set<String>> routeChildren = new LinkedHashMap<>();
        Set<String> unknownKeys = new HashSet<>();
        List<Prefix> own = List.of(network);
        List<List<Ip>> routes = new ArrayList<>();
        for (List<Ip> path: paths) {
            String parent = "";
            List<Ip> route = customerPath(gateway, path, own);
            if (!route.isEmpty() && route.getFirst().equals(gateway))
                route = route.subList(1, route.size());
            routes.add(route);
            Ip unknown = !route.isEmpty() && unknownPrivate(route.getLast(), own) ? route.getLast() : null;
            for (Ip ip: route) {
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
        for (List<Ip> route: routes) {
            String parent = "";
            for (Ip ip: route) {
                String key = parent + '/' + ip;
                if (unknownKeys.contains(key) && !eligibleUnknown.contains(key)) break;
                ips.put(key, ip);
                parents.put(key, parent);
                // LOS HERMANOS SE ORDENAN POR SU IP, NO POR EL TEXTO DE LA RUTA
                children.computeIfAbsent(parent, ignored -> new TreeSet<>(Comparator.comparing(ips::get))).add(key);
                parent = key;
            }
        }
        List<Segment> out = new ArrayList<>();
        Deque<String> pending = new ArrayDeque<>(children.getOrDefault("", Set.of()));
        while (!pending.isEmpty()) {
            String key = pending.removeFirst(), parent = parents.get(key);
            Ip ip = ips.get(key);
            List<String> siblings = new ArrayList<>(children.get(parent));
            boolean fork = siblings.size() > 1;
            Set<String> next = children.getOrDefault(key, Set.of());
            boolean unknown = eligibleUnknown.contains(key);
            Kind kind = unknown || fork ? Kind.WAN : next.isEmpty() ? Kind.ONT : Kind.UPSTREAM_ROUTER;
            String label = fork ? "WAN " + siblings.indexOf(key) : next.isEmpty() ? "ONT" : "Router " + (key.split("/").length);
            // UN TRAMO SIN MASCARA CONOCIDA SE ANCLA EN SU ROUTER; UNO ON-LINK USA SU RED Y EL RESTO SU VENTANA /24
            Anchor anchor = unknown ? ip : network.contains(ip) ? network : window(ip, 24);
            String coverage = unknown
                    ? "Tramo privado observado en dos pasadas; no se verificó la pertenencia del CPE ni su máscara. No se sondeó el bloque privado."
                    : "Ruta privada repetida en las dos pasadas de la traza del validador WAN; WAN n identifica una ruta observada, no un puerto físico. "
                            + "Su IP pública solo se muestra si el mismo flujo UDP la confirmó; no se asocia a una MAC remota.";
            out.add(new Segment(scope + key, parent.isEmpty() ? root : scope + parent, anchor, label,
                    kind, fork ? Layout.BRANCH : Layout.CHAIN, out.size() + 1,
                    List.of(new Device(ip, null, true, null, null)), coverage, ""));
            pending.addAll(next);
        }
        return List.copyOf(out);
    }

    // networks SON LAS REDES ON-LINK DE LA CONEXION: SOLO SUS VECINOS APORTAN UNA MAC OBSERVADA EN EL ENLACE LOCAL
    static List<Segment> withLocalMacs(List<Segment> nodes, Wan.Connection connection,
                                       List<Prefix> networks, List<Neighbor> neighbors) {
        Map<Ip, Mac> macs = new HashMap<>();
        for (Neighbor neighbor: neighbors)
            if (onLocalLink(neighbor, connection.ifIndex(), networks)) macs.put(neighbor.ip(), neighbor.mac());
        Ip gateway = connection.gateway();
        Mac gatewayMac = gateway == null ? null : macs.get(gateway);
        List<Segment> out = new ArrayList<>();
        for (Segment node: nodes) {
            List<Device> hosts = new ArrayList<>();
            boolean related = false;
            for (Device host: node.devices()) {
                Mac mac = macs.get(host.ip());
                // MISMOS CUATRO PRIMEROS OCTETOS QUE LA MAC DEL ROUTER: SUELE SER OTRA INTERFAZ DEL MISMO FABRICANTE/EQUIPO
                related |= gatewayMac != null && mac != null && gatewayMac.unicast() && mac.unicast() && !gatewayMac.equals(mac)
                        && gatewayMac.value() >>> 16 == mac.value() >>> 16;
                hosts.add(new Device(host.ip(), mac, host.router(), host.v6(), host.v6Local(), host.evidence()));
            }
            String detail = node.coverage() + " Las MAC solo se muestran si fueron observadas en el enlace local; proxy ARP puede ocultar al equipo real.";
            if (related) detail += " Hay una MAC con los mismos primeros cuatro octetos que el router: indicio de familia, no identidad confirmada.";
            out.add(new Segment(node.id(), node.parentId(), node.anchor(), node.label(), node.kind(),
                    node.layout(), node.order(), hosts, detail, node.detail()));
        }
        return List.copyOf(out);
    }

    // UNA SUBRED IPV4 PRIVADA DE UN NIC FISICO (SU DIRECCION active); primary SOLO EN LA RED DE LA IPV4 LOCAL DEL PRIMARIO.
    record LocalNetwork(Adapter adapter, AssignedIp active, boolean primary, int order) {
        Prefix window() {
            return Topology.window(active.ip(), active.prefixLength());
        }
    }

    // RESULTADO PURO DEL FILTRADO DE LA TRAZA: LOS ROUTERS VISIBLES DEL CLIENTE Y LA EVIDENCIA DEL OPERADOR, AUN SIN ASN
    record UpstreamPlan(List<Segment> visible, TopologyUpstream evidence) {}

    /**
     * Barre todas las subredes privadas on-link de NICs físicos, la primaria sigue la ruta por defecto y las demás son ramas.
     * {@code schedule} decide qué direcciones sondea cada ronda. Entre pasos consulta {@code current} para detener una ronda
     * suspendida o con otra interfaz de pruebas.
     */
    public static void discoverAll(Consumer<Segment> onSubnet, BooleanSupplier current, SweepSchedule schedule) {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        schedule.context(AdapterFacts.context(snapshot));
        List<LocalNetwork> networks = localNetworks(snapshot);
        List<String> networkIds = networkIds(networks);
        Set<Prefix> emitted = new HashSet<>();
        Set<Integer> warmed = new HashSet<>();
        Map<Integer, List<MobileDiscovery.Evidence>> mobilesByInterface = new LinkedHashMap<>();
        int branchOrder = 1;
        for (int i = 0; i < networks.size(); i++) {
            LocalNetwork network = networks.get(i);
            Adapter adapter = network.adapter();
            Prefix window = network.window();
            emitted.add(window);
            if (!Diagnostics.selectedGuid().isBlank() && !adapter.guid().equalsIgnoreCase(Diagnostics.selectedGuid())) continue;
            requireCurrent(current);
            List<MobileDiscovery.Evidence> mobiles = mobilesByInterface.computeIfAbsent(adapter.ifIndex(), ignored ->
                    MobileDiscovery.discover(adapter, LAN.mobileMs));
            // CACHE NDP CALIENTE: SOLICITA VECINOS v6 ANTES DEL BARRIDO PARA QUE v6ByMac TENGA DATOS QUE CORRELAR POR MAC
            if (warmed.add(adapter.ifIndex())) warmV6(adapter, LAN.icmpMs);
            requireCurrent(current);
            List<Device> hosts = applyMobile(sweep(network, networkIds.get(i), mobiles, schedule), mobiles, adapter, Iphlp.neighbors());
            requireCurrent(current);
            onSubnet.accept(new Segment(networkIds.get(i), "", window, localLabel(network, hosts),
                    network.primary() ? Kind.PRIMARY_DHCP : Kind.SECONDARY_ROUTER, network.primary() ? Layout.CHAIN : Layout.BRANCH,
                    network.primary() ? 0 : branchOrder++, hosts,
                    "Ventana de sondeo del enlace local " + window + "; ICMP, vecinos válidos de la misma interfaz, "
                            + "validación GUA EUI-64 y anuncios mDNS y SSDP no intrusivos. El descubrimiento es incompleto.", ""));
        }
        // LAS REDES FISICAS OBSERVADAS GANAN A UNA HEURISTICA DE DOBLE NAT: ASI NO SE ETIQUETA COMO DHCP 2 UN SEGUNDO NIC REAL
        for (LocalNetwork network: networks) {
            if (!emitted.contains(network.window())) continue;
            Adapter adapter = network.adapter();
            if (!Diagnostics.selectedGuid().isBlank() && !adapter.guid().equalsIgnoreCase(Diagnostics.selectedGuid())) continue;
            requireCurrent(current);
            branchOrder = emitSecondaryPools(network, mobilesByInterface.getOrDefault(adapter.ifIndex(), List.of()), branchOrder,
                    emitted, onSubnet);
        }
        for (Segment vpn: vpnConnections(snapshot.nics())) onSubnet.accept(vpn);
    }

    // UN GATEWAY RFC 1918 DE LA PROPIA RED NOMBRA EL TRAMO POR SU ROUTER; SIN EL, EL TRAMO ES LA LAN DEL ADAPTADOR
    private static String localLabel(LocalNetwork network, List<Device> hosts) {
        Ip gateway = network.adapter().gatewayV4();
        boolean gatewayLocal = network.active().network().contains(gateway) && gateway.scope() == Ip.Scope.PRIVATE;
        Mac mac = hosts == null || gateway == null ? null
                : hosts.stream().filter(host -> gateway.equals(host.ip())).findFirst().map(Device::mac).orElse(null);
        return routerLabel(gatewayLocal ? "Router" : "LAN · " + network.adapter().name(), gateway, mac, gatewayLocal,
                network.active().ip(), network.adapter().ifIndex());
    }

    // EL TUNEL NO ES UNA LAN ETHERNET: /32 Y /128 SON ASIGNACIONES, NO VENTANAS DE BARRIDO.
    static List<Segment> vpnConnections(List<Adapter> adapters) {
        List<Segment> connections = new ArrayList<>();
        for (Adapter adapter: adapters) {
            if (!adapter.up() || adapter.category() != Adapter.Category.TUNNEL) continue;
            List<Device> hosts = new ArrayList<>();
            Ip global = null, local = null;
            for (AssignedIp address: adapter.unicastV6()) {
                if (address.ip().global()) global = address.ip();
                else local = address.ip();
            }
            for (AssignedIp address: adapter.unicastV4())
                hosts.add(new Device(address.ip(), adapter.mac(), false, global, local));
            if (hosts.isEmpty() && global != null) hosts.add(new Device(global, adapter.mac(), false, global, local));
            if (hosts.isEmpty()) continue;
            connections.add(new Segment("vpn:" + adapter.ifIndex() + ':' + adapter.guid(), "", null,
                    "VPN · " + adapter.friendly(), Kind.VPN, Layout.CHAIN, connections.size() + 100,
                    hosts, "Asignaciones locales del túnel; las IP públicas y Multi-WAN se validan por conexión en el panel de adaptadores.", ""));
        }
        return List.copyOf(connections);
    }

    private static Adapter adapter(List<Adapter> adapters, int ifIndex) {
        if (adapters == null) return null;
        for (Adapter adapter: adapters) if (adapter.ifIndex() == ifIndex) return adapter;
        return null;
    }

    // CLASIFICACION PURA: LAS REDES DEL PRIMARIO DE LA CAPTURA VAN PRIMERO Y LA DE SU IPV4 LOCAL ES LA PRIMARIA. UN
    // PRIMARIO SIN RED PRIVADA BARRIBLE (CGNAT O PUBLICA) DEJA A LAS DEMAS COMO RAMAS, NUNCA COMO PRIMARIAS
    static List<LocalNetwork> localNetworks(Adapter.Snapshot snapshot) {
        if (snapshot == null) return List.of();
        Adapter primary = snapshot.primary();
        Ip local = primary == null ? null : primary.localV4();
        List<LocalNetwork> unsorted = new ArrayList<>();
        for (Adapter adapter: snapshot.nics()) {
            if (!adapter.up() || !adapter.physical()) continue;
            Set<Prefix> segments = new HashSet<>();
            for (AssignedIp active: adapter.unicastV4())
                if (trusted(active) && segments.add(window(active.ip(), active.prefixLength())))
                    unsorted.add(new LocalNetwork(adapter, active, false, 0));
        }
        unsorted.sort(Comparator.comparing((LocalNetwork network) -> !network.adapter().equals(primary))
                .thenComparing(network -> !network.active().ip().equals(local))
                .thenComparingInt(network -> network.adapter().ifIndex()).thenComparing(network -> network.active().ip()));
        List<LocalNetwork> out = new ArrayList<>(unsorted.size());
        for (int i = 0; i < unsorted.size(); i++) {
            LocalNetwork network = unsorted.get(i);
            out.add(new LocalNetwork(network.adapter(), network.active(), i == 0 && network.adapter().equals(primary), i));
        }
        return List.copyOf(out);
    }

    // DOS NICS PUEDEN USAR EL MISMO CIDR/GATEWAY (P. EJ. ETHERNET Y WIFI EN ROUTERS 192.168.0.1): EL ID DEBE CONSERVAR AMBOS
    static List<String> networkIds(List<LocalNetwork> networks) {
        if (networks == null || networks.isEmpty()) return List.of();
        List<String> ids = new ArrayList<>(networks.size());
        for (LocalNetwork network: networks) ids.add("lan:" + network.adapter().ifIndex() + ':' + network.window());
        return List.copyOf(ids);
    }

    // DETECTA ROUTERS SECUNDARIOS OBSERVADOS DIRECTAMENTE EN LA LAN (DOBLE NAT). UNA MISMA MAC EN DOS /24 ON-LINK ES LA
    // EVIDENCIA DE SUS PATAS LAN/WAN; SOLO VECINOS DE REDES ON-LINK ACTIVAS, NUNCA SE SONDEAN BLOQUES AJENOS
    static List<SecondaryPool> secondaryPools(Adapter adapter, AssignedIp active, List<Neighbor> neigh) {
        if (!trusted(active) || neigh == null || neigh.isEmpty()) return List.of();
        List<Prefix> networks = networks(adapter);
        Prefix segment = window(active.ip(), active.prefixLength());

        // AGRUPA SOLO VECINOS PRIVADOS ON-LINK POR MAC: DOS /24 VISTOS CON LA MISMA MAC ES EVIDENCIA DE UN ROUTER MULTI-HOMED
        Map<Mac, List<Ip>> macToIps = new LinkedHashMap<>();
        for (Neighbor n: neigh) {
            if (!onLocalLink(n, adapter.ifIndex(), networks) || n.ip().v6() || n.ip().scope() != Ip.Scope.PRIVATE) continue;
            macToIps.computeIfAbsent(n.mac(), k -> new ArrayList<>()).add(n.ip());
        }

        Map<Prefix, SecondaryPool> pools = new LinkedHashMap<>();
        // MISMA MAC EN >=2 /24: LA PATA FUERA DEL SEGMENTO QUE CONTIENE AL EQUIPO ES LA PUERTA DEL POOL SECUNDARIO
        for (Map.Entry<Mac, List<Ip>> e: macToIps.entrySet()) {
            Set<Prefix> blocks = new HashSet<>();
            for (Ip ip: e.getValue()) blocks.add(new Prefix(ip, 24));
            if (blocks.size() < 2) continue;
            for (Ip ip: e.getValue())
                if (!segment.contains(ip)) pools.putIfAbsent(new Prefix(ip, 24), new SecondaryPool(new Prefix(ip, 24), ip, e.getKey()));
        }
        return new ArrayList<>(pools.values());
    }

    /** Construye y emite solo la cadena local por encima del gateway a partir de los saltos de un traceroute (IPs en orden de TTL). */
    public static TopologyUpstream emitUpstream(Ip localV4, Ip gateway, List<Ip> hopIps,
                                                Consumer<Segment> onSubnet) {
        UpstreamPlan plan = planUpstream(gateway, hopIps, localNetworks(localV4));
        for (Segment node: plan.visible()) onSubnet.accept(node);
        // ASN DEL PRIMER SALTO PUBLICO (CACHEADO): ALIMENTA EL CRITERIO CGNAT (c), PERO ESE SALTO NO SE PINTA COMO EQUIPO LOCAL
        TopologyUpstream evidence = plan.evidence();
        Asn egressAsn = evidence.egress() == null ? null : IdentityProbe.asnOf(evidence.egress());
        return new TopologyUpstream(evidence.egress(), evidence.cgnat(), evidence.privateLevels(), egressAsn, evidence.reasons());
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
        Iphlp.NeighborResolution resolve(int ifIndex, Ip ip);
    }

    private record V6Candidate(Mac mac, Ip ip) {}

    // adapters SON LOS NICS FISICOS ACTIVOS: EL QUE TIENE localV4 ORIGINA LA CADENA Y LOS DEMAS NO SON PARTE DE ELLA
    static List<Segment> scanUpstream(Ip localV4, Ip gateway, List<Segment> nodes,
                                      List<Adapter> adapters, EchoProbe probe, RouteProbe routeProbe,
                                      TcpProbe tcpProbe, ExecutorService pool, int icmpTimeoutMs, int tcpTimeoutMs) {
        List<Segment> ordered = nodes.stream().filter(node -> node.kind() == Kind.UPSTREAM_ROUTER
                        || node.kind() == Kind.ONT || node.kind() == Kind.WAN)
                .sorted(Comparator.comparingInt(Segment::order)).toList();
        if (ordered.isEmpty()) return List.of();
        Adapter source = adapters.stream().filter(adapter -> adapter.unicastV4().stream()
                .anyMatch(address -> trusted(address) && address.ip().equals(localV4))).findFirst().orElse(null);
        if (source == null) throw new IllegalArgumentException("Missing trusted source interface");
        List<Prefix> own = networks(source);
        List<Prefix> others = adapters.stream().filter(adapter -> adapter.ifIndex() != source.ifIndex())
                .flatMap(adapter -> networks(adapter).stream()).toList();
        Map<String, Segment> byId = new HashMap<>();
        for (Segment node: ordered) byId.put(node.id(), node);
        Set<String> allowed = new HashSet<>();
        // CADA RAMA VALIDA SUS ANCESTROS; UNA FRONTERA PRIVADA NO INVALIDA LAS RUTAS HERMANAS.
        for (Segment node: ordered) {
            Deque<Ip> path = new ArrayDeque<>();
            Set<String> seen = new HashSet<>();
            for (Segment cursor = node; cursor != null && seen.add(cursor.id()); cursor = byId.get(cursor.parentId()))
                if (cursor.router() != null) path.addFirst(cursor.router());
            Ip hop = node.router();
            if (hop != null && planUpstream(gateway, List.copyOf(path), own).visible().stream()
                    .anyMatch(visible -> hop.equals(visible.router()))) allowed.add(node.id());
        }
        Set<Ip> claimed = new HashSet<>();
        Set<Ip> routers = new HashSet<>();
        for (Segment node: ordered) if (node.router() != null) routers.add(node.router());
        Map<Prefix, Set<String>> windowBranches = new HashMap<>();
        for (Segment node: ordered) {
            Segment branch = node;
            Set<String> seen = new HashSet<>();
            while (branch.kind() != Kind.WAN && byId.containsKey(branch.parentId()) && seen.add(branch.id()))
                branch = byId.get(branch.parentId());
            if (branch.kind() == Kind.WAN && node.router() != null)
                windowBranches.computeIfAbsent(new Prefix(node.router(), 24), ignored -> new HashSet<>()).add(branch.id());
        }
        // LOS BARRIDOS LOCALES YA CUBREN ESTAS IP; LAS OTRAS NIC NO SON PARTE DE ESTA CADENA.
        for (Adapter adapter: adapters) for (AssignedIp address: adapter.unicastV4())
            if (trusted(address)) claimed.addAll(scanIps(window(address.ip(), address.prefixLength())));
        List<Segment> result = new ArrayList<>();
        int windows = 0;
        for (Segment node: ordered) {
            if (Thread.currentThread().isInterrupted()) throw new CancellationException("Topology sweep interrupted");
            Ip hop = node.router();
            if (hop == null) continue;
            if (!allowed.contains(node.id())) {
                if (node.kind() == Kind.WAN && unknownPrivate(hop, own)) result.add(node);
                continue;
            }
            Prefix connected = own.stream().filter(network -> network.contains(hop))
                    .max(Comparator.comparingInt(Prefix::length)).orElse(null);
            Prefix window = window(hop, connected == null ? 24 : connected.length());
            String coverage = "Ruta observada hacia " + hop + ". "
                    + (connected == null ? "Ventana de sondeo /24 inferida " : "Ventana de sondeo de la red conectada ")
                    + window + (connected == null ? "; se desconoce la máscara remota. " : ". ")
                    + "Respuestas ICMP y sondas TCP acotadas; NAT y los firewalls aún pueden ocultar dispositivos. "
                    + "No se verificaron la MAC ni la conexión directa.";
            List<Ip> targets = new ArrayList<>();
            boolean ambiguous = windowBranches.getOrDefault(new Prefix(hop, 24), Set.of()).size() > 1;
            boolean limited = windows >= MAX_UPSTREAM_WINDOWS;
            for (Ip ip: scanIps(window)) {
                boolean otherNic = others.stream().anyMatch(network -> network.contains(ip));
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
            Map<Ip, Device> hosts = new LinkedHashMap<>();
            // LA FILA DEL ROUTER PROCEDE DE LA TRAZA; ARP REMOTO SOLO MOSTRARIA LA MAC DEL SIGUIENTE SALTO.
            hosts.put(hop, new Device(hop, null, true, null, null));
            List<Ip> recorded = ambiguous || limited ? List.of()
                    : recordedInterfaces(localV4, hop, window, routers, others, routeProbe, icmpTimeoutMs);
            for (Ip ip: recorded) hosts.put(ip, new Device(ip, null, true, null, null));
            List<Ip> echo = pingAll(localV4, targets, probe, pool, icmpTimeoutMs);
            if (!targets.isEmpty()) windows++;
            for (Ip ip: echo)
                if (!routers.contains(ip)) hosts.putIfAbsent(ip, new Device(ip, null, false, null, null));
            Set<Ip> echoed = new HashSet<>(echo);
            List<Ip> silent = targets.stream().filter(ip -> !echoed.contains(ip)).toList();
            for (Ip ip: tcpAll(localV4, silent, tcpProbe, pool, tcpTimeoutMs))
                if (!routers.contains(ip)) hosts.putIfAbsent(ip, new Device(ip, null, false, null, null));
            if (!recorded.isEmpty()) coverage += " Interfaces del router confirmadas mediante Record Route de IPv4.";
            result.add(new Segment(node.id(), node.parentId(), node.anchor(), node.label(), node.kind(), node.layout(), node.order(),
                    List.copyOf(hosts.values()), coverage + " El router se conserva desde traceroute incluso sin respuesta de eco.", node.detail()));
        }
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("Topology sweep interrupted");
        return List.copyOf(result);
    }

    // RECORD ROUTE REVELA INTERFACES QUE FILTRAN ECO DIRECTO; SOLO SE ACEPTAN LAS QUE PERTENECEN A ESTA VENTANA.
    private static List<Ip> recordedInterfaces(Ip source, Ip hop, Prefix window, Set<Ip> routers,
                                               List<Prefix> others, RouteProbe probe, int timeoutMs) {
        try {
            InetAddress destination = hop.inet();
            IcmpEcho.RouteReply reply = probe.probe(source.inet(), destination, timeoutMs);
            if (reply == null || reply.reply() == null || !reply.reply().reached()
                    || !destination.equals(reply.reply().from())) return List.of();
            Set<Ip> found = new LinkedHashSet<>();
            for (InetAddress address: reply.route()) {
                Ip ip = Ip.of(address);
                if (ip == null || ip.v6() || !window.contains(ip) || ip.equals(hop) || routers.contains(ip)
                        || ip.scope() == Ip.Scope.SHARED) continue;
                if (others.stream().noneMatch(network -> network.contains(ip))) found.add(ip);
            }
            return List.copyOf(found);
        } catch (RuntimeException e) {
            LOGGER.debug(IT, "IPv4 Record Route probe failed for {}", hop, e);
            return List.of();
        }
    }

    // CLASIFICA LA TRAZA SIN E/S PARA VERIFICAR EL ORDEN DE LA CADENA Y EL FILTRADO DE LA RED DEL OPERADOR
    static UpstreamPlan planUpstream(Ip gateway, List<Ip> hopIps, List<Prefix> networks) {
        // SALTOS ASCENDENTES: INTERNOS (RFC 1918 O CGNAT) FUERA DEL GATEWAY HASTA EL PRIMERO QUE NO LO ES (LA SALIDA)
        List<Ip> privates = new ArrayList<>();
        Ip egress = null;
        for (Ip ip: hopIps) {
            if (ip == null || ip.v6() || ip.equals(gateway)) continue;
            if (ip.scope().internal()) {
                privates.add(ip);
            } else {
                egress = ip;   // PRIMER PUBLICO = SALIDA ONT
                break;
            }
        }

        // CGNAT POR TRAZA: (a) ALGUN SALTO EN 100.64/10 O (b) >=2 CAPAS PRIVADAS. (c) LO AÑADE cgnatByAsn CON EL ASN
        EnumSet<TopologyUpstream.CgnatCriterion> reasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
        if (privates.size() >= 2) reasons.add(TopologyUpstream.CgnatCriterion.PRIVATE_LAYERS);
        for (Ip ip: privates) if (ip.scope() == Ip.Scope.SHARED) reasons.add(TopologyUpstream.CgnatCriterion.SHARED_RANGE);

        // LA CADENA ADMITE DIRECCIONES ON-LINK Y EL TRAMO 192.168/16 CONTIGUO HASTA LA ONT. EL PRIMER SALTO 10/8,
        // 172.16/12 O 100.64/10 FUERA DEL ON-LINK MARCA LA RED DEL OPERADOR; NADA POSTERIOR VUELVE AL MAPA LOCAL.
        List<Ip> local = new ArrayList<>();
        Set<Ip> seen = new HashSet<>();
        if (gateway != null) seen.add(gateway);
        boolean carrier = false;
        for (Ip ip: privates) {
            if (carrier) continue;
            if (ip.scope() == Ip.Scope.SHARED) {
                carrier = true;
                continue;
            }
            boolean customerEdge = networks.stream().anyMatch(network -> network.contains(ip)) || Prefix.HOME.contains(ip);
            if (!customerEdge) {
                carrier = true;
                continue;
            }
            if (seen.add(ip)) local.add(ip);
        }

        // LOCALES: EL ULTIMO ES LA ONT (FRONTERA CON EL ISP), LOS ANTERIORES SON ROUTERS INTERMEDIOS.
        // EL INDICE TTL ES LA FUENTE DEL ORDEN, NO EL MOMENTO EN QUE TERMINA CADA TAREA ASINCRONA.
        List<Segment> visible = new ArrayList<>(local.size());
        String gatewayText = gateway == null ? "" : gateway.text();
        int nl = local.size();
        for (int i = 0; i < nl; i++) {
            boolean ont = i == nl - 1;
            String label = ont ? "ONT" : "Router " + (i + 2);
            String id = "hop:" + gatewayText + ':' + local.get(i);
            String parentId = i == 0 ? "" : "hop:" + gatewayText + ':' + local.get(i - 1);
            visible.add(new Segment(id, parentId, local.get(i), label, ont ? Kind.ONT : Kind.UPSTREAM_ROUTER,
                    Layout.CHAIN, i + 1, List.of(new Device(local.get(i), null, true, null, null)),
                    "Router observado mediante traceroute; no se exploró la ventana de hosts.", ""));
        }
        return new UpstreamPlan(List.copyOf(visible), new TopologyUpstream(egress, !reasons.isEmpty(), privates.size(), null,
                Set.copyOf(reasons)));
    }

    /**
     * Criterio (C) de CGNAT afinado con ASN: hay CGNAT si existe al menos una capa privada sobre el gateway y el primer salto público pertenece al mismo AS que la IP pública.
     * La red del ISP arranca solo tras las capas de NAT del operador.
     */
    public static boolean cgnatByAsn(int privateLevels, Asn firstPublic, Asn publicIp) {
        return privateLevels >= 1 && firstPublic != null && publicIp != null
                && firstPublic.number() > 0 && firstPublic.number() == publicIp.number();
    }

    // BARRIDO PING ACOTADO AL SEGMENTO ON-LINK DEL EQUIPO (UNA RED /16 NO DISPARA 65 MIL ECOS). CADA ECO A UNA DIRECCION
    // SIN RESOLVER CUESTA HASTA TRES DIFUSIONES ARP: schedule SOLO DEJA PASAR LO CONOCIDO, LAS PISTAS Y UN CUPO DE MUDAS
    private static List<Device> sweep(LocalNetwork network, String id, List<MobileDiscovery.Evidence> mobiles, SweepSchedule schedule) {
        int timeoutMs = LAN.icmpMs;
        Adapter adapter = network.adapter();
        Ip local = network.active().ip(), gateway = adapter.gatewayV4();
        Prefix window = network.window();
        // PISTAS DE PRESENCIA SIN SONDEAR: EL GATEWAY, LOS VECINOS QUE ARP YA RESOLVIO Y LAS IP QUE ANUNCIARON mDNS O SSDP
        final Set<Ip> hints = new HashSet<>();
        if (gateway != null) hints.add(gateway);
        for (final Neighbor neighbor: Iphlp.neighbors())
            if (neighbor.ifIndex() == adapter.ifIndex()) hints.add(neighbor.ip().identity());
        for (final MobileDiscovery.Evidence evidence: mobiles)
            for (final Ip ip: evidence.addresses()) hints.add(ip.identity());
        final List<Ip> addresses = scanIps(window);
        final SweepSchedule.Round round = schedule.plan(id, addresses, hints, System.nanoTime() / 1_000_000L);
        final List<Ip> targets = round.all();
        final List<Ip> live = new ArrayList<>(pingAll(local, targets, Diagnostics::echo, SWEEP, timeoutMs));
        // SEGUNDA OPORTUNIDAD PARA LO CONOCIDO QUE CALLO SIN ARP VIGENTE: UN CLIENTE WI-FI EN AHORRO DE ENERGIA TARDA MAS
        final Set<Ip> resolved = new HashSet<>();
        for (final Neighbor neighbor: Iphlp.neighbors())
            if (localScanNeighbor(neighbor, adapter.ifIndex(), window)) resolved.add(neighbor.ip());
        final List<Ip> late = round.known().stream().filter(ip -> !live.contains(ip) && !resolved.contains(ip)).toList();
        if (!late.isEmpty()) live.addAll(pingAll(local, late, Diagnostics::echo, SWEEP, Math.max(timeoutMs, KNOWN_ECHO_MS)));
        Map<Ip, Mac> arp = new LinkedHashMap<>();
        List<Neighbor> neighbors = Iphlp.neighbors();
        for (Neighbor neighbor: neighbors)
            if (localScanNeighbor(neighbor, adapter.ifIndex(), window)) arp.putIfAbsent(neighbor.ip(), neighbor.mac());
        // EL HOST LOCAL NO APARECE COMO VECINO ARP; SU MAC PERMITE CORRELACIONAR SUS PROPIAS IPv6.
        if (adapter.mac() != null) arp.putIfAbsent(local, adapter.mac());
        Map<Mac, Ip[]> v6 = v6ByMac(adapter.index(true), neighbors);
        addLocalV6(v6, adapter);
        Map<Mac, HostEvidence.Ipv6Source> v6Evidence = validateEui64(adapter, v6, Diagnostics::echo,
                Iphlp::resolveNeighbor, SWEEP, timeoutMs);
        List<Device> hosts = new ArrayList<>();
        boolean gatewayLocal = network.active().network().contains(gateway) && gateway.scope() == Ip.Scope.PRIVATE;
        boolean hasGw = false;
        final List<Ip> observed = observedIps(live, neighbors, adapter.ifIndex(), window);
        schedule.observe(id, targets, observed, System.nanoTime() / 1_000_000L);
        LOGGER.debug(IT, "Sweep {}: {} of {} addresses probed, {} observed", id, targets.size(), addresses.size(), observed.size());
        for (Ip ip: observed) {
            boolean isGw = ip.equals(gateway);
            hasGw |= isGw;
            hosts.add(host(ip, arp.get(ip), isGw, v6, v6Evidence));
        }
        // EL GATEWAY SE INCLUYE AUNQUE NO CONTESTE AL PING
        if (gatewayLocal && !hasGw) hosts.add(0, host(gateway, arp.get(gateway), true, v6, v6Evidence));
        hosts.sort(Comparator.comparing(Device::ip));
        return hosts;
    }

    // ARP/NDP YA CONFIRMA QUE EL EQUIPO EXISTE EN EL ENLACE; NO EXIGIR ICMP EVITA OCULTAR MOVILES, IOT Y CORTAFUEGOS NUEVOS
    static List<Ip> observedIps(List<Ip> live, List<Neighbor> neighbors, int ifIndex, Prefix window) {
        Set<Ip> ips = new LinkedHashSet<>();
        if (live != null) ips.addAll(live);
        if (neighbors != null) for (Neighbor neighbor: neighbors)
            if (localScanNeighbor(neighbor, ifIndex, window)) ips.add(neighbor.ip());
        List<Ip> ordered = new ArrayList<>(ips);
        ordered.sort(null);
        return List.copyOf(ordered);
    }

    // VECINO IPV4 DE LA VENTANA DE BARRIDO EN LA MISMA INTERFAZ; EL ESPACIO CGNAT DEL OPERADOR NUNCA ES UN EQUIPO DE LA LAN
    private static boolean localScanNeighbor(Neighbor neighbor, int ifIndex, Prefix window) {
        return neighbor != null && neighbor.reliable() && neighbor.ifIndex() == ifIndex && !neighbor.ip().v6()
                && window.contains(neighbor.ip()) && neighbor.ip().scope() != Ip.Scope.SHARED;
    }

    // LA MISMA MAC E INTERFAZ UNE LA FILA v4 CON SUS IPv6: [0] GUA/ULA, [1] LINK-LOCAL.
    static Map<Mac, Ip[]> v6ByMac(int ifIndex, List<Neighbor> neighbors) {
        Map<Mac, Ip[]> map = new LinkedHashMap<>();
        if (neighbors == null) return map;
        for (Neighbor n: neighbors) {
            if (n == null || !n.reliable() || n.ifIndex() != ifIndex || !n.ip().v6()) continue;
            addV6(map, n.mac(), n.ip());
        }
        return map;
    }

    private static void addLocalV6(Map<Mac, Ip[]> map, Adapter adapter) {
        if (adapter == null || adapter.mac() == null) return;
        for (AssignedIp address: adapter.unicastV6()) addV6(map, adapter.mac(), address.ip());
    }

    // CADA MAC GUARDA DOS IPV6: [0] LA ENRUTABLE (GUA PREFERIDA SOBRE ULA) Y [1] LA LINK-LOCAL
    private static void addV6(Map<Mac, Ip[]> map, Mac mac, Ip ip) {
        if (mac == null || ip == null || !ip.v6()) return;
        Ip[] slot = map.computeIfAbsent(mac, k -> new Ip[2]);
        if (ip.scope() == Ip.Scope.LINK) {
            if (slot[1] == null) slot[1] = ip;
        } else if (ip.global()) {
            // SI ANTES LLEGO UNA ULA, UNA GUA REAL DEBE GANAR EL SLOT "PUBLICO".
            slot[0] = slot[0] == null || !slot[0].global() ? ip : slot[0];
        } else if (slot[0] == null) {
            // UNA ULA ES ENRUTABLE PERO NO PUBLICA; SE CONSERVA COMO FALLBACK SI NO HAY GUA.
            slot[0] = ip;
        }
    }

    // UN GUA INFERIDO SOLO SE PUBLICA SI EL IID COINCIDE CON LA MAC, EL ECO RESPONDE Y NDP DEVUELVE ESA MISMA MAC.
    static Map<Mac, HostEvidence.Ipv6Source> validateEui64(Adapter adapter, Map<Mac, Ip[]> v6,
                                                           EchoProbe probe, NeighborProbe neighborProbe,
                                                           ExecutorService pool, int timeoutMs) {
        Map<Mac, HostEvidence.Ipv6Source> evidence = new LinkedHashMap<>();
        if (v6 == null || v6.isEmpty()) return evidence;
        for (Map.Entry<Mac, Ip[]> entry: v6.entrySet())
            if (entry.getValue() != null && entry.getValue().length > 0 && entry.getValue()[0] != null)
                evidence.put(entry.getKey(), HostEvidence.Ipv6Source.OBSERVED);
        if (adapter != null && adapter.mac() != null) {
            Ip[] local = v6.get(adapter.mac());
            if (local != null && local.length > 0 && local[0] != null)
                evidence.put(adapter.mac(), HostEvidence.Ipv6Source.ADAPTER);
        }
        // GUA /64 PREFERIDA DEL ADAPTADOR: EL ORIGEN DESDE EL QUE SE VALIDAN LAS GUA EUI-64 DE LOS VECINOS
        AssignedIp source = adapter == null ? null : adapter.unicastV6().stream()
                .filter(address -> address.prefixLength() == 64 && address.preferred() && address.ip().global()).findFirst().orElse(null);
        if (source == null || probe == null || neighborProbe == null || pool == null) return evidence;
        InetAddress origin = source.ip().inet();
        int ifIndex = adapter.index(true);
        List<Future<V6Candidate>> futures = new ArrayList<>();
        for (Map.Entry<Mac, Ip[]> entry: v6.entrySet()) {
            Ip[] addresses = entry.getValue();
            if (addresses == null || addresses.length < 2 || addresses[0] != null && addresses[0].global()) continue;
            Ip candidate = eui64Candidate(source.ip(), source.prefixLength(), addresses[1], entry.getKey());
            if (candidate == null) continue;
            Mac mac = entry.getKey();
            futures.add(pool.submit(() -> {
                IcmpEcho.Reply reply = probe.probe(origin, candidate.inet(), 1, timeoutMs);
                if (reply == null || !reply.reached() || reply.from() == null || !candidate.same(Ip.of(reply.from()))) return null;
                Iphlp.NeighborResolution resolved = neighborProbe.resolve(ifIndex, candidate);
                return resolved != null && resolved.checked() && mac.equals(resolved.mac()) ? new V6Candidate(mac, candidate) : null;
            }));
        }
        for (Future<V6Candidate> future: futures) {
            try {
                V6Candidate candidate = future.get();
                if (candidate == null) continue;
                Ip[] addresses = v6.get(candidate.mac());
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

    // SLAAC CON EUI-64 FORMA LA IPV6 GLOBAL CON EL PREFIJO /64 DE LA RED Y LOS 64 BITS QUE DERIVA DE LA MAC; SI LA
    // LINK-LOCAL DEL VECINO USA ESE MISMO IID, SU GUA PROBABLE ES PREFIJO + IID. null SI NO SE PUEDE INFERIR
    static Ip eui64Candidate(Ip globalSource, int prefix, Ip linkLocal, Mac mac) {
        if (prefix != 64 || globalSource == null || !globalSource.v6() || !globalSource.global() || linkLocal == null
                || !linkLocal.v6() || linkLocal.scope() != Ip.Scope.LINK || mac == null || linkLocal.low() != mac.eui64()) return null;
        return new Ip(globalSource.high(), linkLocal.low(), true, 0);
    }

    private static Device host(Ip ip, Mac mac, boolean router, Map<Mac, Ip[]> v6ByMac,
                               Map<Mac, HostEvidence.Ipv6Source> evidenceByMac) {
        Ip[] v6 = mac == null ? null : v6ByMac.get(mac);
        HostEvidence.Ipv6Source source = mac == null ? HostEvidence.Ipv6Source.NONE : evidenceByMac.getOrDefault(mac,
                v6 == null || v6[0] == null ? HostEvidence.Ipv6Source.NONE : HostEvidence.Ipv6Source.OBSERVED);
        return new Device(ip, mac, router, v6 == null ? null : v6[0], v6 == null ? null : v6[1],
                HostEvidence.NONE.withIpv6(source));
    }

    // CRUZA LOS ANUNCIOS mDNS DE MOVILES CON LOS HOSTS DEL BARRIDO: SOLO AÑADE EVIDENCIA, NUNCA CREA FILAS
    static List<Device> applyMobile(List<Device> hosts, List<MobileDiscovery.Evidence> mobiles,
                                    Adapter adapter, List<Neighbor> neighbors) {
        if (hosts == null || hosts.isEmpty() || mobiles == null || mobiles.isEmpty() || adapter == null) return hosts;
        int v6Index = adapter.index(true);
        Map<Ip, Mac> macByAddress = new LinkedHashMap<>();
        if (neighbors != null) for (Neighbor neighbor: neighbors) {
            if (neighbor == null || !neighbor.reliable() || neighbor.ifIndex() != adapter.ifIndex() && neighbor.ifIndex() != v6Index)
                continue;
            macByAddress.put(neighbor.ip().identity(), neighbor.mac());
        }
        List<Device> enriched = new ArrayList<>(hosts.size());
        for (Device host: hosts) {
            HostEvidence evidence = host.evidence();
            for (MobileDiscovery.Evidence found: mobiles) {
                if (!mobileMatches(host, found, macByAddress)) continue;
                String model = evidence.model().isEmpty() ? found.model() : evidence.model();
                String name = evidence.announcedName().isEmpty() ? found.name() : evidence.announcedName();
                HostEvidence.Form form = evidence.form() != HostEvidence.Form.UNKNOWN ? evidence.form() : found.form();
                evidence = evidence.withMobile(evidence.adbConnect() || found.connect(), evidence.adbPairing() || found.pairing(),
                        evidence.adbLegacy() || found.legacy(), evidence.quickShare() || found.quickShare(),
                        evidence.apple() || found.apple(), form, model, name).withSignals(found.signals());
            }
            enriched.add(evidence.equals(host.evidence()) ? host
                    : new Device(host.ip(), host.mac(), host.router(), host.v6(), host.v6Local(), evidence));
        }
        return List.copyOf(enriched);
    }

    // EL ANUNCIO IDENTIFICA AL HOST POR CUALQUIERA DE SUS IP O POR LA MAC QUE ARP/NDP ASOCIA A ESA IP
    private static boolean mobileMatches(Device host, MobileDiscovery.Evidence evidence, Map<Ip, Mac> macByAddress) {
        if (evidence == null || !evidence.announced()) return false;
        for (Ip address: evidence.addresses()) {
            if (address.same(host.ip()) || address.same(host.v6()) || address.same(host.v6Local())) return true;
            Mac mac = macByAddress.get(address.identity());
            if (mac != null && mac.equals(host.mac())) return true;
        }
        return false;
    }

    // TODAS LAS DIRECCIONES DEL ADAPTADOR ACTIVO DEFINEN EL LIMITE DE CONFIANZA PARA LOS VECINOS; NO LA TABLA DE TRAZAS
    private static List<Prefix> localNetworks(Ip localV4) {
        if (localV4 == null || localV4.v6() || localV4.scope() != Ip.Scope.PRIVATE) return List.of();
        for (Adapter adapter: Iphlp.adapters())
            if (adapter.up() && adapter.unicastV4().stream().anyMatch(address -> address.ip().equals(localV4))) return networks(adapter);
        return List.of();
    }

    // SOLO UNA RED RFC 1918 IPV4 PUEDE BARRERSE: NUNCA EL ESPACIO CGNAT DEL OPERADOR NI UNA RED PUBLICA
    private static boolean trusted(AssignedIp address) {
        return !address.ip().v6() && address.ip().scope() == Ip.Scope.PRIVATE && address.prefixLength() > 0;
    }

    // REDES ON-LINK BARRIBLES DEL ADAPTADOR: EL EQUIPO ALCANZA SIN ROUTER A TODA SU RED; NUNCA SON SALTOS DE TRACEROUTE
    static List<Prefix> networks(Adapter adapter) {
        return adapter.unicastV4().stream().filter(Topology::trusted).map(AssignedIp::network).toList();
    }

    // VECINO CONFIABLE OBSERVADO EN LA INTERFAZ DENTRO DE UNA DE SUS REDES ON-LINK
    private static boolean onLocalLink(Neighbor neighbor, int ifIndex, List<Prefix> networks) {
        return neighbor != null && neighbor.reliable() && neighbor.ifIndex() == ifIndex
                && networks.stream().anyMatch(network -> network.contains(neighbor.ip()));
    }

    // VENTANA DE BARRIDO: EL /24 QUE CONTIENE LA DIRECCION SI SU RED ES MAYOR; PARA /25-/32 ES EL PREFIJO REAL
    static Prefix window(Ip address, int length) {
        return new Prefix(address, Math.max(24, length));
    }

    // HOSTS DE LA VENTANA SIN LA DIRECCION DE RED NI LA DIFUSION (SALVO /31 Y /32, QUE NO LAS TIENEN)
    static List<Ip> scanIps(Prefix window) {
        if (window.network().v6()) return List.of();
        long start = window.network().low(), end = window.last().low();
        if (window.length() < 31) {
            start++;
            end--;
        }
        List<Ip> out = new ArrayList<>((int) Math.min(MAX_SWEEP_HOSTS, Math.max(0, end - start + 1)));
        for (long ip = start; ip <= end && out.size() < MAX_SWEEP_HOSTS; ip++) out.add(Ip.v4(ip));
        return out;
    }

    // NOMBRE DE EQUIPO LOCAL, OUI Y TITULO HTTP DEL GATEWAY: SOLO SE CONSULTA HTTP UNA VEZ CADA DIEZ MINUTOS Y SOLO AL GATEWAY RFC1918
    private static String routerLabel(String fallback, Ip ip, Mac mac, boolean allowHttp, Ip source, int ifIndex) {
        if (ip == null || ip.v6() || ip.scope() != Ip.Scope.PRIVATE) return fallback;
        String key = ifIndex + "|" + source + '|' + ip + '|' + mac;
        String[] hit = ROUTER_LABEL_CACHE.get(key);
        long now = System.currentTimeMillis();
        if (allowHttp && hit != null && now < Long.parseLong(hit[1])) return mergeRouterLabel(fallback, hit[0]);
        String hostname = "";
        if (allowHttp) {
            Adapter.Snapshot facts = AdapterFacts.capture();
            Adapter nic = facts.nics().stream().filter(candidate -> candidate.ifIndex() == ifIndex).findFirst().orElse(null);
            hostname = HostIdentity.resolve("router|" + AdapterFacts.context(facts), nic, ip, mac);
        }
        String vendor = Oui.vendor(mac);
        String landing = allowHttp ? routerLandingName(ip, 80, source, LAN.routerHttpMs) : "";
        String clean = vendor == null ? "" : vendor.replaceAll("\\s+", " ").trim();
        String evidence = usefulRouterName(landing) ? landing : usefulRouterName(hostname) ? hostname
                : clean.length() <= 42 ? clean : clean.substring(0, 42).trim();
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

    // TITULO DE LA PAGINA DE ADMINISTRACION DEL ROUTER IPV4 PEDIDA DESDE UN ORIGEN DE SU RED; VACIO SI NO HAY UNO UTIL.
    // EL ROUTER RESPONDE EN EL 80; EL PUERTO SOLO CAMBIA EN LAS PRUEBAS CONTRA UN SERVIDOR LOCAL
    static String routerLandingName(Ip ip, int port, Ip source, int timeoutMs) {
        // EL PLAZO DE Http CIERRA EL SOCKET SI EL ROUTER SE DETIENE A MITAD DE LA PAGINA; SOLO SE LEE SU CABECERA HTML
        try (Http.Exchange page = Http.open(Http.request("http://" + ip.text() + (port == 80 ? "" : ":" + port) + '/')
                .timeout(Duration.ofMillis(timeoutMs)).GET().build(), source == null ? null : source.inet(), ip.inet(), null)) {
            if (page.statusCode() < 200 || page.statusCode() >= 300) return "";
            return titleFromLanding(new String(page.body().readNBytes(ROUTER_PAGE_CAP), StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException unavailable) {
            return "";
        }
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

    // SOLICITUD DE VECINOS v6: UN ECO A ff02::1 EN LA INTERFAZ ACTIVA PUEBLA LA TABLA NDP CON LOS LINK-LOCAL DE LA LAN.
    // BEST-EFFORT Y ASINCRONA: SIN v6 O SIN INTERFAZ NO HACE NADA; LAS RESPUESTAS LLEGAN MIENTRAS CORRE EL BARRIDO v4
    private static void warmV6(Adapter adapter, int timeoutMs) {
        if (!IcmpEcho.available() || adapter == null) return;
        int scope = adapter.index(true);
        if (scope <= 0) return;
        InetAddress dst = Ip.ALL_NODES.zoned(scope).inet();
        // LA LINK-LOCAL DEL ADAPTADOR ES EL ORIGEN CORRECTO: EL GRUPO SOLO EXISTE DENTRO DEL ENLACE
        InetAddress src = adapter.unicastV6().stream().map(AssignedIp::ip).filter(ip -> ip.scope() == Ip.Scope.LINK)
                .findFirst().map(ip -> ip.zoned(scope).inet()).orElse(null);
        // FUERA DEL CUPO DEL BARRIDO v4 (QUE LO ENCOLARIA TRAS 254 PINGS): ASI NDP SE PUEBLA MIENTRAS CORRE EL BARRIDO
        Threads.fanout().execute(() -> {
            if (src == null) IcmpEcho.probe(dst, 1, timeoutMs);
            else IcmpEcho.probe(src, dst, 1, timeoutMs);
        });
    }

    // ===================== BARRIDO PARALELO =====================

    // TODAS LAS SONDAS USAN EL ORIGEN EXPLICITO; UNA CANCELACION DESCARTA LA RONDA COMPLETA.
    static List<Ip> pingAll(Ip source, List<Ip> ips, EchoProbe probe, ExecutorService pool, int timeoutMs) {
        List<Future<Ip>> futures = new ArrayList<>(ips.size());
        List<Ip> live = new ArrayList<>();
        try {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            InetAddress origin = source.inet();
            for (Ip ip: ips)
                futures.add(pool.submit(() -> {
                    InetAddress destination = ip.inet();
                    IcmpEcho.Reply reply = probe.probe(origin, destination, 128, timeoutMs);
                    return reply != null && reply.reached() && destination.equals(reply.from()) ? ip : null;
                }));
            for (Future<Ip> future: futures) {
                Ip ip = future.get();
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
        } finally {
            for (Future<Ip> future: futures) if (!future.isDone()) future.cancel(true);
        }
    }

    // WSD Y WS-MAN CONFIRMAN WINDOWS QUE BLOQUEA ICMP; NO SE ENVIA DATO DE APLICACION NI SE PRUEBAN MAS PUERTOS.
    static List<Ip> tcpAll(Ip source, List<Ip> ips, TcpProbe probe, ExecutorService pool, int timeoutMs) {
        List<Future<Ip>> futures = new ArrayList<>(ips.size());
        List<Ip> live = new ArrayList<>();
        try {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            InetAddress origin = source.inet();
            for (Ip ip: ips)
                futures.add(pool.submit(() -> probe.probe(origin, ip.inet(), UPSTREAM_TCP_PORTS, timeoutMs) ? ip : null));
            for (Future<Ip> future: futures) {
                Ip ip = future.get();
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
        } finally {
            for (Future<Ip> future: futures) if (!future.isDone()) future.cancel(true);
        }
    }

    static boolean tcpConnect(InetAddress source, InetAddress destination, int[] ports, int timeout) {
        boolean acquired = false;
        try {
            // LOS PUERTOS COMPARTEN UN PRESUPUESTO POR HOST; 16 GRUPOS LIMITAN LOS SOCKETS SIMULTÁNEOS.
            TCP_WINDOWS.acquire(); acquired = true;
            return !openPorts(source, destination, ports, timeout, true).isEmpty();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt(); throw new CancellationException("Topology TCP sweep interrupted");
        } finally {
            if (acquired) TCP_WINDOWS.release();
        }
    }

    // CONNECT NO BLOQUEANTE A VARIOS PUERTOS DESDE UN SOLO HILO: UN SELECTOR ESPERA A TODOS A LA VEZ DENTRO DEL PLAZO.
    // first CORTA AL PRIMER PUERTO ABIERTO; SIN first DEVUELVE TODOS LOS QUE ACEPTARON
    static List<Integer> openPorts(InetAddress source, InetAddress destination, int[] ports, int timeout, boolean first) {
        List<Integer> open = new ArrayList<>();
        List<SocketChannel> channels = new ArrayList<>();
        long deadline = System.nanoTime() + timeout * 1_000_000L;
        try (Selector selector = Selector.open()) {
            for (int port: ports) {
                if (Thread.currentThread().isInterrupted()) throw new CancellationException("TCP probe interrupted");
                try {
                    SocketChannel channel = SocketChannel.open();
                    channels.add(channel);
                    channel.configureBlocking(false);
                    if (source != null) channel.bind(new InetSocketAddress(source, 0));
                    if (channel.connect(new InetSocketAddress(destination, port))) {
                        open.add(port);
                        if (first) return open;
                    } else channel.register(selector, SelectionKey.OP_CONNECT, port);
                } catch (IOException unavailable) { /* OTRO SERVICIO DEL MISMO EQUIPO PUEDE RESPONDER. */ }
            }
            while (!selector.keys().isEmpty() && System.nanoTime() < deadline) {
                if (Thread.currentThread().isInterrupted()) throw new CancellationException("TCP probe interrupted");
                selector.select(Math.max(1, Math.min(50, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()))));
                for (var iterator = selector.selectedKeys().iterator(); iterator.hasNext();) {
                    SelectionKey key = iterator.next(); iterator.remove();
                    try {
                        if (((SocketChannel) key.channel()).finishConnect()) {
                            open.add((Integer) key.attachment());
                            if (first) return open;
                            key.cancel();
                        }
                    } catch (IOException refused) { key.cancel(); }
                }
            }
        } catch (IOException unavailable) {
            return open;
        } finally {
            for (SocketChannel channel: channels) try { channel.close(); } catch (IOException ignored) {}
        }
        return open;
    }

    // ===================== DHCP SECUNDARIO / DOBLE NAT =====================

    // EMITE CADA POOL SECUNDARIO COMO RAMA; EL SET EVITA DUPLICARLA CUANDO UN NIC TIENE VARIAS DIRECCIONES ON-LINK
    private static int emitSecondaryPools(LocalNetwork network, List<MobileDiscovery.Evidence> mobiles, int branchOrder,
                                          Set<Prefix> emitted, Consumer<Segment> onSubnet) {
        Adapter adapter = network.adapter();
        List<Neighbor> neigh = Iphlp.neighbors();
        List<SecondaryPool> found = secondaryPools(adapter, network.active(), neigh);
        if (found.isEmpty()) return branchOrder;
        List<Prefix> networks = networks(adapter);
        Map<Mac, Ip[]> v6 = v6ByMac(adapter.index(true), neigh);
        addLocalV6(v6, adapter);
        Map<Mac, HostEvidence.Ipv6Source> v6Evidence = validateEui64(adapter, v6, Diagnostics::echo,
                Iphlp::resolveNeighbor, SWEEP, LAN.icmpMs);
        found.sort(Comparator.comparing(SecondaryPool::routerIp));
        for (SecondaryPool p: found) {
            if (!emitted.add(p.prefix())) continue;
            List<Device> hosts = new ArrayList<>();
            hosts.add(host(p.routerIp(), p.routerMac(), true, v6, v6Evidence));
            for (Neighbor n: neigh) {
                if (onLocalLink(n, adapter.ifIndex(), networks) && p.prefix().contains(n.ip()) && !n.ip().equals(p.routerIp())) {
                    hosts.add(host(n.ip(), n.mac(), false, v6, v6Evidence));
                }
            }
            hosts.sort(Comparator.comparing(Device::ip));
            hosts = new ArrayList<>(applyMobile(hosts, mobiles, adapter, neigh));
            String label = routerLabel("Router (DHCP " + (branchOrder + 1) + ")", p.routerIp(), p.routerMac(), false,
                    network.active().ip(), adapter.ifIndex());
            onSubnet.accept(new Segment("secondary:" + adapter.ifIndex() + ':' + p.prefix(),
                    "lan:" + adapter.ifIndex() + ':' + network.window(), p.prefix(), label, Kind.SECONDARY_ROUTER,
                    Layout.BRANCH, branchOrder++, hosts,
                    "Vecinos observados en la misma interfaz; no se determinaron la conexión del router ni la integridad del descubrimiento.", ""));
        }
        return branchOrder;
    }

}
