package com.nexus.diagnosis.net;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nexus.diagnosis.data.*;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import com.nexus.diagnosis.win.IcmpEcho;
import com.nexus.diagnosis.win.Iphlp;

/**
 * Descubrimiento de topologia sin privilegios: barre un segmento IPv4 on-link y conserva una cadena solo cuando
 * cada nodo es localmente verificable. Detecta CGNAT (RFC 6598) y el egreso publico como evidencia diagnostica
 * sin presentarlos como dispositivos de la LAN.
 */
public final class Topology {
    private static final Marker IT = MarkerManager.getMarker(Topology.class.getSimpleName());
    private static final int SWEEP_TIMEOUT = 320, MAX_SWEEP_HOSTS = 254, ROUTER_PAGE_CAP = 16 * 1024;
    private static final int IF_ETHERNET = 6, IF_WIFI = 71;
    private static final long ROUTER_NAME_TTL_MS = 10 * 60_000L;
    private static final Duration ROUTER_HTTP_TIMEOUT = Duration.ofMillis(900);
    private static final Pattern HTML_TITLE = Pattern.compile("(?is)<title[^>]*>(.*?)</title>");
    private static final Map<String, String[]> ROUTER_LABEL_CACHE = new ConcurrentHashMap<>();

    private Topology() {}

    /** Rol de cada nodo local visible en el diagrama de la cadena. */
    public enum Kind { PRIMARY_DHCP, SECONDARY_ROUTER, UPSTREAM_ROUTER, ONT }

    /** La ruta al ONT es horizontal; los DHCP secundarios son ramas verticales del router actual. */
    public enum Layout { CHAIN, BRANCH }

    /** Una red IPv4 realmente conectada a la interfaz activa, nunca un salto deducido de traceroute. */
    static record OnLink(int ifIndex, String address, int prefix) {
        boolean trusted() {
            return IpTools.v4Int(address) >= 0 && IpTools.isPrivate(address) && !IpTools.isCgnat(address)
                    && prefix > 0 && prefix <= 32;
        }

        boolean contains(String ip) {
            long candidate = IpTools.v4Int(ip), local = IpTools.v4Int(address);
            return candidate >= 0 && local >= 0 && (candidate & IpTools.maskOf(prefix)) == (local & IpTools.maskOf(prefix));
        }
    }

    /** Una subred IPv4 privada de un NIC físico, priorizada por su ruta predeterminada efectiva. */
    static record LocalNetwork(OnLink active, List<OnLink> links, String adapter, String gateway, boolean primary, int order) {}

    // RESULTADO PURO DEL FILTRADO DE LA TRAZA: LOS SALTOS DEL ISP SE CONSERVAN PARA EL VEREDICTO, NO PARA EL MAPA LOCAL
    static record UpstreamPlan(List<TopologySubnet> visible, String egress, boolean cgnat, int privateLevels,
                               Set<TopologyUpstream.CgnatCriterion> reasons) {}

    // BARRE TODAS LAS SUBREDES PRIVADAS ON-LINK DE NICS FISICOS; LA PRIMARIA SIGUE LA RUTA DEFAULT Y LAS DEMAS SON RAMAS
    public static void discoverAll(Consumer<TopologySubnet> onSubnet) {
        List<LocalNetwork> networks = localNetworks(Iphlp.adapters(), Iphlp.routes());
        List<String> networkIds = networkIds(networks);
        Set<String> emitted = new HashSet<>();
        Set<Integer> warmed = new HashSet<>();
        int branchOrder = 1;
        for (int i = 0; i < networks.size(); i++) {
            LocalNetwork network = networks.get(i);
            OnLink active = network.active();
            String cidr = scanCidr(active);
            emitted.add(cidr);
            // CACHE NDP CALIENTE: SOLICITA VECINOS v6 ANTES DEL BARRIDO PARA QUE v6ByMac TENGA DATOS QUE CORRELAR POR MAC
            if (warmed.add(active.ifIndex())) warmV6(active.address());
            List<TopologyHost> hosts = sweep(active, network.gateway());
            String mac = macOf(hosts, network.gateway());
            boolean gatewayLocal = active.contains(network.gateway()) && IpTools.isPrivate(network.gateway())
                    && !IpTools.isCgnat(network.gateway());
            String fallback = network.primary() ? "Router" : "Red local · " + network.adapter();
            String label = routerLabel(fallback, network.gateway(), mac, gatewayLocal);
            Kind kind = network.primary() ? Kind.PRIMARY_DHCP : Kind.SECONDARY_ROUTER;
            Layout layout = network.primary() ? Layout.CHAIN : Layout.BRANCH;
            int order = network.primary() ? 0 : branchOrder++;
            onSubnet.accept(new TopologySubnet(networkIds.get(i), label, kind, layout, order, hosts));
        }
        // LAS REDES FISICAS OBSERVADAS GANAN A UNA HEURISTICA DE DOBLE NAT: ASI NO SE ETIQUETA COMO DHCP 2 UN SEGUNDO NIC REAL
        for (LocalNetwork network: networks) {
            if (!emitted.contains(scanCidr(network.active()))) continue;
            branchOrder = emitSecondaryPools(network.active().address(), network.gateway(), network.links(), branchOrder, emitted, onSubnet);
        }
    }

    // CLASIFICACION PURA PARA PRUEBAS Y PARA EVITAR QUE EL ORDEN DE GetAdaptersAddresses ESCOJA UNA RED SECUNDARIA COMO ACTIVA
    static List<LocalNetwork> localNetworks(List<IphlpAdapter> adapters, List<IphlpRoute> routes) {
        List<LocalNetwork> unsorted = new ArrayList<>();
        if (adapters == null) return List.of();
        Map<Integer, Integer> interfaceMetrics = new LinkedHashMap<>();
        for (IphlpAdapter adapter: adapters) interfaceMetrics.put(adapter.ifIndex(), Math.max(0, adapter.ipv4Metric()));
        Map<Integer, Long> metrics = new LinkedHashMap<>();
        if (routes != null) for (IphlpRoute route: routes) {
            if (!route.isDefault() || route.destPrefix().indexOf(':') >= 0 || route.loopback()) continue;
            metrics.merge(route.ifIndex(), route.metric() + interfaceMetrics.getOrDefault(route.ifIndex(), 0), Math::min);
        }
        for (IphlpAdapter adapter: adapters) {
            if (!adapter.up() || adapter.ifType() != IF_ETHERNET && adapter.ifType() != IF_WIFI) continue;
            List<OnLink> links = new ArrayList<>();
            for (IphlpUnicast address: adapter.unicastV4()) {
                OnLink link = new OnLink(adapter.ifIndex(), address.ip(), address.prefix());
                if (link.trusted()) links.add(link);
            }
            if (links.isEmpty()) continue;
            String adapterName = adapter.friendly() == null || adapter.friendly().isBlank() ? adapter.description() : adapter.friendly();
            if (adapterName == null || adapterName.isBlank()) adapterName = "if " + adapter.ifIndex();
            String gateway = adapter.gatewayV4() == null ? "" : adapter.gatewayV4();
            Set<String> segments = new HashSet<>();
            for (OnLink active: links) if (segments.add(scanCidr(active)))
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
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (LocalNetwork network: networks) counts.merge(scanCidr(network.active()), 1, Integer::sum);
        List<String> ids = new ArrayList<>(networks.size());
        for (LocalNetwork network: networks) {
            String cidr = scanCidr(network.active());
            ids.add(counts.get(cidr) > 1
                    ? cidr + " · " + network.adapter() + " (if " + network.active().ifIndex() + ')'
                    : cidr);
        }
        return List.copyOf(ids);
    }

    /**
     * Detecta routers secundarios observados directamente en la LAN (doble NAT). Una misma MAC en dos /24
     * on-link es la evidencia de sus patas LAN/WAN; no se prueban bloques deducidos desde rutas del operador.
     */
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
            if (mac == null || !mac.matches("(?i)([0-9A-F]{2}:){5}[0-9A-F]{2}")
                    || "00:00:00:00:00:00".equals(mac) || "FF:FF:FF:FF:FF:FF".equalsIgnoreCase(mac)
                    || (Integer.parseInt(mac.substring(0, 2), 16) & 1) != 0) continue;
            macToIps.computeIfAbsent(mac.toUpperCase(), k -> new ArrayList<>()).add(n.ip());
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

    /**
     * Construye y emite solo la cadena local por encima del gateway a partir de los saltos de un traceroute
     * (IPs en orden de TTL). Los saltos CGNAT y el primer publico se conservan en {@link TopologyUpstream} para
     * el diagnostico de identidad, pero no son dispositivos de la LAN ni forman parte de su diagrama.
     */
    public static TopologyUpstream emitUpstream(String localV4, String gateway, List<String> hopIps, Consumer<TopologySubnet> onSubnet) {
        UpstreamPlan plan = planUpstream(gateway, hopIps, localLinks(localV4));
        for (TopologySubnet node: plan.visible()) onSubnet.accept(node);
        // ASN DEL PRIMER SALTO PUBLICO (CACHEADO): ALIMENTA EL CRITERIO CGNAT (c), PERO ESE SALTO NO SE PINTA COMO EQUIPO LOCAL
        Asn egressAsn = plan.egress() == null ? null : IdentityProbe.asnOf(plan.egress());
        return new TopologyUpstream(plan.egress(), plan.cgnat(), plan.privateLevels(), egressAsn, plan.reasons());
    }

    // CLASIFICA LA TRAZA SIN E/S PARA VERIFICAR EL ORDEN DE LA CADENA Y EL FILTRADO DE LA RED DEL OPERADOR
    static UpstreamPlan planUpstream(String gateway, List<String> hopIps, List<OnLink> links) {
        // SALTOS ASCENDENTES: PRIVADOS FUERA DEL /24 DEL GATEWAY HASTA EL PRIMER PUBLICO (LA SALIDA)
        List<String> privates = new ArrayList<>();
        String egress = null;
        for (String ip: hopIps) {
            if (ip == null || ip.isBlank() || ip.equals(gateway)) continue;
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
            visible.add(new TopologySubnet(local.get(i), label, ont ? Kind.ONT : Kind.UPSTREAM_ROUTER,
                    Layout.CHAIN, i + 1, List.of(new TopologyHost(local.get(i), "", true, "", ""))));
        }
        return new UpstreamPlan(List.copyOf(visible), egress, cgnat, p, Set.copyOf(reasons));
    }

    /**
     * Criterio (c) de CGNAT afinado con ASN: hay CGNAT si existe al menos una capa privada sobre el gateway y
     * el primer salto publico pertenece al mismo AS que la IP publica (la red del ISP arranca solo tras las
     * capas de NAT del operador). Puro, para verificarlo con datos sinteticos.
     */
    public static boolean cgnatByAsn(int privateLevels, Asn firstPublic, Asn publicIp) {
        return privateLevels >= 1 && firstPublic != null && publicIp != null
                && firstPublic.number() > 0 && firstPublic.number() == publicIp.number();
    }

    // BARRIDO PING ACOTADO AL SEGMENTO ON-LINK DEL EQUIPO; UNA RED /16 NO DISPARA 65 MIL ECOS
    private static List<TopologyHost> sweep(OnLink active, String gateway) {
        List<String> live = pingAll(scanIps(active));
        Map<String, String> arp = SystemInfo.arpMap();
        List<Iphlp.Neighbor> neighbors = Iphlp.neighbors();
        for (Iphlp.Neighbor neighbor: neighbors)
            if (localScanNeighbor(neighbor, active) && neighbor.mac() != null && !neighbor.mac().isBlank())
                arp.putIfAbsent(neighbor.ip(), neighbor.mac());
        // EL HOST LOCAL NO APARECE COMO VECINO ARP; SU MAC PERMITE CORRELACIONAR SUS PROPIAS IPv6.
        String localMac = localMac(active.ifIndex());
        if (!localMac.isBlank()) arp.putIfAbsent(active.address(), localMac);
        Map<String, String[]> v6 = v6ByMac(active.ifIndex(), neighbors);
        addLocalV6(v6, active.ifIndex());
        List<TopologyHost> hosts = new ArrayList<>();
        boolean gatewayLocal = active.contains(gateway) && IpTools.isPrivate(gateway) && !IpTools.isCgnat(gateway);
        boolean hasGw = false;
        for (String ip: observedIps(live, neighbors, active)) {
            boolean isGw = ip.equals(gateway);
            hasGw |= isGw;
            hosts.add(host(ip, arp.getOrDefault(ip, ""), isGw, v6));
        }
        // EL GATEWAY SE INCLUYE AUNQUE NO CONTESTE AL PING
        if (gatewayLocal && !hasGw) {
            hosts.add(0, host(gateway, arp.getOrDefault(gateway, ""), true, v6));
        }
        hosts.sort((first, second) -> IpTools.compareV4(first.ip(), second.ip()));
        return hosts;
    }

    // ARP/NDP YA CONFIRMA QUE EL EQUIPO EXISTE EN EL ENLACE; NO EXIGIR ICMP EVITA OCULTAR MOVILES, IOT Y CORTAFUEGOS NUEVOS
    static List<String> observedIps(List<String> live, List<Iphlp.Neighbor> neighbors, OnLink active) {
        Set<String> ips = new LinkedHashSet<>();
        if (live != null) ips.addAll(live);
        if (neighbors != null) for (Iphlp.Neighbor neighbor: neighbors)
            if (localScanNeighbor(neighbor, active)) ips.add(neighbor.ip());
        List<String> ordered = new ArrayList<>(ips);
        ordered.sort(IpTools::compareV4);
        return List.copyOf(ordered);
    }

    private static boolean localScanNeighbor(Iphlp.Neighbor neighbor, OnLink active) {
        return neighbor != null && active != null && neighbor.ifIndex() == active.ifIndex()
                && IpTools.v4Int(neighbor.ip()) >= 0 && active.contains(neighbor.ip()) && sameScanSegment(neighbor.ip(), active)
                && !IpTools.isCgnat(neighbor.ip());
    }

    // LA MISMA MAC E INTERFAZ UNE LA FILA v4 CON SUS IPv6: [0] GUA/ULA, [1] LINK-LOCAL.
    static Map<String, String[]> v6ByMac(int ifIndex, List<Iphlp.Neighbor> neighbors) {
        Map<String, String[]> map = new LinkedHashMap<>();
        if (neighbors == null) return map;
        for (Iphlp.Neighbor n: neighbors) {
            if (n == null || n.ifIndex() != ifIndex || n.mac() == null || n.mac().isBlank()) continue;
            String ip = n.ip();
            if (ip.indexOf(':') < 0) continue;
            addV6(map, n.mac(), ip);
        }
        return map;
    }

    private static void addLocalV6(Map<String, String[]> map, int ifIndex) {
        for (IphlpAdapter adapter: Iphlp.adapters()) {
            if (adapter.ifIndex() != ifIndex || adapter.mac() == null || adapter.mac().isBlank()) continue;
            for (IphlpUnicast address: adapter.unicastV6()) addV6(map, adapter.mac(), address.ip());
        }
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

    private static String localMac(int ifIndex) {
        for (IphlpAdapter adapter: Iphlp.adapters())
            if (adapter.ifIndex() == ifIndex && adapter.mac() != null) return adapter.mac();
        return "";
    }

    private static TopologyHost host(String ip, String mac, boolean router, Map<String, String[]> v6ByMac) {
        String[] v6 = mac.isEmpty() ? null : v6ByMac.get(mac.toUpperCase(Locale.ROOT));
        return new TopologyHost(ip, mac, router, v6 == null ? "" : v6[0], v6 == null ? "" : v6[1]);
    }

    // TODAS LAS DIRECCIONES DEL ADAPTADOR ACTIVO DEFINEN EL LIMITE DE CONFIANZA PARA LOS VECINOS; NO LA TABLA DE TRAZAS
    private static List<OnLink> localLinks(String localV4) {
        if (!IpTools.isPrivate(localV4) || IpTools.isCgnat(localV4)) return List.of();
        for (IphlpAdapter a: Iphlp.adapters()) {
            if (!a.up()) continue;
            boolean ownsLocal = false;
            for (IphlpUnicast u: a.unicastV4()) if (localV4.equals(u.ip())) {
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
        if (neighbor == null || links == null) return false;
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

    private static List<String> scanIps(OnLink active) {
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
    private static String routerLabel(String fallback, String ip, String mac, boolean allowHttp) {
        if (!IpTools.isPrivate(ip) || IpTools.isCgnat(ip)) return fallback;
        String[] hit = ROUTER_LABEL_CACHE.get(ip);
        long now = System.currentTimeMillis();
        if (allowHttp && hit != null && now < Long.parseLong(hit[1])) return mergeRouterLabel(fallback, hit[0]);
        String hostname = allowHttp ? LanName.of(ip) : "";
        String vendor = mac == null || mac.isBlank() ? "" : Oui.vendor(mac);
        String landing = allowHttp ? routerLandingName(ip) : "";
        String evidence = usefulRouterName(landing) ? landing : usefulRouterName(hostname) ? hostname : compactVendor(vendor);
        if (allowHttp) ROUTER_LABEL_CACHE.put(ip, new String[]{evidence, Long.toString(now + ROUTER_NAME_TTL_MS)});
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

    private static String routerLandingName(String ip) {
        try {
            HttpResponse<InputStream> response = Http.http().send(Http.request("http://" + ip + '/')
                    .timeout(ROUTER_HTTP_TIMEOUT).GET().build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream body = response.body()) {
                if (response.statusCode() < 200 || response.statusCode() >= 300 || body == null) return "";
                return titleFromLanding(new String(body.readNBytes(ROUTER_PAGE_CAP), StandardCharsets.UTF_8));
            }
        } catch (IOException | InterruptedException | RuntimeException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return "";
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
    private static void warmV6(String localV4) {
        if (!IcmpEcho.available()) return;
        int scope = v6Scope(localV4);
        if (scope <= 0) return;
        try {
            byte[] all = new byte[16];
            all[0] = (byte) 0xFF;
            all[1] = 0x02;
            all[15] = 0x01;   // ff02::1 — TODOS LOS NODOS DEL ENLACE
            InetAddress dst = Inet6Address.getByAddress(null, all, scope);
            // HILO DEDICADO, NO LA POZA DEL BARRIDO v4 (QUE LO ENCOLARIA TRAS 254 PINGS): ASI NDP SE PUEBLA MIENTRAS CORRE EL BARRIDO
            Thread t = new Thread(() -> IcmpEcho.probe(dst, 1, SWEEP_TIMEOUT), "nexus-v6-warm");
            t.setDaemon(true);
            t.start();
        } catch (UnknownHostException e) {
            LOGGER.debug(IT, "v6 neighbor solicitation failed", e);
        }
    }

    // SCOPE ID (ipv6IfIndex) DE LA INTERFAZ DUEÑA DE localV4, PARA DIRIGIR LA SOLICITUD MULTICAST AL ENLACE CORRECTO
    private static int v6Scope(String localV4) {
        for (IphlpAdapter a: Iphlp.adapters()) {
            for (IphlpUnicast u: a.unicastV4()) {
                if (u.ip().equals(localV4)) return a.ipv6IfIndex();
            }
        }
        return 0;
    }

    // ===================== BARRIDO PARALELO =====================

    // POOL DE BARRIDO COMPARTIDO (NO SE APAGA): SONDA CADA IP CON IcmpEcho.rtt
    private static List<String> pingAll(List<String> ips) {
        ExecutorService pool = ThreadTool.sweep();
        List<Future<String>> futures = new ArrayList<>(ips.size());
        for (String ip: ips) futures.add(pool.submit(() -> reachable(ip) ? ip : null));
        List<String> live = new ArrayList<>();
        for (Future<String> f: futures) {
            try {
                String ip = f.get();
                if (ip != null) live.add(ip);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (ExecutionException e) {
                LOGGER.debug(IT, "sweep probe failed", e.getCause());
            }
        }
        return live;
    }

    // ALCANCE POR ICMP NATIVO (IcmpEcho.rtt); NO isReachable, QUE MIENTE CAYENDO A TCP
    private static boolean reachable(String ip) {
        try {
            return IcmpEcho.rtt(InetAddress.getByName(ip), SWEEP_TIMEOUT) >= 0;
        } catch (IOException e) {
            return false;
        }
    }

    // ===================== DHCP SECUNDARIO / DOBLE NAT =====================

    // EMITE CADA POOL SECUNDARIO COMO RAMA; EL SET EVITA DUPLICARLA CUANDO UN NIC TIENE VARIAS DIRECCIONES ON-LINK
    private static int emitSecondaryPools(String localV4, String gateway, List<OnLink> links, int branchOrder,
                                          Set<String> emitted, Consumer<TopologySubnet> onSubnet) {
        List<SecondaryPool> found = secondaryPools(localV4, gateway, links, Iphlp.neighbors());
        if (found.isEmpty()) return branchOrder;
        List<Iphlp.Neighbor> neigh = Iphlp.neighbors();
        OnLink active = activeLink(links, localV4);
        Map<String, String[]> v6 = active == null ? new LinkedHashMap<>() : v6ByMac(active.ifIndex(), neigh);
        if (active != null) addLocalV6(v6, active.ifIndex());
        found.sort((a, b) -> IpTools.compareV4(a.routerIp(), b.routerIp()));
        for (SecondaryPool p: found) {
            if (!emitted.add(p.prefix())) continue;
            String blk = IpTools.block24(p.routerIp());
            List<TopologyHost> hosts = new ArrayList<>();
            hosts.add(host(p.routerIp(), p.routerMac(), true, v6));
            for (Iphlp.Neighbor n: neigh) {
                if (onLocalLink(n, links) && IpTools.block24(n.ip()).equals(blk) && !n.ip().equals(p.routerIp())) {
                    hosts.add(host(n.ip(), n.mac(), false, v6));
                }
            }
            hosts.sort((first, second) -> IpTools.compareV4(first.ip(), second.ip()));
            String label = routerLabel("Router (DHCP " + (branchOrder + 1) + ")", p.routerIp(), p.routerMac(), false);
            onSubnet.accept(new TopologySubnet(p.prefix(), label, Kind.SECONDARY_ROUTER,
                    Layout.BRANCH, branchOrder++, hosts));
        }
        return branchOrder;
    }

}
