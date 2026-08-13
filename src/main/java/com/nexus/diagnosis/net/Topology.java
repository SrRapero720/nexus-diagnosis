package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Descubrimiento de topologia sin privilegios: barre por ping el /24 local (subred primaria) y construye la
 * cadena ascendente a partir de un traceroute externo, etiquetando cada nodo por la frontera privado→publico
 * (routers ascendentes, ONT y salida). Detecta CGNAT (RFC 6598) por la traza y por la IP publica.
 */
public final class Topology {
    private static final Marker IT = MarkerManager.getMarker(Topology.class.getSimpleName());
    private static final int SWEEP_TIMEOUT = 320;

    private Topology() {}

    public enum Kind { PRIMARY_DHCP, SECONDARY_ROUTER, UPSTREAM_ROUTER, ONT, ONT_EGRESS }

    /** Criterio de deteccion de CGNAT (RFC 6598): rango compartido 100.64/10, capas de NAT, o AS del primer publico == AS publico. */
    public enum CgnatCriterion { SHARED_RANGE, PRIVATE_LAYERS, SAME_ASN }

    /** Un host descubierto: IPv4, MAC y sus IPv6 de la tabla NDP correlacionadas por MAC (vacias si no hay). */
    public record Host(String ip, String mac, boolean router, String v6, String v6Local) {}

    public record Subnet(String cidr, String label, Kind kind, boolean cgnat, List<Host> hosts) {}

    /**
     * Resultado de la cadena ascendente: salida WAN (primer publico), bandera CGNAT, niveles privados, el
     * ASN del primer salto publico (nullable) y los criterios de CGNAT que se cumplieron en la traza.
     */
    public record Upstream(String egress, boolean cgnat, int privateLevels, Asn egressAsn, Set<CgnatCriterion> reasons) {}

    /** Un pool DHCP secundario detectado (router propio dentro de la LAN): prefijo, router y su MAC. */
    public record SecondaryPool(String prefix, int prefixLen, String routerIp, String routerMac) {}

    // BARRE EL /24 LOCAL Y EMITE LA SUBRED PRIMARIA, LUEGO LOS POOLS DHCP SECUNDARIOS (DOBLE NAT) SI LOS HAY
    public static void discover(String localV4, String gateway, Consumer<Subnet> onSubnet) {
        String[] o = localV4 == null ? null : localV4.split("\\.");
        if (o == null || o.length != 4) return;
        String base24 = o[0] + "." + o[1] + "." + o[2];
        onSubnet.accept(new Subnet(base24 + ".0/24", "DHCP primario · puerta de enlace",
                Kind.PRIMARY_DHCP, false, sweep(base24, gateway)));
        emitSecondaryPools(localV4, gateway, onSubnet);
    }

    /**
     * Detecta routers secundarios que corren su propio DHCP dentro de la LAN (doble NAT, saturan la ONT).
     * Dos señales: una MAC que responde en varias subredes privadas (patas LAN y WAN de un router) y pools
     * privados ajenos a la subred primaria; cada candidato se confirma sondeando sus puertas tipicas (.1/.254).
     */
    public static List<SecondaryPool> secondaryPools(String localV4, String gateway) {
        List<Iphlp.Neighbor> neigh = Iphlp.neighbors();
        if (neigh.isEmpty()) return List.of();
        int primaryPrefix = primaryPrefixLen(localV4);
        long primaryNet = v4Int(localV4) & maskOf(primaryPrefix);

        // AGRUPA VECINOS PRIVADOS POR MAC (PARA EL ROUTER MULTI-HOMED) Y POR /24 AJENO (PARA POOLS DESCONOCIDOS)
        Map<String, List<String>> macToIps = new LinkedHashMap<>();
        Map<String, List<String>> foreignBlocks = new LinkedHashMap<>();
        for (Iphlp.Neighbor n: neigh) {
            if (!IpTool.isPrivate(n.ip())) continue;
            long ipv = v4Int(n.ip());
            if (ipv < 0) continue;
            macToIps.computeIfAbsent(n.mac(), k -> new ArrayList<>()).add(n.ip());
            if ((ipv & maskOf(primaryPrefix)) != primaryNet) {
                foreignBlocks.computeIfAbsent(block24(n.ip()), k -> new ArrayList<>()).add(n.ip());
            }
        }

        Map<String, SecondaryPool> pools = new LinkedHashMap<>();
        // (a) MAC MULTI-HOMED: MISMA MAC EN >=2 /24; SU PATA FUERA DE LA SUBRED PRIMARIA ES LA PUERTA DEL POOL
        for (Map.Entry<String, List<String>> e: macToIps.entrySet()) {
            Set<String> blocks = new HashSet<>();
            for (String ip: e.getValue()) blocks.add(block24(ip));
            if (blocks.size() < 2) continue;
            for (String ip: e.getValue()) {
                if ((v4Int(ip) & maskOf(primaryPrefix)) != primaryNet) {
                    pools.putIfAbsent(block24(ip), new SecondaryPool(block24(ip) + ".0/24", 24, ip, e.getKey()));
                }
            }
        }
        // (b) POOL AJENO SIN ROUTER CONOCIDO: SONDEA .1/.254 (Y LOS VECINOS DEL BLOQUE) EN EL POOL DE BARRIDO
        for (Map.Entry<String, List<String>> e: foreignBlocks.entrySet()) {
            String blk = e.getKey();
            if (pools.containsKey(blk)) continue;
            List<String> candidates = new ArrayList<>(List.of(blk + ".1", blk + ".254"));
            for (String ip: e.getValue()) if (!candidates.contains(ip)) candidates.add(ip);
            List<String> live = pingAll(candidates);
            if (live.isEmpty()) continue;
            String router = pickRouter(live, blk);
            String mac = macOf(neigh, router);
            if (mac == null) mac = macOf(Iphlp.neighbors(), router);   // EL ECO PUDO POBLAR LA CACHE ARP
            if (mac != null) pools.put(blk, new SecondaryPool(blk + ".0/24", 24, router, mac));
        }
        return new ArrayList<>(pools.values());
    }

    /**
     * Construye y emite la cadena por encima del gateway a partir de los saltos de un traceroute (IPs de los
     * saltos que respondieron, en orden de TTL). Etiqueta por la frontera privado→publico y detecta CGNAT.
     */
    public static Upstream emitUpstream(String gateway, List<String> hopIps, Consumer<Subnet> onSubnet) {
        String base24 = gwBase24(gateway);
        // SALTOS ASCENDENTES: PRIVADOS FUERA DEL /24 DEL GATEWAY HASTA EL PRIMER PUBLICO (LA SALIDA)
        List<String> privates = new ArrayList<>();
        String egress = null;
        for (String ip: hopIps) {
            if (ip == null || ip.isBlank() || ip.equals(gateway)) continue;
            if (base24 != null && ip.startsWith(base24)) continue;   // MISMO /24 QUE EL GATEWAY = LAN, NO ASCENDENTE
            if (IpTool.isPrivate(ip)) {
                privates.add(ip);
            } else {
                egress = ip;   // PRIMER PUBLICO = SALIDA ONT
                break;
            }
        }

        // CGNAT POR TRAZA: (a) ALGUN SALTO EN 100.64/10 O (b) >=2 CAPAS PRIVADAS. (c) LO AÑADE cgnatByAsn CON EL ASN
        EnumSet<CgnatCriterion> reasons = EnumSet.noneOf(CgnatCriterion.class);
        if (privates.size() >= 2) reasons.add(CgnatCriterion.PRIVATE_LAYERS);
        for (String ip: privates) if (IpTool.isCgnat(ip)) reasons.add(CgnatCriterion.SHARED_RANGE);
        boolean cgnat = !reasons.isEmpty();

        // ETIQUETADO POR FRONTERA: EL ULTIMO PRIVADO ANTES DEL PUBLICO ES LA ONT, LOS DEMAS ROUTERS ASCENDENTES
        int p = privates.size();
        for (int i = 0; i < p; i++) {
            String ip = privates.get(i);
            Kind kind;
            String label;
            if (i == p - 1) {
                kind = Kind.ONT;
                label = "ONT";
            } else {
                kind = Kind.UPSTREAM_ROUTER;
                label = "Router ascendente " + (i + 1);
            }
            onSubnet.accept(new Subnet(ip, label, kind, cgnat, List.of(new Host(ip, "", true, "", ""))));
        }
        if (egress != null) {
            onSubnet.accept(new Subnet(egress, "Salida ONT", Kind.ONT_EGRESS, cgnat, List.of(new Host(egress, "", true, "", ""))));
        }
        // ASN DEL PRIMER SALTO PUBLICO (CACHEADO): ALIMENTA cgnatByAsn Y LA ANOTACION DE SALTO DE X+1
        Asn egressAsn = egress == null ? null : IdentityProbe.asnOf(egress);
        return new Upstream(egress, cgnat, p, egressAsn, Set.copyOf(reasons));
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

    // BARRIDO PING DE base.1..254 EN PARALELO, CON LA MAC DE LA TABLA ARP Y SUS IPv6 DE LA TABLA NDP
    private static List<Host> sweep(String base, String gateway) {
        List<String> live = pingAll(range(base, 1, 254));
        Map<String, String> arp = SystemInfo.arpMap();
        Map<String, String[]> v6 = v6ByMac();
        List<Host> hosts = new ArrayList<>();
        boolean hasGw = false;
        for (String ip: live) {
            boolean isGw = ip.equals(gateway);
            hasGw |= isGw;
            hosts.add(host(ip, arp.getOrDefault(ip, ""), isGw, v6));
        }
        // EL GATEWAY SE INCLUYE AUNQUE NO CONTESTE AL PING
        if (gateway != null && !gateway.isBlank() && gateway.startsWith(base + ".") && !hasGw) {
            hosts.add(0, host(gateway, arp.getOrDefault(gateway, ""), true, v6));
        }
        return hosts;
    }

    // LA MISMA MAC UNE LA FILA v4 CON SUS IPv6 DE LA TABLA NDP: [0] RUTABLE (GUA/ULA), [1] LINK-LOCAL (fe80)
    private static Map<String, String[]> v6ByMac() {
        Map<String, String[]> map = new LinkedHashMap<>();
        for (Iphlp.Neighbor n: Iphlp.neighbors()) {
            String ip = n.ip();
            if (ip.indexOf(':') < 0) continue;
            String[] slot = map.computeIfAbsent(n.mac(), k -> new String[]{"", ""});
            int idx = ip.startsWith("fe80") ? 1 : 0;
            if (slot[idx].isEmpty()) slot[idx] = ip;
        }
        return map;
    }

    private static Host host(String ip, String mac, boolean router, Map<String, String[]> v6ByMac) {
        String[] v6 = mac.isEmpty() ? null : v6ByMac.get(mac);
        return new Host(ip, mac, router, v6 == null ? "" : v6[0], v6 == null ? "" : v6[1]);
    }

    // ===================== BARRIDO PARALELO =====================

    // POOL DE BARRIDO COMPARTIDO (NO SE APAGA): SONDA CADA IP CON IcmpEcho VIA Ping.rtt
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

    // ALCANCE POR ICMP NATIVO (Ping.rtt USA IcmpEcho); NO isReachable, QUE MIENTE CAYENDO A TCP
    private static boolean reachable(String ip) {
        try {
            return Ping.rtt(InetAddress.getByName(ip), SWEEP_TIMEOUT) >= 0;
        } catch (IOException e) {
            return false;
        }
    }

    private static List<String> range(String base, int from, int to) {
        List<String> out = new ArrayList<>();
        for (int i = from; i <= to; i++) out.add(base + "." + i);
        return out;
    }

    private static String gwBase24(String gw) {
        if (gw == null || gw.isBlank()) return null;
        String[] o = gw.split("\\.");
        return o.length == 4 ? o[0] + "." + o[1] + "." + o[2] + "." : null;
    }

    // ===================== DHCP SECUNDARIO / DOBLE NAT =====================

    // EMITE CADA POOL SECUNDARIO COMO UNA SUBRED SECONDARY_ROUTER POR LA MISMA VIA QUE LAS DEMAS (LA UI YA LA PINTA)
    private static void emitSecondaryPools(String localV4, String gateway, Consumer<Subnet> onSubnet) {
        List<SecondaryPool> found = secondaryPools(localV4, gateway);
        if (found.isEmpty()) return;
        List<Iphlp.Neighbor> neigh = Iphlp.neighbors();
        Map<String, String[]> v6 = v6ByMac();
        for (SecondaryPool p: found) {
            String blk = block24(p.routerIp());
            List<Host> hosts = new ArrayList<>();
            hosts.add(host(p.routerIp(), p.routerMac(), true, v6));
            for (Iphlp.Neighbor n: neigh) {
                if (v4Int(n.ip()) >= 0 && block24(n.ip()).equals(blk) && !n.ip().equals(p.routerIp())) {
                    hosts.add(host(n.ip(), n.mac(), false, v6));
                }
            }
            onSubnet.accept(new Subnet(p.prefix(), "DHCP secundario · doble NAT", Kind.SECONDARY_ROUTER, false, hosts));
        }
    }

    // LONGITUD DE PREFIJO REAL DE LA SUBRED PRIMARIA (OnLinkPrefixLength DEL ADAPTADOR ACTIVO), 24 POR DEFECTO
    private static int primaryPrefixLen(String localV4) {
        for (Iphlp.Adapter a: Iphlp.adapters()) {
            for (Iphlp.Unicast u: a.unicastV4()) {
                if (u.ip().equals(localV4)) return u.prefix() > 0 && u.prefix() <= 32 ? u.prefix() : 24;
            }
        }
        return 24;
    }

    // IPv4 PUNTEADA A ENTERO SIN SIGNO DE 32 BITS, O -1 SI NO ES UN LITERAL v4 VALIDO
    private static long v4Int(String ip) {
        String[] o = ip == null ? null : ip.split("\\.");
        if (o == null || o.length != 4) return -1;
        long v = 0;
        for (String p: o) {
            int x = parseOctet(p);
            if (x < 0 || x > 255) return -1;
            v = (v << 8) | x;
        }
        return v;
    }

    private static long maskOf(int prefix) {
        if (prefix <= 0) return 0;
        if (prefix >= 32) return 0xFFFFFFFFL;
        return (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
    }

    private static String block24(String ip) {
        String[] o = ip.split("\\.");
        return o.length == 4 ? o[0] + "." + o[1] + "." + o[2] : ip;
    }

    private static String macOf(List<Iphlp.Neighbor> neigh, String ip) {
        for (Iphlp.Neighbor n: neigh) if (n.ip().equals(ip)) return n.mac();
        return null;
    }

    // PUERTA MAS PROBABLE DE UN POOL: .1, SI NO .254, SI NO EL PRIMER VIVO
    private static String pickRouter(List<String> live, String blk) {
        if (live.contains(blk + ".1")) return blk + ".1";
        if (live.contains(blk + ".254")) return blk + ".254";
        return live.get(0);
    }

    private static int parseOctet(String s) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
