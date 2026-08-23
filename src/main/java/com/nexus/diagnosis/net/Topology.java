package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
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

import com.nexus.diagnosis.data.*;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import com.nexus.diagnosis.win.IcmpEcho;
import com.nexus.diagnosis.win.Iphlp;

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

    // BARRE EL /24 LOCAL Y EMITE LA SUBRED PRIMARIA, LUEGO LOS POOLS DHCP SECUNDARIOS (DOBLE NAT) SI LOS HAY
    public static void discover(String localV4, String gateway, Consumer<TopologySubnet> onSubnet) {
        String[] o = localV4 == null ? null : localV4.split("\\.");
        if (o == null || o.length != 4) return;
        // CACHE NDP CALIENTE: SOLICITA VECINOS v6 ANTES DEL BARRIDO PARA QUE v6ByMac TENGA DATOS QUE CORRELAR POR MAC
        warmV6(localV4);
        String base24 = o[0] + "." + o[1] + "." + o[2];
        onSubnet.accept(new TopologySubnet(base24 + ".0/24", "DHCP primario · puerta de enlace",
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
        long primaryNet = IpTools.v4Int(localV4) & IpTools.maskOf(primaryPrefix);

        // AGRUPA VECINOS PRIVADOS POR MAC (PARA EL ROUTER MULTI-HOMED) Y POR /24 AJENO (PARA POOLS DESCONOCIDOS)
        Map<String, List<String>> macToIps = new LinkedHashMap<>();
        Map<String, List<String>> foreignBlocks = new LinkedHashMap<>();
        for (Iphlp.Neighbor n: neigh) {
            if (!IpTools.isPrivate(n.ip())) continue;
            long ipv = IpTools.v4Int(n.ip());
            if (ipv < 0) continue;
            macToIps.computeIfAbsent(n.mac(), k -> new ArrayList<>()).add(n.ip());
            if ((ipv & IpTools.maskOf(primaryPrefix)) != primaryNet) {
                foreignBlocks.computeIfAbsent(IpTools.block24(n.ip()), k -> new ArrayList<>()).add(n.ip());
            }
        }

        Map<String, SecondaryPool> pools = new LinkedHashMap<>();
        // (a) MAC MULTI-HOMED: MISMA MAC EN >=2 /24; SU PATA FUERA DE LA SUBRED PRIMARIA ES LA PUERTA DEL POOL
        for (Map.Entry<String, List<String>> e: macToIps.entrySet()) {
            Set<String> blocks = new HashSet<>();
            for (String ip: e.getValue()) blocks.add(IpTools.block24(ip));
            if (blocks.size() < 2) continue;
            for (String ip: e.getValue()) {
                if ((IpTools.v4Int(ip) & IpTools.maskOf(primaryPrefix)) != primaryNet) {
                    pools.putIfAbsent(IpTools.block24(ip), new SecondaryPool(IpTools.block24(ip) + ".0/24", 24, ip, e.getKey()));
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
    public static TopologyUpstream emitUpstream(String gateway, List<String> hopIps, List<String> hopV6, Consumer<TopologySubnet> onSubnet) {
        String base24 = gwBase24(gateway);
        // SALTOS ASCENDENTES: PRIVADOS FUERA DEL /24 DEL GATEWAY HASTA EL PRIMER PUBLICO (LA SALIDA)
        List<String> privates = new ArrayList<>();
        String egress = null;
        for (String ip: hopIps) {
            if (ip == null || ip.isBlank() || ip.equals(gateway)) continue;
            if (base24 != null && ip.startsWith(base24)) continue;   // MISMO /24 QUE EL GATEWAY = LAN, NO ASCENDENTE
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

        // EGRESO v6: EL PRIMER SALTO GLOBAL (2000::/3), EL ANALOGO v6 DEL PRIMER PUBLICO v4. NO EL ULTIMO (SERIA EL DESTINO DE
        // LA TRAZA) NI LINK-LOCAL/ULA. v4 Y v6 SON RUTAS DISTINTAS; SOLO ESTE EXTREMO PUBLICO ES COMPARABLE, POR ESO VA EN LA SALIDA
        String v6Egress = "";
        if (hopV6 != null) for (String hop: hopV6) {
            if (hop != null && IpTools.isGlobalV6(hop)) { v6Egress = hop; break; }
        }
        int p = privates.size();

        // PARTICION: LOCALES (MISMO /16 QUE EL GATEWAY = ROUTERS DEL USUARIO + ONT) VS CGNAT (100.64/10 U OTRO BLOQUE PRIVADO = ISP).
        // HEURISTICA: UN ROUTER PROPIO EN OTRO /16 PODRIA VERSE COMO CGNAT; CON GATEWAY DESCONOCIDO SOLO 100.64/10 CUENTA COMO CGNAT
        List<String> local = new ArrayList<>();
        List<String> cgnatHops = new ArrayList<>();
        boolean inCgnat = false;
        boolean gwOk = gateway != null && !gateway.isBlank();
        for (String ip: privates) {
            if (IpTools.isCgnat(ip) || (gwOk && !sameBlock(ip, gateway))) inCgnat = true;
            (inCgnat ? cgnatHops : local).add(ip);
        }

        // LOCALES: EL ULTIMO ES LA ONT (FRONTERA CON EL ISP), LOS ANTERIORES ROUTERS ASCENDENTES; SIN v6 (NO VERIFICABLE POR SALTO)
        int nl = local.size();
        for (int i = 0; i < nl; i++) {
            boolean ont = i == nl - 1;
            String label = ont ? "ONT" : "Router ascendente " + (i + 1);
            onSubnet.accept(new TopologySubnet(local.get(i), label, ont ? Kind.ONT : Kind.UPSTREAM_ROUTER, cgnat,
                    List.of(new TopologyHost(local.get(i), "", true, "", ""))));
        }
        // LO QUE HAY FUERA DE LA ONT: SALTOS CGNAT NUMERADOS (LA ETIQUETA YA LO DICE, SIN SUFIJO REDUNDANTE)
        for (int i = 0; i < cgnatHops.size(); i++) {
            onSubnet.accept(new TopologySubnet(cgnatHops.get(i), "CGNAT " + (i + 1), Kind.UPSTREAM_ROUTER, cgnat,
                    List.of(new TopologyHost(cgnatHops.get(i), "", true, "", ""))));
        }
        if (egress != null) {
            // SALIDA: EXTREMO PUBLICO. SU PRIMER SALTO GLOBAL v6 SE MUESTRA AQUI (v6 EGRESA DIRECTA, SIN CGNAT); "" SI NO HAY v6
            onSubnet.accept(new TopologySubnet(egress, "Salida", Kind.ONT_EGRESS, cgnat,
                    List.of(new TopologyHost(egress, "", true, v6Egress, ""))));
        }
        // ASN DEL PRIMER SALTO PUBLICO (CACHEADO): ALIMENTA cgnatByAsn Y LA ANOTACION DEL SALTO DE EGRESO
        Asn egressAsn = egress == null ? null : IdentityProbe.asnOf(egress);
        return new TopologyUpstream(egress, cgnat, p, egressAsn, Set.copyOf(reasons));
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
    private static List<TopologyHost> sweep(String base, String gateway) {
        List<String> live = pingAll(range(base, 1, 254));
        Map<String, String> arp = SystemInfo.arpMap();
        Map<String, String[]> v6 = v6ByMac();
        List<TopologyHost> hosts = new ArrayList<>();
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

    private static TopologyHost host(String ip, String mac, boolean router, Map<String, String[]> v6ByMac) {
        String[] v6 = mac.isEmpty() ? null : v6ByMac.get(mac);
        return new TopologyHost(ip, mac, router, v6 == null ? "" : v6[0], v6 == null ? "" : v6[1]);
    }

    // MISMO BLOQUE /16 (DOS PRIMEROS OCTETOS) QUE EL GATEWAY: DISTINGUE LOS ROUTERS DEL USUARIO DEL CGNAT DEL ISP
    private static boolean sameBlock(String a, String b) {
        if (a == null || b == null || a.indexOf(':') >= 0 || b.indexOf(':') >= 0) return false;
        int ai = a.indexOf('.', a.indexOf('.') + 1);
        int bi = b.indexOf('.', b.indexOf('.') + 1);
        return ai > 0 && bi > 0 && a.substring(0, ai).equals(b.substring(0, bi));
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
    private static void emitSecondaryPools(String localV4, String gateway, Consumer<TopologySubnet> onSubnet) {
        List<SecondaryPool> found = secondaryPools(localV4, gateway);
        if (found.isEmpty()) return;
        List<Iphlp.Neighbor> neigh = Iphlp.neighbors();
        Map<String, String[]> v6 = v6ByMac();
        for (SecondaryPool p: found) {
            String blk = IpTools.block24(p.routerIp());
            List<TopologyHost> hosts = new ArrayList<>();
            hosts.add(host(p.routerIp(), p.routerMac(), true, v6));
            for (Iphlp.Neighbor n: neigh) {
                if (IpTools.v4Int(n.ip()) >= 0 && IpTools.block24(n.ip()).equals(blk) && !n.ip().equals(p.routerIp())) {
                    hosts.add(host(n.ip(), n.mac(), false, v6));
                }
            }
            onSubnet.accept(new TopologySubnet(p.prefix(), "DHCP secundario · doble NAT", Kind.SECONDARY_ROUTER, false, hosts));
        }
    }

    // LONGITUD DE PREFIJO REAL DE LA SUBRED PRIMARIA (OnLinkPrefixLength DEL ADAPTADOR ACTIVO), 24 POR DEFECTO
    private static int primaryPrefixLen(String localV4) {
        for (IphlpAdapter a: Iphlp.adapters()) {
            for (IphlpUnicast u: a.unicastV4()) {
                if (u.ip().equals(localV4)) return u.prefix() > 0 && u.prefix() <= 32 ? u.prefix() : 24;
            }
        }
        return 24;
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
}
