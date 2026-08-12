package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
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

    public record Host(String ip, String mac, boolean router) {}

    public record Subnet(String cidr, String label, Kind kind, boolean cgnat, List<Host> hosts) {}

    /** Resultado de la cadena ascendente: salida WAN (primer publico), bandera CGNAT y niveles privados. */
    public record Upstream(String egress, boolean cgnat, int privateLevels) {}

    // BARRE EL /24 LOCAL Y EMITE LA SUBRED PRIMARIA. LA CADENA ASCENDENTE LA EMITE emitUpstream CON LA TRAZA COMPARTIDA
    public static void discover(String localV4, String gateway, Consumer<Subnet> onSubnet) {
        String[] o = localV4 == null ? null : localV4.split("\\.");
        if (o == null || o.length != 4) return;
        String base24 = o[0] + "." + o[1] + "." + o[2];
        onSubnet.accept(new Subnet(base24 + ".0/24", "DHCP primario · puerta de enlace",
                Kind.PRIMARY_DHCP, false, sweep(base24, gateway)));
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

        // CGNAT POR TRAZA: (a) ALGUN SALTO EN 100.64/10 O (b) >=2 CAPAS PRIVADAS ASCENDENTES. (c) SE AÑADE CON LA IP PUBLICA
        boolean cgnat = privates.size() >= 2;
        for (String ip: privates) if (IpTool.isCgnat(ip)) cgnat = true;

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
            onSubnet.accept(new Subnet(ip, label, kind, cgnat, List.of(new Host(ip, "", true))));
        }
        if (egress != null) {
            onSubnet.accept(new Subnet(egress, "Salida ONT", Kind.ONT_EGRESS, cgnat, List.of(new Host(egress, "", true))));
        }
        return new Upstream(egress, cgnat, p);
    }

    // BARRIDO PING DE base.1..254 EN PARALELO, CON LA MAC DE LA TABLA ARP
    private static List<Host> sweep(String base, String gateway) {
        List<String> live = pingAll(range(base, 1, 254));
        Map<String, String> arp = SystemInfo.arpMap();
        List<Host> hosts = new ArrayList<>();
        boolean hasGw = false;
        for (String ip: live) {
            boolean isGw = ip.equals(gateway);
            hasGw |= isGw;
            hosts.add(new Host(ip, arp.getOrDefault(ip, ""), isGw));
        }
        // EL GATEWAY SE INCLUYE AUNQUE NO CONTESTE AL PING
        if (gateway != null && !gateway.isBlank() && gateway.startsWith(base + ".") && !hasGw) {
            hosts.add(0, new Host(gateway, arp.getOrDefault(gateway, ""), true));
        }
        return hosts;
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
}
