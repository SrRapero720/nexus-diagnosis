package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Descubrimiento de topologia sin privilegios: barre por ping el /24 local, rastrea los routers por encima
 * del gateway (ONT/CGNAT) con traceroute, y explora el /16 buscando DHCP secundarios del mismo router.
 * Clasifica cada subred como primaria, secundaria o ruta ascendente, y detecta CGNAT (RFC 6598).
 * Emite cada subred conforme la completa para un pintado progresivo.
 */
public final class Topology {
    private static final int SWEEP_TIMEOUT = 320;

    private Topology() {}

    public enum Kind { PRIMARY_DHCP, SECONDARY_ROUTER, UPSTREAM_ROUTER, ONT, ONT_EGRESS }

    public record Host(String ip, String mac, boolean router) {}

    public record Subnet(String cidr, String label, Kind kind, boolean cgnat, List<Host> hosts) {}

    /**
     * Descubre la topologia local y emite cada nodo por el callback, de la puerta de enlace hacia arriba:
     * subred primaria, luego la cadena jerarquica (router secundario, routers intermedios, ONT y salida).
     */
    public static void discover(String localV4, String gateway, Consumer<Subnet> onSubnet) {
        String[] o = localV4 == null ? null : localV4.split("\\.");
        if (o == null || o.length != 4) return;
        String base24 = o[0] + "." + o[1] + "." + o[2];

        // 1. SUBRED PRINCIPAL: BARRIDO PING + MAC DE LA TABLA ARP
        onSubnet.accept(new Subnet(base24 + ".0/24", "DHCP primario · puerta de enlace", Kind.PRIMARY_DHCP, false, sweep(base24, gateway)));

        // 2. CADENA ASCENDENTE DESDE EL TRACEROUTE: ROUTERS PRIVADOS + ONT + SALIDA (PRIMER PUBLICO)
        emitUpstream(gateway, onSubnet);
    }

    // CONSTRUYE Y EMITE LA CADENA POR ENCIMA DEL GATEWAY, ETIQUETANDO CADA NODO SEGUN SU POSICION
    private static void emitUpstream(String gateway, Consumer<Subnet> onSubnet) {
        List<String[]> hops = new ArrayList<>();
        try {
            Traceroute.trace("8.8.8.8", 12, false, false, h -> hops.add(new String[]{h.ip(), Boolean.toString(h.ok())}));
        } catch (IOException e) {
            LOGGER.debug("upstream traceroute failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        // SALTOS UTILES POR ENCIMA DEL GATEWAY: PRIVADOS HASTA EL PRIMER PUBLICO (INCLUIDO COMO SALIDA)
        List<String> privates = new ArrayList<>();
        String egress = null;
        boolean aboveGw = false;
        for (String[] h: hops) {
            String ip = h[0];
            if (!"true".equals(h[1]) || ip == null || ip.isBlank()) continue;
            if (ip.equals(gateway)) { aboveGw = true; continue; }
            // SI EL GATEWAY NO SALE EN LA TRAZA, SE CONSIDERAN ASCENDENTES TODOS LOS SALTOS SIGUIENTES IGUAL
            if (!aboveGw && gateway != null && !gateway.isBlank()) continue;
            if (isPrivate(ip)) {
                privates.add(ip);
            } else {
                egress = ip;   // PRIMER PUBLICO = SALIDA ONT
                break;
            }
        }

        // ETIQUETADO POR POSICION: PRIMERO = SECUNDARIO, ULTIMO PRIVADO = ONT, INTERMEDIOS = ROUTER N
        int p = privates.size();
        for (int i = 0; i < p; i++) {
            String ip = privates.get(i);
            Kind kind;
            String label;
            if (i == 0) { kind = Kind.SECONDARY_ROUTER; label = "Router / DHCP secundario"; }
            else if (i == p - 1) { kind = Kind.ONT; label = "ONT"; }
            else { kind = Kind.UPSTREAM_ROUTER; label = "Router " + (i + 1); }
            onSubnet.accept(new Subnet(ip, label, kind, isCgnat(ip), List.of(new Host(ip, "", true))));
        }
        if (egress != null) {
            onSubnet.accept(new Subnet(egress, "Salida ONT", Kind.ONT_EGRESS, isCgnat(egress), List.of(new Host(egress, "", true))));
        }
    }

    /**
     * Determina si una IPv4 cae en el rango CGNAT 100.64.0.0/10 (RFC 6598).
     */
    public static boolean isCgnat(String ipv4) {
        String[] o = ipv4 == null ? null : ipv4.split("\\.");
        if (o == null || o.length != 4) return false;
        int a = intOr(o[0]), b = intOr(o[1]);
        return a == 100 && b >= 64 && b <= 127;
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

    private static List<String> pingAll(List<String> ips) {
        ExecutorService pool = Executors.newFixedThreadPool(64, r -> {
            Thread t = new Thread(r, "nexus-sweep");
            t.setDaemon(true);
            return t;
        });
        try {
            List<Future<String>> futures = new ArrayList<>();
            for (String ip: ips) futures.add(pool.submit(() -> reachable(ip) ? ip : null));
            List<String> live = new ArrayList<>();
            for (Future<String> f: futures) {
                try {
                    String ip = f.get();
                    if (ip != null) live.add(ip);
                } catch (Exception e) {
                    Thread.currentThread().interrupt();
                }
            }
            return live;
        } finally {
            pool.shutdownNow();
        }
    }

    private static boolean reachable(String ip) {
        try {
            return InetAddress.getByName(ip).isReachable(SWEEP_TIMEOUT);
        } catch (IOException e) {
            return false;
        }
    }

    private static List<String> range(String base, int from, int to) {
        List<String> out = new ArrayList<>();
        for (int i = from; i <= to; i++) out.add(base + "." + i);
        return out;
    }

    // RFC1918 + CGNAT 100.64/10
    private static boolean isPrivate(String ip) {
        String[] o = ip.split("\\.");
        if (o.length != 4) return false;
        int a = intOr(o[0]), b = intOr(o[1]);
        return a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) || (a == 100 && b >= 64 && b <= 127);
    }

    private static int intOr(String s) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
