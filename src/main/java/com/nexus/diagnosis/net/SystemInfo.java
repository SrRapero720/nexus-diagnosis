package com.nexus.diagnosis.net;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Hechos de red del equipo sin privilegios: IPs locales via NetworkInterface, y puerta de enlace, servidores
 * DNS y vecinos ARP/NDP directamente de iphlpapi ({@link Iphlp}), sin lanzar procesos. La identidad publica
 * (IP/ISP/ASN) sigue via HTTP con el cliente compartido de {@link NetTool}.
 */
public final class SystemInfo {
    private static final Marker IT = MarkerManager.getMarker(SystemInfo.class.getSimpleName());
    private static final int IF_TYPE_LOOPBACK = 24;
    private static final int DNS_FLAT_CAP = 6;

    private SystemInfo() {}

    public record Facts(String hostName, String localV4, String localV6, String gatewayV4, String gatewayV6,
                        List<String> dnsServers, List<DnsSource> dnsSources) {}

    /** Servidores DNS de un adaptador separados por familia, para el apilado vertical de la UI. */
    public record DnsSource(String adapter, List<String> v4, List<String> v6) {}

    public record Identity(String publicV4, String publicV6, String isp, String asn) {}

    public record Device(String ip, String mac, String kind) {}

    // IPs LOCALES (NetworkInterface) + GATEWAY/DNS (iphlpapi): RAPIDO Y OFFLINE-SAFE, SIN PROCESOS
    public static Facts facts() {
        String host = "";
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            LOGGER.debug(IT, "hostname lookup failed", e);
        }

        String v4 = "", v6 = "";
        try {
            for (NetworkInterface ni: Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) continue;
                String cand4 = null, global6 = null, link6 = null;
                for (InterfaceAddress ia: ni.getInterfaceAddresses()) {
                    InetAddress a = ia.getAddress();
                    if (a instanceof Inet4Address && a.isSiteLocalAddress()) {
                        cand4 = a.getHostAddress();
                    } else if (a instanceof Inet6Address) {
                        String s = IpTool.stripZone(a.getHostAddress());
                        if (a.isLinkLocalAddress()) link6 = s;
                        else if (!a.isLoopbackAddress()) global6 = s;
                    }
                }
                if (cand4 != null) {
                    v4 = cand4;
                    v6 = global6 != null ? global6 : (link6 != null ? link6 : "");
                    break;
                }
            }
        } catch (Exception e) {
            LOGGER.debug(IT, "interface enumeration failed", e);
        }

        // PUERTA DE ENLACE Y DNS DEL ADAPTADOR ACTIVO SEGUN iphlpapi (SUSTITUYE A route print / ipconfig)
        List<Iphlp.Adapter> adapters = Iphlp.adapters();
        Iphlp.Adapter primary = primary(adapters);
        String gwV4 = primary == null ? "" : primary.gatewayV4();
        String gwV6 = primary == null ? "" : primary.gatewayV6();
        List<DnsSource> sources = new ArrayList<>();
        for (Iphlp.Adapter a: adapters) {
            if (a.up() && (!a.dnsV4().isEmpty() || !a.dnsV6().isEmpty())) {
                sources.add(new DnsSource(a.friendly(), a.dnsV4(), a.dnsV6()));
            }
        }
        // VISTA PLANA PARA LOS CONSUMIDORES EXISTENTES: RESOLVERS DEL ADAPTADOR ACTIVO, v4 ANTES QUE v6
        List<String> flat = new ArrayList<>();
        Iphlp.Adapter dnsOwner = primary != null && (!primary.dnsV4().isEmpty() || !primary.dnsV6().isEmpty())
                ? primary : firstWithDns(adapters);
        if (dnsOwner != null) {
            for (String d: dnsOwner.dnsV4()) if (!flat.contains(d) && flat.size() < DNS_FLAT_CAP) flat.add(d);
            for (String d: dnsOwner.dnsV6()) if (!flat.contains(d) && flat.size() < DNS_FLAT_CAP) flat.add(d);
        }

        return new Facts(host, v4, v6, gwV4, gwV6, flat, sources);
    }

    // IP PUBLICA + ISP/ASN VIA HTTP CON EL CLIENTE COMPARTIDO (PUENTE HASTA Team Cymru/RDAP DEL CATALOGO)
    public static Identity identity() {
        String v4 = "", isp = "", asn = "";
        try {
            HttpResponse<String> r = NetTool.http().send(HttpRequest.newBuilder(URI.create("https://ipinfo.io/json"))
                    .timeout(Duration.ofSeconds(5)).GET().build(), HttpResponse.BodyHandlers.ofString());
            String body = r.body();
            v4 = firstGroup(body, "\"ip\"\\s*:\\s*\"([^\"]+)\"");
            String org = firstGroup(body, "\"org\"\\s*:\\s*\"([^\"]+)\"");
            if (org != null && org.startsWith("AS")) {
                int sp = org.indexOf(' ');
                if (sp > 0) {
                    asn = "ASN " + org.substring(2, sp);
                    isp = org.substring(sp + 1);
                } else {
                    isp = org;
                }
            } else if (org != null) {
                isp = org;
            }
        } catch (Exception e) {
            LOGGER.debug(IT, "public identity lookup failed", e);
        }

        String v6 = "";
        try {
            String s = NetTool.http().send(HttpRequest.newBuilder(URI.create("https://api6.ipify.org"))
                    .timeout(Duration.ofSeconds(3)).GET().build(), HttpResponse.BodyHandlers.ofString()).body().trim();
            if (s.contains(":")) v6 = s;
        } catch (Exception e) {
            LOGGER.debug(IT, "public IPv6 lookup failed (no IPv6 egress?)", e);
        }

        return new Identity(v4, v6, isp, asn);
    }

    // DIAGNOSTICO POR ADAPTADOR (ENLACE, MTU/METRICA POR FAMILIA, RUTAS, PREFIJOS) SIN CABLEAR UI TODAVIA
    public static AdapterFacts.Snapshot adapterFacts() {
        return AdapterFacts.capture();
    }

    // VECINOS DE LA LAN DESDE LA TABLA ARP/NDP (iphlpapi); PERMANENTE = ESTATICA, EL RESTO = DINAMICA
    public static List<Device> devices() {
        List<Device> out = new ArrayList<>();
        for (Iphlp.Neighbor n: Iphlp.neighbors()) {
            out.add(new Device(n.ip(), n.mac(), n.permanent() ? "ARP estática" : "ARP dinámica"));
        }
        return out;
    }

    // TABLA ARP COMO MAPA IP -> MAC (PARA EMPAREJAR CON LOS RESULTADOS DEL BARRIDO PING)
    public static Map<String, String> arpMap() {
        Map<String, String> map = new HashMap<>();
        for (Device d: devices()) map.putIfAbsent(d.ip(), d.mac());
        return map;
    }

    // NOMBRE DEL HOST POR DNS INVERSO (PTR), O null SI NO RESUELVE. PUEDE BLOQUEAR: LLAMAR FUERA DEL HILO FX
    public static String reverseName(String ip) {
        try {
            String host = InetAddress.getByName(ip).getCanonicalHostName();
            if (host != null && !host.equals(ip)) return host;
        } catch (Exception e) {
            LOGGER.debug(IT, "reverse DNS failed for {}", ip, e);
        }
        return null;
    }

    // ===================== HELPERS =====================

    // ADAPTADOR ACTIVO: UP, NO LOOPBACK, CON PUERTA DE ENLACE v4 Y UNA IP; SI NINGUNO, EL PRIMERO CON IP
    private static Iphlp.Adapter primary(List<Iphlp.Adapter> adapters) {
        Iphlp.Adapter fallback = null;
        for (Iphlp.Adapter a: adapters) {
            if (!a.up() || a.ifType() == IF_TYPE_LOOPBACK) continue;
            boolean hasIp = !a.unicastV4().isEmpty();
            if (hasIp && a.gatewayV4() != null && !a.gatewayV4().isBlank()) return a;
            if (fallback == null && hasIp) fallback = a;
        }
        return fallback;
    }

    private static Iphlp.Adapter firstWithDns(List<Iphlp.Adapter> adapters) {
        for (Iphlp.Adapter a: adapters) {
            if (a.up() && (!a.dnsV4().isEmpty() || !a.dnsV6().isEmpty())) return a;
        }
        return null;
    }

    private static String firstGroup(String text, String regex) {
        Matcher m = Pattern.compile(regex).matcher(text);
        return m.find() ? m.group(1) : null;
    }
}
