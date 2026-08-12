package com.nexus.diagnosis.net;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.URI;
import java.net.http.HttpClient;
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

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Hechos de red del equipo obtenidos sin privilegios: IPs locales via NetworkInterface, puerta de enlace
 * via {@code route print}, servidores DNS via {@code ipconfig /all}, identidad publica via HTTP y vecinos
 * de la LAN via {@code arp -a}. Es la version "facil" hasta que existan los bindings de iphlpapi.
 */
public final class SystemInfo {
    private static final Pattern ROUTE = Pattern.compile("^\\s*0\\.0\\.0\\.0\\s+0\\.0\\.0\\.0\\s+(\\S+)");
    private static final Pattern ARP = Pattern.compile("(\\d{1,3}(?:\\.\\d{1,3}){3})\\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\\s+(\\S+)");

    private SystemInfo() {}

    public record Facts(String hostName, String localV4, String localV6, String gatewayV4, List<String> dnsServers) {}

    public record Identity(String publicV4, String publicV6, String isp, String asn) {}

    public record Device(String ip, String mac, String kind) {}

    // IPs LOCALES + GATEWAY + DNS (RAPIDO Y OFFLINE-SAFE)
    public static Facts facts() {
        String host = "";
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            LOGGER.debug("hostname lookup failed", e);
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
                        String s = stripZone(a.getHostAddress());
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
            LOGGER.debug("interface enumeration failed", e);
        }

        return new Facts(host, v4, v6, gateway(), dnsServers());
    }

    // PUERTA DE ENLACE POR DEFECTO DE LA TABLA DE RUTAS (NUMERICO, INDEPENDIENTE DEL IDIOMA)
    private static String gateway() {
        for (String line: run("route", "print", "-4")) {
            Matcher m = ROUTE.matcher(line);
            if (m.find() && !"On-link".equalsIgnoreCase(m.group(1))) return m.group(1);
        }
        return "";
    }

    // SERVIDORES DNS DE ipconfig: TOMA EL VALOR TRAS ": " (v4 O v6) Y LAS CONTINUACIONES INDENTADAS
    private static List<String> dnsServers() {
        List<String> out = new ArrayList<>();
        boolean collecting = false;
        for (String line: run("ipconfig", "/all")) {
            int sep = line.indexOf(": ");
            // ETIQUETA DE SERVIDORES DNS: LLEVA "DNS" PERO NO ES EL SUFIJO ("Sufijo"/"Suffix")
            boolean dnsLabel = line.contains("DNS") && !line.contains("Sufijo") && !line.contains("Suffix");
            if (dnsLabel && sep >= 0) {
                String ip = firstToken(line.substring(sep + 2));
                if (isIp(ip)) {
                    addUnique(out, stripZone(ip));
                    collecting = true;
                } else {
                    collecting = false;
                }
            } else if (collecting && sep < 0) {
                // CONTINUACION: LINEA SIN SEPARADOR DE CAMPO CON OTRA IP (v4 O v6)
                String ip = firstToken(line);
                if (isIp(ip)) addUnique(out, stripZone(ip));
                else collecting = false;
            } else {
                collecting = false;
            }
            if (out.size() >= 4) break;
        }
        return out;
    }

    // IP PUBLICA + ISP/ASN VIA HTTP (PUENTE HASTA Team Cymru/RDAP/GeoLite DEL CATALOGO)
    public static Identity identity() {
        String v4 = "", isp = "", asn = "";
        try {
            HttpClient c = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(4)).build();
            HttpResponse<String> r = c.send(HttpRequest.newBuilder(URI.create("https://ipinfo.io/json"))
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
            LOGGER.debug("public identity lookup failed", e);
        }

        String v6 = "";
        try {
            HttpClient c = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
            String s = c.send(HttpRequest.newBuilder(URI.create("https://api6.ipify.org"))
                    .timeout(Duration.ofSeconds(3)).GET().build(), HttpResponse.BodyHandlers.ofString()).body().trim();
            if (s.contains(":")) v6 = s;
        } catch (Exception e) {
            LOGGER.debug("public IPv6 lookup failed (no IPv6 egress?)", e);
        }

        return new Identity(v4, v6, isp, asn);
    }

    // VECINOS DE LA LAN DESDE LA TABLA ARP; SE DESCARTAN BROADCAST Y MULTICAST
    public static List<Device> devices() {
        List<Device> out = new ArrayList<>();
        for (String line: run("arp", "-a")) {
            Matcher m = ARP.matcher(line);
            if (!m.find()) continue;
            String ip = m.group(1);
            String mac = m.group(2).replace('-', ':').toUpperCase();
            if (ip.endsWith(".255") || ip.startsWith("224.") || ip.startsWith("239.")
                    || mac.equals("FF:FF:FF:FF:FF:FF") || mac.startsWith("01:00:5E")) continue;
            String kind = m.group(3).toLowerCase().startsWith("din") || m.group(3).toLowerCase().startsWith("dyn")
                    ? "ARP dinámica" : "ARP estática";
            out.add(new Device(ip, mac, kind));
        }
        return out;
    }

    // TABLA ARP COMO MAPA IP -> MAC (PARA EMPAREJAR CON LOS RESULTADOS DEL BARRIDO PING)
    public static Map<String, String> arpMap() {
        Map<String, String> map = new HashMap<>();
        for (Device d: devices()) map.put(d.ip(), d.mac());
        return map;
    }

    // NOMBRE DEL HOST POR DNS INVERSO (PTR), O null SI NO RESUELVE. PUEDE BLOQUEAR: LLAMAR FUERA DEL HILO FX
    public static String reverseName(String ip) {
        try {
            String host = InetAddress.getByName(ip).getCanonicalHostName();
            if (host != null && !host.equals(ip)) return host;
        } catch (Exception e) {
            LOGGER.debug("reverse DNS failed for {}", ip, e);
        }
        return null;
    }

    // ===================== HELPERS =====================

    private static List<String> run(String... cmd) {
        List<String> lines = new ArrayList<>();
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = r.readLine()) != null) lines.add(line);
            }
            p.waitFor();
        } catch (IOException e) {
            LOGGER.debug("command {} failed", cmd[0], e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return lines;
    }

    private static String stripZone(String v6) {
        int pct = v6.indexOf('%');
        return pct >= 0 ? v6.substring(0, pct) : v6;
    }

    private static String firstToken(String s) {
        String t = s.trim();
        int sp = t.indexOf(' ');
        return sp < 0 ? t : t.substring(0, sp);
    }

    // ACEPTA IPv4 PUNTEADA O IPv6 (CON ':'), CON ZONA %iface OPCIONAL
    private static boolean isIp(String s) {
        if (s == null || s.isBlank()) return false;
        if (s.matches("(?:\\d{1,3}\\.){3}\\d{1,3}")) return true;
        return s.contains(":") && s.matches("[0-9a-fA-F:]+(%\\w+)?");
    }

    private static String firstGroup(String text, String regex) {
        Matcher m = Pattern.compile(regex).matcher(text);
        return m.find() ? m.group(1) : null;
    }

    private static void addUnique(List<String> list, String value) {
        if (!list.contains(value)) list.add(value);
    }
}
