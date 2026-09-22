package com.nexus.diagnosis.net;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Locale;

// UTILIDADES IP: RECONOCE LITERALES, RANGOS PRIVADOS/CGNAT Y GLOBAL UNICAST V6, Y NORMALIZA ZONAS IPV6.
// TAMBIEN RESUELVE DESTINOS POR FAMILIA Y OFRECE ARITMETICA DE SUBRED IPV4.
public final class IpTools {
    private IpTools() {}

    // VALIDA UN NOMBRE DE EQUIPO CONTRA EL LIMITE NETBIOS Y EL CHARSET DE HOSTNAME DNS.
    public static String validHostName(String name) {
        if (name == null || name.isEmpty() || name.length() > 15) return "nombre fuera de 1..15";
        if (name.charAt(0) == '-' || name.charAt(name.length() - 1) == '-') return "nombre empieza o acaba en guion";
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!hostNameChar(c)) return "nombre con caracter invalido";
        }
        return null;
    }

    // VALIDA EL ESTADO INTERMEDIO EDITABLE DE UN HOSTNAME; PERMITE UN GUION FINAL MIENTRAS SE COMPLETA EL NOMBRE.
    public static boolean validHostNameEdit(String name) {
        if (name == null || name.length() > 15 || !name.isEmpty() && name.charAt(0) == '-') return false;
        for (int i = 0; i < name.length(); i++) if (!hostNameChar(name.charAt(i))) return false;
        return true;
    }

    // COMPARA DOS LITERALES IP POR SUS BYTES, INDEPENDIENTEMENTE DE LA REPRESENTACION TEXTUAL IPV6.
    public static boolean sameIp(String first, String second) {
        InetAddress a = parseIp(first), b = parseIp(second);
        return a != null && a.equals(b);
    }

    // INDICIO DE FAMILIA MAC: SOLO COMPARA LOS PRIMEROS CUATRO OCTETOS, NUNCA PRUEBA IDENTIDAD.
    public static boolean relatedMac(String first, String second) {
        byte[] a = macBytes(first), b = macBytes(second);
        if (a == null || b == null || Arrays.equals(a, b)) return false;
        for (int i = 0; i < 4; i++) if (a[i] != b[i]) return false;
        return true;
    }

    // LITERAL IPv4 PUNTEADO a.b.c.d (SIN VALIDAR RANGO DE OCTETO, SUFICIENTE PARA DISTINGUIR DE UN NOMBRE)
    public static boolean isV4Literal(String host) {
        return host != null && host.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    // LITERAL IPv6: CUALQUIER TEXTO CON ':' NO ES UN NOMBRE NI UN IPv4
    public static boolean isV6Literal(String host) {
        return host != null && host.contains(":");
    }

    // ACEPTA IPv4 PUNTEADA O IPv6 (CON ':'), CON ZONA %iface OPCIONAL
    public static boolean isIp(String s) {
        if (s == null || s.isBlank()) return false;
        if (s.matches("(?:\\d{1,3}\\.){3}\\d{1,3}")) return true;
        return s.contains(":") && s.matches("[0-9a-fA-F:]+(%\\w+)?");
    }

    // RFC 1918 + CGNAT 100.64/10: TODO LO QUE NO DEBE APARECER COMO SALIDA PUBLICA
    public static boolean isPrivate(String ip) {
        String[] o = ip == null ? null : ip.split("\\.");
        if (o == null || o.length != 4) return false;
        int a = intOr(o[0]), b = intOr(o[1]);
        return a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) || (a == 100 && b >= 64 && b <= 127);
    }

    // RANGO CGNAT 100.64.0.0/10 (RFC 6598): NAT DE OPERADOR
    public static boolean isCgnat(String ipv4) {
        String[] o = ipv4 == null ? null : ipv4.split("\\.");
        if (o == null || o.length != 4) return false;
        int a = intOr(o[0]), b = intOr(o[1]);
        return a == 100 && b >= 64 && b <= 127;
    }

    // QUITA LA ZONA %iface DE UN IPv6 LINK-LOCAL
    public static String stripZone(String v6) {
        int pct = v6.indexOf('%');
        return pct >= 0 ? v6.substring(0, pct) : v6;
    }

    // GLOBAL UNICAST IPv6 = 2000::/3 (LOS 3 BITS ALTOS 001); EXCLUYE LINK-LOCAL, ULA, LOOPBACK Y MULTICAST
    public static boolean isGlobalV6(String ip) {
        if (ip == null || ip.indexOf(':') < 0) return false;
        try {
            byte first = InetAddress.getByName(stripZone(ip)).getAddress()[0];
            return (first & 0xE0) == 0x20;
        } catch (Exception e) {
            return false;
        }
    }

    // LITERAL IP (SIN DNS): InetAddress.ofLiteral PARSEA SOLO LITERALES Y LANZA SI NO LO ES; null EN ESE CASO
    public static InetAddress parseIp(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return InetAddress.ofLiteral(stripZone(s.trim()));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    // RESUELVE EL DESTINO SEGUN LA FAMILIA: UN LITERAL v6 FUERZA v6; UN LITERAL v4 CON v6 USA ::ffff:a.b.c.d;
    // UN NOMBRE VA A LA PRIMERA DIRECCION DE LA FAMILIA PEDIDA
    public static InetAddress resolve(String host, boolean ipv6) throws UnknownHostException {
        if (isV6Literal(host)) return InetAddress.getByName(host);
        if (isV4Literal(host)) return ipv6 ? v4mapped(host) : InetAddress.getByName(host);
        for (InetAddress a: InetAddress.getAllByName(host)) {
            if (ipv6 && a instanceof Inet6Address) return a;
            if (!ipv6 && a instanceof Inet4Address) return a;
        }
        throw new UnknownHostException(host + " has no " + (ipv6 ? "IPv6" : "IPv4") + " address");
    }

    // IPv4 PUNTEADA A ENTERO SIN SIGNO DE 32 BITS, O -1 SI NO ES UN LITERAL v4 VALIDO
    public static long v4Int(String ip) {
        String[] o = ip == null ? null : ip.split("\\.");
        if (o == null || o.length != 4) return -1;
        long v = 0;
        for (String p: o) {
            int x = intOr(p);
            if (x < 0 || x > 255) return -1;
            v = (v << 8) | x;
        }
        return v;
    }

    // ORDENA LITERALES IPV4 POR SUS 32 BITS; VALORES NO IPV4 QUEDAN AL FINAL CON DESEMPATE TEXTUAL.
    public static int compareV4(String first, String second) {
        if (first == null) return second == null ? 0 : 1;
        if (second == null) return -1;
        long a = v4Int(first), b = v4Int(second);
        if (a >= 0 && b >= 0) return Long.compare(a, b);
        if (a >= 0) return -1;
        if (b >= 0) return 1;
        int insensitive = first.compareToIgnoreCase(second);
        return insensitive != 0 ? insensitive : first.compareTo(second);
    }

    // MASCARA DE 32 BITS DE UN PREFIJO CIDR (0..32)
    public static long maskOf(int prefix) {
        if (prefix <= 0) return 0;
        if (prefix >= 32) return 0xFFFFFFFFL;
        return (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
    }

    // BLOQUE /24 "a.b.c" DE UNA IPv4, O LA ENTRADA TAL CUAL SI NO TIENE 4 OCTETOS
    public static String block24(String ip) {
        String[] o = ip.split("\\.");
        return o.length == 4 ? o[0] + "." + o[1] + "." + o[2] : ip;
    }

    // DIFUSION DIRIGIDA = (IP & MASCARA) | ~MASCARA; null SI NO ES UN LITERAL v4 O EL PREFIJO ES INVALIDO
    public static String broadcastOf(String ip, int prefix) {
        if (!isV4Literal(ip) || prefix <= 0 || prefix > 32) return null;
        long v = v4Int(ip);
        if (v < 0) return null;
        long mask = maskOf(prefix);
        long bcast = (v & mask) | (~mask & 0xFFFFFFFFL);
        return ((bcast >>> 24) & 0xFF) + "." + ((bcast >>> 16) & 0xFF) + "." + ((bcast >>> 8) & 0xFF) + "." + (bcast & 0xFF);
    }

    // ::ffff:a.b.c.d COMO Inet6Address (getByAddress NO LO COLAPSA A v4 COMO HARIA InetAddress.getByAddress)
    private static Inet6Address v4mapped(String v4) throws UnknownHostException {
        byte[] a = InetAddress.getByName(v4).getAddress();
        byte[] m = new byte[16];
        m[10] = (byte) 0xff;
        m[11] = (byte) 0xff;
        System.arraycopy(a, 0, m, 12, 4);
        return Inet6Address.getByAddress(v4, m, null);
    }

    private static int intOr(String s) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static boolean hostNameChar(char c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-';
    }

    private static byte[] macBytes(String value) {
        if (value == null) return null;
        String mac = value.trim();
        String separator;
        if (mac.matches("(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}")) separator = ":";
        else if (mac.matches("(?i)([0-9a-f]{2}-){5}[0-9a-f]{2}")) separator = "-";
        else return null;
        String[] octets = mac.toLowerCase(Locale.ROOT).split(separator.equals(":") ? ":" : "-");
        byte[] bytes = new byte[6];
        boolean any = false;
        for (int i = 0; i < bytes.length; i++) {
            int parsed = Integer.parseInt(octets[i], 16);
            bytes[i] = (byte) parsed;
            any |= parsed != 0;
        }
        if (!any || (bytes[0] & 1) != 0) return null;
        return bytes;
    }
}
