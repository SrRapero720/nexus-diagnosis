package com.nexus.diagnosis.net;

/**
 * Utilidades de clasificacion de direcciones IP compartidas por la capa de red: reconoce literales
 * IPv4/IPv6, rangos privados (RFC 1918) y el rango CGNAT (RFC 6598), y normaliza la zona de un IPv6.
 */
public final class IpTool {
    private IpTool() {}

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

    private static int intOr(String s) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
