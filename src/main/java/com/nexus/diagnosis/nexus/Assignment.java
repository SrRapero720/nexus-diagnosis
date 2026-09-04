package com.nexus.diagnosis.nexus;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nexus.diagnosis.net.Json;
import com.nexus.diagnosis.net.IpTools;

/** Configuracion de red preparada por el orquestador para un cliente Nexus. */
public record Assignment(UUID id, long deviceSid, String hostName, String ipv4, int prefixLength, String gatewayV4,
                         String ipv6LinkLocal, String ipv6Global, int ipv6PrefixLength, boolean temporaryIpv6,
                         List<String> dnsV4, List<String> dnsV6) {
    public Assignment {
        if (id == null) throw new IllegalArgumentException("id requerido");
        if (deviceSid <= 0) throw new IllegalArgumentException("SID inválido");
        hostName = clean(hostName);
        ipv4 = clean(ipv4);
        gatewayV4 = clean(gatewayV4);
        ipv6LinkLocal = clean(ipv6LinkLocal);
        ipv6Global = clean(ipv6Global);
        dnsV4 = dnsV4 == null ? List.of() : List.copyOf(dnsV4);
        dnsV6 = dnsV6 == null ? List.of() : List.copyOf(dnsV6);
        if (dnsV4.size() > 2 || dnsV6.size() > 2) throw new IllegalArgumentException("máximo dos DNS por familia");
        String nameError = IpTools.validHostName(hostName);
        if (nameError != null) throw new IllegalArgumentException(nameError);
        InetAddress v4 = IpTools.parseIp(ipv4), gateway = IpTools.parseIp(gatewayV4);
        if (!(v4 instanceof Inet4Address) || !assignable(v4)) throw new IllegalArgumentException("IPv4 inválida");
        if (prefixLength != 24) throw new IllegalArgumentException("el prefijo IPv4 debe ser /24");
        if (!(gateway instanceof Inet4Address) || !assignable(gateway))
            throw new IllegalArgumentException("puerta de enlace IPv4 inválida");
        if ((IpTools.v4Int(ipv4) & IpTools.maskOf(prefixLength))
                != (IpTools.v4Int(gatewayV4) & IpTools.maskOf(prefixLength)))
            throw new IllegalArgumentException("la puerta de enlace no pertenece al /24 asignado");
        if (v4.equals(gateway)) throw new IllegalArgumentException("la IPv4 asignada no puede ser la puerta de enlace");
        InetAddress linkLocal = IpTools.parseIp(ipv6LinkLocal);
        if (!(linkLocal instanceof Inet6Address) || !linkLocal.isLinkLocalAddress())
            throw new IllegalArgumentException("IPv6 de enlace local inválida");
        if (!ipv6Global.isBlank()) {
            InetAddress global = IpTools.parseIp(ipv6Global);
            if (!(global instanceof Inet6Address) || !assignable(global) || !IpTools.isGlobalV6(ipv6Global))
                throw new IllegalArgumentException("IPv6 global inválida");
            if (ipv6PrefixLength < 1 || ipv6PrefixLength > 128 || temporaryIpv6 && ipv6PrefixLength == 128)
                throw new IllegalArgumentException("prefijo IPv6 global inválido");
        } else if (ipv6PrefixLength != 0 || temporaryIpv6) {
            throw new IllegalArgumentException("IPv6 temporal requiere una dirección global");
        }
        validDns(dnsV4, false);
        validDns(dnsV6, true);
    }

    /** Serializa la asignacion como objeto JSON plano para el datagrama Nexus. */
    public String json() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id.toString());
        m.put("sid", deviceSid);
        m.put("host", hostName);
        m.put("v4", ipv4);
        m.put("prefix", prefixLength);
        m.put("gateway", gatewayV4);
        m.put("v6ll", ipv6LinkLocal);
        m.put("v6gua", ipv6Global);
        m.put("v6prefix", ipv6PrefixLength);
        m.put("v6temporary", temporaryIpv6);
        m.put("dnsV4", String.join(",", dnsV4));
        m.put("dnsV6", String.join(",", dnsV6));
        return Json.write(m);
    }

    /** Decodifica una asignacion; devuelve null ante JSON o campos invalidos. */
    public static Assignment fromJson(String text) {
        Map<String, Object> m = Json.object(text);
        if (m == null) return null;
        try {
            Object sid = m.get("sid"), prefix = m.get("prefix"), v6Prefix = m.get("v6prefix");
            if (!(sid instanceof Long s) || !(prefix instanceof Long p) || !(v6Prefix instanceof Long p6)
                    || !(m.get("v6temporary") instanceof Boolean temporary)) return null;
            return new Assignment(UUID.fromString(Json.str(m, "id")), s, Json.str(m, "host"), Json.str(m, "v4"),
                    Math.toIntExact(p), Json.str(m, "gateway"), Json.str(m, "v6ll"), Json.str(m, "v6gua"),
                    Math.toIntExact(p6), temporary, split(Json.str(m, "dnsV4")), split(Json.str(m, "dnsV6")));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Resumen compacto para el panel del cliente. */
    public String summary() {
        StringBuilder b = new StringBuilder(ipv4);
        if (!hostName.isBlank()) b.append(" · ").append(hostName);
        if (temporaryIpv6) b.append(" · IPv6 temporal");
        if (!dnsV4.isEmpty()) b.append(" · DNS ").append(String.join(" / ", dnsV4));
        return b.toString();
    }

    private static String clean(String s) {
        return s == null ? "" : s.trim();
    }

    private static List<String> split(String s) {
        if (s == null || s.isBlank()) return List.of();
        List<String> out = new ArrayList<>(2);
        for (String part: s.split(",", -1)) if (!part.isBlank()) out.add(part.trim());
        return out;
    }

    private static void validDns(List<String> values, boolean ipv6) {
        for (String value: values) {
            InetAddress address = IpTools.parseIp(value);
            if (ipv6 && !(address instanceof Inet6Address) || !ipv6 && !(address instanceof Inet4Address))
                throw new IllegalArgumentException("DNS " + (ipv6 ? "IPv6" : "IPv4") + " inválido");
        }
    }

    private static boolean assignable(InetAddress address) {
        return !address.isAnyLocalAddress() && !address.isLoopbackAddress() && !address.isMulticastAddress();
    }
}
