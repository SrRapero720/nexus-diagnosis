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
                         String ipv6LinkLocal, String ipv6Global, List<String> dnsV4, List<String> dnsV6) {
    public Assignment {
        if (id == null) throw new IllegalArgumentException("id requerido");
        if (deviceSid <= 0) throw new IllegalArgumentException("sid invalido");
        hostName = clean(hostName);
        ipv4 = clean(ipv4);
        gatewayV4 = clean(gatewayV4);
        ipv6LinkLocal = clean(ipv6LinkLocal);
        ipv6Global = clean(ipv6Global);
        dnsV4 = dnsV4 == null ? List.of() : List.copyOf(dnsV4);
        dnsV6 = dnsV6 == null ? List.of() : List.copyOf(dnsV6);
        if (dnsV4.size() > 2 || dnsV6.size() > 2) throw new IllegalArgumentException("maximo dos DNS por familia");
        String nameError = IpTools.validHostName(hostName);
        if (nameError != null) throw new IllegalArgumentException(nameError);
        InetAddress v4 = IpTools.parseIp(ipv4), gateway = IpTools.parseIp(gatewayV4);
        if (!(v4 instanceof Inet4Address) || !assignable(v4)) throw new IllegalArgumentException("IPv4 invalida");
        if (prefixLength != 24) throw new IllegalArgumentException("el prefijo IPv4 debe ser /24");
        if (!(gateway instanceof Inet4Address) || !assignable(gateway))
            throw new IllegalArgumentException("puerta de enlace IPv4 invalida");
        if ((IpTools.v4Int(ipv4) & IpTools.maskOf(prefixLength))
                != (IpTools.v4Int(gatewayV4) & IpTools.maskOf(prefixLength)))
            throw new IllegalArgumentException("la puerta de enlace no pertenece al /24 asignado");
        InetAddress linkLocal = IpTools.parseIp(ipv6LinkLocal);
        if (!(linkLocal instanceof Inet6Address) || !linkLocal.isLinkLocalAddress())
            throw new IllegalArgumentException("IPv6 link-local invalida");
        if (!ipv6Global.isBlank()) {
            InetAddress global = IpTools.parseIp(ipv6Global);
            if (!(global instanceof Inet6Address) || !assignable(global) || global.isLinkLocalAddress())
                throw new IllegalArgumentException("IPv6 global invalida");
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
        m.put("dnsV4", String.join(",", dnsV4));
        m.put("dnsV6", String.join(",", dnsV6));
        return Json.write(m);
    }

    /** Decodifica una asignacion; devuelve null ante JSON o campos invalidos. */
    public static Assignment fromJson(String text) {
        Map<String, Object> m = Json.object(text);
        if (m == null) return null;
        try {
            Object sid = m.get("sid"), prefix = m.get("prefix");
            if (!(sid instanceof Long s) || !(prefix instanceof Long p)) return null;
            return new Assignment(UUID.fromString(Json.str(m, "id")), s, Json.str(m, "host"), Json.str(m, "v4"),
                    Math.toIntExact(p), Json.str(m, "gateway"), Json.str(m, "v6ll"), Json.str(m, "v6gua"),
                    split(Json.str(m, "dnsV4")), split(Json.str(m, "dnsV6")));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Resumen compacto para el panel del cliente. */
    public String summary() {
        StringBuilder b = new StringBuilder(ipv4);
        if (!hostName.isBlank()) b.append(" · ").append(hostName);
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
                throw new IllegalArgumentException("DNS " + (ipv6 ? "IPv6" : "IPv4") + " invalido");
        }
    }

    private static boolean assignable(InetAddress address) {
        return !address.isAnyLocalAddress() && !address.isLoopbackAddress() && !address.isMulticastAddress();
    }
}
