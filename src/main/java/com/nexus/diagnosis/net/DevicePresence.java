package com.nexus.diagnosis.net;

import java.util.HashMap;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

// LA UI Y EL REPORTE COMPARTEN LA MISMA RETENCION Y RECONCILIACION DE IDENTIDADES POR SUBRED.
public final class DevicePresence {
    private static final int OFFLINE_MISSES = 3;
    private static final long OFFLINE_TTL_MS = 30 * 60_000L;
    private final Map<String, Seen> hosts = new LinkedHashMap<>();

    public <T> Map<String, String> update(List<T> incoming, Function<T, String> ip, Function<T, String> mac, long now) {
        Map<String, String> current = new LinkedHashMap<>();
        Map<String, Integer> counts = new HashMap<>();
        for (T host: incoming) {
            String address = ip.apply(host), identity = identity(mac.apply(host));
            current.put(address, identity);
        }
        for (String identity: current.values()) if (!identity.isEmpty()) counts.merge(identity, 1, Integer::sum);
        Map<String, List<String>> missingByMac = new HashMap<>();
        for (var old: hosts.entrySet())
            if (!current.containsKey(old.getKey()) && !old.getValue().mac.isEmpty())
                missingByMac.computeIfAbsent(old.getValue().mac, ignored -> new ArrayList<>()).add(old.getKey());
        Map<String, String> moved = new HashMap<>();
        // SOLO TRASLADA UNA MAC UNICA CUYA IP ANTERIOR YA NO RESPONDE; DOS IP ACTIVAS PUEDEN SER ALIAS LEGITIMOS.
        for (var host: current.entrySet()) {
            String address = host.getKey(), identity = host.getValue();
            if (identity.isEmpty() || counts.get(identity) != 1) continue;
            List<String> previous = missingByMac.getOrDefault(identity, List.of());
            if (previous.size() == 1 && (!hosts.containsKey(address) || !identity.equals(hosts.get(address).mac)))
                moved.put(previous.getFirst(), address);
            for (String old: previous) hosts.remove(old);
        }
        for (var host: current.entrySet()) {
            Seen seen = hosts.computeIfAbsent(host.getKey(), ignored -> new Seen());
            if (!host.getValue().isEmpty()) seen.mac = host.getValue();
            seen.misses = 0;
            seen.offlineAt = 0;
        }
        hosts.entrySet().removeIf(host -> {
            if (current.containsKey(host.getKey())) return false;
            Seen seen = host.getValue();
            if (seen.misses < OFFLINE_MISSES) seen.misses++;
            if (seen.misses == OFFLINE_MISSES && seen.offlineAt == 0) seen.offlineAt = now;
            return seen.offlineAt > 0 && now - seen.offlineAt >= OFFLINE_TTL_MS;
        });
        return moved;
    }

    public boolean retained(String ip) {
        return hosts.containsKey(ip);
    }

    public boolean online(String ip) {
        Seen seen = hosts.get(ip);
        return seen != null && seen.misses < OFFLINE_MISSES;
    }

    private static String identity(String mac) {
        if (mac == null) return "";
        String value = mac.replace('-', ':').toUpperCase(Locale.ROOT);
        return value.matches("([0-9A-F]{2}:){5}[0-9A-F]{2}") && !value.equals("00:00:00:00:00:00")
                && (Integer.parseInt(value.substring(0, 2), 16) & 1) == 0 ? value : "";
    }

    private static final class Seen {
        String mac = "";
        int misses;
        long offlineAt;
    }
}
