package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.backend.result.ServiceInfo;
import mx.nexus.diagnosis.model.IpAddress;
import mx.nexus.diagnosis.model.NetworkDevice;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

// AUTORIDAD DE IDENTIDAD, PRESENCIA Y METADATOS PARA UI Y REPORTE.
public final class DeviceInventory {
    private static final int UNRESPONSIVE_MISSES = 3;
    private static final long RETENTION_MS = 30 * 60_000L;
    private final Map<String, Scope> scopes = new LinkedHashMap<>();

    public record Seed(String ip, String mac, boolean router, String kind, String v6, String v6Local,
                       HostEvidence evidence) {
        public Seed { evidence = evidence == null ? HostEvidence.NONE : evidence; }
    }

    public synchronized List<NetworkDevice> update(String scopeId, List<Seed> seeds, boolean measured, long now) {
        Scope scope = scopes.computeIfAbsent(scopeId, ignored -> new Scope());
        if (!measured) return snapshot(scope);
        Map<String, Seed> incoming = new LinkedHashMap<>();
        Map<String, Integer> macCounts = new HashMap<>();
        for (Seed seed: seeds) {
            incoming.put(seed.ip(), seed);
            String mac = mac(seed.mac());
            if (!mac.isEmpty()) macCounts.merge(mac, 1, Integer::sum);
        }

        // UNA MAC ÚNICA QUE CAMBIÓ DE IP CONSERVA SU IDENTIDAD; UNA IP REUTILIZADA POR OTRA MAC LA REEMPLAZA.
        for (Seed seed: incoming.values()) {
            String normalized = mac(seed.mac());
            if (normalized.isEmpty() || macCounts.get(normalized) != 1) continue;
            State atIp = scope.byIp.get(seed.ip());
            if (atIp != null && (!atIp.mac.isEmpty() && !atIp.mac.equals(normalized)
                    || atIp.mac.isEmpty() && !atIp.reportedMac.isEmpty() && !atIp.reportedMac.equals(normalized))) scope.byIp.remove(seed.ip());
            List<State> prior = scope.byIp.values().stream().filter(state -> state.mac.equals(normalized)
                    && !state.ip.equals(seed.ip()) && !incoming.containsKey(state.ip)).toList();
            if (prior.size() == 1) {
                State moved = prior.getFirst();
                scope.byIp.remove(moved.ip);
                moved.ip = seed.ip();
                scope.byIp.put(moved.ip, moved);
            }
        }
        for (Seed seed: incoming.values()) {
            String normalized = mac(seed.mac());
            State state = scope.byIp.get(seed.ip());
            if (state != null && !state.mac.isEmpty() && !normalized.isEmpty() && !state.mac.equals(normalized)) {
                scope.byIp.remove(seed.ip());
                state = null;
            }
            if (state == null) {
                state = new State(seed.ip());
                scope.byIp.put(seed.ip(), state);
            }
            if (!normalized.isEmpty()) state.mac = normalized;
            state.router = seed.router();
            if (state.kind.isEmpty() || !DeviceKind.GENERIC.label().equals(seed.kind())) state.kind = clean(seed.kind());
            if (state.name.isEmpty()) state.name = seed.ip();
            if (!clean(seed.v6()).isEmpty()) state.v6 = seed.v6();
            if (!clean(seed.v6Local()).isEmpty()) state.v6Local = seed.v6Local();
            state.evidence = state.evidence.merge(seed.evidence());
            state.misses = 0;
            state.unresponsiveAt = 0;
            state.seenAt = now;
        }
        scope.byIp.values().removeIf(state -> {
            if (incoming.containsKey(state.ip)) return false;
            if (state.misses < UNRESPONSIVE_MISSES) state.misses++;
            if (state.misses == UNRESPONSIVE_MISSES && state.unresponsiveAt == 0) state.unresponsiveAt = now;
            return state.unresponsiveAt > 0 && now - state.unresponsiveAt >= RETENTION_MS;
        });
        return snapshot(scope);
    }

    public synchronized boolean enrich(String scopeId, String ip, String expectedMac, String name, String kind,
                                       String vendor, String hostname, ServiceInfo services, long now) {
        Scope scope = scopes.get(scopeId);
        State state = scope == null ? null : scope.byIp.get(ip);
        if (state == null || !sameIdentity(state.mac, expectedMac)) return false;
        if (name != null && !name.isBlank()) state.name = name;
        if (kind != null && (!DeviceKind.GENERIC.label().equals(kind) || state.kind.isEmpty())) state.kind = kind;
        if (vendor != null && !vendor.isBlank()) state.vendor = vendor;
        if (hostname != null && !hostname.isBlank()) state.hostname = hostname;
        state.evidence = state.evidence.withServices(services);
        // UNA RESPUESTA DIRECTA DE SERVICIO SIGUE PROBANDO PRESENCIA AUNQUE ICMP ESTÉ FILTRADO.
        if (services != null && !services.equals(ServiceInfo.NONE)) {
            state.misses = 0;
            state.unresponsiveAt = 0;
            state.seenAt = now;
        }
        ServiceInfo known = state.evidence.services();
        if (known.printer() && !state.router) {
            state.kind = DeviceKind.PRINTER.label();
            if (!known.name().isBlank()) state.name = known.name();
            else if (!known.model().isBlank()) state.name = known.model();
            if (!known.vendor().isBlank()) state.vendor = known.vendor();
        }
        state.metadataAt = now;
        return true;
    }

    public synchronized List<NetworkDevice> snapshot(String scopeId) {
        Scope scope = scopes.get(scopeId);
        return scope == null ? List.of() : snapshot(scope);
    }

    public synchronized void seen(String scopeId, String ip, long now) {
        Scope scope = scopes.get(scopeId);
        State state = scope == null ? null : scope.byIp.get(ip);
        if (state == null) return;
        state.misses = 0;
        state.unresponsiveAt = 0;
        state.seenAt = now;
    }

    synchronized boolean interfaceIdentity(String scopeId, String ip, String expectedMac, String value, List<String> addresses) {
        Scope scope = scopes.get(scopeId);
        State state = scope == null ? null : scope.byIp.get(ip);
        String normalized = mac(value);
        if (state == null || !sameIdentity(state.mac, expectedMac)) return false;
        if (state.mac.isEmpty() && !state.reportedMac.isEmpty() && !normalized.isEmpty() && !state.reportedMac.equals(normalized)) {
            State replacement = new State(ip);
            replacement.router = state.router; replacement.seenAt = state.seenAt;
            replacement.misses = state.misses; replacement.unresponsiveAt = state.unresponsiveAt;
            scope.byIp.put(ip, replacement);
            state = replacement;
        }
        if (!normalized.isEmpty()) state.reportedMac = normalized;
        if (!addresses.isEmpty()) {
            state.reportedAddresses = List.copyOf(addresses);
            state.evidence = state.evidence.withIpv6(HostEvidence.Ipv6Source.REMOTE_SNMP);
        }
        return true;
    }

    public synchronized void removeScope(String scopeId) { scopes.remove(scopeId); }

    public synchronized void retainScopes(Set<String> scopeIds) { scopes.keySet().retainAll(scopeIds); }

    public synchronized void clear() { scopes.clear(); }

    private static List<NetworkDevice> snapshot(Scope scope) {
        List<NetworkDevice> out = new ArrayList<>(scope.byIp.size());
        for (State state: scope.byIp.values()) {
            List<IpAddress> addresses = new ArrayList<>();
            addresses.add(IpAddress.observed(state.ip));
            if (!state.v6.isEmpty()) addresses.add(IpAddress.observed(state.v6));
            if (!state.v6Local.isEmpty()) addresses.add(IpAddress.observed(state.v6Local));
            for (String ip: state.reportedAddresses)
                if (addresses.stream().noneMatch(known -> IpTools.sameIp(known.value(), ip))) addresses.add(IpAddress.observed(ip));
            addresses = addresses.stream().distinct().toList();
            NetworkDevice.Presence presence = state.misses >= UNRESPONSIVE_MISSES
                    ? NetworkDevice.Presence.UNRESPONSIVE : state.misses == 0
                    ? NetworkDevice.Presence.OBSERVED : NetworkDevice.Presence.PENDING;
            out.add(new NetworkDevice(identity(state), state.name, state.kind, state.hostname, state.vendor,
                    state.mac.isEmpty() ? state.reportedMac : state.mac,
                    state.router, addresses, state.evidence, presence, state.seenAt, state.metadataAt));
        }
        out.sort((first, second) -> IpTools.compareV4(first.primaryIp(), second.primaryIp()));
        return List.copyOf(out);
    }

    private static String identity(State state) {
        // LA IP MANTIENE FILAS DISTINTAS CUANDO PROXY ARP EXPONE UNA MISMA MAC EN VARIOS HOSTS.
        return state.mac.isEmpty() ? "ip:" + state.ip : "mac:" + state.mac + "|ip:" + state.ip;
    }

    private static boolean sameIdentity(String known, String expected) {
        String normalized = mac(expected);
        return known.isEmpty() == normalized.isEmpty() && (known.isEmpty() || known.equals(normalized));
    }

    static String mac(String value) {
        if (value == null) return "";
        String normalized = value.replace('-', ':').toUpperCase(Locale.ROOT);
        if (!normalized.matches("([0-9A-F]{2}:){5}[0-9A-F]{2}") || normalized.equals("00:00:00:00:00:00")
                || normalized.equals("FF:FF:FF:FF:FF:FF") || (Integer.parseInt(normalized.substring(0, 2), 16) & 1) != 0) return "";
        return normalized;
    }

    private static String clean(String value) { return value == null ? "" : value; }

    private static final class Scope { final Map<String, State> byIp = new LinkedHashMap<>(); }
    private static final class State {
        String ip;
        String mac = "";
        String reportedMac = "";
        List<String> reportedAddresses = List.of();
        boolean router;
        String name = "";
        String kind = "";
        String hostname = "";
        String vendor = "";
        String v6 = "";
        String v6Local = "";
        HostEvidence evidence = HostEvidence.NONE;
        int misses;
        long unresponsiveAt;
        long seenAt;
        long metadataAt;
        State(String ip) { this.ip = Objects.requireNonNull(ip); }
    }
}
