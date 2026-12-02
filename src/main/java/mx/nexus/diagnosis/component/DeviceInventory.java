package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.ServiceInfo;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Autoridad de identidad, presencia y metadatos para la UI y el reporte.
 * El tipo elegido por el usuario se aplica al publicar y la clasificación automática sigue viva debajo y vuelve si el usuario lo quita.
 */
public final class DeviceInventory {
    private static final int UNRESPONSIVE_MISSES = 3;
    private static final long RETENTION_MS = 30 * 60_000L;
    private final Map<String, Scope> scopes = new LinkedHashMap<>();
    private final DeviceOverrides overrides;

    /** Inventario que publica solo el tipo automático. */
    public DeviceInventory() { this(null); }

    /** Inventario que publica el tipo elegido por el usuario en {@code overrides}, o solo el automático con null. */
    public DeviceInventory(DeviceOverrides overrides) { this.overrides = overrides; }

    /** Actualiza la presencia de toda la red con una ronda medida y clasifica cada equipo con todo lo que se sabe de él. */
    public synchronized List<Device> update(String scopeId, List<Device> seeds, boolean measured, long now) {
        Scope scope = scopes.computeIfAbsent(scopeId, Scope::new);
        if (!measured) return snapshot(scope);
        Map<Ip, Device> incoming = new LinkedHashMap<>();
        Map<Mac, Integer> macCounts = new HashMap<>();
        for (Device seed: seeds) {
            incoming.put(seed.ip(), seed);
            Mac mac = station(seed.mac());
            if (mac != null) macCounts.merge(mac, 1, Integer::sum);
        }

        // UNA MAC ÚNICA QUE CAMBIÓ DE IP CONSERVA SU IDENTIDAD; UNA IP REUTILIZADA POR OTRA MAC LA REEMPLAZA.
        for (Device seed: incoming.values()) {
            Mac normalized = station(seed.mac());
            if (normalized == null || macCounts.get(normalized) != 1) continue;
            State atIp = scope.byIp.get(seed.ip());
            if (atIp != null && (atIp.mac != null && !atIp.mac.equals(normalized)
                    || atIp.mac == null && atIp.reportedMac != null && !atIp.reportedMac.equals(normalized))) scope.byIp.remove(seed.ip());
            List<State> prior = scope.byIp.values().stream().filter(state -> normalized.equals(state.mac)
                    && !state.ip.equals(seed.ip()) && !incoming.containsKey(state.ip)).toList();
            if (prior.size() == 1) {
                State moved = prior.getFirst();
                scope.byIp.remove(moved.ip);
                moved.ip = seed.ip();
                scope.byIp.put(moved.ip, moved);
            }
        }
        for (Device seed: incoming.values()) {
            Mac normalized = station(seed.mac());
            State state = scope.byIp.get(seed.ip());
            if (state != null && state.mac != null && normalized != null && !state.mac.equals(normalized)) {
                scope.byIp.remove(seed.ip());
                state = null;
            }
            if (state == null) {
                state = new State(seed.ip());
                scope.byIp.put(seed.ip(), state);
            }
            if (normalized != null) state.mac = normalized;
            state.router = seed.router();
            if (state.name.isEmpty()) state.name = seed.ip().text();
            if (seed.v6() != null) state.v6 = seed.v6();
            if (seed.v6Local() != null) state.v6Local = seed.v6Local();
            state.evidence = state.evidence.merge(seed.evidence());
            // LA RONDA VE LA EVIDENCIA ACUMULADA, EL NOMBRE Y EL FABRICANTE: ASI NO CONTRADICE LO QUE DEDUJO enrich
            DeviceKind kind = seed.kind() != null ? seed.kind() : classify(state);
            if (state.kind == null || kind != DeviceKind.GENERIC) state.kind = kind;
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

    /** Enriquece un equipo con nombre, tipo, fabricante, host y servicios, o devuelve false si ya no coincide su MAC. */
    public synchronized boolean enrich(String scopeId, Ip ip, Mac expectedMac, String name, DeviceKind kind,
                                       String vendor, String hostname, ServiceInfo services, long now) {
        Scope scope = scopes.get(scopeId);
        State state = scope == null ? null : scope.byIp.get(ip);
        if (state == null || !Objects.equals(state.mac, station(expectedMac))) return false;
        if (name != null && !name.isBlank()) state.name = name;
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
            if (!known.name().isBlank()) state.name = known.name();
            else if (!known.model().isBlank()) state.name = known.model();
            if (!known.vendor().isBlank()) state.vendor = known.vendor();
        }
        // LO ACUMULADO (SERVICIOS DE RONDAS ANTERIORES INCLUIDOS) DECIDE. EL TIPO DEL LLAMADOR SOLO CUBRE UN EQUIPO SIN PISTAS
        DeviceKind derived = classify(state);
        if (derived != DeviceKind.GENERIC) state.kind = derived;
        else if (kind != null && (kind != DeviceKind.GENERIC || state.kind == null)) state.kind = kind;
        state.metadataAt = now;
        return true;
    }

    /** Devuelve la foto de los equipos de un ámbito, vacía si no existe. */
    public synchronized List<Device> snapshot(String scopeId) {
        Scope scope = scopes.get(scopeId);
        return scope == null ? List.of() : snapshot(scope);
    }

    /** Marca un equipo como visto y reinicia sus fallos de presencia. */
    public synchronized void seen(String scopeId, Ip ip, long now) {
        Scope scope = scopes.get(scopeId);
        State state = scope == null ? null : scope.byIp.get(ip);
        if (state == null) return;
        state.misses = 0;
        state.unresponsiveAt = 0;
        state.seenAt = now;
    }

    /** Aplica la identidad que anuncia el agente SNMP del equipo, un cambio de MAC es otro equipo. */
    public synchronized boolean interfaceIdentity(String scopeId, Ip ip, Mac expectedMac, Mac value, List<Ip> addresses) {
        Scope scope = scopes.get(scopeId);
        State state = scope == null ? null : scope.byIp.get(ip);
        Mac normalized = station(value);
        if (state == null || !Objects.equals(state.mac, station(expectedMac))) return false;
        if (state.mac == null && state.reportedMac != null && normalized != null && !state.reportedMac.equals(normalized)) {
            State replacement = new State(ip);
            replacement.router = state.router; replacement.seenAt = state.seenAt;
            replacement.misses = state.misses; replacement.unresponsiveAt = state.unresponsiveAt;
            scope.byIp.put(ip, replacement);
            state = replacement;
        }
        if (normalized != null) state.reportedMac = normalized;
        if (!addresses.isEmpty()) {
            state.reportedAddresses = List.copyOf(addresses);
            state.evidence = state.evidence.withIpv6(HostEvidence.Ipv6Source.REMOTE_SNMP);
        }
        return true;
    }

    /** Elimina un ámbito del inventario. */
    public synchronized void removeScope(String scopeId) { scopes.remove(scopeId); }

    /** Conserva solo los ámbitos indicados. */
    public synchronized void retainScopes(Set<String> scopeIds) { scopes.keySet().retainAll(scopeIds); }

    /** Vacía el inventario. */
    public synchronized void clear() { scopes.clear(); }

    // UNICO LUGAR QUE CONSTRUYE LOS EQUIPOS PUBLICADOS: EL TIPO ELEGIDO POR EL USUARIO REEMPLAZA AL AUTOMATICO Y SE MARCA
    private List<Device> snapshot(Scope scope) {
        List<Device> out = new ArrayList<>(scope.byIp.size());
        for (State state: scope.byIp.values()) {
            Device.Presence presence = state.misses >= UNRESPONSIVE_MISSES
                    ? Device.Presence.UNRESPONSIVE : state.misses == 0
                    ? Device.Presence.OBSERVED : Device.Presence.PENDING;
            Device device = new Device(identity(state), state.ip, state.mac == null ? state.reportedMac : state.mac, state.router,
                    state.v6, state.v6Local, state.reportedAddresses, state.name, state.kind, state.hostname, state.vendor,
                    state.evidence, presence, state.seenAt, state.metadataAt);
            DeviceKind chosen = overrides == null ? null : overrides.kind(scope.id, device);
            out.add(chosen == null ? device : new Device(device.id(), device.ip(), device.mac(), device.router(), device.v6(),
                    device.v6Local(), device.reported(), device.name(), chosen, device.hostname(), device.vendor(),
                    device.evidence().withChosen(), device.presence(), device.seenAt(), device.metadataAt()));
        }
        out.sort(Comparator.comparing(Device::ip));
        return List.copyOf(out);
    }

    // TODO LO QUE SE SABE DEL EQUIPO: FABRICANTE, NOMBRES, EVIDENCIA DEL ENLACE Y LOS SERVICIOS QUE ESA EVIDENCIA YA ACUMULA
    private static DeviceKind classify(State state) {
        return DeviceKind.classify(state.vendor, state.name + ' ' + state.hostname, state.router, state.evidence, null);
    }

    private static String identity(State state) {
        // LA IP MANTIENE FILAS DISTINTAS CUANDO PROXY ARP EXPONE UNA MISMA MAC EN VARIOS HOSTS.
        return state.mac == null ? "ip:" + state.ip : "mac:" + state.mac + "|ip:" + state.ip;
    }

    // SOLO UNA MAC UNICAST IDENTIFICA A UN EQUIPO; CERO, DIFUSION O MULTICAST NO SON IDENTIDAD
    private static Mac station(Mac mac) {
        return mac != null && mac.unicast() ? mac : null;
    }

    private static final class Scope {
        final String id;
        final Map<Ip, State> byIp = new LinkedHashMap<>();
        Scope(String id) { this.id = id; }
    }
    private static final class State {
        Ip ip;
        Mac mac;
        Mac reportedMac;
        List<Ip> reportedAddresses = List.of();
        boolean router;
        String name = "";
        DeviceKind kind;
        String hostname = "";
        String vendor = "";
        Ip v6;
        Ip v6Local;
        HostEvidence evidence = HostEvidence.NONE;
        int misses;
        long unresponsiveAt;
        long seenAt;
        long metadataAt;
        State(Ip ip) { this.ip = Objects.requireNonNull(ip); }
    }
}
