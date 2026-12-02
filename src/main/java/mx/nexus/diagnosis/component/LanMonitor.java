package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.LanAnomalies.*;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Tcpip4199;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Neighbor;

import java.util.*;

import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;

/**
 * Monitor con estado de presión broadcast y non-unicast y de conflictos de direcciones de la LAN.
 * Consume fotos sin bloquear, el llamador decide la cadencia y conserva una instancia durante la sesión.
 */
public final class LanMonitor {
    private final long intervalNs;
    private final long conflictTtlMs;
    private static final int WINDOW_SIZE = 5;
    private static final double ELEVATED_PPS = 500.0, ELEVATED_PACKET_RATIO = 0.20;
    private static final double ELEVATED_BROADCAST_BPS = 1_000_000.0, ELEVATED_BROADCAST_RATIO = 0.05;
    private static final double SEVERE_PPS = 5_000.0, SEVERE_PACKET_RATIO = 0.50;
    private static final double SEVERE_BROADCAST_PART = 0.60;
    private static final double ELEVATED_UTILIZATION = 0.85, SEVERE_UTILIZATION = 0.98;
    private static final double ELEVATED_DISCARD_RATIO = 0.01, SEVERE_DISCARD_RATIO = 0.05;
    private static final long ELEVATED_DISCARD_PPS = 10, SEVERE_DISCARD_PPS = 100;
    private static final long ELEVATED_UNKNOWN_PPS = 100, SEVERE_UNKNOWN_PPS = 1_000;

    private final Map<Integer, LinkState> links = new HashMap<>();
    private final Map<NeighborKey, ArpState> arp = new HashMap<>();
    private final Map<NeighborKey, ConflictState> conflicts = new HashMap<>();
    private DhcpScan dhcp = new DhcpScan(0, false, "", false, List.of());
    private int neighborSamples;
    private Set<Integer> monitoredIfs = Set.of();

    /** Crea un monitor sin historial. */
    public LanMonitor() {
        intervalNs = MONITOR.lanMs * 1_000_000L;
        conflictTtlMs = LAN.conflictRetentionSec * 1000L;
    }

    /** Resultado fechado de la resolución ARP activa de una puerta de enlace concreta. */
    public record GatewayCheck(int ifIndex, Ip gateway, long at, Iphlp.NeighborResolution resolution) {}

    /** Reemplaza la última exploración DHCP que se incluirá en las siguientes fotos. */
    public synchronized void updateDhcp(DhcpScan scan) {
        dhcp = scan == null ? new DhcpScan(0, false, "", false, List.of()) : scan;
    }

    /**
     * Incorpora una foto de adaptadores, contadores y vecinos y devuelve el estado acumulado de la LAN.
     * {@code nowNanos} mide intervalos y {@code nowMillis} solo fecha la foto y vence conflictos.
     */
    public synchronized LanAnomalies sample(Adapter.Snapshot adapters, List<Iphlp.IfStats> stats,
                                            List<Iphlp.IfRow> ifRows, List<Neighbor> neighbors,
                                            long nowNanos, long nowMillis) {
        return sample(adapters, stats, ifRows, neighbors, List.of(), nowNanos, nowMillis);
    }

    /**
     * Registra los conflictos que Windows anotó (Tcpip 4199) sobre las IPv4 locales actuales, la siguiente muestra los incluye.
     * Va aparte de {@code sample} porque leer el registro de eventos es trabajo pesado y sigue otro periodo.
     */
    public synchronized void system4199(Adapter.Snapshot adapters, List<Tcpip4199.Observation> events, long nowMillis) {
        observeTcpip4199(events, physicalNics(adapters), nowMillis);
    }

    /** Incorpora también las últimas resoluciones ARP dirigidas de las puertas de enlace físicas. */
    public synchronized LanAnomalies sample(Adapter.Snapshot adapters, List<Iphlp.IfStats> stats,
                                            List<Iphlp.IfRow> ifRows, List<Neighbor> neighbors,
                                            List<GatewayCheck> gatewayChecks, long nowNanos, long nowMillis) {
        Map<Integer, Adapter> nics = physicalNics(adapters);
        if (!monitoredIfs.equals(nics.keySet())) {
            monitoredIfs = Set.copyOf(nics.keySet());
            neighborSamples = 0;
            arp.clear();
            conflicts.keySet().removeIf(key -> !monitoredIfs.contains(key.ifIndex()));
        }
        Map<Integer, Iphlp.IfStats> rows = new HashMap<>();
        if (stats != null) for (Iphlp.IfStats row: stats) if (row != null) rows.put(row.ifIndex(), row);

        observeDad(nics, nowMillis);
        observeNeighbors(neighbors, nics, nowMillis);
        conflicts.entrySet().removeIf(entry -> entry.getValue().untilMillis <= nowMillis);

        // EL ESTADO DE TRAFICO SOLO SIGUE NICS FISICOS PRESENTES; UN ifIndex RECICLADO NO HEREDA SU VENTANA.
        links.keySet().retainAll(nics.keySet());
        List<Traffic> traffic = new ArrayList<>(nics.size());
        for (Adapter nic: nics.values()) {
            Iphlp.IfStats row = rows.get(nic.ifIndex());
            LinkState state = links.computeIfAbsent(nic.ifIndex(), ignored -> new LinkState());
            String adapter = adapterName(nic, row);
            if (row == null || row.operStatus() != 1 || row.adminStatus() != 1 || !row.connected()) {
                state.reject(null, nowNanos, "Interfaz sin contadores activos");
            } else {
                state.accept(row, nowNanos, intervalNs);
            }
            traffic.add(state.traffic(nic.ifIndex(), adapter));
        }
        traffic.sort(Comparator.comparingInt(Traffic::ifIndex));

        List<IpConflict> found = new ArrayList<>(conflicts.size());
        for (Map.Entry<NeighborKey, ConflictState> entry: conflicts.entrySet()) {
            ConflictState conflict = entry.getValue();
            if (conflict.untilMillis <= nowMillis) continue;
            NeighborKey key = entry.getKey();
            List<Mac> macs = new ArrayList<>(conflict.macs);
            macs.sort(null);
            found.add(new IpConflict(key.ifIndex(), conflict.adapter, key.ip(), macs,
                    conflict.level(), conflict.evidence()));
        }
        found.sort(Comparator.comparingInt(IpConflict::ifIndex)
                .thenComparing(IpConflict::ip));
        Level conflictLevel = Level.GOOD;
        String conflictReason = "Sin evidencia de direcciones duplicadas en la ventana observada";
        Map<Integer, Iphlp.IfRow> dadRows = new HashMap<>();
        if (ifRows != null) for (Iphlp.IfRow row: ifRows)
            if (row != null && row.family() == 2) dadRows.put(row.ifIndex(), row);
        List<String> disabled = new ArrayList<>();
        boolean dadMeasured = !nics.isEmpty();
        for (Adapter nic: nics.values()) {
            Iphlp.IfRow row = dadRows.get(nic.ifIndex());
            if (row == null) dadMeasured = false;
            else if (row.dadTransmits() == 0) disabled.add(adapterName(nic, null));
        }
        if (!dadMeasured || neighborSamples < 2) {
            conflictLevel = Level.UNKNOWN;
            conflictReason = "DAD o historial ARP/NDP todavía no tienen una ventana válida";
        }
        if (!disabled.isEmpty()) {
            conflictLevel = Level.WARNING;
            conflictReason = "DAD IPv4 deshabilitado en " + String.join(", ", disabled);
        }
        for (IpConflict conflict: found) {
            if (conflict.level() == Level.DANGER) {
                conflictLevel = Level.DANGER;
                conflictReason = conflict.evidence();
                break;
            }
            if (conflict.level() == Level.WARNING && conflictLevel != Level.DANGER) {
                conflictLevel = Level.WARNING;
                conflictReason = conflict.evidence();
            }
        }
        return new LanAnomalies(nowMillis, access(adapters, gatewayChecks), dhcp, traffic,
                conflictLevel, conflictReason, found);
    }

    private static List<Access> access(Adapter.Snapshot adapters, List<GatewayCheck> checks) {
        if (adapters == null || adapters.nics() == null) return List.of();
        List<Access> out = new ArrayList<>();
        // EL ACCESO QUE SE DIAGNOSTICA COMO PRINCIPAL ES EL NIC FISICO PRIMARIO, AUN BAJO UNA VPN O SIN IPV4 POR DHCP FALLIDO
        int primaryIf = adapters.primary() == null ? -1 : adapters.primary().ifIndex();
        for (Adapter nic: adapters.nics()) {
            if (nic == null || !nic.up() || !nic.physical()) continue;
            GatewayCheck check = null;
            if (checks != null) for (GatewayCheck candidate: checks) {
                if (candidate != null && candidate.ifIndex() == nic.ifIndex()
                        && candidate.gateway() != null && candidate.gateway().equals(nic.gatewayV4())) {
                    check = candidate;
                    break;
                }
            }
            boolean primary = primaryIf == nic.ifIndex();
            out.add(access(nic, check, primary));
        }
        out.sort(Comparator.comparingInt(Access::ifIndex));
        return out;
    }

    private static Access access(Adapter nic, GatewayCheck check, boolean primary) {
        // UNA APIPA (169.254/16) SIGNIFICA QUE DHCP NO RESPONDIO: SOLO CUENTA COMO LEASE UTIL UNA IPV4 ENRUTABLE
        Ip ipv4 = null;
        boolean usableIpv4 = false;
        for (AssignedIp address: nic.unicastV4()) {
            if (ipv4 == null) ipv4 = address.ip();
            if (switch (address.ip().scope()) { case UNSPECIFIED, LOOPBACK, LINK, MULTICAST -> false; default -> true; }) {
                ipv4 = address.ip();
                usableIpv4 = true;
                break;
            }
        }

        Ip server = nic.dhcpV4();
        boolean serverKnown = server != null && server.scope() != Ip.Scope.UNSPECIFIED;
        Level dhcpLevel;
        String dhcpReason;
        if (!nic.dhcpV4Enabled()) {
            dhcpLevel = usableIpv4 ? Level.GOOD : Level.DANGER;
            dhcpReason = usableIpv4 ? "IPv4 estática; DHCP no es requerido"
                    : "La asignación IPv4 es estática, pero no hay una dirección utilizable";
        } else if (usableIpv4 && serverKnown) {
            dhcpLevel = Level.GOOD;
            dhcpReason = "Concesión DHCP activa proporcionada por " + server;
        } else if (usableIpv4) {
            dhcpLevel = Level.WARNING;
            dhcpReason = "DHCP está habilitado y hay IPv4, pero Windows no informa el servidor que la asignó";
        } else if (serverKnown) {
            dhcpLevel = Level.DANGER;
            dhcpReason = "Windows identifica el servidor DHCP " + server + ", pero no conserva una IPv4 utilizable";
        } else {
            dhcpLevel = Level.DANGER;
            dhcpReason = "No se encontró ningún servidor DHCP ni se obtuvo una dirección IPv4 utilizable";
        }

        Ip gateway = nic.gatewayV4();
        Level gatewayLevel;
        String gatewayReason;
        long checkedAt = 0;
        boolean matching = check != null && check.ifIndex() == nic.ifIndex() && gateway != null && gateway.equals(check.gateway());
        Iphlp.NeighborResolution resolution = matching ? check.resolution() : null;
        if (gateway == null) {
            gatewayLevel = primary ? Level.DANGER : Level.GOOD;
            gatewayReason = primary ? "No hay una puerta de enlace IPv4 predeterminada para la ruta activa"
                    : "Interfaz local sin ruta predeterminada; no requiere puerta de enlace";
        } else if (resolution == null || !resolution.checked()) {
            gatewayLevel = Level.UNKNOWN;
            gatewayReason = resolution == null ? "La puerta de enlace todavía no se ha comprobado"
                    : "Windows no pudo concluir la resolución ARP de la puerta de enlace (código "
                      + resolution.code() + ")";
            if (matching) checkedAt = check.at();
        } else if (resolution.mac() == null) {
            checkedAt = check.at();
            gatewayLevel = Level.DANGER;
            gatewayReason = "La puerta de enlace " + gateway + " no respondió a la resolución ARP";
        } else {
            checkedAt = check.at();
            gatewayLevel = Level.GOOD;
            gatewayReason = "Puerta de enlace alcanzable en capa 2 · " + resolution.mac();
        }

        return new Access(nic.ifIndex(), adapterName(nic, null), nic.category().name(), primary, nic.dhcpV4Enabled(),
                ipv4, server, gateway, checkedAt, dhcpLevel, dhcpReason, gatewayLevel, gatewayReason);
    }

    private static Map<Integer, Adapter> physicalNics(Adapter.Snapshot adapters) {
        Map<Integer, Adapter> out = new HashMap<>();
        if (adapters == null || adapters.nics() == null) return out;
        for (Adapter nic: adapters.nics()) {
            if (nic == null || !nic.up()) continue;
            if (nic.physical()) {
                out.put(nic.ifIndex(), nic);
            }
        }
        return out;
    }

    private static String adapterName(Adapter nic, Iphlp.IfStats row) {
        if (nic.friendly() != null && !nic.friendly().isBlank()) return nic.friendly();
        if (row != null && row.alias() != null && !row.alias().isBlank()) return row.alias();
        if (nic.description() != null && !nic.description().isBlank()) return nic.description();
        return "interfaz " + nic.ifIndex();
    }

    private void observeDad(Map<Integer, Adapter> nics, long nowMillis) {
        for (Adapter nic: nics.values()) {
            observeDad(nic, nic.unicastV4(), nowMillis);
            observeDad(nic, nic.unicastV6(), nowMillis);
        }
    }

    private void observeDad(Adapter nic, List<AssignedIp> addresses, long nowMillis) {
        if (addresses == null) return;
        for (AssignedIp address: addresses) {
            if (address == null || !address.duplicate()) continue;
            NeighborKey key = new NeighborKey(nic.ifIndex(), address.ip());
            ConflictState conflict = conflicts.computeIfAbsent(key, ignored -> new ConflictState());
            conflict.dad = true;
            conflict.adapter = adapterName(nic, null);
            if (nic.mac() != null) conflict.macs.add(nic.mac());
            conflict.untilMillis = expiry(nowMillis);
        }
    }

    private void observeNeighbors(List<Neighbor> neighbors, Map<Integer, Adapter> nics, long nowMillis) {
        Map<NeighborKey, Set<Mac>> current = new HashMap<>();
        if (neighbors != null) neighborSamples = Math.min(2, neighborSamples + 1);
        if (neighbors != null) for (Neighbor neighbor: neighbors) {
            if (neighbor == null || neighbor.ip() == null
                    || neighbor.mac() == null || !nics.containsKey(neighbor.ifIndex()))
                continue;
            NeighborKey key = new NeighborKey(neighbor.ifIndex(), neighbor.ip());
            current.computeIfAbsent(key, ignored -> new LinkedHashSet<>()).add(neighbor.mac());
        }

        for (Map.Entry<NeighborKey, Set<Mac>> entry: current.entrySet()) {
            NeighborKey key = entry.getKey();
            Set<Mac> macs = entry.getValue();
            ArpState state = arp.computeIfAbsent(key, ignored -> new ArpState());
            boolean changed = state.mac != null && !macs.contains(state.mac);
            boolean multiple = macs.size() > 1;
            if (changed || multiple) {
                ConflictState conflict = conflicts.computeIfAbsent(key, ignored -> new ConflictState());
                conflict.arp = true;
                if (changed) conflict.transitions++;
                if (multiple) conflict.multiple = true;
                conflict.adapter = adapterName(nics.get(key.ifIndex()), key.ifIndex());
                if (state.mac != null) conflict.macs.add(state.mac);
                conflict.macs.addAll(macs);
                conflict.untilMillis = expiry(nowMillis);
            }
            state.mac = macs.stream().sorted().reduce((a, b) -> b).orElse(state.mac);
            state.seenMillis = nowMillis;
        }

        arp.entrySet().removeIf(entry -> !current.containsKey(entry.getKey())
                && Math.max(0, nowMillis - entry.getValue().seenMillis) >= conflictTtlMs);
    }

    private void observeTcpip4199(List<Tcpip4199.Observation> events, Map<Integer, Adapter> nics,
                                  long nowMillis) {
        if (events == null) return;
        for (Tcpip4199.Observation event: events) {
            if (event == null || !nics.containsKey(event.ifIndex()) || event.ip() == null)
                continue;
            Adapter nic = nics.get(event.ifIndex());
            boolean local = false;
            if (nic.unicastV4() != null) for (AssignedIp address: nic.unicastV4()) {
                if (address != null && event.ip().equals(address.ip())) {
                    local = true;
                    break;
                }
            }
            if (!local) continue;
            NeighborKey key = new NeighborKey(event.ifIndex(), event.ip());
            ConflictState conflict = conflicts.computeIfAbsent(key, ignored -> new ConflictState());
            conflict.system4199 = true;
            conflict.systemAcquiring = event.dadState() == 1;
            conflict.adapter = adapterName(nic, null);
            if (nic.mac() != null) conflict.macs.add(nic.mac());
            if (event.foreignMac() != null) conflict.macs.add(event.foreignMac());
            conflict.untilMillis = expiry(nowMillis);
        }
    }

    private static String adapterName(Adapter nic, int ifIndex) {
        return nic == null ? "interfaz " + ifIndex : adapterName(nic, null);
    }

    private long expiry(long nowMillis) {
        long ttl = conflictTtlMs;
        return nowMillis > Long.MAX_VALUE - ttl ? Long.MAX_VALUE : nowMillis + ttl;
    }

    private static final class LinkState {
        private final Deque<Interval> window = new ArrayDeque<>(WINDOW_SIZE);
        private Iphlp.IfStats previous;
        private long previousAt;
        private Level level = Level.UNKNOWN;
        private int cleanStreak;
        private Interval lastAccepted;
        private String unavailableReason = "Se requiere una segunda muestra";

        private void accept(Iphlp.IfStats current, long nowNanos, long intervalNs) {
            if (previous == null) {
                previous = current;
                previousAt = nowNanos;
                unavailableReason = "Se requiere una segunda muestra";
                return;
            }
            long elapsed = nowNanos - previousAt;
            Iphlp.IfStats before = previous;
            previous = current;
            previousAt = nowNanos;
            if (elapsed < intervalNs / 2 || elapsed > intervalNs * 5 / 2) {
                rejectHistory("Intervalo de muestreo inválido");
                return;
            }
            if (reset(before, current)) {
                rejectHistory("Los contadores del adaptador se reiniciaron");
                return;
            }

            Interval interval = Interval.between(before, current, elapsed);
            window.addLast(interval);
            while (window.size() > WINDOW_SIZE) window.removeFirst();
            lastAccepted = interval;
            unavailableReason = "";

            // NIVEL CRUDO DE LA VENTANA: 3 INTERVALOS GRAVES ES PELIGRO; 3 ELEVADOS O UNO GRAVE ES ADVERTENCIA
            int severe = 0, elevated = 0;
            for (Interval value: window) {
                if (value.severe()) severe++;
                if (value.elevated()) elevated++;
            }
            Level raw = severe >= 3 ? Level.DANGER : elevated >= 3 || severe > 0 ? Level.WARNING
                                                     : window.size() < WINDOW_SIZE ? Level.UNKNOWN : Level.GOOD;
            // HISTERESIS: UNA ALARMA SUBE AL INSTANTE PERO SOLO BAJA TRAS UNA RACHA DE INTERVALOS LIMPIOS SEGUIDOS (5 DESDE
            // PELIGRO, 3 DESDE ADVERTENCIA); CUALQUIER INTERVALO SUCIO REINICIA LA RACHA Y EVITA QUE EL AVISO PARPADEE
            boolean clean = !interval.elevated();
            if (level == Level.DANGER) {
                if (clean && ++cleanStreak >= 5) {
                    level = Level.GOOD;
                    cleanStreak = 0;
                    window.clear();
                    window.addLast(interval);
                } else if (!clean) {
                    cleanStreak = 0;
                }
            } else if (level == Level.WARNING) {
                if (raw == Level.DANGER) {
                    level = Level.DANGER;
                    cleanStreak = 0;
                } else if (clean && ++cleanStreak >= 3) {
                    level = Level.GOOD;
                    cleanStreak = 0;
                    window.clear();
                    window.addLast(interval);
                } else if (!clean) {
                    cleanStreak = 0;
                }
            } else {
                level = raw;
                cleanStreak = 0;
            }
        }

        private void reject(Iphlp.IfStats current, long nowNanos, String reason) {
            previous = current;
            previousAt = nowNanos;
            rejectHistory(reason);
        }

        private void rejectHistory(String reason) {
            window.clear();
            cleanStreak = 0;
            unavailableReason = reason;
            if (level != Level.DANGER && level != Level.WARNING) level = Level.UNKNOWN;
        }

        private Traffic traffic(int ifIndex, String adapter) {
            Interval shown = level == Level.GOOD ? window.peekLast() : worst(window);
            if (shown == null) shown = lastAccepted;
            if (shown == null) {
                return new Traffic(ifIndex, adapter, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        false, false, false,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, Level.UNKNOWN, level, unavailableReason);
            }
            // LA TORMENTA BROADCAST/MULTICAST USA LOS MISMOS UMBRALES DE VENTANA QUE EL NIVEL GENERAL, CON SUS PROPIOS INTERVALOS;
            // SIN VENTANA VALIDA (SEGUNDA MUESTRA PENDIENTE O HISTORIAL DESCARTADO) QUEDA SIN MEDIR
            int severeStorm = 0, elevatedStorm = 0;
            for (Interval value: window) {
                int storm = value.in().severeStorm() || value.out().severeStorm() ? 2 : value.in().storm() || value.out().storm() ? 1 : 0;
                if (storm == 2) severeStorm++;
                if (storm > 0) elevatedStorm++;
            }
            Level nonUnicast = severeStorm >= 3 ? Level.DANGER : elevatedStorm >= 3 || severeStorm > 0 ? Level.WARNING
                    : level == Level.UNKNOWN || window.isEmpty() ? Level.UNKNOWN : Level.GOOD;
            Direction risk = shown.risk();
            String reason = reason(level, window, shown, unavailableReason);
            return new Traffic(ifIndex, adapter, shown.sampleMs(),
                    shown.in().bps(), shown.out().bps(), shown.in().pps(), shown.out().pps(),
                    shown.in().errorPps(), shown.out().errorPps(), shown.in().discardPps(), shown.out().discardPps(),
                    shown.in().unknownPps(), shown.in().utilization() * 100.0, shown.out().utilization() * 100.0,
                    shown.paused(), shown.notAuthenticated(), shown.lowPower(),
                    shown.in().broadcastBps(), shown.out().broadcastBps(),
                    shown.in().multicastBps(), shown.out().multicastBps(), shown.in().nonUnicastPps(),
                    shown.out().nonUnicastPps(), risk.nonUnicastRatio() * 100.0, risk.broadcastRatio() * 100.0,
                    risk.broadcastPart() * 100.0, nonUnicast, level, reason);
        }
    }

    private static Interval worst(Deque<Interval> window) {
        Interval best = null;
        for (Interval interval: window) {
            if (best == null || interval.rank() > best.rank()
                    || interval.rank() == best.rank() && interval.score() > best.score()) best = interval;
        }
        return best;
    }

    private static String reason(Level level, Deque<Interval> window, Interval shown, String unavailable) {
        if (level == Level.UNKNOWN)
            return unavailable == null || unavailable.isBlank() ? "Muestra no disponible" : unavailable;
        if (window.isEmpty() && unavailable != null && !unavailable.isBlank()) {
            return (level == Level.DANGER ? "Alerta de tormenta conservada" : "Alerta de tráfico conservada")
                    + "; " + unavailable;
        }
        int severe = 0, elevated = 0;
        for (Interval interval: window) {
            if (interval.severe()) severe++;
            if (interval.elevated()) elevated++;
        }
        Direction risk = shown.risk();
        String direction = shown.direction();
        String kind = switch (risk.kind()) {
            case MULTICAST -> "multicast";
            case MIXED -> "non-unicast mixto";
            case LOAD -> "de saturación";
            case ERROR -> "con errores de interfaz";
            case DISCARD -> "con descartes";
            case UNKNOWN_PROTOCOL -> "de protocolos desconocidos";
            case LINK_STATE -> "del estado NDIS";
            default -> "broadcast";
        };
        boolean storm = risk.kind() == Kind.BROADCAST || risk.kind() == Kind.MULTICAST || risk.kind() == Kind.MIXED;
        if (level == Level.DANGER)
            return (storm ? "Tormenta " : "Condición L2 ") + kind + " " + direction
                    + " sostenida (" + severe + "/5 intervalos severos)";
        if (level == Level.WARNING && severe > 0 && elevated < 3)
            return "Pico " + kind + " " + direction + "; aún no sostenido";
        if (level == Level.WARNING)
            return "Tráfico " + kind + " " + direction + " elevado (" + elevated + "/5 intervalos)";
        return "Carga, errores, descartes y tráfico no unicast normales";
    }

    private static boolean reset(Iphlp.IfStats before, Iphlp.IfStats after) {
        return after.inOctets() < before.inOctets() || after.inUcastPkts() < before.inUcastPkts()
                || after.inNUcastPkts() < before.inNUcastPkts()
                || after.inMulticastOctets() < before.inMulticastOctets()
                || after.inBroadcastOctets() < before.inBroadcastOctets()
                || after.inErrors() < before.inErrors() || after.inDiscards() < before.inDiscards()
                || after.inUnknownProtos() < before.inUnknownProtos()
                || after.outOctets() < before.outOctets() || after.outUcastPkts() < before.outUcastPkts()
                || after.outNUcastPkts() < before.outNUcastPkts()
                || after.outMulticastOctets() < before.outMulticastOctets()
                || after.outBroadcastOctets() < before.outBroadcastOctets()
                || after.outErrors() < before.outErrors() || after.outDiscards() < before.outDiscards();
    }

    private record Interval(long sampleMs, Direction in, Direction out,
                            boolean paused, boolean notAuthenticated, boolean lowPower) {
        private static Interval between(Iphlp.IfStats before, Iphlp.IfStats after, long elapsedNanos) {
            double seconds = elapsedNanos / 1_000_000_000.0;
            Direction in = Direction.of(after.inOctets() - before.inOctets(),
                    after.inUcastPkts() - before.inUcastPkts(), after.inNUcastPkts() - before.inNUcastPkts(),
                    after.inMulticastOctets() - before.inMulticastOctets(),
                    after.inBroadcastOctets() - before.inBroadcastOctets(), after.inErrors() - before.inErrors(),
                    after.inDiscards() - before.inDiscards(), after.inUnknownProtos() - before.inUnknownProtos(),
                    after.rxSpeed(), after.statusFlags(), seconds);
            Direction out = Direction.of(after.outOctets() - before.outOctets(),
                    after.outUcastPkts() - before.outUcastPkts(), after.outNUcastPkts() - before.outNUcastPkts(),
                    after.outMulticastOctets() - before.outMulticastOctets(),
                    after.outBroadcastOctets() - before.outBroadcastOctets(), after.outErrors() - before.outErrors(),
                    after.outDiscards() - before.outDiscards(), 0, after.txSpeed(), 0, seconds);
            return new Interval(Math.max(1L, Math.round(elapsedNanos / 1_000_000.0)), in, out,
                    after.paused(), after.notAuthenticated(), after.lowPower());
        }

        private boolean severe() {
            return in.severe() || out.severe();
        }

        private boolean elevated() {
            return in.elevated() || out.elevated();
        }

        private int rank() {
            return severe() ? 2 : elevated() ? 1 : 0;
        }

        private double score() {
            return Math.max(in.score(), out.score());
        }

        private Direction risk() {
            if (out.rank() > in.rank()) return out;
            if (out.rank() == in.rank() && out.score() > in.score()) return out;
            return in;
        }

        private String direction() {
            int rank = risk().rank();
            boolean inbound = in.rank() == rank && rank > 0, outbound = out.rank() == rank && rank > 0;
            if (inbound && outbound) return "bidireccional";
            return outbound ? "saliente" : "entrante";
        }
    }

    private record Direction(long bps, long pps, long broadcastBps, long multicastBps, long nonUnicastPps,
                             long errorPps, long discardPps, long unknownPps, double utilization,
                             double nonUnicastRatio, double broadcastRatio, double broadcastPart,
                             boolean elevated, boolean severe, boolean storm, boolean severeStorm, Kind kind) {
        private static Direction of(long octets, long unicastPkts, long nonUnicastPkts, long multicastOctets,
                                    long broadcastOctets, long errors, long discards, long unknown,
                                    long linkSpeed, int statusFlags, double seconds) {
            long bps = rate(octets, seconds, 8.0);
            long packets = unicastPkts + nonUnicastPkts;
            long pps = rate(packets, seconds, 1.0);
            long nonUnicastPps = rate(nonUnicastPkts, seconds, 1.0);
            long broadcastBps = rate(broadcastOctets, seconds, 8.0);
            long multicastBps = rate(multicastOctets, seconds, 8.0);
            long errorPps = rate(errors, seconds, 1.0);
            long discardPps = rate(discards, seconds, 1.0);
            long unknownPps = rate(unknown, seconds, 1.0);
            double utilization = linkSpeed <= 0 ? 0 : Math.min(1.0, (double) bps / linkSpeed);
            double packetRatio = ratio(nonUnicastPkts, unicastPkts + nonUnicastPkts);
            double broadcastRatio = ratio(broadcastOctets, octets);
            double broadcastPart = ratio(broadcastOctets, broadcastOctets + multicastOctets);
            double discardRatio = ratio(discards, packets + discards);
            boolean linkState = (statusFlags & (0x08 | 0x20)) != 0;
            boolean nonUnicast = nonUnicastPps >= ELEVATED_PPS && packetRatio >= ELEVATED_PACKET_RATIO
                    || broadcastBps >= ELEVATED_BROADCAST_BPS && broadcastRatio >= ELEVATED_BROADCAST_RATIO;
            boolean elevated = nonUnicast || utilization >= ELEVATED_UTILIZATION || errorPps > 0
                    || discardPps >= ELEVATED_DISCARD_PPS && discardRatio >= ELEVATED_DISCARD_RATIO
                    || unknownPps >= ELEVATED_UNKNOWN_PPS || linkState;
            boolean severeNonUnicast = nonUnicastPps >= SEVERE_PPS && packetRatio >= SEVERE_PACKET_RATIO
                    && broadcastPart >= SEVERE_BROADCAST_PART;
            boolean severe = severeNonUnicast || utilization >= SEVERE_UTILIZATION || errorPps > 0
                    || discardPps >= SEVERE_DISCARD_PPS && discardRatio >= SEVERE_DISCARD_RATIO
                    || unknownPps >= SEVERE_UNKNOWN_PPS || linkState;
            Kind kind = linkState ? Kind.LINK_STATE : errorPps > 0 ? Kind.ERROR
                    : discardPps >= ELEVATED_DISCARD_PPS && discardRatio >= ELEVATED_DISCARD_RATIO ? Kind.DISCARD
                    : unknownPps >= ELEVATED_UNKNOWN_PPS ? Kind.UNKNOWN_PROTOCOL
                    : utilization >= ELEVATED_UTILIZATION ? Kind.LOAD
                    : broadcastPart >= SEVERE_BROADCAST_PART ? Kind.BROADCAST
                    : broadcastPart <= 0.40 ? Kind.MULTICAST : Kind.MIXED;
            return new Direction(bps, pps, broadcastBps, multicastBps, nonUnicastPps, errorPps, discardPps,
                    unknownPps, utilization, packetRatio, broadcastRatio, broadcastPart, elevated, severe,
                    nonUnicast, severeNonUnicast, kind);
        }

        private int rank() {
            return severe ? 2 : elevated ? 1 : 0;
        }

        private double score() {
            return Math.max(Math.max(nonUnicastPps / SEVERE_PPS, broadcastBps / ELEVATED_BROADCAST_BPS), utilization)
                    + nonUnicastRatio + broadcastRatio + broadcastPart + errorPps + discardPps / 100.0
                    + unknownPps / 1_000.0;
        }
    }

    private static long rate(long delta, double seconds, double multiplier) {
        if (delta <= 0 || seconds <= 0) return 0;
        double value = delta * multiplier / seconds;
        return value >= Long.MAX_VALUE ? Long.MAX_VALUE : Math.round(value);
    }

    private static double ratio(long value, long total) {
        if (value <= 0 || total <= 0) return 0;
        return Math.min(1.0, (double) value / total);
    }

    private enum Kind {BROADCAST, MULTICAST, MIXED, LOAD, ERROR, DISCARD, UNKNOWN_PROTOCOL, LINK_STATE}

    private record NeighborKey(int ifIndex, Ip ip) {}

    private static final class ArpState {
        private Mac mac;
        private long seenMillis;
    }

    private static final class ConflictState {
        private final Set<Mac> macs = new HashSet<>();
        private String adapter = "";
        private long untilMillis;
        private int transitions;
        private boolean dad, arp, multiple, system4199, systemAcquiring;

        private Level level() {
            if (dad || multiple || transitions >= 2) return Level.DANGER;
            if (system4199) return systemAcquiring ? Level.WARNING : Level.DANGER;
            return Level.WARNING;
        }

        private String evidence() {
            if (system4199 && (dad || multiple || transitions >= 2)) return "Windows Tcpip 4199 confirmó el conflicto; "
                    + (dad ? "DAD también marcó la dirección duplicada" : multiple
                                                                          ? "ARP/NDP expuso varias MAC simultáneas" : "ARP/NDP alternó repetidamente entre MAC");
            if (system4199) return systemAcquiring
                    ? "Windows Tcpip 4199 detectó conflicto durante adquisición de la IPv4 local"
                    : "Windows Tcpip 4199 confirmó una MAC extranjera usando la IPv4 local";
            if (dad && arp) return "DAD de Windows y múltiples MAC observadas por ARP/NDP";
            if (dad) return "DAD de Windows marcó la dirección como duplicada";
            if (multiple) return "ARP/NDP expuso varias MAC simultáneas para la misma IP e interfaz";
            return transitions >= 2 ? "ARP/NDP alternó repetidamente entre múltiples MAC"
                    : "ARP/NDP observó un cambio de MAC aislado; posible migración o conflicto";
        }
    }
}
