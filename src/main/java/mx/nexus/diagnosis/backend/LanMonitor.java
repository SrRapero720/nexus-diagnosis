package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.LanAnomalies;
import mx.nexus.diagnosis.backend.result.LanAnomalies.*;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Tcpip4199;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.*;

import static mx.nexus.diagnosis.config.Timing.CONFLICT_RETENTION;
import static mx.nexus.diagnosis.config.Timing.LAN_INTERVAL;

// MONITOR STATEFUL DE PRESIÓN BROADCAST/NON-UNICAST Y CONFLICTOS DE DIRECCIONES DE LA LAN.
// CONSUME FOTOS SIN BLOQUEAR; EL LLAMADOR DECIDE LA CADENCIA Y CONSERVA UNA INSTANCIA DURANTE LA SESIÓN.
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

    public LanMonitor() {
        this(Settings.get());
    }

    public LanMonitor(Settings config) {
        intervalNs = config.millis(LAN_INTERVAL) * 1_000_000L;
        conflictTtlMs = config.millis(CONFLICT_RETENTION);
    }

    // RESULTADO FECHADO DE LA RESOLUCIÓN ARP ACTIVA DE UNA PUERTA DE ENLACE CONCRETA.
    public record GatewayCheck(int ifIndex, String gateway, long at, Iphlp.NeighborResolution resolution) {}

    // REEMPLAZA LA ÚLTIMA EXPLORACIÓN DHCP QUE SE INCLUIRÁ EN LAS SIGUIENTES FOTOS.
    public synchronized void updateDhcp(DhcpScan scan) {
        dhcp = scan == null ? new DhcpScan(0, false, "", false, List.of()) : scan;
    }

    // INCORPORA UNA FOTO DE ADAPTADORES, CONTADORES Y VECINOS Y DEVUELVE EL ESTADO ACUMULADO
    // DE LA LAN. NOWNANOS MIDE INTERVALOS; NOWMILLIS SOLO FECHA LA FOTO Y VENCE CONFLICTOS.
    public synchronized LanAnomalies sample(AdapterFacts.Snapshot adapters, List<Iphlp.IfStats> stats,
                                            List<Iphlp.IfRow> ifRows, List<Iphlp.Neighbor> neighbors,
                                            long nowNanos, long nowMillis) {
        return sample(adapters, stats, ifRows, neighbors, List.of(), nowNanos, nowMillis);
    }

    // INCORPORA TAMBIÉN LAS ÚLTIMAS RESOLUCIONES ARP DIRIGIDAS DE LAS PUERTAS DE ENLACE FÍSICAS.
    public synchronized LanAnomalies sample(AdapterFacts.Snapshot adapters, List<Iphlp.IfStats> stats,
                                            List<Iphlp.IfRow> ifRows, List<Iphlp.Neighbor> neighbors,
                                            List<GatewayCheck> gatewayChecks, long nowNanos, long nowMillis) {
        return sample(adapters, stats, ifRows, neighbors, gatewayChecks, List.of(), nowNanos, nowMillis);
    }

    // INCORPORA EL EVENTO NATIVO TCPIP 4199 YA CORRELACIONADO CONTRA LA IPV4 Y NIC LOCALES ACTUALES.
    public synchronized LanAnomalies sample(AdapterFacts.Snapshot adapters, List<Iphlp.IfStats> stats,
                                            List<Iphlp.IfRow> ifRows, List<Iphlp.Neighbor> neighbors,
                                            List<GatewayCheck> gatewayChecks, List<Tcpip4199.Observation> tcpip4199,
                                            long nowNanos, long nowMillis) {
        Map<Integer, AdapterFacts.Nic> nics = physicalNics(adapters);
        if (!monitoredIfs.equals(nics.keySet())) {
            monitoredIfs = Set.copyOf(nics.keySet());
            neighborSamples = 0;
            arp.clear();
            conflicts.keySet().removeIf(key -> !monitoredIfs.contains(key.ifIndex()));
        }
        Map<Integer, Iphlp.IfStats> rows = new HashMap<>();
        if (stats != null) for (Iphlp.IfStats row : stats) if (row != null) rows.put(row.ifIndex(), row);

        observeDad(nics, nowMillis);
        observeNeighbors(neighbors, nics, nowMillis);
        observeTcpip4199(tcpip4199, nics, nowMillis);
        expireConflicts(nowMillis);

        // EL ESTADO DE TRAFICO SOLO SIGUE NICS FISICOS PRESENTES; UN ifIndex RECICLADO NO HEREDA SU VENTANA.
        links.keySet().retainAll(nics.keySet());
        List<Traffic> traffic = new ArrayList<>(nics.size());
        for (AdapterFacts.Nic nic: nics.values()) {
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
            List<String> macs = new ArrayList<>(conflict.macs);
            macs.sort(String::compareTo);
            found.add(new IpConflict(key.ifIndex(), conflict.adapter, key.ip(), macs,
                    conflict.level(), conflict.evidence()));
        }
        found.sort(Comparator.comparingInt(IpConflict::ifIndex)
                .thenComparing(IpConflict::ip, IpTools::compareV4));
        Level conflictLevel = Level.GOOD;
        String conflictReason = "Sin evidencia de direcciones duplicadas en la ventana observada";
        Map<Integer, Iphlp.IfRow> dadRows = new HashMap<>();
        if (ifRows != null) for (Iphlp.IfRow row : ifRows)
            if (row != null && row.family() == 2) dadRows.put(row.ifIndex(), row);
        List<String> disabled = new ArrayList<>();
        boolean dadMeasured = !nics.isEmpty();
        for (AdapterFacts.Nic nic: nics.values()) {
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
        return new LanAnomalies(nowMillis, access(adapters, stats, gatewayChecks), dhcp, traffic,
                conflictLevel, conflictReason, found);
    }

    private static List<Access> access(AdapterFacts.Snapshot adapters, List<Iphlp.IfStats> stats,
                                       List<GatewayCheck> checks) {
        if (adapters == null || adapters.nics() == null) return List.of();
        List<Access> out = new ArrayList<>();
        int primaryIf = AdapterFacts.effectiveDefaultIfIndex(adapters, stats, false);
        if (primaryIf < 0 && adapters.primary() != null) primaryIf = adapters.primary().ifIndex();
        if (primaryIf <= 0) for (AdapterFacts.Nic nic : adapters.nics()) {
            if (nic != null && nic.up() && (nic.category() == AdapterFacts.Category.ETHERNET
                    || nic.category() == AdapterFacts.Category.WIFI)) {
                primaryIf = nic.ifIndex();
                break;
            }
        }
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (nic == null || !nic.up() || nic.category() != AdapterFacts.Category.ETHERNET
                    && nic.category() != AdapterFacts.Category.WIFI) continue;
            GatewayCheck check = null;
            if (checks != null) for (GatewayCheck candidate : checks) {
                if (candidate != null && candidate.ifIndex() == nic.ifIndex()
                        && nic.gatewayV4().equals(candidate.gateway())) {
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

    private static Access access(AdapterFacts.Nic nic, GatewayCheck check, boolean primary) {

        String ipv4 = "";
        boolean usableIpv4 = false;
        for (IphlpUnicast address: nic.unicastV4()) {
            if (address == null || address.ip() == null || address.ip().isBlank()) continue;
            if (ipv4.isBlank()) ipv4 = address.ip();
            try {
                InetAddress parsed = InetAddress.ofLiteral(address.ip());
                if (parsed instanceof Inet4Address && !parsed.isAnyLocalAddress() && !parsed.isLoopbackAddress()
                        && !parsed.isLinkLocalAddress() && !parsed.isMulticastAddress()) {
                    ipv4 = address.ip();
                    usableIpv4 = true;
                    break;
                }
            } catch (IllegalArgumentException ignored) {
                // UNA DIRECCION QUE WINDOWS NO PUEDA VOLVER A INTERPRETAR NO CUENTA COMO LEASE UTIL
            }
        }

        String server = nic.dhcpV4() == null ? "" : nic.dhcpV4().trim();
        boolean serverKnown = !server.isBlank() && !"0.0.0.0".equals(server);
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

        String gateway = nic.gatewayV4() == null ? "" : nic.gatewayV4().trim();
        Level gatewayLevel;
        String gatewayReason;
        long checkedAt = 0;
        boolean matching = check != null && check.ifIndex() == nic.ifIndex() && gateway.equals(check.gateway());
        Iphlp.NeighborResolution resolution = matching ? check.resolution() : null;
        if (gateway.isBlank()) {
            gatewayLevel = primary ? Level.DANGER : Level.GOOD;
            gatewayReason = primary ? "No hay una puerta de enlace IPv4 predeterminada para la ruta activa"
                    : "Interfaz local sin ruta predeterminada; no requiere puerta de enlace";
        } else if (resolution == null || !resolution.checked()) {
            gatewayLevel = Level.UNKNOWN;
            gatewayReason = resolution == null ? "La puerta de enlace todavía no se ha comprobado"
                    : "Windows no pudo concluir la resolución ARP de la puerta de enlace (código "
                      + resolution.code() + ")";
            if (matching) checkedAt = check.at();
        } else if (resolution.mac() == null || resolution.mac().isBlank()) {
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

    private static Map<Integer, AdapterFacts.Nic> physicalNics(AdapterFacts.Snapshot adapters) {
        Map<Integer, AdapterFacts.Nic> out = new HashMap<>();
        if (adapters == null || adapters.nics() == null) return out;
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (nic == null || !nic.up()) continue;
            if (nic.category() == AdapterFacts.Category.ETHERNET || nic.category() == AdapterFacts.Category.WIFI) {
                out.put(nic.ifIndex(), nic);
            }
        }
        return out;
    }

    private static String adapterName(AdapterFacts.Nic nic, Iphlp.IfStats row) {
        if (nic.friendly() != null && !nic.friendly().isBlank()) return nic.friendly();
        if (row != null && row.alias() != null && !row.alias().isBlank()) return row.alias();
        if (nic.description() != null && !nic.description().isBlank()) return nic.description();
        return "interfaz " + nic.ifIndex();
    }

    private void observeDad(Map<Integer, AdapterFacts.Nic> nics, long nowMillis) {
        for (AdapterFacts.Nic nic: nics.values()) {
            observeDad(nic, nic.unicastV4(), nowMillis);
            observeDad(nic, nic.unicastV6(), nowMillis);
        }
    }

    private void observeDad(AdapterFacts.Nic nic, List<IphlpUnicast> addresses, long nowMillis) {
        if (addresses == null) return;
        for (IphlpUnicast address: addresses) {
            if (address == null || !address.duplicate() || address.ip() == null || address.ip().isBlank()) continue;
            NeighborKey key = new NeighborKey(nic.ifIndex(), address.ip().trim());
            ConflictState conflict = conflicts.computeIfAbsent(key, ignored -> new ConflictState());
            conflict.dad = true;
            conflict.adapter = adapterName(nic, null);
            if (nic.mac() != null && !nic.mac().isBlank()) conflict.macs.add(normalizeMac(nic.mac()));
            conflict.untilMillis = expiry(nowMillis);
        }
    }

    private void observeNeighbors(List<Iphlp.Neighbor> neighbors, Map<Integer, AdapterFacts.Nic> nics, long nowMillis) {
        Map<NeighborKey, Set<String>> current = new HashMap<>();
        if (neighbors != null) neighborSamples = Math.min(2, neighborSamples + 1);
        if (neighbors != null) for (Iphlp.Neighbor neighbor : neighbors) {
            if (neighbor == null || neighbor.ip() == null || neighbor.ip().isBlank()
                    || neighbor.mac() == null || neighbor.mac().isBlank() || !nics.containsKey(neighbor.ifIndex()))
                continue;
            NeighborKey key = new NeighborKey(neighbor.ifIndex(), neighbor.ip().trim());
            current.computeIfAbsent(key, ignored -> new LinkedHashSet<>()).add(normalizeMac(neighbor.mac()));
        }

        for (Map.Entry<NeighborKey, Set<String>> entry: current.entrySet()) {
            NeighborKey key = entry.getKey();
            Set<String> macs = entry.getValue();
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
                && elapsedMillis(nowMillis, entry.getValue().seenMillis) >= conflictTtlMs);
    }

    private void observeTcpip4199(List<Tcpip4199.Observation> events, Map<Integer, AdapterFacts.Nic> nics,
                                  long nowMillis) {
        if (events == null) return;
        for (Tcpip4199.Observation event: events) {
            if (event == null || !nics.containsKey(event.ifIndex()) || event.ip() == null || event.ip().isBlank())
                continue;
            AdapterFacts.Nic nic = nics.get(event.ifIndex());
            boolean local = false;
            if (nic.unicastV4() != null) for (IphlpUnicast address : nic.unicastV4()) {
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
            String localMac = normalizeMac(nic.mac());
            if (!localMac.isBlank()) conflict.macs.add(localMac);
            String foreign = normalizeMac(event.foreignMac());
            if (!foreign.isBlank()) conflict.macs.add(foreign);
            conflict.untilMillis = expiry(nowMillis);
        }
    }

    private static String adapterName(AdapterFacts.Nic nic, int ifIndex) {
        return nic == null ? "interfaz " + ifIndex : adapterName(nic, null);
    }

    private void expireConflicts(long nowMillis) {
        conflicts.entrySet().removeIf(entry -> entry.getValue().untilMillis <= nowMillis);
    }

    private long expiry(long nowMillis) {
        long ttl = conflictTtlMs;
        return nowMillis > Long.MAX_VALUE - ttl ? Long.MAX_VALUE : nowMillis + ttl;
    }

    private static long elapsedMillis(long nowMillis, long beforeMillis) {
        if (nowMillis < beforeMillis) return 0;
        return nowMillis - beforeMillis;
    }

    private static String normalizeMac(String mac) {
        return mac.trim().toUpperCase();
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

            int severe = 0, elevated = 0;
            for (Interval value: window) {
                if (value.severe()) severe++;
                if (value.elevated()) elevated++;
            }
            Level raw = severe >= 3 ? Level.DANGER : elevated >= 3 || severe > 0 ? Level.WARNING
                                                     : window.size() < WINDOW_SIZE ? Level.UNKNOWN : Level.GOOD;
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
                        0, 0, 0, 0, 0, 0, 0, 0, 0, level, unavailableReason);
            }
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
                    risk.broadcastPart() * 100.0, level, reason);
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
                             boolean elevated, boolean severe, Kind kind) {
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
                    unknownPps, utilization, packetRatio, broadcastRatio, broadcastPart, elevated, severe, kind);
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

    private record NeighborKey(int ifIndex, String ip) {}

    private static final class ArpState {
        private String mac;
        private long seenMillis;
    }

    private static final class ConflictState {
        private final Set<String> macs = new HashSet<>();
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
