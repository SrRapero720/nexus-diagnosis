package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.LanAnomalies;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import java.util.*;

// MAPEA UNA FOTO COHERENTE DE CADA ADAPTADOR PARA LA CABECERA DEL DASHBOARD.
public final class AdapterHeaderModel {
    private AdapterHeaderModel() {}

    public static Snapshot map(AdapterFacts.Snapshot source, List<Iphlp.IfStats> stats,
                        List<NicHardware.NicDevice> hardware, LanAnomalies anomalies,
                        long capturedAt) {
        if (source == null || source.nics() == null) return new Snapshot(capturedAt, List.of());

        Map<Integer, Iphlp.IfStats> statsByIndex = indexStats(stats);
        Map<String, NicHardware.NicDevice> hardwareByName = indexHardware(hardware);
        Map<Integer, LanAnomalies.Access> accessByIndex = new HashMap<>();
        Map<Integer, LanAnomalies.Traffic> trafficByIndex = new HashMap<>();
        Map<Integer, List<LanAnomalies.IpConflict>> conflictsByIndex = new HashMap<>();
        if (anomalies != null) {
            for (LanAnomalies.Access access: safe(anomalies.access()))
                if (access != null) accessByIndex.putIfAbsent(access.ifIndex(), access);
            for (LanAnomalies.Traffic traffic: safe(anomalies.traffic()))
                if (traffic != null) trafficByIndex.putIfAbsent(traffic.ifIndex(), traffic);
            for (LanAnomalies.IpConflict conflict: safe(anomalies.conflicts()))
                if (conflict != null)
                    conflictsByIndex.computeIfAbsent(conflict.ifIndex(), ignored -> new ArrayList<>()).add(conflict);
        }

        int effectiveV4 = effectiveIndex(source, stats, false);
        int effectiveV6 = AdapterFacts.effectiveDefaultIfIndex(source, stats, true);
        List<Adapter> rows = new ArrayList<>();
        for (AdapterFacts.Nic nic: source.nics()) {
            if (nic == null || nic.category() == AdapterFacts.Category.LOOPBACK) continue;
            Iphlp.IfStats stat = statsByIndex.get(nic.ifIndex());
            List<IphlpRoute> routes = defaultRoutes(source.routes(), nic);
            int ipv6Index = nic.ipv6IfIndex() > 0 ? nic.ipv6IfIndex() : nic.ifIndex();
            boolean effectiveV4Row = effectiveV4 == nic.ifIndex();
            IphlpRoute effectiveV4Route = effectiveV4Row ? bestFamily(routes, false) : null;
            boolean effectiveV6Row = effectiveV6 == ipv6Index;
            IphlpRoute effectiveV6Route = effectiveV6Row ? bestFamily(routes, true) : null;
            NicHardware.NicDevice device = hardwareFor(nic.description(), hardwareByName, hardware);
            rows.add(new Adapter(safe(nic.guid()), nic, stat, device, accessByIndex.get(nic.ifIndex()),
                    trafficByIndex.get(nic.ifIndex()), conflictsByIndex.getOrDefault(nic.ifIndex(), List.of()), routes,
                    category(nic, stat), effectiveV4Row, effectiveV6Row, effectiveV4Route, effectiveV6Route));
        }
        rows.sort(Comparator
                .comparing(Adapter::effectiveV4).reversed()
                .thenComparing(row -> row.nic().up() ? 0 : 1)
                .thenComparing(row -> row.stats() != null && row.stats().connected() ? 0 : 1)
                .thenComparing(row -> safe(row.nic().friendly()), String.CASE_INSENSITIVE_ORDER)
                .thenComparing(Adapter::guid, String.CASE_INSENSITIVE_ORDER)
                .thenComparingInt(row -> row.nic().ifIndex()));
        return new Snapshot(capturedAt, rows);
    }

    private static Map<Integer, Iphlp.IfStats> indexStats(List<Iphlp.IfStats> stats) {
        Map<Integer, Iphlp.IfStats> out = new HashMap<>();
        for (Iphlp.IfStats stat: safe(stats)) if (stat != null) out.putIfAbsent(stat.ifIndex(), stat);
        return out;
    }

    private static Map<String, NicHardware.NicDevice> indexHardware(List<NicHardware.NicDevice> hardware) {
        Map<String, NicHardware.NicDevice> out = new HashMap<>();
        for (NicHardware.NicDevice device: safe(hardware)) {
            if (device != null && !safe(device.friendly()).isBlank())
                out.putIfAbsent(normalize(device.friendly()), device);
        }
        return out;
    }

    private static NicHardware.NicDevice hardwareFor(String description,
                                                     Map<String, NicHardware.NicDevice> exact,
                                                     List<NicHardware.NicDevice> hardware) {
        String wanted = normalize(description);
        if (wanted.isBlank()) return null;
        NicHardware.NicDevice match = exact.get(wanted);
        if (match != null) return match;
        for (NicHardware.NicDevice device: safe(hardware)) {
            String friendly = normalize(device == null ? "" : device.friendly());
            if (!friendly.isBlank() && (friendly.contains(wanted) || wanted.contains(friendly))) return device;
        }
        return null;
    }

    private static List<IphlpRoute> defaultRoutes(List<IphlpRoute> routes, AdapterFacts.Nic nic) {
        List<IphlpRoute> out = new ArrayList<>();
        int ipv6Index = nic.ipv6IfIndex() > 0 ? nic.ipv6IfIndex() : nic.ifIndex();
        for (IphlpRoute route: AdapterFacts.internetRoutes(routes)) {
            if (route.ifIndex() == (isV6(route) ? ipv6Index : nic.ifIndex()))
                out.add(route);
        }
        return out;
    }

    private static IphlpRoute bestFamily(List<IphlpRoute> routes, boolean v6) {
        IphlpRoute best = null;
        for (IphlpRoute route: routes)
            if (isV6(route) == v6 && (best == null || route.prefixLen() > best.prefixLen()
                    || route.prefixLen() == best.prefixLen() && route.metric() < best.metric())) best = route;
        return best;
    }

    public static String effectiveV4Guid(AdapterFacts.Snapshot source, List<Iphlp.IfStats> stats) {
        return effectiveGuid(source, stats, false);
    }

    public static String effectiveV6Guid(AdapterFacts.Snapshot source, List<Iphlp.IfStats> stats) {
        return effectiveGuid(source, stats, true);
    }

    private static String effectiveGuid(AdapterFacts.Snapshot source, List<Iphlp.IfStats> stats, boolean v6) {
        if (source == null) return "";
        int effective = effectiveIndex(source, stats, v6);
        for (AdapterFacts.Nic nic: safe(source.nics()))
            if (nic != null && (v6 && nic.ipv6IfIndex() > 0 ? nic.ipv6IfIndex() : nic.ifIndex()) == effective)
                return safe(nic.guid());
        return "";
    }

    // GAA YA SELECCIONA UN PRIMARIO FISICO CON IPV4; SE USA SI LA TABLA /0 NO PUDO LEERSE EN ESTA MISMA FOTO.
    private static int effectiveIndex(AdapterFacts.Snapshot source, List<Iphlp.IfStats> stats, boolean v6) {
        int effective = AdapterFacts.effectiveDefaultIfIndex(source, stats, v6);
        if (effective >= 0 || v6 || source == null || source.primary() == null) return effective;
        AdapterFacts.Nic primary = source.primary();
        if (!primary.up() || primary.defaultV4Disabled() || primary.category() == AdapterFacts.Category.LOOPBACK || primary.unicastV4().isEmpty()) return -1;
        for (Iphlp.IfStats row: safe(stats))
            if (row != null && row.ifIndex() == primary.ifIndex() && row.disconnected()) return -1;
        return primary.ifIndex();
    }

    private static Category category(AdapterFacts.Nic nic, Iphlp.IfStats stats) {
        if (stats != null && stats.physicalMediumType() == 10) return Category.BLUETOOTH;
        if (nic.category() == null) return Category.OTHER;
        return switch (nic.category()) {
            case ETHERNET -> Category.ETHERNET;
            case WIFI -> Category.WIFI;
            case TUNNEL -> Category.TUNNEL;
            default -> Category.OTHER;
        };
    }

    private static boolean isV6(IphlpRoute route) {
        return route.destPrefix() != null && route.destPrefix().indexOf(':') >= 0;
    }

    private static String normalize(String value) {
        return safe(value).trim().toLowerCase(Locale.ROOT);
    }

    private static String safe(String value) {
        return value == null ? "" : value;
    }

    private static <T> List<T> safe(List<T> values) {
        return values == null ? List.of() : values;
    }
    public enum Category {ETHERNET, WIFI, BLUETOOTH, TUNNEL, OTHER}

    public record Snapshot(long capturedAt, List<Adapter> adapters) {
        public Snapshot {
            adapters = adapters == null ? List.of() : List.copyOf(adapters);
        }
    }

    public record Adapter(String guid, AdapterFacts.Nic nic, Iphlp.IfStats stats,
                   NicHardware.NicDevice hardware, LanAnomalies.Access access,
                   LanAnomalies.Traffic traffic, List<LanAnomalies.IpConflict> conflicts,
                   List<IphlpRoute> routes, Category category,
                   boolean effectiveV4, boolean effectiveV6,
                   IphlpRoute effectiveV4Route, IphlpRoute effectiveV6Route) {
        public Adapter {
            guid = guid == null ? "" : guid;
            conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
            routes = routes == null ? List.of() : List.copyOf(routes);
            category = category == null ? Category.OTHER : category;
        }
    }

}
