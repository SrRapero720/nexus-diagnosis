package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import java.util.*;

// MAPEA UNA FOTO COHERENTE DE CADA ADAPTADOR PARA LA CABECERA DEL DASHBOARD.
public final class AdapterHeaderModel {
    private AdapterHeaderModel() {}

    /**
     * Fila de la cabecera: la salud del adaptador y su estado LAN, de rutas y de rol en la salida a Internet.
     *
     * @param health adaptador, contadores y controlador; sus tasas son -1 salvo en el adaptador muestreado
     * @param access asignación IPv4 y alcance de la puerta de enlace; null si no se midió
     * @param traffic presión de tráfico L2; null si no se midió
     * @param conflicts conflictos de direcciones de la interfaz
     * @param routes rutas a Internet de la interfaz
     * @param category medio mostrado; Bluetooth se reconoce por el medio físico de sus contadores
     * @param effectiveV4 verdadero si Windows sale a Internet por esta interfaz en IPv4
     * @param effectiveV6 verdadero si Windows sale a Internet por esta interfaz en IPv6
     */
    public record Row(SystemInfo.NicHealth health, LanAnomalies.Access access, LanAnomalies.Traffic traffic,
                      List<LanAnomalies.IpConflict> conflicts, List<Route> routes, Adapter.Category category,
                      boolean effectiveV4, boolean effectiveV6) {
        public Row {
            conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
            routes = routes == null ? List.of() : List.copyOf(routes);
            category = category == null ? Adapter.Category.OTHER : category;
        }
    }

    // measured APORTA LAS TASAS DE ERROR DEL ADAPTADOR QUE SE MUESTREO DOS VECES; EL RESTO NO TIENE TASAS
    public static List<Row> map(Adapter.Snapshot source, List<Iphlp.IfStats> stats, List<NicHardware.NicDevice> hardware,
                                LanAnomalies anomalies, SystemInfo.NicHealth measured) {
        if (source == null) return List.of();
        Map<Integer, Iphlp.IfStats> statsByIndex = new HashMap<>();
        for (Iphlp.IfStats stat: safe(stats)) if (stat != null) statsByIndex.putIfAbsent(stat.ifIndex(), stat);
        Map<String, NicHardware.NicDevice> hardwareByName = new HashMap<>();
        for (NicHardware.NicDevice device: safe(hardware))
            if (device != null && !normalize(device.friendly()).isBlank()) hardwareByName.putIfAbsent(normalize(device.friendly()), device);
        Map<Integer, LanAnomalies.Access> accessByIndex = new HashMap<>();
        Map<Integer, LanAnomalies.Traffic> trafficByIndex = new HashMap<>();
        Map<Integer, List<LanAnomalies.IpConflict>> conflictsByIndex = new HashMap<>();
        if (anomalies != null) {
            for (LanAnomalies.Access access: anomalies.access()) if (access != null) accessByIndex.putIfAbsent(access.ifIndex(), access);
            for (LanAnomalies.Traffic traffic: anomalies.traffic()) if (traffic != null) trafficByIndex.putIfAbsent(traffic.ifIndex(), traffic);
            for (LanAnomalies.IpConflict conflict: anomalies.conflicts())
                if (conflict != null) conflictsByIndex.computeIfAbsent(conflict.ifIndex(), ignored -> new ArrayList<>()).add(conflict);
        }

        Adapter effectiveV4 = AdapterFacts.effective(source, stats, false), effectiveV6 = AdapterFacts.effective(source, stats, true);
        List<Route> internet = AdapterFacts.internetRoutes(source.routes());
        List<Row> rows = new ArrayList<>();
        for (Adapter nic: source.nics()) {
            if (nic == null || nic.category() == Adapter.Category.LOOPBACK) continue;
            Iphlp.IfStats stat = statsByIndex.get(nic.ifIndex());
            List<Route> routes = internet.stream().filter(route -> route.ifIndex() == nic.index(route.v6())).toList();
            NicHardware.NicDevice device = hardwareFor(nic.description(), hardwareByName, hardware);
            boolean sampled = measured != null && measured.nic() != null && nic.guid().equalsIgnoreCase(measured.nic().guid());
            SystemInfo.NicHealth health = sampled
                    ? new SystemInfo.NicHealth(nic, stat, device, measured.inErrorsPerSec(), measured.outErrorsPerSec(),
                    measured.inDiscardsPerSec(), measured.outDiscardsPerSec())
                    : new SystemInfo.NicHealth(nic, stat, device, -1, -1, -1, -1);
            // EL CONTROLADOR BLUETOOTH PAN SE ANUNCIA COMO ETHERNET; SOLO SU MEDIO FISICO (10) LO DELATA
            Adapter.Category category = stat != null && stat.physicalMediumType() == 10 ? Adapter.Category.BLUETOOTH : nic.category();
            rows.add(new Row(health, accessByIndex.get(nic.ifIndex()), trafficByIndex.get(nic.ifIndex()),
                    conflictsByIndex.getOrDefault(nic.ifIndex(), List.of()), routes, category,
                    nic.equals(effectiveV4), nic.equals(effectiveV6)));
        }
        rows.sort(Comparator
                .comparing(Row::effectiveV4).reversed()
                .thenComparing(row -> row.health().nic().up() ? 0 : 1)
                .thenComparing(row -> row.health().stats() != null && row.health().stats().connected() ? 0 : 1)
                .thenComparing(row -> safe(row.health().nic().friendly()), String.CASE_INSENSITIVE_ORDER)
                .thenComparing(row -> safe(row.health().nic().guid()), String.CASE_INSENSITIVE_ORDER)
                .thenComparingInt(row -> row.health().nic().ifIndex()));
        return List.copyOf(rows);
    }

    private static NicHardware.NicDevice hardwareFor(String description, Map<String, NicHardware.NicDevice> exact,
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

    private static String normalize(String value) {
        return safe(value).trim().toLowerCase(Locale.ROOT);
    }

    private static String safe(String value) {
        return value == null ? "" : value;
    }

    private static <T> List<T> safe(List<T> values) {
        return values == null ? List.of() : values;
    }
}
