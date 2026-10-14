package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.NetworkMap;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Ras;
import java.util.*;
import java.util.stream.Stream;

// MAPEA UNA FOTO COHERENTE DE CADA ADAPTADOR PARA LA CABECERA DEL DASHBOARD; LOS TUNELES DE SALIDA VAN DENTRO DE SU PORTADOR.
public final class AdapterHeaderModel {
    private AdapterHeaderModel() {}

    /**
     * Fila de la cabecera: la salud del adaptador portador, sus túneles de salida a Internet y su estado LAN, de rutas
     * y de rol en la salida a Internet.
     *
     * @param health adaptador portador, contadores y controlador; sus tasas son -1 salvo en el adaptador muestreado
     * @param access asignación IPv4 y alcance de la puerta de enlace; null si no se midió
     * @param traffic presión de tráfico L2; null si no se midió
     * @param conflicts conflictos de direcciones de la interfaz
     * @param routes rutas a Internet del portador y de sus túneles
     * @param category medio mostrado; Bluetooth se reconoce por el medio físico de sus contadores
     * @param effectiveV4 verdadero si Windows sale a Internet en IPv4 por esta interfaz o por uno de sus túneles
     * @param effectiveV6 verdadero si Windows sale a Internet en IPv6 por esta interfaz o por uno de sus túneles
     * @param tunnels túneles VPN o proxy con salida a Internet que viajan sobre este adaptador, en el orden de la foto
     */
    public record Row(SystemInfo.NicHealth health, LanAnomalies.Access access, LanAnomalies.Traffic traffic,
                      List<LanAnomalies.IpConflict> conflicts, List<Route> routes, Adapter.Category category,
                      boolean effectiveV4, boolean effectiveV6, List<Adapter> tunnels) {
        public Row {
            conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
            routes = routes == null ? List.of() : List.copyOf(routes);
            category = category == null ? Adapter.Category.OTHER : category;
            tunnels = tunnels == null ? List.of() : List.copyOf(tunnels);
        }

        /** El adaptador portador seguido de sus túneles embebidos. */
        public List<Adapter> adapters() {
            List<Adapter> all = new ArrayList<>(tunnels.size() + 1);
            all.add(health.nic());
            all.addAll(tunnels);
            return all;
        }

        /** Verdadero si el GUID nombra al portador o a uno de sus túneles; un GUID vacío no nombra a nadie. */
        public boolean owns(String guid) {
            if (guid == null || guid.isBlank()) return false;
            for (Adapter adapter: adapters()) if (guid.equalsIgnoreCase(adapter.guid())) return true;
            return false;
        }
    }

    // measured APORTA LAS TASAS DE ERROR DEL ADAPTADOR QUE SE MUESTREO DOS VECES; EL RESTO NO TIENE TASAS.
    // tunnels SON LAS CONEXIONES RAS ACTIVAS: SU EXTREMO EXTERIOR DECIDE SOBRE QUE ADAPTADOR VIAJA CADA TUNEL
    public static List<Row> map(Adapter.Snapshot source, List<Iphlp.IfStats> stats, List<NicHardware.NicDevice> hardware,
                                LanAnomalies anomalies, SystemInfo.NicHealth measured, List<Ras.Connection> tunnels) {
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
        Map<Adapter, Adapter.Category> categories = new LinkedHashMap<>();
        for (Adapter nic: source.nics()) {
            if (nic == null || nic.category() == Adapter.Category.LOOPBACK) continue;
            Iphlp.IfStats stat = statsByIndex.get(nic.ifIndex());
            // EL CONTROLADOR BLUETOOTH PAN SE ANUNCIA COMO ETHERNET; SOLO SU MEDIO FISICO (10) LO DELATA
            categories.put(nic, stat != null && stat.physicalMediumType() == 10 ? Adapter.Category.BLUETOOTH : nic.category());
        }

        // UN TUNEL VIRTUAL CON SALIDA A INTERNET VIAJA DENTRO DE SU PORTADOR; SIN ELLA (PUENTE A UNA RED PRIVADA) ES FILA PROPIA.
        // LA BANDA ANCHA MOVIL (ifType 243/244) TAMBIEN ES OTHER, PERO ES UN ENLACE PROPIO Y NUNCA VIAJA SOBRE OTRO
        List<Adapter> riding = new ArrayList<>();
        categories.forEach((nic, category) -> {
            boolean virtual = category == Adapter.Category.TUNNEL
                    || category == Adapter.Category.OTHER && nic.ifType() != 243 && nic.ifType() != 244;
            if (virtual && (nic.equals(effectiveV4) || nic.equals(effectiveV6)
                    || internet.stream().anyMatch(route -> route.ifIndex() == nic.index(route.v6())))) riding.add(nic);
        });
        // PORTADOR: EL QUE ALCANZA EL SERVIDOR DE LA CONEXION RAS DEL MISMO NOMBRE, EL PRIMARIO O EL PRIMER FISICO ACTIVO.
        // SIN PORTADOR VALIDO (NINGUNO O OTRO TUNEL) EL TUNEL CONSERVA SU FILA
        Adapter physical = categories.keySet().stream().filter(nic -> nic.up() && nic.physical()).findFirst().orElse(null);
        Map<Adapter, List<Adapter>> carried = new HashMap<>();
        for (Adapter tunnel: riding) {
            Adapter ras = null;
            if (tunnels != null) for (Ras.Connection connection: tunnels) {
                if (connection == null || !normalize(connection.name()).equals(normalize(tunnel.friendly()))) continue;
                int index = NetworkMap.carrier(source, connection);
                ras = categories.keySet().stream().filter(nic -> nic.ifIndex() == index).findFirst().orElse(null);
                break;
            }
            Adapter carrier = Stream.of(ras, source.primary(), physical)
                    .filter(nic -> nic != null && categories.containsKey(nic) && !riding.contains(nic)).findFirst().orElse(null);
            if (carrier != null) carried.computeIfAbsent(carrier, ignored -> new ArrayList<>()).add(tunnel);
        }
        Set<Adapter> embedded = new HashSet<>();
        carried.values().forEach(embedded::addAll);

        List<Row> rows = new ArrayList<>();
        for (Map.Entry<Adapter, Adapter.Category> entry: categories.entrySet()) {
            Adapter nic = entry.getKey();
            if (embedded.contains(nic)) continue;
            List<Adapter> inside = carried.getOrDefault(nic, List.of());
            Iphlp.IfStats stat = statsByIndex.get(nic.ifIndex());
            List<Route> routes = internet.stream().filter(route -> route.ifIndex() == nic.index(route.v6())
                    || inside.stream().anyMatch(tunnel -> route.ifIndex() == tunnel.index(route.v6()))).toList();
            NicHardware.NicDevice device = hardwareFor(nic.description(), hardwareByName, hardware);
            boolean sampled = measured != null && measured.nic() != null && nic.guid().equalsIgnoreCase(measured.nic().guid());
            SystemInfo.NicHealth health = sampled
                    ? new SystemInfo.NicHealth(nic, stat, device, measured.inErrorsPerSec(), measured.outErrorsPerSec(),
                    measured.inDiscardsPerSec(), measured.outDiscardsPerSec())
                    : new SystemInfo.NicHealth(nic, stat, device, -1, -1, -1, -1);
            rows.add(new Row(health, accessByIndex.get(nic.ifIndex()), trafficByIndex.get(nic.ifIndex()),
                    conflictsByIndex.getOrDefault(nic.ifIndex(), List.of()), routes, entry.getValue(),
                    nic.equals(effectiveV4) || effectiveV4 != null && inside.contains(effectiveV4),
                    nic.equals(effectiveV6) || effectiveV6 != null && inside.contains(effectiveV6), inside));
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
