package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.nativebridge.Iphlp;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.List;
import java.time.Duration;

/** Captura los adaptadores y la tabla de rutas de IPHLP y decide qué interfaz usa Windows hacia Internet. */
public final class AdapterFacts {
    // UNA FOTO DE ADAPTADORES Y UNA DE CONTADORES EN VUELO A LA VEZ; LAS TAREAS DEL MISMO TICK COMPARTEN LA RECIENTE
    private static final ProbeCoordinator CAPTURES = new ProbeCoordinator(2);
    private static final Duration FRESHNESS = Duration.ofMillis(250);
    private static volatile Adapter.Snapshot previous;

    private AdapterFacts() {}

    /** Devuelve la foto del sistema: adaptadores, rutas y MTU o métrica por familia, correlacionados por índice de interfaz. */
    public static Adapter.Snapshot capture() {
        return CAPTURES.measure("adapters", FRESHNESS, AdapterFacts::captureFresh);
    }

    /** Contadores de todas las interfaces (GetIfTable2), compartidos durante 250 ms entre las tareas de un mismo tick. */
    public static List<Iphlp.IfStats> stats() {
        return CAPTURES.measure("stats", FRESHNESS, Iphlp::ifStats);
    }

    /** Descarta la foto en caché para que la siguiente captura lea el sistema. */
    public static void invalidate() {
        CAPTURES.invalidate();
        Diagnostics.invalidate();
    }

    /**
     * Clave del contexto de red: direcciones, puertas, DNS y rutas de los adaptadores físicos y túneles. Si cambia, el
     * inventario, las WAN y las trazas anteriores ya no describen la red actual.
     */
    public static String context(Adapter.Snapshot adapters) {
        if (adapters == null) return "";
        List<String> paths = new ArrayList<>();
        Set<Integer> interfaces = new HashSet<>();
        for (Adapter nic: adapters.nics()) {
            if (!nic.physical() && nic.category() != Adapter.Category.TUNNEL) continue;
            interfaces.add(nic.ifIndex());
            paths.add(nic.guid() + "|" + nic.ifIndex() + "|" + nic.up() + "|" + nic.gatewayV4() + "|" + nic.unicastV4()
                    + "|" + nic.unicastV6() + "|" + nic.defaultV4Disabled() + "|" + nic.defaultV6Disabled()
                    + "|" + nic.ipv6IfIndex() + "|" + nic.gatewayV6() + "|" + nic.mac() + "|" + nic.dnsV4() + "|" + nic.dnsV6()
                    + "|" + nic.dnsSuffix() + "|" + nic.dhcpV4Enabled() + "|" + nic.dhcpV4());
        }
        for (Route route: adapters.routes()) if (interfaces.contains(route.ifIndex()))
            paths.add(route.toString());
        paths.sort(String::compareTo);
        return String.join(";", paths);
    }

    /** Captura la foto del sistema sin usar la caché. */
    public static Adapter.Snapshot captureFresh() {
        List<Adapter> adapters = Iphlp.adapters();
        List<Route> routes = Iphlp.routes();
        Adapter.Snapshot result = new Adapter.Snapshot(adapters, primary(adapters, routes), routes);
        Adapter.Snapshot old = previous;
        previous = result;
        if (old != null && !old.equals(result)) Diagnostics.invalidate();
        return result;
    }

    /**
     * Adaptador que lleva hoy la salida a Internet de una familia: el dueño de la ruta efectiva. Si en IPv4 Windows no
     * resolvió ninguna ruta en esta foto, ocupa el rol el primario físico mientras siga activo, con IPv4, sin rutas
     * predeterminadas ignoradas y conectado; en IPv6 no hay respaldo.
     *
     * @return el adaptador, o null si ninguno lleva esa familia
     */
    public static Adapter effective(Adapter.Snapshot snapshot, List<Iphlp.IfStats> stats, boolean v6) {
        if (snapshot == null) return null;
        Adapter owner = owner(snapshot, stats, v6);
        Adapter primary = snapshot.primary();
        if (owner != null || v6 || primary == null || !primary.up() || primary.defaultV4Disabled()
                || primary.unicastV4().isEmpty() || disconnected(primary, stats)) return owner;
        return primary;
    }

    /** Dueño de la ruta a Internet de una familia, sin respaldo; null si ningún adaptador activo tiene esa ruta. */
    public static Adapter owner(Adapter.Snapshot snapshot, List<Iphlp.IfStats> stats, boolean v6) {
        return snapshot == null ? null : route(snapshot.nics(), snapshot.routes(), stats, v6, false);
    }

    // EL NIC FISICO PRIMARIO LO DECIDE SU RUTA PREDETERMINADA, NO EL ORDEN DE GetAdaptersAddresses; SIN RUTA UTIL SE PREFIERE
    // UN NIC FISICO CON PUERTA, LUEGO CON IP, LUEGO OTRO MEDIO NO LOOPBACK Y AL FINAL EL FISICO ACTIVO CUYO DHCP FALLO
    static Adapter primary(List<Adapter> adapters, List<Route> routes) {
        Adapter best = route(adapters, routes, null, false, true);
        if (best != null) return best;
        for (int pass = 0; pass < 5; pass++)
            for (Adapter adapter: adapters)
                if (adapter.up() && (pass == 4 ? adapter.physical() : !adapter.unicastV4().isEmpty()
                        && (pass % 2 == 1 || adapter.gatewayV4() != null)
                        && (pass < 2 ? adapter.physical() : adapter.category() != Adapter.Category.LOOPBACK))) return adapter;
        return null;
    }

    // GANA LA RUTA MAS ESPECIFICA Y, A IGUAL PREFIJO, LA MENOR METRICA DE RUTA + INTERFAZ. physical BUSCA EL NIC PRIMARIO
    // SOLO POR RUTAS /0: UN PAR /1 ES DE UNA VPN AUNQUE SU DRIVER SE PRESENTE COMO ETHERNET, Y NO DEFINE EL PRIMARIO
    private static Adapter route(List<Adapter> nics, List<Route> routes, List<Iphlp.IfStats> stats, boolean v6, boolean physical) {
        Adapter best = null;
        long bestMetric = Long.MAX_VALUE;
        int bestIndex = -1, bestPrefix = -1;
        for (Route route: internetRoutes(routes)) {
            if (route.v6() != v6 || physical && !route.isDefault()) continue;
            Adapter owner = null;
            for (Adapter nic: nics) if (nic.index(v6) == route.ifIndex()) { owner = nic; break; }
            if (owner == null || !owner.up() || owner.category() == Adapter.Category.LOOPBACK) continue;
            // EL PRIMARIO ADMITE RUTAS IGNORADAS POR WINDOWS MIENTRAS UNA VPN DESVIA EL TRAFICO; LA SALIDA EFECTIVA NO
            if (physical ? !owner.physical() || owner.unicastV4().isEmpty()
                    : route.isDefault() && (v6 ? owner.defaultV6Disabled() : owner.defaultV4Disabled())) continue;
            if (disconnected(owner, stats)) continue;
            long interfaceMetric = Math.max(0, v6 ? owner.ipv6Metric() : owner.ipv4Metric());
            long routeMetric = Math.max(0, route.metric());
            long metric = Long.MAX_VALUE - routeMetric < interfaceMetric ? Long.MAX_VALUE : routeMetric + interfaceMetric;
            int length = route.destination().length();
            if (length > bestPrefix || length == bestPrefix && (metric < bestMetric || metric == bestMetric && route.ifIndex() < bestIndex)) {
                best = owner;
                bestPrefix = length;
                bestMetric = metric;
                bestIndex = route.ifIndex();
            }
        }
        return best;
    }

    private static boolean disconnected(Adapter adapter, List<Iphlp.IfStats> stats) {
        if (stats != null) for (Iphlp.IfStats row: stats)
            if (row != null && row.ifIndex() == adapter.ifIndex() && row.disconnected()) return true;
        return false;
    }

    /**
     * Devuelve las rutas que desvían Internet: dos mitades /1 del mismo adaptador (0/1 y 128/1) prevalecen sobre /0 por prefijo más largo.
     * Así desvían todo el tráfico las VPN sin borrar la ruta predeterminada original.
     */
    public static List<Route> internetRoutes(List<Route> routes) {
        if (routes == null) return List.of();
        List<Route> found = new ArrayList<>();
        for (Route route: routes) {
            if (route == null || route.loopback()) continue;
            if (route.isDefault()) {
                found.add(route);
                continue;
            }
            if (route.destination().length() != 1) continue;
            for (Route other: routes) {
                if (other == null || other.loopback() || other.ifIndex() != route.ifIndex() || other.destination().length() != 1
                        || other.v6() != route.v6()) continue;
                // LAS MITADES DIFIEREN EN EL PRIMER BIT DE LA RED
                Ip half = route.destination().network(), opposite = other.destination().network();
                if (half.v6() ? half.high() >>> 63 != opposite.high() >>> 63 : half.low() >>> 31 != opposite.low() >>> 31) {
                    found.add(route);
                    break;
                }
            }
        }
        return List.copyOf(found);
    }

    /** Devuelve el índice de la interfaz que Windows usaría para el destino: gana el prefijo más largo que lo contiene y la métrica desempata. */
    public static int routeIfIndex(Adapter.Snapshot snapshot, Ip destination, int excludedIndex) {
        if (snapshot == null || destination == null) return -1;
        boolean ipv6 = destination.v6();
        int bestIndex = -1, bestPrefix = -1;
        long bestMetric = Long.MAX_VALUE;
        for (Route route: snapshot.routes()) {
            if (route.ifIndex() == excludedIndex || route.loopback() || !route.destination().contains(destination)) continue;
            Adapter owner = snapshot.nics().stream().filter(nic -> nic.index(ipv6) == route.ifIndex()).findFirst().orElse(null);
            if (owner == null || !owner.up() || owner.category() == Adapter.Category.LOOPBACK
                    || route.isDefault() && (ipv6 ? owner.defaultV6Disabled() : owner.defaultV4Disabled())) continue;
            long metric = Math.max(0, route.metric()) + Math.max(0, ipv6 ? owner.ipv6Metric() : owner.ipv4Metric());
            int length = route.destination().length();
            if (length > bestPrefix || length == bestPrefix && metric < bestMetric) {
                bestIndex = route.ifIndex(); bestPrefix = length; bestMetric = metric;
            }
        }
        return bestIndex;
    }
}
