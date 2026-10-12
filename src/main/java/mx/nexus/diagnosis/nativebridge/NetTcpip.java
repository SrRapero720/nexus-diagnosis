package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Ip;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Escribe direcciones, rutas por defecto, DHCP IPv4 y la política de direcciones IPv6 temporales a través de las clases
 * CIM del proveedor NetTCPIP ({@code ROOT\StandardCimv2}), las mismas que usan New-NetIPAddress, New-NetRoute,
 * Set-NetIPInterface y Set-NetIPv6Protocol. Cada operación devuelve 0 o el código con el que Windows la rechazó.
 */
public final class NetTcpip {
    private static final Marker IT = MarkerManager.getMarker(NetTcpip.class.getSimpleName());
    private static final String NAMESPACE = "ROOT\\StandardCimv2";
    private static final String ADDRESS = "MSFT_NetIPAddress", ROUTE = "MSFT_NetRoute", INTERFACE = "MSFT_NetIPInterface",
            PROTOCOL_V6 = "MSFT_NetIPv6Protocol";
    // ALMACENES DEL PROVEEDOR: EL ACTIVO DURA HASTA REINICIAR Y EL PERSISTENTE SE COPIA AL ACTIVO EN CADA ARRANQUE.
    // SIN OPCION UNA ESCRITURA VA A LOS DOS Y UNA LECTURA SOLO AL ACTIVO
    private static final String ACTIVE = "PolicyStore=ActiveStore", PERSISTENT = "PolicyStore=PersistentStore";
    private static final List<String> BOTH = List.of(ACTIVE, PERSISTENT);
    // VALORES CIM: FAMILIAS, PrefixOrigin Manual, Type Unicast, Publish No, Protocol NetMgmt Y LOS ESTADOS 0/1/2
    private static final int AF_INET = 2, AF_INET6 = 23, ORIGIN_MANUAL = 1, UNICAST = 1, PUBLISH_NO = 0, PROTO_NETMGMT = 3;
    private static final int DISABLED = 0, ENABLED = 1, ALWAYS = 2;
    private static final int ERROR_NOT_FOUND = 1168, WBEM_E_NOT_FOUND = 0x80041002;
    // CADA ESCRITURA DEL PROVEEDOR TARDA DECIMAS DE SEGUNDO; EL PLAZO SOLO CUBRE UN WMI ATASCADO
    private static final long TIMEOUT_MS = 20_000, QUERY_NANOS = 15_000_000_000L;

    private interface Operation {
        int run(Com.Scope scope, MemorySegment services) throws IOException;
    }

    private NetTcpip() {}

    /** Activa o desactiva DHCP IPv4 en la interfaz; Windows lo guarda en el almacén activo y aun así persiste. */
    public static int dhcp(int ifIndex, boolean enabled) {
        return run("dhcp", (scope, services) -> {
            List<Wmi.Instance> rows = Wmi.query(scope, services, "SELECT * FROM " + INTERFACE + " WHERE InterfaceIndex = " + ifIndex
                    + " AND AddressFamily = " + AF_INET, deadline());
            if (rows.isEmpty()) return ERROR_NOT_FOUND;
            Wmi.modify(scope, services, rows.getFirst().path(), Map.of("Dhcp", enabled ? ENABLED : DISABLED));
            return 0;
        });
    }

    /** Crea una dirección unicast manual de vida infinita; temporary la deja solo en el almacén activo. */
    public static int addAddress(int ifIndex, Ip address, int prefixLength, boolean temporary) {
        return run("addAddress", (scope, services) -> (int) Wmi.invoke(scope, services, ADDRESS, "Create",
                addressParams(ifIndex, address, prefixLength, temporary)).code());
    }

    /** Borra una dirección de la interfaz en sus almacenes; una dirección ya ausente cumple y devuelve 0. */
    public static int deleteAddress(int ifIndex, Ip address, boolean temporary) {
        return run("deleteAddress", (scope, services) -> {
            for (String store: temporary ? List.of(ACTIVE) : BOTH)
                for (Wmi.Instance row: Wmi.query(scope, services, addresses(ifIndex, address.v6(), false), deadline(), store))
                    if (address.same(ip(row, "IPAddress"))) delete(scope, services, row.path(), store);
            return 0;
        });
    }

    /** Borra las direcciones IPv4 manuales de la interfaz salvo la que coincide con keep y su prefijo (null borra todas). */
    public static int deleteManualV4(int ifIndex, Ip keep, int keepPrefix) {
        return run("deleteManualV4", (scope, services) -> {
            for (String store: BOTH)
                for (Wmi.Instance row: Wmi.query(scope, services, addresses(ifIndex, false, true), deadline(), store)) {
                    Ip ip = ip(row, "IPAddress");
                    if (ip == null || ip.same(keep) && number(row, "PrefixLength") == keepPrefix) continue;
                    delete(scope, services, row.path(), store);
                }
            return 0;
        });
    }

    /** Crea la ruta por defecto de la familia de nextHop con esa métrica, sin publicarla y de vida infinita. */
    public static int addDefaultRoute(int ifIndex, Ip nextHop, int metric) {
        return run("addDefaultRoute", (scope, services) -> (int) Wmi.invoke(scope, services, ROUTE, "Create",
                routeParams(ifIndex, nextHop, metric)).code());
    }

    /** Cambia la métrica de la ruta por defecto de la interfaz que ya usa nextHop. */
    public static int defaultRouteMetric(int ifIndex, Ip nextHop, int metric) {
        return run("defaultRouteMetric", (scope, services) -> {
            int changed = 0;
            for (Wmi.Instance row: Wmi.query(scope, services, defaultRoutes(ifIndex, nextHop.v6()), deadline()))
                if (nextHop.same(ip(row, "NextHop"))) {
                    Wmi.modify(scope, services, row.path(), Map.of("RouteMetric", metric));
                    changed++;
                }
            return changed > 0 ? 0 : ERROR_NOT_FOUND;
        });
    }

    /** Borra, en ambos almacenes, las rutas por defecto de la familia en la interfaz cuyo siguiente salto cumple el filtro. */
    public static int deleteDefaultRoutes(int ifIndex, boolean ipv6, Predicate<Ip> nextHop) {
        return run("deleteDefaultRoutes", (scope, services) -> {
            for (String store: BOTH)
                for (Wmi.Instance row: Wmi.query(scope, services, defaultRoutes(ifIndex, ipv6), deadline(), store)) {
                    Ip hop = ip(row, "NextHop");
                    if (hop != null && nextHop.test(hop)) delete(scope, services, row.path(), store);
                }
            return 0;
        });
    }

    /** Política global de direcciones IPv6 temporales en un almacén: 1 activas, 0 desactivadas, negativo si no se pudo leer. */
    public static int temporaryAddresses(boolean persistent) {
        return run("temporaryAddresses", (scope, services) -> {
            List<Wmi.Instance> rows = Wmi.query(scope, services, "SELECT * FROM " + PROTOCOL_V6, deadline(), persistent ? PERSISTENT : ACTIVE);
            long state = rows.isEmpty() ? -1 : number(rows.getFirst(), "UseTemporaryAddresses");
            return state == DISABLED ? 0 : state == ENABLED || state == ALWAYS ? 1 : -1;
        });
    }

    /** Activa o desactiva las direcciones IPv6 temporales en un almacén. */
    public static int useTemporaryAddresses(boolean persistent, boolean enabled) {
        return run("useTemporaryAddresses", (scope, services) -> {
            String store = persistent ? PERSISTENT : ACTIVE;
            List<Wmi.Instance> rows = Wmi.query(scope, services, "SELECT * FROM " + PROTOCOL_V6, deadline(), store);
            if (rows.isEmpty()) return ERROR_NOT_FOUND;
            Wmi.modify(scope, services, rows.getFirst().path(), Map.of("UseTemporaryAddresses", enabled ? ENABLED : DISABLED), store);
            return 0;
        });
    }

    // ===================== PARAMETROS Y CONSULTAS =====================

    // PARAMETROS DE MSFT_NetIPAddress.Create: LA DIRECCION VA SIN ZONA %n PORQUE LA INTERFAZ SE INDICA APARTE Y, SIN
    // VIDAS, EL PROVEEDOR LAS DEJA INFINITAS
    static Map<String, Object> addressParams(int ifIndex, Ip address, int prefixLength, boolean temporary) {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("AddressFamily", address.v6() ? AF_INET6 : AF_INET);
        params.put("InterfaceIndex", ifIndex);
        params.put("IPAddress", address.unzoned().text());
        params.put("PrefixLength", prefixLength);
        params.put("Type", UNICAST);
        params.put("SkipAsSource", false);
        if (temporary) params.put("PolicyStore", "ActiveStore");
        return params;
    }

    // PARAMETROS DE MSFT_NetRoute.Create: RUTA POR DEFECTO DE LA FAMILIA DEL SIGUIENTE SALTO, DE GESTION Y SIN PUBLICAR
    static Map<String, Object> routeParams(int ifIndex, Ip nextHop, int metric) {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("AddressFamily", nextHop.v6() ? AF_INET6 : AF_INET);
        params.put("DestinationPrefix", nextHop.v6() ? "::/0" : "0.0.0.0/0");
        params.put("InterfaceIndex", ifIndex);
        params.put("NextHop", nextHop.unzoned().text());
        params.put("RouteMetric", metric);
        params.put("Publish", PUBLISH_NO);
        params.put("Protocol", PROTO_NETMGMT);
        return params;
    }

    private static String addresses(int ifIndex, boolean ipv6, boolean manualOnly) {
        return "SELECT * FROM " + ADDRESS + " WHERE InterfaceIndex = " + ifIndex + " AND AddressFamily = " + (ipv6 ? AF_INET6 : AF_INET)
                + (manualOnly ? " AND PrefixOrigin = " + ORIGIN_MANUAL : "");
    }

    private static String defaultRoutes(int ifIndex, boolean ipv6) {
        return "SELECT * FROM " + ROUTE + " WHERE InterfaceIndex = " + ifIndex + " AND DestinationPrefix = '" + (ipv6 ? "::/0" : "0.0.0.0/0") + '\'';
    }

    // BORRAR ALGO QUE YA NO EXISTE (POR EJEMPLO LA RUTA QUE EL CLIENTE DHCP RETIRO A LA VEZ) TAMBIEN CUMPLE EL OBJETIVO
    private static void delete(Com.Scope scope, MemorySegment services, String path, String store) throws IOException {
        try {
            Wmi.delete(scope, services, path, store);
        } catch (Com.ComException e) {
            if (e.code() != WBEM_E_NOT_FOUND) throw e;
        }
    }

    private static Ip ip(Wmi.Instance row, String name) {
        return row.get(name) instanceof String text ? Ip.parse(text) : null;
    }

    private static long number(Wmi.Instance row, String name) {
        return row.get(name) instanceof Long value ? value : -1;
    }

    private static long deadline() {
        return System.nanoTime() + QUERY_NANOS;
    }

    // EJECUTA EN EL APARTAMENTO COM CONECTADO AL NAMESPACE Y TRADUCE LOS FALLOS: HRESULT DE COM O -1 SI WMI NO RESPONDE
    private static int run(String what, Operation operation) {
        try {
            return Com.run(TIMEOUT_MS, scope -> operation.run(scope, Wmi.connect(scope, NAMESPACE)));
        } catch (Com.ComException e) {
            LOGGER.warn(IT, "{} failed: {}", what, e.getMessage());
            return e.code();
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(IT, "{} failed", what, e);
            return -1;
        }
    }
}
