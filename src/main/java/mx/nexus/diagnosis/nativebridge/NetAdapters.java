package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.AdapterBinding;
import mx.nexus.diagnosis.data.BluetoothPan;
import mx.nexus.diagnosis.data.NetProfile;
import mx.nexus.diagnosis.support.Text;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Acciones sobre adaptadores y perfiles de conexión con las clases CIM de {@code ROOT\StandardCimv2}, las mismas de
 * Enable/Disable/Restart-NetAdapter, Enable/Disable-NetAdapterBinding y Set-NetConnectionProfile.
 */
public final class NetAdapters {
    private static final Marker IT = MarkerManager.getMarker(NetAdapters.class.getSimpleName());
    private static final String NAMESPACE = "ROOT\\StandardCimv2", ADAPTER = "MSFT_NetAdapter",
            BINDING = "MSFT_NetAdapterBindingSettingData", PROFILE = "MSFT_NetConnectionProfile";
    // MSFT_NetAdapter: NdisPhysicalMedium 10 ES BLUETOOTH, State 3 DESHABILITADO Y MediaConnectState 1 CONECTADO
    private static final int MEDIUM_BLUETOOTH = 10, STATE_DISABLED = 3, MEDIA_CONNECTED = 1;
    private static final int ERROR_NOT_FOUND = 1168, NAME_CHARS = 256;
    // CADA METODO DEL PROVEEDOR TARDA SEGUNDOS COMO MUCHO. EL PLAZO SOLO CUBRE UN WMI ATASCADO
    private static final long TIMEOUT_MS = 30_000, QUERY_NANOS = 15_000_000_000L;

    /** Acción de MSFT_NetAdapter sobre un adaptador completo. */
    public enum Action {ENABLE, DISABLE, RESTART}

    private interface Operation<T> {
        T run(Com.Scope scope, MemorySegment services) throws IOException;
    }

    private interface Call {
        int run() throws IOException;
    }

    private NetAdapters() {}

    /** Ejecuta Enable, Disable o Restart sobre el adaptador con ese índice y GUID. Devuelve 0 o el código de Windows. */
    public static int adapter(int ifIndex, String guid, Action action) {
        return code("adapter " + action, () -> run(true, (scope, services) -> {
            Wmi.Instance adapter = adapter(scope, services, ifIndex, guid);
            if (adapter == null) return ERROR_NOT_FOUND;
            String method = switch (action) {
                case ENABLE -> "Enable";
                case DISABLE -> "Disable";
                case RESTART -> "Restart";
            };
            return (int) Wmi.invoke(scope, services, adapter.path(), method, Map.of()).code();
        }));
    }

    /** Componentes enlazados al adaptador con ese alias, con su identificador, nombre visible y estado. */
    public static List<AdapterBinding> bindings(String alias) throws IOException {
        return run(false, (scope, services) -> {
            List<AdapterBinding> bindings = new ArrayList<>();
            for (Wmi.Instance row: Wmi.query(scope, services, "SELECT * FROM " + BINDING + " WHERE Name = '" + wql(alias) + '\'', deadline(),
                    "IncludeHidden"))
                bindings.add(new AdapterBinding(text(row, "ComponentID"), text(row, "DisplayName"), Boolean.TRUE.equals(row.get("Enabled"))));
            return bindings;
        });
    }

    /** Habilita o deshabilita un componente enlazado (ms_tcpip6 es IPv6) en el adaptador. Devuelve 0 o el código de Windows. */
    public static int binding(String alias, String componentId, boolean enabled) {
        return code("binding " + componentId, () -> run(true, (scope, services) -> {
            List<Wmi.Instance> rows = Wmi.query(scope, services, "SELECT * FROM " + BINDING + " WHERE Name = '" + wql(alias)
                    + "' AND ComponentID = '" + wql(componentId) + '\'', deadline(), "IncludeHidden");
            if (rows.isEmpty()) return ERROR_NOT_FOUND;
            return (int) Wmi.invoke(scope, services, rows.getFirst().path(), enabled ? "Enable" : "Disable", Map.of()).code();
        }));
    }

    /** Perfiles de conexión activos con su red, interfaz, categoría y conectividad por familia. */
    public static List<NetProfile> profiles() throws IOException {
        return run(false, (scope, services) -> {
            List<NetProfile> profiles = new ArrayList<>();
            // EL NOMBRE DEL PERFIL SUELE SER EL SSID: TEXTO DE RADIO SIN CONTROLES NI FORMATO
            for (Wmi.Instance row: Wmi.query(scope, services, "SELECT * FROM " + PROFILE, deadline()))
                profiles.add(new NetProfile(Text.clean(text(row, "Name"), NAME_CHARS), (int) number(row, "InterfaceIndex"), text(row, "InterfaceAlias"),
                        NetProfile.category(number(row, "NetworkCategory")), NetProfile.connectivity(number(row, "IPv4Connectivity")),
                        NetProfile.connectivity(number(row, "IPv6Connectivity"))));
            return profiles;
        });
    }

    /** Cambia la categoría del perfil de la interfaz a privada o pública (PutInstance). Devuelve 0 o el código de Windows. */
    public static int category(int ifIndex, boolean privateNetwork) {
        return code("category", () -> run(true, (scope, services) -> {
            List<Wmi.Instance> rows = Wmi.query(scope, services, "SELECT * FROM " + PROFILE + " WHERE InterfaceIndex = " + ifIndex, deadline());
            if (rows.isEmpty()) return ERROR_NOT_FOUND;
            Wmi.modify(scope, services, rows.getFirst().path(), Map.of("NetworkCategory", privateNetwork ? 1 : 0));
            return 0;
        }));
    }

    /** Adaptadores PAN Bluetooth de Windows (NdisPhysicalMedium 10), incluidos los ocultos y deshabilitados. */
    public static List<BluetoothPan.Link> panLinks() throws IOException {
        return run(false, (scope, services) -> {
            List<BluetoothPan.Link> links = new ArrayList<>();
            for (Wmi.Instance row: Wmi.query(scope, services, "SELECT * FROM " + ADAPTER + " WHERE NdisPhysicalMedium = " + MEDIUM_BLUETOOTH,
                    deadline(), "IncludeHidden"))
                links.add(new BluetoothPan.Link((int) number(row, "InterfaceIndex"), text(row, "Name"), text(row, "InterfaceDescription"),
                        number(row, "State") != STATE_DISABLED, number(row, "MediaConnectState") == MEDIA_CONNECTED));
            return links;
        });
    }

    // EL INDICE PUEDE REUTILIZARSE TRAS DESHABILITAR: SOLO CUENTA LA INSTANCIA CON EL MISMO GUID (DeviceID = {GUID})
    private static Wmi.Instance adapter(Com.Scope scope, MemorySegment services, int ifIndex, String guid) throws IOException {
        for (Wmi.Instance row: Wmi.query(scope, services, "SELECT * FROM " + ADAPTER + " WHERE InterfaceIndex = " + ifIndex, deadline(),
                "IncludeHidden"))
            if (guid == null || guid.equalsIgnoreCase(text(row, "DeviceID")) || guid.equalsIgnoreCase(text(row, "InterfaceGuid"))) return row;
        return null;
    }

    // LAS ACCIONES (mutate) ESPERAN SEGUNDOS AL PROVEEDOR: VAN A UN APARTAMENTO PROPIO PARA NO RETENER LAS LECTURAS WMI
    private static <T> T run(boolean mutate, Operation<T> operation) throws IOException {
        final Com.Work<T> work = scope -> operation.run(scope, Wmi.connect(scope, NAMESPACE));
        return mutate ? Com.isolated(TIMEOUT_MS, work) : Com.run(TIMEOUT_MS, work);
    }

    // TRADUCE LOS FALLOS A CODIGO: HRESULT DE COM O -1 SI WMI NO RESPONDE
    private static int code(String what, Call call) {
        try {
            return call.run();
        } catch (Com.ComException e) {
            LOGGER.warn(IT, "{} failed: {}", what, e.getMessage());
            return e.code();
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(IT, "{} failed", what, e);
            return -1;
        }
    }

    private static long deadline() {
        return System.nanoTime() + QUERY_NANOS;
    }

    // UTILITY

    // LITERAL WQL ENTRE COMILLAS SIMPLES: LA BARRA INVERSA Y LA COMILLA SE ESCAPAN CON BARRA INVERSA
    static String wql(String value) {
        return value.replace("\\", "\\\\").replace("'", "\\'");
    }

    private static String text(Wmi.Instance row, String name) {
        return row.get(name) instanceof String text ? text : "";
    }

    private static long number(Wmi.Instance row, String name) {
        return row.get(name) instanceof Long value ? value : -1;
    }
}
