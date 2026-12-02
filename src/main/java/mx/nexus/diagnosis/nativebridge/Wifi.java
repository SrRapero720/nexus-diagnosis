package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.WifiInterface;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiNetwork;
import mx.nexus.diagnosis.data.WifiProfile;
import mx.nexus.diagnosis.data.WifiScan;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.support.Text;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/** Lee la conexión WLAN y los BSS visibles con wlanapi y controla la conexión (escaneo, perfiles, conectar y desconectar). Sin interfaz informa ausencia de Wi-Fi. */
@SuppressWarnings("restricted")
public final class Wifi {
    private static final Marker IT = MarkerManager.getMarker(Wifi.class.getSimpleName());

    private static final int WLAN_CLIENT_VERSION = 2;
    private static final int OPCODE_INTERFACE_STATE = 6, OPCODE_CURRENT_CONNECTION = 7;   // WLAN_INTF_OPCODE
    private static final int DOT11_BSS_TYPE_INFRASTRUCTURE = 1, DOT11_BSS_TYPE_ANY = 3;
    private static final int WLAN_STATE_CONNECTED = 1;        // wlan_interface_state_connected
    private static final int MAX_BSS_ITEMS = 4096, MAX_IE_SIZE = 2324, MAX_BSS_LIST_BYTES = 16 * 1024 * 1024;
    // CONTROL (wlanapi.h DEL SDK 10.0.26100): MODOS DE WlanConnect, BANDERAS DE PERFIL Y DE LA LISTA DE REDES
    private static final int MODE_PROFILE = 0, MODE_TEMPORARY = 1, PROFILE_GROUP_POLICY = 1, PROFILE_USER = 2;
    private static final int NETWORK_CONNECTED = 1, INCLUDE_HIDDEN_PROFILES = 2, MAX_ITEMS = 1024, NAME_CHARS = 256;
    private static final int REASON_CHARS = 512, MAX_XML_BYTES = 256 * 1024, SSID_BYTES = 32, ERROR_NOT_FOUND = 1168;

    // WLAN_INTERFACE_INFO_LIST: NumItems@0, Index@4, FILAS@8. WLAN_INTERFACE_INFO x64 (532): Guid@0, Descripcion@16, State@528
    private static final long WLAN_LIST_ROWS = 8, IFINFO_SIZE = 532, OFF_IF_GUID = 0, OFF_IF_DESCRIPTION = 16, OFF_IF_STATE = 528;
    // WLAN_AVAILABLE_NETWORK x64 (628): Perfil@0, DOT11_SSID@512, uNumberOfBssids@552, bNetworkConnectable@556,
    // wlanSignalQuality@604, bSecurityEnabled@608, Auth@612, Cipher@616, dwFlags@620
    static final long NETWORK_SIZE = 628, OFF_N_SSID_LEN = 512, OFF_N_BSSIDS = 552, OFF_N_CONNECTABLE = 556,
            OFF_N_SIGNAL = 604, OFF_N_SECURED = 608, OFF_N_AUTH = 612, OFF_N_CIPHER = 616, OFF_N_FLAGS = 620;
    // WLAN_PROFILE_INFO x64 (516): strProfileName@0, dwFlags@512
    static final long PROFILE_SIZE = 516, OFF_P_FLAGS = 512;
    // WLAN_CONNECTION_PARAMETERS x64 (40): Mode@0, strProfile@8, pDot11Ssid@16, pDesiredBssidList@24, BssType@32, dwFlags@36
    static final long PARAMS_SIZE = 40, OFF_CP_PROFILE = 8, OFF_CP_BSS_TYPE = 32;
    // WLAN_CONNECTION_ATTRIBUTES.strProfileName@8 (256 WCHAR)
    private static final long OFF_C_PROFILE = 8;
    // WLAN_CONNECTION_ATTRIBUTES x64 (604): isState@0, strProfileName@8. ASSOC@520 (SSIDlen@520, BSSID@560,
    // PHY@568, SignalQuality@576, RxRate@580, TxRate@584). SECURITY@588 (Auth@596, Cipher@600)
    private static final long OFF_C_STATE = 0, OFF_C_SSID_LEN = 520, OFF_C_BSSID = 560, OFF_C_PHY = 568,
            OFF_C_SIGNAL = 576, OFF_C_RXRATE = 580, OFF_C_TXRATE = 584, OFF_C_AUTH = 596, OFF_C_CIPHER = 600,
            CONN_SIZE = 604;
    // WLAN_BSS_LIST: TotalSize@0, NumItems@4, FILAS@8. WLAN_BSS_ENTRY x64 (360): SSID@0, BSSID@40, PHY@52,
    // lRssi@56 (LONG CON SIGNO, dBm), LinkQuality@60, ChCenterFrequency@92 (ULONG, kHz)
    private static final long BSS_LIST_ROWS = 8, BSS_ENTRY_SIZE = 360, OFF_B_SSID_LEN = 0, OFF_B_BSSID = 40,
            OFF_B_RSSI = 56, OFF_B_FREQ = 92, OFF_B_IE_OFFSET = 352, OFF_B_IE_SIZE = 356;

    /** Descriptores FFM puros que ForeignFeature lee sin cargar la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor OPEN = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor ENUM = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor QUERY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor BSS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE = FunctionDescriptor.ofVoid(ADDRESS);
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        // CONTROL: WlanScan, WlanGetAvailableNetworkList, WlanConnect (TAMBIEN WlanGetProfileList Y WlanDeleteProfile),
        // WlanDisconnect, WlanGetProfile, WlanSetProfile Y WlanReasonCodeToString
        public static final FunctionDescriptor SCAN = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor AVAILABLE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CONNECT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor DISCONNECT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor GET_PROFILE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS,
                ADDRESS, ADDRESS);
        public static final FunctionDescriptor SET_PROFILE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS,
                JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor REASON = FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);

        private Desc() {}
    }

    /** Asociación actual de una interfaz: estado WLAN y, si está conectada, el SSID y el perfil en uso. */
    public record Association(WifiInterface.State state, String ssid, String profile) {}

    /** Resultado de guardar un perfil: código Win32 y motivo WLAN_REASON_CODE cuando Windows lo rechaza. */
    public record ProfileWrite(int code, int reason) {}

    /**
     * Perfil guardado tal como lo entrega Windows para volver a guardarlo: XML con la clave cifrada por el equipo (nunca
     * en claro) y sus banderas de alcance.
     *
     * @param xml XML del perfil
     * @param flags banderas WLAN_PROFILE_* (de usuario o de directiva)
     */
    public record Stored(String xml, int flags) {}

    // TRABAJO CON UN HANDLE DE CLIENTE ABIERTO Y SU ARENA. AMBOS SE CIERRAN AL VOLVER
    private interface Session<T> {
        T run(Arena ar, MemorySegment handle) throws Throwable;
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle WLAN_OPEN, WLAN_ENUM, WLAN_QUERY, WLAN_BSS, WLAN_FREE, WLAN_CLOSE;
    private static final MethodHandle WLAN_SCAN, WLAN_AVAILABLE, WLAN_CONNECT, WLAN_DISCONNECT, WLAN_PROFILES, WLAN_GET_PROFILE,
            WLAN_SET_PROFILE, WLAN_DELETE_PROFILE, WLAN_REASON;
    private static final WifiState NONE = new WifiState(false, false, null, List.of());
    private static final Pattern SSID_NAME = Pattern.compile("(?s)<SSID>.*?<name>(.*?)</name>"),
            SSID_HEX = Pattern.compile("(?s)<SSID>\\s*<hex>([0-9A-Fa-f]{2,64})</hex>"),
            AUTHENTICATION = Pattern.compile("<authentication>(.*?)</authentication>"),
            ENCRYPTION = Pattern.compile("<encryption>(.*?)</encryption>"),
            CONNECTION_MODE = Pattern.compile("<connectionMode>(.*?)</connectionMode>"),
            KEY_MATERIAL = Pattern.compile("(?s)(<keyMaterial>).*?(</keyMaterial>)");

    static {
        MethodHandle open = null, en9 = null, query = null, bss = null, free = null, close = null;
        try {
            SymbolLookup w = SymbolLookup.libraryLookup("wlanapi.dll", Arena.global());
            open = LINKER.downcallHandle(w.findOrThrow("WlanOpenHandle"), Desc.OPEN);
            en9 = LINKER.downcallHandle(w.findOrThrow("WlanEnumInterfaces"), Desc.ENUM);
            query = LINKER.downcallHandle(w.findOrThrow("WlanQueryInterface"), Desc.QUERY);
            bss = LINKER.downcallHandle(w.findOrThrow("WlanGetNetworkBssList"), Desc.BSS);
            free = LINKER.downcallHandle(w.findOrThrow("WlanFreeMemory"), Desc.FREE);
            close = LINKER.downcallHandle(w.findOrThrow("WlanCloseHandle"), Desc.CLOSE);
            LOGGER.info(IT, "Native wlanapi bound (WlanOpenHandle, WlanEnumInterfaces, WlanQueryInterface, WlanGetNetworkBssList)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native wlanapi unavailable", t);
        }
        WLAN_OPEN = open;
        WLAN_ENUM = en9;
        WLAN_QUERY = query;
        WLAN_BSS = bss;
        WLAN_FREE = free;
        WLAN_CLOSE = close;
    }

    // EL CONTROL SE ENLAZA APARTE: UNA FUNCION QUE FALTE NUNCA DESACTIVA LA LECTURA DE capture()
    static {
        MethodHandle scan = null, available = null, connect = null, disconnect = null, profiles = null, get = null, set = null,
                delete = null, reason = null;
        try {
            SymbolLookup w = SymbolLookup.libraryLookup("wlanapi.dll", Arena.global());
            scan = LINKER.downcallHandle(w.findOrThrow("WlanScan"), Desc.SCAN);
            available = LINKER.downcallHandle(w.findOrThrow("WlanGetAvailableNetworkList"), Desc.AVAILABLE);
            connect = LINKER.downcallHandle(w.findOrThrow("WlanConnect"), Desc.CONNECT);
            disconnect = LINKER.downcallHandle(w.findOrThrow("WlanDisconnect"), Desc.DISCONNECT);
            profiles = LINKER.downcallHandle(w.findOrThrow("WlanGetProfileList"), Desc.CONNECT);
            get = LINKER.downcallHandle(w.findOrThrow("WlanGetProfile"), Desc.GET_PROFILE);
            set = LINKER.downcallHandle(w.findOrThrow("WlanSetProfile"), Desc.SET_PROFILE);
            delete = LINKER.downcallHandle(w.findOrThrow("WlanDeleteProfile"), Desc.CONNECT);
            reason = LINKER.downcallHandle(w.findOrThrow("WlanReasonCodeToString"), Desc.REASON);
            LOGGER.info(IT, "Native wlanapi control bound (scan, networks, profiles, connect, disconnect)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native wlanapi control unavailable", t);
        }
        WLAN_SCAN = scan;
        WLAN_AVAILABLE = available;
        WLAN_CONNECT = connect;
        WLAN_DISCONNECT = disconnect;
        WLAN_PROFILES = profiles;
        WLAN_GET_PROFILE = get;
        WLAN_SET_PROFILE = set;
        WLAN_DELETE_PROFILE = delete;
        WLAN_REASON = reason;
    }

    private Wifi() {}

    /** Indica si el enlace nativo con wlanapi quedó enlazado. */
    public static boolean available() {
        return WLAN_OPEN != null && WLAN_ENUM != null;
    }

    /** Abre wlanapi y lee la conexión y el escaneo de la primera interfaz WLAN, devuelve un estado vacío sin Wi-Fi. */
    public static WifiState capture() {
        if (WLAN_OPEN == null) return NONE;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hOut = ar.allocate(ADDRESS);
            MemorySegment negOut = ar.allocate(JAVA_INT);
            int rc;
            try {
                rc = (int) WLAN_OPEN.invokeExact(WLAN_CLIENT_VERSION, MemorySegment.NULL, negOut, hOut);
            } catch (Throwable t) {
                throw new IllegalStateException("WlanOpenHandle failed", t);
            }
            // wlansvc PARADO / SIN PERMISO: SE INFORMA "sin wifi" EN VEZ DE FALLAR
            if (rc != 0) {
                LOGGER.warn(IT, "WlanOpenHandle rc={}", rc);
                return NONE;
            }
            MemorySegment handle = hOut.get(ADDRESS, 0);
            try {
                return readState(ar, handle);
            } finally {
                close(handle);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "wifi capture failed", e);
            return NONE;
        }
    }

    /** Indica si las funciones de control de wlanapi quedaron enlazadas. */
    public static boolean controllable() {
        return WLAN_OPEN != null && WLAN_ENUM != null && WLAN_SCAN != null;
    }

    /** Interfaces WLAN del equipo con su GUID, descripción y estado. */
    public static List<WifiInterface> interfaces() throws IOException {
        return session((ar, handle) -> {
            final MemorySegment out = ar.allocate(ADDRESS);
            final int rc = (int) WLAN_ENUM.invokeExact(handle, MemorySegment.NULL, out);
            if (rc != 0) throw new Win32Exception("WlanEnumInterfaces", rc);
            final MemorySegment list = out.get(ADDRESS, 0);
            try {
                final int count = count(list);
                final MemorySegment rows = list.reinterpret(WLAN_LIST_ROWS + count * IFINFO_SIZE);
                final List<WifiInterface> interfaces = new ArrayList<>(count);
                for (int i = 0; i < count; i++) {
                    final long row = WLAN_LIST_ROWS + i * IFINFO_SIZE;
                    interfaces.add(new WifiInterface(WinTools.guid(rows, row + OFF_IF_GUID), text(rows, row + OFF_IF_DESCRIPTION),
                            WifiInterface.state(rows.get(JAVA_INT, row + OFF_IF_STATE))));
                }
                return interfaces;
            } finally {
                freeMem(list);
            }
        });
    }

    /** Redes disponibles en la interfaz. Con waitMs mayor que cero pide antes un barrido y espera ese tiempo a wlansvc. */
    public static List<WifiNetwork> networks(String guid, long waitMs) throws IOException {
        return session((ar, handle) -> {
            final MemorySegment id = WinTools.guid(ar, guid), out = ar.allocate(ADDRESS);
            if (waitMs > 0) {
                final int rc = (int) WLAN_SCAN.invokeExact(handle, id, MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL);
                if (rc != 0) throw new Win32Exception("WlanScan", rc);
                // WlanScan ES ASINCRONO Y SIN NOTIFICACIONES NO HAY AVISO DE FIN: WINDOWS LO COMPLETA EN MENOS DE 4 S
                Thread.sleep(waitMs);
            }
            final int rc = (int) WLAN_AVAILABLE.invokeExact(handle, id, INCLUDE_HIDDEN_PROFILES, MemorySegment.NULL, out);
            if (rc != 0) throw new Win32Exception("WlanGetAvailableNetworkList", rc);
            final MemorySegment list = out.get(ADDRESS, 0);
            try {
                final int count = count(list);
                final MemorySegment rows = list.reinterpret(WLAN_LIST_ROWS + count * NETWORK_SIZE);
                final List<WifiNetwork> networks = new ArrayList<>(count);
                for (int i = 0; i < count; i++) networks.add(network(rows.asSlice(WLAN_LIST_ROWS + i * NETWORK_SIZE, NETWORK_SIZE)));
                return networks;
            } finally {
                freeMem(list);
            }
        });
    }

    /** Perfiles guardados de la interfaz con SSID, seguridad y modo leídos de su XML. Nunca incluye la clave. */
    public static List<WifiProfile> profiles(String guid) throws IOException {
        return session((ar, handle) -> {
            final MemorySegment id = WinTools.guid(ar, guid), out = ar.allocate(ADDRESS);
            final int rc = (int) WLAN_PROFILES.invokeExact(handle, id, MemorySegment.NULL, out);
            if (rc != 0) throw new Win32Exception("WlanGetProfileList", rc);
            final MemorySegment list = out.get(ADDRESS, 0);
            final List<WifiProfile> profiles = new ArrayList<>();
            try {
                final int count = count(list);
                final MemorySegment rows = list.reinterpret(WLAN_LIST_ROWS + count * PROFILE_SIZE);
                for (int i = 0; i < count; i++) {
                    final long row = WLAN_LIST_ROWS + i * PROFILE_SIZE;
                    final String name = text(rows, row);
                    // UN PERFIL BORRADO ENTRE LA LISTA Y SU LECTURA SE OMITE. EL NOMBRE SALE DE UN SSID AJENO: SIN CONTROLES NI FORMATO
                    final Stored stored = read(ar, handle, id, name, false);
                    if (stored != null) profiles.add(profile(Text.identifier(name, NAME_CHARS), rows.get(JAVA_INT, row + OFF_P_FLAGS), stored.xml()));
                }
            } finally {
                freeMem(list);
            }
            return profiles;
        });
    }

    /** XML del perfil con el material de la clave sustituido. Lanza Win32Exception si el perfil no existe. */
    public static String profileXml(String guid, String name) throws IOException {
        return session((ar, handle) -> {
            final Stored stored = read(ar, handle, WinTools.guid(ar, guid), name, false);
            if (stored == null) throw new Win32Exception("WlanGetProfile", ERROR_NOT_FOUND);
            return redact(stored.xml());
        });
    }

    /** Copia de un perfil guardado para restaurarlo con {@link #restore}, o null si no existe. Nunca pide la clave en claro. */
    public static Stored stored(String guid, String name) throws IOException {
        return session((ar, handle) -> read(ar, handle, WinTools.guid(ar, guid), name, true));
    }

    /** Vuelve a guardar una copia tomada con {@link #stored} en su mismo alcance, reemplazando el perfil de ese nombre. */
    public static ProfileWrite restore(String guid, Stored stored) throws IOException {
        // UN PERFIL DE DIRECTIVA NUNCA SE PUDO REEMPLAZAR: LA COPIA VUELVE COMO PERFIL DE TODOS LOS USUARIOS O DEL USUARIO
        return write(guid, stored.xml(), stored.flags() & PROFILE_USER);
    }

    /** Pide a wlansvc conectar la interfaz con un perfil guardado. Devuelve 0 al encolarse o el código Win32. */
    public static int connect(String guid, String profile) throws IOException {
        return connect(guid, MODE_PROFILE, profile);
    }

    /** Pide conectar con un perfil temporal dado por su XML, que Windows no guarda. Devuelve 0 o el código Win32. */
    public static int connectTemporary(String guid, String xml) throws IOException {
        return connect(guid, MODE_TEMPORARY, xml);
    }

    /** Desconecta la interfaz. Devuelve 0 o el código Win32. */
    public static int disconnect(String guid) throws IOException {
        return session((ar, handle) -> (int) WLAN_DISCONNECT.invokeExact(handle, WinTools.guid(ar, guid), MemorySegment.NULL));
    }

    /**
     * Guarda o reemplaza un perfil de todos los usuarios. Quien llama respalda antes con {@link #stored} el perfil que
     * reemplaza. Devuelve 0 o el código Win32 con el motivo de wlansvc.
     */
    public static ProfileWrite saveProfile(String guid, String xml) throws IOException {
        // dwFlags 0: PERFIL DE TODOS LOS USUARIOS, EL MISMO QUE CREA LA INTERFAZ DE WINDOWS
        return write(guid, xml, 0);
    }

    // WlanSetProfile CON bOverwrite TRUE EN EL ALCANCE DE flags
    private static ProfileWrite write(String guid, String xml, int flags) throws IOException {
        return session((ar, handle) -> {
            final MemorySegment wide = WinTools.wide(ar, xml), reason = ar.allocate(JAVA_INT);
            try {
                final int rc = (int) WLAN_SET_PROFILE.invokeExact(handle, WinTools.guid(ar, guid), flags, wide, MemorySegment.NULL, 1,
                        MemorySegment.NULL, reason);
                return new ProfileWrite(rc, rc == 0 ? 0 : reason.get(JAVA_INT, 0));
            } finally {
                // EL XML PUEDE LLEVAR LA CLAVE EN CLARO: SE BORRA DE LA MEMORIA NATIVA ANTES DE LIBERARLA
                wide.fill((byte) 0);
            }
        });
    }

    /** Borra un perfil guardado. Devuelve 0 o el código Win32. */
    public static int deleteProfile(String guid, String name) throws IOException {
        return session((ar, handle) -> (int) WLAN_DELETE_PROFILE.invokeExact(handle, WinTools.guid(ar, guid), WinTools.wide(ar, name),
                MemorySegment.NULL));
    }

    /** Estado WLAN de la interfaz y, si está conectada, su SSID y perfil. */
    public static Association association(String guid) throws IOException {
        return session((ar, handle) -> {
            final MemorySegment id = WinTools.guid(ar, guid), size = ar.allocate(JAVA_INT), data = ar.allocate(ADDRESS);
            int rc = (int) WLAN_QUERY.invokeExact(handle, id, OPCODE_INTERFACE_STATE, MemorySegment.NULL, size, data, MemorySegment.NULL);
            if (rc != 0) throw new Win32Exception("WlanQueryInterface", rc);
            final MemorySegment state = data.get(ADDRESS, 0);
            final int code;
            try {
                code = state.reinterpret(4).get(JAVA_INT, 0);
            } finally {
                freeMem(state);
            }
            if (code != WLAN_STATE_CONNECTED) return new Association(WifiInterface.state(code), "", "");
            rc = (int) WLAN_QUERY.invokeExact(handle, id, OPCODE_CURRENT_CONNECTION, MemorySegment.NULL, size, data, MemorySegment.NULL);
            if (rc != 0) return new Association(WifiInterface.state(code), "", "");
            final MemorySegment attributes = data.get(ADDRESS, 0).reinterpret(CONN_SIZE);
            try {
                return new Association(WifiInterface.state(code), ssidAt(attributes, OFF_C_SSID_LEN),
                        Text.identifier(text(attributes, OFF_C_PROFILE), NAME_CHARS));
            } finally {
                freeMem(attributes);
            }
        });
    }

    /** Texto de wlansvc para un código de motivo WLAN_REASON_CODE, en el idioma del usuario. Vacío si no lo conoce. */
    public static String reason(int code) {
        if (WLAN_REASON == null || code == 0) return "";
        try (Arena ar = Arena.ofConfined()) {
            final MemorySegment buffer = ar.allocate(REASON_CHARS * 2L);
            final int rc = (int) WLAN_REASON.invokeExact(code, REASON_CHARS, buffer, MemorySegment.NULL);
            return rc == 0 ? buffer.getString(0, StandardCharsets.UTF_16LE).strip() : "";
        } catch (Throwable t) {
            return "";
        }
    }

    /**
     * XML de un perfil personal para el SSID: WPA3-SAE con wpa3, WPA2-PSK con clave y abierto sin ella. Una clave de 64
     * dígitos hexadecimales viaja como clave de red y el resto como frase de paso.
     */
    public static String profileXml(String ssid, String passphrase, boolean wpa3, boolean hidden, boolean autoConnect) {
        final String name = escape(ssid);
        final String hex = HexFormat.of().withUpperCase().formatHex(ssid.getBytes(StandardCharsets.UTF_8));
        final boolean open = passphrase == null || passphrase.isEmpty();
        final String security = open
                ? "<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>"
                : "<authEncryption><authentication>" + (wpa3 ? "WPA3SAE" : "WPA2PSK") + "</authentication><encryption>AES</encryption>"
                + "<useOneX>false</useOneX></authEncryption><sharedKey><keyType>"
                + (!wpa3 && passphrase.matches("[0-9A-Fa-f]{64}") ? "networkKey" : "passPhrase")
                + "</keyType><protected>false</protected><keyMaterial>" + escape(passphrase) + "</keyMaterial></sharedKey>";
        return "<?xml version=\"1.0\"?>\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>" + name
                + "</name><SSIDConfig><SSID><hex>" + hex + "</hex><name>" + name + "</name></SSID><nonBroadcast>" + hidden
                + "</nonBroadcast></SSIDConfig><connectionType>ESS</connectionType><connectionMode>" + (autoConnect ? "auto" : "manual")
                + "</connectionMode><MSM><security>" + security + "</security></MSM></WLANProfile>";
    }

    // FILA WLAN_AVAILABLE_NETWORK A REGISTRO. LA SEGURIDAD COMBINA EL ALGORITMO CON bSecurityEnabled (ABIERTA + CIFRADO = WEP)
    static WifiNetwork network(MemorySegment row) {
        return new WifiNetwork(ssidAt(row, OFF_N_SSID_LEN), row.get(JAVA_INT, OFF_N_SIGNAL),
                WifiNetwork.security(row.get(JAVA_INT, OFF_N_AUTH), row.get(JAVA_INT, OFF_N_SECURED) != 0),
                cipherName(row.get(JAVA_INT, OFF_N_CIPHER)), row.get(JAVA_INT, OFF_N_CONNECTABLE) != 0,
                (row.get(JAVA_INT, OFF_N_FLAGS) & NETWORK_CONNECTED) != 0, Text.identifier(text(row, 0), NAME_CHARS),
                row.get(JAVA_INT, OFF_N_BSSIDS));
    }

    // PERFIL A PARTIR DE SU XML: EL SSID SALE DE <name> O, SI FALTA, DE <hex> EN UTF-8. SIN PERFIL DE USUARIO ES DE TODOS
    static WifiProfile profile(String name, int flags, String xml) {
        String ssid = unescape(group(SSID_NAME, xml));
        final String hex = group(SSID_HEX, xml);
        if (ssid.isEmpty() && !hex.isEmpty() && hex.length() % 2 == 0)
            ssid = new String(HexFormat.of().parseHex(hex), StandardCharsets.UTF_8);
        ssid = Text.identifier(ssid, SSID_BYTES);
        return new WifiProfile(name, (flags & PROFILE_USER) == 0, (flags & PROFILE_GROUP_POLICY) != 0, ssid,
                group(AUTHENTICATION, xml), group(ENCRYPTION, xml), "auto".equalsIgnoreCase(group(CONNECTION_MODE, xml)));
    }

    // EL MATERIAL DE LA CLAVE (CIFRADO POR WINDOWS O EN CLARO) NUNCA SALE DEL PUENTE
    static String redact(String xml) {
        return KEY_MATERIAL.matcher(xml).replaceAll("$1[redactada]$2");
    }

    // ENUMERA INTERFACES WLAN Y ARMA EL ESTADO A PARTIR DE LA PRIMERA (BASTA UNA EN ESTA MAQUINA)
    private static WifiState readState(Arena ar, MemorySegment handle) {
        MemorySegment listOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) WLAN_ENUM.invokeExact(handle, MemorySegment.NULL, listOut);
        } catch (Throwable t) {
            throw new IllegalStateException("WlanEnumInterfaces failed", t);
        }
        if (rc != 0) return NONE;
        MemorySegment listAddr = listOut.get(ADDRESS, 0);
        if (listAddr.address() == 0) return NONE;
        int num = listAddr.reinterpret(WLAN_LIST_ROWS).get(JAVA_INT, 0);
        if (num <= 0) {
            freeMem(listAddr);
            return NONE;
        }
        // GUID E ESTADO DE LA PRIMERA INTERFAZ. SE COPIA EL GUID ANTES DE LIBERAR LA LISTA
        MemorySegment info = listAddr.reinterpret(WLAN_LIST_ROWS + IFINFO_SIZE);
        MemorySegment guid = ar.allocate(16);
        MemorySegment.copy(info, WLAN_LIST_ROWS + OFF_IF_GUID, guid, 0, 16);
        freeMem(listAddr);

        List<WifiScan> scan = bssList(ar, handle, guid);
        WifiLink link = connection(ar, handle, guid, scan);
        return new WifiState(true, link != null, link, scan);
    }

    // CONEXION ACTUAL (opcode current_connection). null SI NO ESTA CONECTADA. CRUZA EL BSSID CON EL ESCANEO POR EL CANAL
    private static WifiLink connection(Arena ar, MemorySegment handle, MemorySegment guid, List<WifiScan> scan) {
        MemorySegment sizeOut = ar.allocate(JAVA_INT);
        MemorySegment dataOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) WLAN_QUERY.invokeExact(handle, guid, OPCODE_CURRENT_CONNECTION,
                    MemorySegment.NULL, sizeOut, dataOut, MemorySegment.NULL);
        } catch (Throwable t) {
            return null;
        }
        if (rc != 0) return null;   // ERROR_INVALID_STATE: NO CONECTADA
        MemorySegment dataAddr = dataOut.get(ADDRESS, 0);
        if (dataAddr.address() == 0) return null;
        MemorySegment ca = dataAddr.reinterpret(CONN_SIZE);
        try {
            if (ca.get(JAVA_INT, OFF_C_STATE) != WLAN_STATE_CONNECTED) return null;
            Mac bssid = Mac.of(ca.asSlice(OFF_C_BSSID, 6).toArray(JAVA_BYTE));
            long rx = Integer.toUnsignedLong(ca.get(JAVA_INT, OFF_C_RXRATE));
            long tx = Integer.toUnsignedLong(ca.get(JAVA_INT, OFF_C_TXRATE));
            // current_connection NO TRAE LA FRECUENCIA: EL CANAL/BANDA SE TOMAN DEL BSS DE ESTE MISMO BSSID
            int channel = 0;
            String band = "";
            for (WifiScan s: scan) {
                if (s.bssid().equals(bssid)) {
                    channel = s.channel();
                    band = s.band();
                    break;
                }
            }
            return new WifiLink(ssidAt(ca, OFF_C_SSID_LEN), bssid, phyName(ca.get(JAVA_INT, OFF_C_PHY)),
                    ca.get(JAVA_INT, OFF_C_SIGNAL), rx, tx, authName(ca.get(JAVA_INT, OFF_C_AUTH)),
                    cipherName(ca.get(JAVA_INT, OFF_C_CIPHER)), channel, band);
        } finally {
            freeMem(dataAddr);
        }
    }

    // BSS VISIBLES: RECORRE EL ARRAY DE ENTRADAS FIJAS Y SACA BSSID, RSSI Y CANAL/BANDA DE LA FRECUENCIA
    private static List<WifiScan> bssList(Arena ar, MemorySegment handle, MemorySegment guid) {
        List<WifiScan> out = new ArrayList<>();
        if (WLAN_BSS == null) return out;
        MemorySegment listOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) WLAN_BSS.invokeExact(handle, guid, MemorySegment.NULL, DOT11_BSS_TYPE_ANY, 0, MemorySegment.NULL, listOut);
        } catch (Throwable t) {
            return out;
        }
        if (rc != 0) return out;   // SIN ESCANEO RECIENTE / RADIO APAGADO
        MemorySegment listAddr = listOut.get(ADDRESS, 0);
        if (listAddr.address() == 0) return out;
        try {
            MemorySegment hdr = listAddr.reinterpret(BSS_LIST_ROWS);
            long total = Integer.toUnsignedLong(hdr.get(JAVA_INT, 0));
            int num = hdr.get(JAVA_INT, 4);
            if (num <= 0) return out;
            long fixedEnd = BSS_LIST_ROWS + (long) num * BSS_ENTRY_SIZE;
            // dwTotalSize VIENE DE WINDOWS, PERO LOS IE PROCEDEN DE BEACONS NO CONFIABLES: TODO SE LIMITA ANTES DE reinterpret
            if (num > MAX_BSS_ITEMS || total < fixedEnd || total > MAX_BSS_LIST_BYTES) {
                LOGGER.warn(IT, "Rejected WLAN_BSS_LIST total={} items={} fixedEnd={}", total, num, fixedEnd);
                return out;
            }
            MemorySegment blob = listAddr.reinterpret(total);
            for (int i = 0; i < num; i++) {
                long entryOffset = BSS_LIST_ROWS + (long) i * BSS_ENTRY_SIZE;
                MemorySegment e = blob.asSlice(entryOffset, BSS_ENTRY_SIZE);
                int khz = e.get(JAVA_INT, OFF_B_FREQ);
                long ieOffset = Integer.toUnsignedLong(e.get(JAVA_INT, OFF_B_IE_OFFSET));
                long ieSize = Integer.toUnsignedLong(e.get(JAVA_INT, OFF_B_IE_SIZE));
                if (!validBssLayout(total, entryOffset, ieOffset, ieSize)) {
                    LOGGER.warn(IT, "Rejected BSS entry {}/{} with IE offset={} size={} total={}",
                            i + 1, num, ieOffset, ieSize, total);
                    continue;
                }
                out.add(new WifiScan(ssidAt(e, OFF_B_SSID_LEN), Mac.of(e.asSlice(OFF_B_BSSID, 6).toArray(JAVA_BYTE)),
                        e.get(JAVA_INT, OFF_B_RSSI), channelFromKhz(khz), bandFromKhz(khz)));
            }
        } finally {
            freeMem(listAddr);
        }
        return out;
    }

    // LIMITES DEL BLOB IE RELATIVO A SU ENTRADA. NO SE LEE EL CONTENIDO, SOLO SE IMPIDE CONFIAR EN RANGOS IMPOSIBLES
    static boolean validBssLayout(long total, long entryOffset, long ieOffset, long ieSize) {
        if (total < BSS_LIST_ROWS || entryOffset < BSS_LIST_ROWS || entryOffset > total - BSS_ENTRY_SIZE) return false;
        if (ieSize > MAX_IE_SIZE) return false;
        if (ieSize == 0) return ieOffset == 0 || ieOffset >= BSS_ENTRY_SIZE && ieOffset <= total - entryOffset;
        return ieOffset >= BSS_ENTRY_SIZE && ieOffset <= total - entryOffset
                && ieSize <= total - entryOffset - ieOffset;
    }

    /** Deriva el canal desde la frecuencia central en kHz para las bandas de 2.4, 5 y 6 GHz. */
    public static int channelFromKhz(int khz) {
        if (khz == 2484000) return 14;
        if (khz >= 2412000 && khz < 2484000) return (khz - 2412000) / 5000 + 1;
        if (khz >= 3000000 && khz < 5925000) return (khz - 5000000) / 5000;
        if (khz >= 5925000) return (khz - 5950000) / 5000 + 1;
        return 0;
    }

    /** Devuelve la banda Wi-Fi según la frecuencia central en kHz. */
    public static String bandFromKhz(int khz) {
        if (khz > 0 && khz < 3000000) return "2.4 GHz";
        if (khz >= 3000000 && khz < 5925000) return "5 GHz";
        if (khz >= 5925000) return "6 GHz";
        return "";
    }

    // DOT11_PHY_TYPE -> NOMBRE 802.11 LEGIBLE
    private static String phyName(int t) {
        return switch (t) {
            case 1 -> "FHSS";
            case 2 -> "DSSS";
            case 3 -> "IR";
            case 4 -> "802.11a";
            case 5 -> "802.11b";
            case 6 -> "802.11g";
            case 7 -> "802.11n";
            case 8 -> "802.11ac";
            case 9 -> "802.11ad";
            case 10 -> "802.11ax";
            case 11 -> "802.11be";
            default -> "PHY " + t;
        };
    }

    // DOT11_AUTH_ALGORITHM -> NOMBRE DE AUTENTICACION
    static String authName(int a) {
        return switch (a) {
            case 1 -> "Abierta";
            case 2 -> "Compartida";
            case 3 -> "WPA";
            case 4 -> "WPA-PSK";
            case 5 -> "WPA (ninguna)";
            case 6 -> "WPA2-Empresarial";
            case 7 -> "WPA2-PSK";
            case 8 -> "WPA3-Empresarial-192";
            case 9 -> "WPA3-SAE";
            case 10 -> "OWE";
            case 11 -> "WPA3-Empresarial";
            default -> "Autenticación " + a;
        };
    }

    // DOT11_CIPHER_ALGORITHM -> NOMBRE DE CIFRADO
    static String cipherName(int c) {
        return switch (c) {
            case 0x00 -> "Ninguna";
            case 0x01 -> "WEP-40";
            case 0x02 -> "TKIP";
            case 0x04 -> "CCMP (AES)";
            case 0x05 -> "WEP-104";
            case 0x06 -> "BIP";
            case 0x08 -> "GCMP";
            case 0x09 -> "GCMP-256";
            case 0x0a -> "CCMP-256";
            case 0x100 -> "Cifrado de grupo";
            case 0x101 -> "WEP";
            default -> "Cifrado 0x" + Integer.toHexString(c);
        };
    }

    // SSID EMBEBIDO (DOT11_SSID): LONGITUD ULONG EN lenOff, HASTA 32 BYTES DE ucSSID EN lenOff+4, COMO UTF-8. LO ELIGE
    // QUIEN CONFIGURA EL PUNTO DE ACCESO: SIN CONTROLES NI FORMATO (BIDI, INVISIBLES) Y CON SUS ESPACIOS INTACTOS
    static String ssidAt(MemorySegment seg, long lenOff) {
        int len = seg.get(JAVA_INT, lenOff);
        if (len < 0) len = 0;
        if (len > SSID_BYTES) len = SSID_BYTES;
        byte[] b = new byte[len];
        MemorySegment.copy(seg, JAVA_BYTE, lenOff + 4, b, 0, len);
        return Text.identifier(new String(b, StandardCharsets.UTF_8), SSID_BYTES);
    }

    private static void freeMem(MemorySegment p) {
        try {
            WLAN_FREE.invokeExact(p);
        } catch (Throwable t) {
            LOGGER.debug(IT, "WlanFreeMemory failed", t);
        }
    }

    private static void close(MemorySegment handle) {
        try {
            int ignored = (int) WLAN_CLOSE.invokeExact(handle, MemorySegment.NULL);
        } catch (Throwable t) {
            LOGGER.debug(IT, "WlanCloseHandle failed", t);
        }
    }

    // ABRE UN HANDLE DE CLIENTE PARA EL TRABAJO Y LO CIERRA. LOS FALLOS NATIVOS SALEN COMO IOException
    private static <T> T session(Session<T> work) throws IOException {
        if (!controllable()) throw new IOException("La API Wi-Fi de Windows no está disponible en este sistema.");
        try (Arena ar = Arena.ofConfined()) {
            final MemorySegment out = ar.allocate(ADDRESS), negotiated = ar.allocate(JAVA_INT);
            final int rc = (int) WLAN_OPEN.invokeExact(WLAN_CLIENT_VERSION, MemorySegment.NULL, negotiated, out);
            if (rc != 0) throw new Win32Exception("WlanOpenHandle", rc);
            final MemorySegment handle = out.get(ADDRESS, 0);
            try {
                return work.run(ar, handle);
            } finally {
                close(handle);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("Operación Wi-Fi cancelada.");
        } catch (IOException | RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("wlanapi call failed", t);
        }
    }

    // WlanConnect SOLO ENCOLA LA PETICION: EL LLAMADOR CONFIRMA EL RESULTADO CON association()
    private static int connect(String guid, int mode, String profile) throws IOException {
        return session((ar, handle) -> {
            final MemorySegment params = ar.allocate(PARAMS_SIZE, 8), text = WinTools.wide(ar, profile);
            params.set(JAVA_INT, 0, mode);
            params.set(ADDRESS, OFF_CP_PROFILE, text);
            params.set(JAVA_INT, OFF_CP_BSS_TYPE, DOT11_BSS_TYPE_INFRASTRUCTURE);
            try {
                return (int) WLAN_CONNECT.invokeExact(handle, WinTools.guid(ar, guid), params, MemorySegment.NULL);
            } finally {
                // UN PERFIL TEMPORAL LLEVA LA CLAVE EN CLARO
                text.fill((byte) 0);
            }
        });
    }

    // XML DEL PERFIL SIN CLAVE EN CLARO (pdwFlags ENTRA EN 0 Y SALE CON EL ALCANCE). null SI NO EXISTE. strict LANZA ANTE
    // CUALQUIER OTRO FALLO: UN RESPALDO QUE NO SE PUDO LEER NUNCA PASA POR UN PERFIL AUSENTE
    private static Stored read(Arena ar, MemorySegment handle, MemorySegment id, String name, boolean strict) throws Throwable {
        final MemorySegment out = ar.allocate(ADDRESS), flags = ar.allocate(JAVA_INT);
        final int rc = (int) WLAN_GET_PROFILE.invokeExact(handle, id, WinTools.wide(ar, name), MemorySegment.NULL, out, flags,
                MemorySegment.NULL);
        if (rc != 0) {
            if (strict && rc != ERROR_NOT_FOUND) throw new Win32Exception("WlanGetProfile", rc);
            return null;
        }
        final MemorySegment xml = out.get(ADDRESS, 0);
        try {
            return new Stored(xml.reinterpret(MAX_XML_BYTES).getString(0, StandardCharsets.UTF_16LE), flags.get(JAVA_INT, 0));
        } finally {
            freeMem(xml);
        }
    }

    // NumberOfItems DE UNA LISTA WLAN, ACOTADO ANTES DE reinterpret
    private static int count(MemorySegment list) throws IOException {
        if (list.address() == 0) return 0;
        final int count = list.reinterpret(WLAN_LIST_ROWS).get(JAVA_INT, 0);
        if (count < 0 || count > MAX_ITEMS) throw new IOException("Windows devolvió una lista Wi-Fi inválida (" + count + ").");
        return count;
    }

    // WCHAR[256] TERMINADO EN NUL DENTRO DE UNA FILA. getString NUNCA LEE FUERA DEL TRAMO
    private static String text(MemorySegment seg, long off) {
        return seg.asSlice(off, NAME_CHARS * 2L).getString(0, StandardCharsets.UTF_16LE);
    }

    private static String group(Pattern pattern, String text) {
        final Matcher matcher = pattern.matcher(text);
        return matcher.find() ? matcher.group(1).strip() : "";
    }

    // UTILITY

    private static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&apos;");
    }

    private static String unescape(String text) {
        return text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
    }
}
