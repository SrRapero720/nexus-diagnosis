package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.VpnEntry;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static java.lang.foreign.ValueLayout.*;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/** Extremos reales de los túneles RAS activos y control de la agenda: entradas, marcado, colgado, alta y baja. */
@SuppressWarnings("restricted")
public final class Ras {
    private static final Marker IT = MarkerManager.getMarker(Ras.class.getSimpleName());
    // RAS.H USA PACK(4), TAMBIEN EN X64: HRASCONN QUEDA EN OFFSET 4. TAMAÑOS Y OFFSETS SALEN DEL SDK 10.0.26100 (WINVER 0x0A00)
    private static final int CONNECTION_SIZE = 1388, STATUS_SIZE = 608, CONNECTED = 0x2000, DISCONNECTED = 0x2001;
    // RASCONNW: hrasconn@4, szEntryName[257]@12, szPhonebook[260]@818. RASCONNSTATUSW: rasconnstate@4
    private static final long OFF_RC_HANDLE = 4, OFF_RC_NAME = 12, OFF_RC_PHONEBOOK = 818, OFF_RS_STATE = 4;
    // CODIGOS DE winerror.h Y raserror.h
    private static final int ERROR_INVALID_HANDLE = 6, ERROR_BUFFER_TOO_SMALL = 603;
    /** Códigos que devuelven las acciones RAS: ya existe, plazo vencido y entrada o conexión inexistente. */
    public static final int ERROR_ALREADY_EXISTS = 183, ERROR_TIMEOUT = 1460, ERROR_CANNOT_FIND_PHONEBOOK_ENTRY = 623;
    /** Código de {@link #dial} para una entrada con DLL de marcado personalizada, que este proceso elevado nunca carga. */
    public static final int CUSTOM_DIAL_REFUSED = -2;
    // RASENTRYNAMEW (1048): dwSize@0, szEntryName[257]@4, dwFlags@520 (REN_AllUsers 1), szPhonebookPath[261]@524
    static final long ENTRY_NAME_SIZE = 1048, OFF_EN_NAME = 4, OFF_EN_FLAGS = 520, OFF_EN_PHONEBOOK = 524;
    // RASENTRYW (6724): dwfOptions@4, szLocalPhoneNumber[129]@38, dwfNetProtocols@324, dwFramingProtocol@328,
    // szDeviceType[17]@1892, szDeviceName[129]@1926, dwType@3496, dwEncryptionType@3500, dwCustomAuthKey@3504,
    // szCustomDialDll[260]@3524, dwVpnStrategy@4044, dwfOptions2@4048. TODO BAJO 5616, EL TAMAÑO MAS ANTIGUO DE WINDOWS 7
    static final long ENTRY_SIZE = 6724, MIN_ENTRY_SIZE = 5616, OFF_E_OPTIONS = 4, OFF_E_SERVER = 38, OFF_E_PROTOCOLS = 324,
            OFF_E_FRAMING = 328, OFF_E_DEVICE_TYPE = 1892, OFF_E_DEVICE_NAME = 1926, OFF_E_TYPE = 3496, OFF_E_ENCRYPTION = 3500,
            OFF_E_AUTH_KEY = 3504, OFF_E_CUSTOM_DIAL = 3524, OFF_E_STRATEGY = 4044, OFF_E_OPTIONS2 = 4048;
    // RASDIALEXTENSIONS x64 (60, pack 4): dwSize@0, dwfOptions@4 Y EL RESTO EN CERO. offsetof/sizeof DE MSVC, SDK 10.0.26100
    static final long EXTENSIONS_SIZE = 60, OFF_X_OPTIONS = 4;
    // RASDIALPARAMSW (2120): szEntryName[257]@4, szUserName[257]@1034, szPassword[257]@1548, szDomain[16]@2062
    static final long DIAL_SIZE = 2120, OFF_D_NAME = 4, OFF_D_USER = 1034, OFF_D_PASSWORD = 1548, OFF_D_DOMAIN = 2062;
    // RASCREDENTIALSW (1068): dwMask@4, szUserName[257]@8, szPassword[257]@522, szDomain[16]@1036
    static final long CREDENTIALS_SIZE = 1068, OFF_CR_MASK = 4, OFF_CR_USER = 8, OFF_CR_PASSWORD = 522, OFF_CR_DOMAIN = 1036;
    // RASDEVINFOW (296): szDeviceType[17]@4, szDeviceName[129]@38
    static final long DEVICE_SIZE = 296, OFF_DV_TYPE = 4, OFF_DV_NAME = 38;
    /** Máximo de caracteres de un nombre de entrada, usuario o contraseña (RAS_MaxEntryName, UNLEN y PWLEN). */
    public static final int NAME_CHARS = 256;
    /** Máximo de caracteres del servidor (RAS_MaxPhoneNumber) y del dominio (DNLEN). */
    public static final int SERVER_CHARS = 128, DOMAIN_CHARS = 15;
    private static final int DEVICE_TYPE_CHARS = 17, DEVICE_NAME_CHARS = 129, PATH_CHARS = 261, ERROR_CHARS = 512, MAX_ROWS = 1024,
            CUSTOM_DIAL_CHARS = 260;
    // ESTADOS DEL MARCADO FRENTE A SU VIGILANTE: EL PRIMERO QUE CAMBIA DIALING DECIDE SI EL INTENTO VENCIO
    private static final int DIALING = 0, DONE = 1, EXPIRED = 2;
    // VALORES DE ras.h: TIPO VPN, PROTOCOLOS IPv4/IPv6, ENTRAMADO PPP, CIFRADO OBLIGATORIO Y EAP-MSCHAPv2 (PPP_EAP_MSCHAPv2)
    private static final int RASET_PHONE = 1, RASET_VPN = 2, RASET_BROADBAND = 5, RASNP_IP = 0x4, RASNP_IPV6 = 0x8, RASFP_PPP = 1,
            ET_REQUIRE = 1, EAP_MSCHAPV2 = 26;
    private static final int VS_PPTP = 1, VS_L2TP = 3, VS_SSTP = 5, VS_IKEV2 = 7;
    // dwfOptions QUE ESCRIBE CONFIGURACION DE WINDOWS (0x27001D10 EN LAS VPN DEL EQUIPO): PUERTA DE ENLACE REMOTA, LUCES,
    // CIFRADO DE DATOS, VISTAS PREVIAS DEL MARCADOR Y MS-CHAP v2 CON CONTRASEÑA CIFRADA. IKEv2 CAMBIA MS-CHAP v2 POR EAP
    private static final int RASEO_BASE = 0x10 | 0x100 | 0x1000 | 0x0100_0000 | 0x0200_0000 | 0x0400_0000;
    private static final int RASEO_MSCHAP2 = RASEO_BASE | 0x400 | 0x800 | 0x2000_0000, RASEO_EAP = RASEO_BASE | 0x2_0000;
    // dwfOptions2 DE LAS MISMAS VPN (0x02002104): SIN MULTIENLACE, RECONECTAR, PUERTA IPv6 REMOTA Y CREDENCIALES EN CACHE
    private static final int RASEO2_BASE = 0x4 | 0x100 | 0x2000 | 0x0200_0000, RASEO2_USE_PSK = 0x10;
    private static final int RASCM_USER = 0x1, RASCM_PASSWORD = 0x2, RASCM_DOMAIN = 0x4, RASCM_PSK = 0x10;
    private static final long HANG_UP_POLL_MS = 100;

    /** Descriptores FFM puros que ForeignFeature lee sin cargar la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor ENUM = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor STATUS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor PROJECTION = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        // CONTROL: RasEnumEntriesW, RasGetEntryPropertiesW, RasSetEntryPropertiesW, RasSetCredentialsW, RasDialW, RasHangUpW
        // Y RasGetErrorStringW. ENUM SIRVE TAMBIEN A RasGetEntryDialParamsW Y RasEnumDevicesW. STATUS A RasDeleteEntryW Y
        // RasValidateEntryNameW
        public static final FunctionDescriptor ENUM_ENTRIES = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor GET_PROPERTIES = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS,
                ADDRESS);
        public static final FunctionDescriptor SET_PROPERTIES = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS,
                JAVA_INT);
        public static final FunctionDescriptor SET_CREDENTIALS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor DIAL = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor HANG_UP = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor ERROR_TEXT = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle ENUM, STATUS, PROJECTION;
    private static final MethodHandle ENUM_ENTRIES, GET_PROPERTIES, SET_PROPERTIES, SET_CREDENTIALS, DIAL_PARAMS, DIAL, HANG_UP,
            DELETE, VALIDATE, ENUM_DEVICES, ERROR_TEXT;

    static {
        MethodHandle enumerate = null, status = null, projection = null;
        try {
            SymbolLookup dll = SymbolLookup.libraryLookup("rasapi32.dll", Arena.global());
            enumerate = LINKER.downcallHandle(dll.findOrThrow("RasEnumConnectionsW"), Desc.ENUM);
            status = LINKER.downcallHandle(dll.findOrThrow("RasGetConnectStatusW"), Desc.STATUS);
            projection = LINKER.downcallHandle(dll.findOrThrow("RasGetProjectionInfoW"), Desc.PROJECTION);
        } catch (Throwable error) {
            LOGGER.debug(IT, "RAS inventory unavailable", error);
        }
        ENUM = enumerate;
        STATUS = status;
        PROJECTION = projection;
    }

    // LA AGENDA Y EL MARCADO SE ENLAZAN APARTE: UNA FUNCION QUE FALTE NUNCA APAGA EL INVENTARIO DE TUNELES
    static {
        MethodHandle entries = null, get = null, set = null, credentials = null, params = null, dial = null, hangUp = null,
                delete = null, validate = null, devices = null, text = null;
        try {
            SymbolLookup dll = SymbolLookup.libraryLookup("rasapi32.dll", Arena.global());
            entries = LINKER.downcallHandle(dll.findOrThrow("RasEnumEntriesW"), Desc.ENUM_ENTRIES);
            get = LINKER.downcallHandle(dll.findOrThrow("RasGetEntryPropertiesW"), Desc.GET_PROPERTIES);
            set = LINKER.downcallHandle(dll.findOrThrow("RasSetEntryPropertiesW"), Desc.SET_PROPERTIES);
            credentials = LINKER.downcallHandle(dll.findOrThrow("RasSetCredentialsW"), Desc.SET_CREDENTIALS);
            params = LINKER.downcallHandle(dll.findOrThrow("RasGetEntryDialParamsW"), Desc.ENUM);
            dial = LINKER.downcallHandle(dll.findOrThrow("RasDialW"), Desc.DIAL);
            hangUp = LINKER.downcallHandle(dll.findOrThrow("RasHangUpW"), Desc.HANG_UP);
            delete = LINKER.downcallHandle(dll.findOrThrow("RasDeleteEntryW"), Desc.STATUS);
            validate = LINKER.downcallHandle(dll.findOrThrow("RasValidateEntryNameW"), Desc.STATUS);
            devices = LINKER.downcallHandle(dll.findOrThrow("RasEnumDevicesW"), Desc.ENUM);
            text = LINKER.downcallHandle(dll.findOrThrow("RasGetErrorStringW"), Desc.ERROR_TEXT);
            LOGGER.info(IT, "Native rasapi32 control bound (phonebook, dial, hang up, credentials)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native rasapi32 control unavailable", t);
        }
        ENUM_ENTRIES = entries;
        GET_PROPERTIES = get;
        SET_PROPERTIES = set;
        SET_CREDENTIALS = credentials;
        DIAL_PARAMS = params;
        DIAL = dial;
        HANG_UP = hangUp;
        DELETE = delete;
        VALIDATE = validate;
        ENUM_DEVICES = devices;
        ERROR_TEXT = text;
    }

    private Ras() {}

    /** Túnel RAS activo con extremos exteriores (equipo y servidor VPN) e IPs negociadas por IPCP, null si Windows no las da. */
    public record Connection(String name, Ip localEndpoint, Ip remoteEndpoint, Ip localIp, Ip peerIp) {}

    /** Devuelve los túneles RAS activos, lista vacía si la API no está disponible. */
    public static List<Connection> connections() {
        if (ENUM == null || STATUS == null) return List.of();
        List<Connection> connections = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment count = arena.allocate(JAVA_INT);
            MemorySegment rows = rows(arena, count);
            if (rows == null) return List.of();
            for (int index = 0; index < count.get(JAVA_INT, 0); index++) {
                MemorySegment row = rows.asSlice((long) index * CONNECTION_SIZE, CONNECTION_SIZE);
                MemorySegment state = arena.allocate(STATUS_SIZE, 8);
                state.set(JAVA_INT, 0, STATUS_SIZE);
                int result = (int) STATUS.invokeExact(MemorySegment.ofAddress(row.get(JAVA_LONG_UNALIGNED, OFF_RC_HANDLE)), state);
                if (result != 0 || state.get(JAVA_INT, OFF_RS_STATE) != CONNECTED) continue;
                Ip localIp = null, peerIp = null;
                if (PROJECTION != null) {
                    // RASPPPIPW CONTIENE LAS IP NEGOCIADAS POR IPCP, DISTINTAS DE LOS EXTREMOS EXTERIORES DEL TUNEL.
                    MemorySegment ip = arena.allocate(80, 4), ipSize = arena.allocate(JAVA_INT);
                    ip.set(JAVA_INT, 0, 80);
                    ipSize.set(JAVA_INT, 0, 80);
                    int projected = (int) PROJECTION.invokeExact(MemorySegment.ofAddress(row.get(JAVA_LONG_UNALIGNED, OFF_RC_HANDLE)), 0x8021,
                            ip, ipSize);
                    if (projected == 0 && ip.get(JAVA_INT, 4) == 0) {
                        localIp = Ip.parse(WinTools.wstr(ip.asSlice(8, 32)));
                        peerIp = Ip.parse(WinTools.wstr(ip.asSlice(40, 32)));
                    }
                }
                connections.add(new Connection(WinTools.wstr(row.asSlice(OFF_RC_NAME)), endpoint(state, 564), endpoint(state, 584), localIp,
                        peerIp));
            }
        } catch (Throwable error) {
            LOGGER.debug(IT, "RAS connection capture failed", error);
        }
        return List.copyOf(connections);
    }

    /** Indica si las funciones de agenda y marcado de rasapi32 quedaron enlazadas. */
    public static boolean controllable() {
        return ENUM != null && STATUS != null && ENUM_ENTRIES != null;
    }

    /** Agenda de todos los usuarios ({@code %ProgramData%\Microsoft\Network\Connections\Pbk\rasphone.pbk}), o null sin ProgramData. */
    public static String allUsersPhonebook() {
        File data = UserFolders.programData();
        return data == null ? null : new File(data, "Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk").getPath();
    }

    /** Entradas de la agenda del usuario y de la de todos los usuarios con su tipo, protocolo, servidor y estado. */
    public static List<VpnEntry> entries() throws IOException {
        if (!controllable()) throw new IOException("La API de conexiones remotas de Windows no está disponible.");
        try (Arena arena = Arena.ofConfined()) {
            // ESTADO DE LAS CONEXIONES EN CURSO, POR NOMBRE Y AGENDA
            Map<String, VpnEntry.Status> active = new HashMap<>();
            MemorySegment count = arena.allocate(JAVA_INT);
            MemorySegment connections = rows(arena, count);
            if (connections != null)
                for (int i = 0; i < count.get(JAVA_INT, 0); i++) {
                    MemorySegment row = connections.asSlice((long) i * CONNECTION_SIZE, CONNECTION_SIZE);
                    MemorySegment state = arena.allocate(STATUS_SIZE, 8);
                    state.set(JAVA_INT, 0, STATUS_SIZE);
                    int rc = (int) STATUS.invokeExact(MemorySegment.ofAddress(row.get(JAVA_LONG_UNALIGNED, OFF_RC_HANDLE)), state);
                    int code = rc == 0 ? state.get(JAVA_INT, OFF_RS_STATE) : DISCONNECTED;
                    active.put(key(text(row, OFF_RC_NAME, NAME_CHARS + 1), text(row, OFF_RC_PHONEBOOK, PATH_CHARS - 1)),
                            code == CONNECTED ? VpnEntry.Status.CONNECTED : code == DISCONNECTED ? VpnEntry.Status.DISCONNECTED
                                    : VpnEntry.Status.CONNECTING);
                }
            // RasEnumEntriesW SIN AGENDA RECORRE LA DEL USUARIO Y LA DE TODOS LOS USUARIOS
            MemorySegment bytes = arena.allocate(JAVA_INT), total = arena.allocate(JAVA_INT);
            MemorySegment names = arena.allocate(ENTRY_NAME_SIZE * 16, 8);
            names.set(JAVA_INT, 0, (int) ENTRY_NAME_SIZE);
            bytes.set(JAVA_INT, 0, (int) names.byteSize());
            int rc = (int) ENUM_ENTRIES.invokeExact(MemorySegment.NULL, MemorySegment.NULL, names, bytes, total);
            if (rc == ERROR_BUFFER_TOO_SMALL) {
                long size = Integer.toUnsignedLong(bytes.get(JAVA_INT, 0));
                if (size < ENTRY_NAME_SIZE || size > ENTRY_NAME_SIZE * MAX_ROWS) throw new IOException("La agenda RAS es demasiado grande.");
                names = arena.allocate(size, 8);
                names.set(JAVA_INT, 0, (int) ENTRY_NAME_SIZE);
                rc = (int) ENUM_ENTRIES.invokeExact(MemorySegment.NULL, MemorySegment.NULL, names, bytes, total);
            }
            if (rc != 0) throw new Win32Exception("RasEnumEntriesW", rc, errorText(rc));
            int entries = total.get(JAVA_INT, 0);
            if (entries < 0 || entries * ENTRY_NAME_SIZE > names.byteSize()) throw new IOException("Windows devolvió una agenda RAS inválida.");
            int structure = entrySize(arena);
            List<VpnEntry> out = new ArrayList<>(entries);
            for (int i = 0; i < entries; i++) {
                MemorySegment row = names.asSlice(i * ENTRY_NAME_SIZE, ENTRY_NAME_SIZE);
                String name = text(row, OFF_EN_NAME, NAME_CHARS + 1), phonebook = text(row, OFF_EN_PHONEBOOK, PATH_CHARS);
                MemorySegment entry = properties(arena, phonebook, name, structure);
                VpnEntry.Status status = active.getOrDefault(key(name, phonebook), VpnEntry.Status.DISCONNECTED);
                boolean allUsers = (row.get(JAVA_INT, OFF_EN_FLAGS) & 1) != 0;
                if (entry == null) {
                    out.add(new VpnEntry(name, phonebook, allUsers, VpnEntry.Kind.OTHER, VpnEntry.Protocol.OTHER, "", "", false, status));
                    continue;
                }
                int type = entry.get(JAVA_INT, OFF_E_TYPE);
                out.add(new VpnEntry(name, phonebook, allUsers, type == RASET_VPN ? VpnEntry.Kind.VPN : type == RASET_BROADBAND
                        ? VpnEntry.Kind.BROADBAND : type == RASET_PHONE ? VpnEntry.Kind.DIAL_UP : VpnEntry.Kind.OTHER,
                        type == RASET_VPN ? protocol(entry.get(JAVA_INT, OFF_E_STRATEGY)) : VpnEntry.Protocol.OTHER,
                        text(entry, OFF_E_SERVER, SERVER_CHARS + 1), text(entry, OFF_E_DEVICE_NAME, DEVICE_NAME_CHARS),
                        (entry.get(JAVA_INT, OFF_E_OPTIONS2) & RASEO2_USE_PSK) != 0, status));
            }
            return out;
        } catch (IOException | RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("rasapi32 phonebook read failed", t);
        }
    }

    /**
     * Marca la entrada de forma síncrona en el hilo que llama, con las credenciales guardadas salvo las que se pasen, sin
     * extensiones de marcado. Rechaza con {@link #CUSTOM_DIAL_REFUSED} una entrada con DLL de marcado personalizada.
     * Pasado timeoutMs cuelga el intento y devuelve ERROR_TIMEOUT. Devuelve 0 o el código RAS.
     */
    public static int dial(String phonebook, String name, String user, String password, String domain, long timeoutMs) {
        if (DIAL == null || DIAL_PARAMS == null || GET_PROPERTIES == null || ENUM == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            // LA AGENDA DEL USUARIO SE PUEDE EDITAR SIN ELEVACION: SU szCustomDialDll NUNCA SE CARGA EN ESTE PROCESO
            MemorySegment entry = properties(arena, phonebook, name, entrySize(arena));
            if (entry == null) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
            if (!text(entry, OFF_E_CUSTOM_DIAL, CUSTOM_DIAL_CHARS).isBlank()) {
                LOGGER.warn(IT, "RAS entry {} asks for a custom dial DLL; it is not dialed from NeXus", name);
                return CUSTOM_DIAL_REFUSED;
            }
            // RasDialW SINCRONO SOLO ENTREGA SU HANDLE AL VOLVER: EL VIGILANTE CUELGA LAS CONEXIONES NUEVAS DE ESTA ENTRADA Y
            // AGENDA, NUNCA UNA QUE YA EXISTIA. EL TEMPORIZADOR VIVE EN nexus-light Y LAS LLAMADAS RPC EN EL ABANICO
            Set<Long> before = new HashSet<>();
            List<MemorySegment> existing = matching(arena, phonebook, name);
            if (existing != null) for (MemorySegment connection: existing) before.add(connection.address());
            AtomicInteger state = new AtomicInteger(DIALING);
            ScheduledFuture<?> watchdog = Threads.light().schedule(() -> Threads.fanout().execute(() -> {
                if (!state.compareAndSet(DIALING, EXPIRED)) return;
                int rc = hangUp(phonebook, name, 0, before);
                LOGGER.warn(IT, "RAS dial of {} exceeded {} ms, hang up rc={}", name, timeoutMs, rc);
            }), timeoutMs, TimeUnit.MILLISECONDS);
            MemorySegment params = arena.allocate(DIAL_SIZE, 8), saved = arena.allocate(JAVA_INT), handle = arena.allocate(ADDRESS);
            MemorySegment book = phonebook == null || phonebook.isBlank() ? MemorySegment.NULL : WinTools.wide(arena, phonebook);
            // RASDIALEXTENSIONS EXPLICITA CON dwfOptions 0: NINGUNA EXTENSION (NI RDEOPT_CustomDial) QUEDA A CRITERIO DE WINDOWS
            MemorySegment extensions = arena.allocate(EXTENSIONS_SIZE, 8);
            extensions.set(JAVA_INT, 0, (int) EXTENSIONS_SIZE);
            extensions.set(JAVA_INT, OFF_X_OPTIONS, 0);
            try {
                params.set(JAVA_INT, 0, (int) DIAL_SIZE);
                put(params, OFF_D_NAME, NAME_CHARS + 1, name);
                // CON CREDENCIALES GUARDADAS, szPassword RECIBE UN MANEJADOR QUE RasDialW SABE USAR EN LUGAR DE LA CLAVE
                int rc = (int) DIAL_PARAMS.invokeExact(book, params, saved);
                if (rc != 0) return rc;
                if (user != null && !user.isEmpty()) put(params, OFF_D_USER, NAME_CHARS + 1, user);
                if (password != null && !password.isEmpty()) put(params, OFF_D_PASSWORD, NAME_CHARS + 1, password);
                if (domain != null && !domain.isEmpty()) put(params, OFF_D_DOMAIN, DOMAIN_CHARS + 1, domain);
                rc = (int) DIAL.invokeExact(extensions, book, params, 0, MemorySegment.NULL, handle);
                MemorySegment connection = handle.get(ADDRESS, 0);
                boolean expired = !state.compareAndSet(DIALING, DONE);
                // UN MARCADO FALLIDO O VENCIDO CON HANDLE SE CUELGA POR ESE MISMO HANDLE Y LIBERA EL PUERTO
                if ((rc != 0 || expired) && connection.address() != 0) release(connection, 10_000);
                return expired ? ERROR_TIMEOUT : rc;
            } finally {
                params.fill((byte) 0);
                state.compareAndSet(DIALING, DONE);
                watchdog.cancel(false);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "RasDialW failed for {}", name, t);
            return -1;
        }
    }

    /**
     * Cuelga las conexiones de la entrada de esa agenda (null o vacía: de cualquier agenda) y espera hasta timeoutMs a que
     * Windows libere cada handle. Devuelve 0, ERROR_CANNOT_FIND_PHONEBOOK_ENTRY si no estaba conectada o el código RAS.
     */
    public static int hangUp(String phonebook, String name, long timeoutMs) {
        return hangUp(phonebook, name, timeoutMs, Set.of());
    }

    // CUELGA LAS CONEXIONES DE LA ENTRADA SALVO LAS DE keep (HANDLES QUE YA EXISTIAN ANTES DE UN MARCADO)
    private static int hangUp(String phonebook, String name, long timeoutMs, Set<Long> keep) {
        if (ENUM == null || HANG_UP == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            List<MemorySegment> connections = matching(arena, phonebook, name);
            if (connections == null) return -1;
            int found = 0;
            for (MemorySegment connection: connections) {
                if (keep.contains(connection.address())) continue;
                int rc = release(connection, timeoutMs);
                if (rc != 0) return rc;
                found++;
            }
            return found == 0 ? ERROR_CANNOT_FIND_PHONEBOOK_ENTRY : 0;
        } catch (Throwable t) {
            LOGGER.warn(IT, "RasHangUpW failed for {}", name, t);
            return -1;
        }
    }

    // HANDLES DE LAS CONEXIONES ACTIVAS CON ESE NOMBRE EN ESA AGENDA (SIN AGENDA, EN CUALQUIERA). null SI NO SE PUDIERON LEER
    private static List<MemorySegment> matching(Arena arena, String phonebook, String name) throws Throwable {
        MemorySegment count = arena.allocate(JAVA_INT);
        MemorySegment rows = rows(arena, count);
        if (rows == null) return null;
        List<MemorySegment> out = new ArrayList<>();
        for (int i = 0; i < count.get(JAVA_INT, 0); i++) {
            MemorySegment row = rows.asSlice((long) i * CONNECTION_SIZE, CONNECTION_SIZE);
            if (!text(row, OFF_RC_NAME, NAME_CHARS + 1).equalsIgnoreCase(name)) continue;
            if (phonebook != null && !phonebook.isBlank() && !text(row, OFF_RC_PHONEBOOK, PATH_CHARS - 1).equalsIgnoreCase(phonebook)) continue;
            out.add(MemorySegment.ofAddress(row.get(JAVA_LONG_UNALIGNED, OFF_RC_HANDLE)));
        }
        return out;
    }

    /**
     * Crea la entrada VPN con el servidor y el protocolo dados, partiendo de los valores por defecto de Windows y de las
     * opciones que escribe su configuración. L2TP con presharedKey activa la clave precompartida. Devuelve 0 o el código.
     */
    public static int add(String phonebook, String name, String server, VpnEntry.Protocol protocol, boolean presharedKey) {
        if (SET_PROPERTIES == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            int structure = entrySize(arena);
            MemorySegment book = WinTools.wide(arena, phonebook);
            // LA ENTRADA DE NOMBRE VACIO DEVUELVE LOS VALORES POR DEFECTO DE WINDOWS
            MemorySegment entry = properties(arena, phonebook, "", structure);
            if (entry == null) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
            int strategy = switch (protocol) {
                case PPTP -> VS_PPTP;
                case L2TP -> VS_L2TP;
                case SSTP -> VS_SSTP;
                case IKEV2 -> VS_IKEV2;
                default -> throw new IllegalArgumentException("Unsupported VPN protocol " + protocol);
            };
            entry.set(JAVA_INT, OFF_E_OPTIONS, protocol == VpnEntry.Protocol.IKEV2 ? RASEO_EAP : RASEO_MSCHAP2);
            put(entry, OFF_E_SERVER, SERVER_CHARS + 1, server);
            entry.set(JAVA_INT, OFF_E_PROTOCOLS, RASNP_IP | RASNP_IPV6);
            entry.set(JAVA_INT, OFF_E_FRAMING, RASFP_PPP);
            put(entry, OFF_E_DEVICE_TYPE, DEVICE_TYPE_CHARS, "vpn");
            put(entry, OFF_E_DEVICE_NAME, DEVICE_NAME_CHARS, device(arena, protocol));
            entry.set(JAVA_INT, OFF_E_TYPE, RASET_VPN);
            entry.set(JAVA_INT, OFF_E_ENCRYPTION, ET_REQUIRE);
            entry.set(JAVA_INT, OFF_E_AUTH_KEY, protocol == VpnEntry.Protocol.IKEV2 ? EAP_MSCHAPV2 : 0);
            entry.set(JAVA_INT, OFF_E_STRATEGY, strategy);
            entry.set(JAVA_INT, OFF_E_OPTIONS2, RASEO2_BASE | (presharedKey ? RASEO2_USE_PSK : 0));
            return (int) SET_PROPERTIES.invokeExact(book, WinTools.wide(arena, name), entry, structure, MemorySegment.NULL, 0);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Throwable t) {
            LOGGER.warn(IT, "RasSetEntryPropertiesW failed for {}", name, t);
            return -1;
        }
    }

    /**
     * Guarda el usuario, la contraseña y el dominio de la entrada (los vacíos se omiten) y, aparte, su clave precompartida.
     * Devuelve 0 o el código del primer fallo.
     */
    public static int credentials(String phonebook, String name, String user, String password, String domain, String presharedKey) {
        if (SET_CREDENTIALS == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment book = WinTools.wide(arena, phonebook), entry = WinTools.wide(arena, name);
            MemorySegment credentials = arena.allocate(CREDENTIALS_SIZE, 8);
            try {
                int mask = (user == null || user.isEmpty() ? 0 : RASCM_USER) | (password == null || password.isEmpty() ? 0 : RASCM_PASSWORD)
                        | (domain == null || domain.isEmpty() ? 0 : RASCM_DOMAIN);
                if (mask != 0) {
                    credentials.set(JAVA_INT, 0, (int) CREDENTIALS_SIZE);
                    credentials.set(JAVA_INT, OFF_CR_MASK, mask);
                    if ((mask & RASCM_USER) != 0) put(credentials, OFF_CR_USER, NAME_CHARS + 1, user);
                    if ((mask & RASCM_PASSWORD) != 0) put(credentials, OFF_CR_PASSWORD, NAME_CHARS + 1, password);
                    if ((mask & RASCM_DOMAIN) != 0) put(credentials, OFF_CR_DOMAIN, DOMAIN_CHARS + 1, domain);
                    int rc = (int) SET_CREDENTIALS.invokeExact(book, entry, credentials, 0);
                    if (rc != 0) return rc;
                }
                if (presharedKey == null || presharedKey.isEmpty()) return 0;
                // LA CLAVE PRECOMPARTIDA VIAJA EN szPassword CON LA MASCARA RASCM_PreSharedKey, EN UNA LLAMADA PROPIA
                credentials.fill((byte) 0);
                credentials.set(JAVA_INT, 0, (int) CREDENTIALS_SIZE);
                credentials.set(JAVA_INT, OFF_CR_MASK, RASCM_PSK);
                put(credentials, OFF_CR_PASSWORD, NAME_CHARS + 1, presharedKey);
                return (int) SET_CREDENTIALS.invokeExact(book, entry, credentials, 0);
            } finally {
                credentials.fill((byte) 0);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "RasSetCredentialsW failed for {}", name, t);
            return -1;
        }
    }

    /** Borra la entrada de su agenda. Devuelve 0 o el código RAS. */
    public static int delete(String phonebook, String name) {
        if (DELETE == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            return (int) DELETE.invokeExact(WinTools.wide(arena, phonebook), WinTools.wide(arena, name));
        } catch (Throwable t) {
            LOGGER.warn(IT, "RasDeleteEntryW failed for {}", name, t);
            return -1;
        }
    }

    /** Valida un nombre nuevo en la agenda: 0 si es válido y libre, ERROR_ALREADY_EXISTS o ERROR_INVALID_NAME si no. */
    public static int validate(String phonebook, String name) {
        if (VALIDATE == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            // UNA CONDICIONAL DENTRO DE invokeExact SE TIPA COMO Object: LA AGENDA VA EN UNA VARIABLE PROPIA
            MemorySegment book = phonebook == null ? MemorySegment.NULL : WinTools.wide(arena, phonebook);
            return (int) VALIDATE.invokeExact(book, WinTools.wide(arena, name));
        } catch (Throwable t) {
            LOGGER.warn(IT, "RasValidateEntryNameW failed for {}", name, t);
            return -1;
        }
    }

    /** Texto de Windows para un código RAS (600 a 899 e IKE) o, si RAS no lo conoce, el texto del sistema. */
    public static String errorText(int code) {
        if (ERROR_TEXT != null && code > 0)
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment buffer = arena.allocate(ERROR_CHARS * 2L);
                if ((int) ERROR_TEXT.invokeExact(code, buffer, ERROR_CHARS) == 0)
                    return buffer.getString(0, StandardCharsets.UTF_16LE).strip() + " (código " + code + ')';
            } catch (Throwable t) {
                LOGGER.debug(IT, "RasGetErrorStringW failed for {}", code, t);
            }
        return Win32Exception.text(code);
    }

    // FILAS RASCONNW CON SU CUENTA EN count. REINTENTA UNA VEZ CON EL TAMAÑO QUE PIDE WINDOWS. null SI FALLA
    private static MemorySegment rows(Arena arena, MemorySegment count) throws Throwable {
        MemorySegment bytes = arena.allocate(JAVA_INT);
        MemorySegment rows = arena.allocate(CONNECTION_SIZE, 8);
        rows.set(JAVA_INT, 0, CONNECTION_SIZE);
        bytes.set(JAVA_INT, 0, CONNECTION_SIZE);
        int result = (int) ENUM.invokeExact(rows, bytes, count);
        if (result == ERROR_BUFFER_TOO_SMALL) {
            int size = bytes.get(JAVA_INT, 0);
            if (size < CONNECTION_SIZE || size > CONNECTION_SIZE * 64) return null;
            rows = arena.allocate(size, 8);
            rows.set(JAVA_INT, 0, CONNECTION_SIZE);
            result = (int) ENUM.invokeExact(rows, bytes, count);
        }
        if (result != 0) {
            LOGGER.debug(IT, "RasEnumConnections failed: {}", result);
            return null;
        }
        int size = count.get(JAVA_INT, 0);
        return size < 0 || (long) size * CONNECTION_SIZE > rows.byteSize() ? null : rows;
    }

    // RasHangUpW ES ASINCRONO: EL HANDLE SIGUE VIVO HASTA QUE RasGetConnectStatusW RESPONDE ERROR_INVALID_HANDLE
    private static int release(MemorySegment connection, long timeoutMs) throws Throwable {
        int rc = (int) HANG_UP.invokeExact(connection);
        if (rc != 0) return rc;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment state = arena.allocate(STATUS_SIZE, 8);
            while (System.nanoTime() < deadline) {
                state.set(JAVA_INT, 0, STATUS_SIZE);
                if ((int) STATUS.invokeExact(connection, state) == ERROR_INVALID_HANDLE) return 0;
                Thread.sleep(HANG_UP_POLL_MS);
            }
        }
        return timeoutMs <= 0 ? 0 : ERROR_TIMEOUT;
    }

    // TAMAÑO DE RASENTRYW QUE ESPERA ESTE WINDOWS: CON lpRasEntry NULL Y TAMAÑO 0 DEVUELVE ERROR_BUFFER_TOO_SMALL Y EL TAMAÑO
    static int entrySize(Arena arena) throws Throwable {
        MemorySegment size = arena.allocate(JAVA_INT);
        int rc = (int) GET_PROPERTIES.invokeExact(MemorySegment.NULL, WinTools.wide(arena, ""), MemorySegment.NULL, size, MemorySegment.NULL,
                MemorySegment.NULL);
        int bytes = size.get(JAVA_INT, 0);
        if (rc != ERROR_BUFFER_TOO_SMALL || bytes < MIN_ENTRY_SIZE || bytes > ENTRY_SIZE * 4)
            throw new IOException("Windows no informó un tamaño válido de RASENTRY (" + rc + ", " + bytes + ").");
        return bytes;
    }

    // PROPIEDADES DE UNA ENTRADA. EL BUFER CRECE SI LLEVA NUMEROS ALTERNOS, PERO dwSize SIEMPRE ES EL DE LA ESTRUCTURA
    private static MemorySegment properties(Arena arena, String phonebook, String name, int structure) throws Throwable {
        MemorySegment book = phonebook == null || phonebook.isEmpty() ? MemorySegment.NULL : WinTools.wide(arena, phonebook);
        MemorySegment entryName = WinTools.wide(arena, name), size = arena.allocate(JAVA_INT);
        MemorySegment entry = arena.allocate(structure, 8);
        entry.set(JAVA_INT, 0, structure);
        size.set(JAVA_INT, 0, structure);
        int rc = (int) GET_PROPERTIES.invokeExact(book, entryName, entry, size, MemorySegment.NULL, MemorySegment.NULL);
        if (rc == ERROR_BUFFER_TOO_SMALL && size.get(JAVA_INT, 0) > structure && size.get(JAVA_INT, 0) <= 64 * 1024) {
            entry = arena.allocate(size.get(JAVA_INT, 0), 8);
            entry.set(JAVA_INT, 0, structure);
            rc = (int) GET_PROPERTIES.invokeExact(book, entryName, entry, size, MemorySegment.NULL, MemorySegment.NULL);
        }
        if (rc == 0) return entry;
        LOGGER.debug(IT, "RasGetEntryPropertiesW({}) rc={}", name, rc);
        return null;
    }

    // DISPOSITIVO WAN MINIPORT DE TIPO vpn QUE CORRESPONDE AL PROTOCOLO. VACIO SI WINDOWS NO LO TIENE
    private static String device(Arena arena, VpnEntry.Protocol protocol) throws Throwable {
        String token = '(' + (protocol == VpnEntry.Protocol.IKEV2 ? "IKEv2" : protocol.name()) + ')';
        MemorySegment bytes = arena.allocate(JAVA_INT), count = arena.allocate(JAVA_INT);
        MemorySegment devices = arena.allocate(DEVICE_SIZE * 64, 8);
        devices.set(JAVA_INT, 0, (int) DEVICE_SIZE);
        bytes.set(JAVA_INT, 0, (int) devices.byteSize());
        int rc = (int) ENUM_DEVICES.invokeExact(devices, bytes, count);
        if (rc != 0) {
            LOGGER.warn(IT, "RasEnumDevicesW rc={}", rc);
            return "";
        }
        for (int i = 0; i < Math.min(count.get(JAVA_INT, 0), 64); i++) {
            MemorySegment row = devices.asSlice(i * DEVICE_SIZE, DEVICE_SIZE);
            String name = text(row, OFF_DV_NAME, DEVICE_NAME_CHARS);
            if ("vpn".equalsIgnoreCase(text(row, OFF_DV_TYPE, DEVICE_TYPE_CHARS)) && name.toUpperCase(Locale.ROOT)
                    .contains(token.toUpperCase(Locale.ROOT))) return name;
        }
        LOGGER.warn(IT, "No RAS device found for {}", token);
        return "";
    }

    // PROTOCOLO PRINCIPAL DE dwVpnStrategy: LOS "Only" Y "First" SE REDUCEN A SU PROTOCOLO, LAS COMBINACIONES AL PRIMERO
    static VpnEntry.Protocol protocol(int strategy) {
        return switch (strategy) {
            case 0, 15 -> VpnEntry.Protocol.AUTOMATIC;
            case 1, 2, 12 -> VpnEntry.Protocol.PPTP;
            case 3, 4, 13 -> VpnEntry.Protocol.L2TP;
            case 5, 6 -> VpnEntry.Protocol.SSTP;
            case 7, 8, 14 -> VpnEntry.Protocol.IKEV2;
            default -> VpnEntry.Protocol.OTHER;
        };
    }

    private static Ip endpoint(MemorySegment state, long offset) {
        int type = state.get(JAVA_INT, offset);
        if (type != 1 && type != 2) return null;
        return Ip.of(state.asSlice(offset + 4, type == 1 ? 4 : 16).toArray(JAVA_BYTE));
    }

    // UTILITY

    // WCHAR[chars] TERMINADO EN NUL. getString NUNCA LEE FUERA DEL TRAMO
    private static String text(MemorySegment seg, long off, int chars) {
        return seg.asSlice(off, chars * 2L).getString(0, StandardCharsets.UTF_16LE);
    }

    // ESCRIBE UN WCHAR[chars] COMPLETO: LIMPIA EL CAMPO Y COPIA EL TEXTO, QUE YA SE VALIDO MAS CORTO QUE EL CAMPO
    private static void put(MemorySegment seg, long off, int chars, String value) {
        if (value.length() >= chars) throw new IllegalArgumentException("Text exceeds " + (chars - 1) + " characters");
        seg.asSlice(off, chars * 2L).fill((byte) 0);
        for (int i = 0; i < value.length(); i++) seg.set(JAVA_SHORT_UNALIGNED, off + i * 2L, (short) value.charAt(i));
    }

    private static String key(String name, String phonebook) {
        return name.toLowerCase(Locale.ROOT) + '|' + phonebook.toLowerCase(Locale.ROOT);
    }
}
