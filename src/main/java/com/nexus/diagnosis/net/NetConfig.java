package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Status;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.Privilege;
import com.nexus.diagnosis.win.Registry;
import com.nexus.diagnosis.win.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.IntSupplier;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.win.Registry.HKLM;
import static java.lang.foreign.ValueLayout.*;

/**
 * Ruta de ESCRITURA privilegiada: el conjunto cerrado de operaciones {@code SET_*} que el helper elevado
 * ejecuta sobre iphlpapi y netsh acotado para fijar direccion, gateway, DHCP, DNS y nombre de un adaptador.
 * Cada escritura queda precedida por una instantanea firmada del estado actual bajo {@code %ProgramData%\Nexus}
 * para poder revertir, y por una validacion campo a campo del propio helper (el padre NO es frontera de confianza).
 * La clase reune las tres piezas de esa ruta: los bindings FFM de escritura (solo invocables elevado), el codec y
 * la validacion puros que comparten padre y helper, y la orquestacion de elevacion del lado del padre.
 */
@SuppressWarnings("restricted")
public final class NetConfig {
    private static final Marker IT = MarkerManager.getMarker(NetConfig.class.getSimpleName());

    private static final int AF_INET = 2, AF_INET6 = 23;
    // COMPUTER_NAME_FORMAT.ComputerNamePhysicalDnsHostname; SetComputerNameExW SURTE EFECTO AL REINICIAR
    private static final int COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME = 5;
    // DNS_INTERFACE_SETTINGS: version 1 y los flags POR FAMILIA. VERIFICADO CON offsetof CONTRA EL SDK: NAMESERVER ES
    // 0x0002 (0x0001 ES DNS_SETTING_IPV6). CON 0x1 SetInterfaceDnsSettings IGNORA NameServer Y FINGE EXITO (CLASE WFP-C1)
    private static final int DNS_INTERFACE_SETTINGS_VERSION1 = 1;
    private static final long DNS_SETTING_NAMESERVER = 0x0002L, DNS_SETTING_IPV6 = 0x0001L;
    // MIB_IF_ADMIN_STATUS: el rebote administrativo baja y sube la interfaz (ventana de coordinacion, no reset duro)
    private static final int IF_ADMIN_UP = 1, IF_ADMIN_DOWN = 2;
    // LIFETIME INFINITO DE UNA DIRECCION ESTATICA (0xFFFFFFFF); EL DEFAULT DE InitializeUnicastIpAddressEntry
    public static final long LIFETIME_INFINITE = 0xFFFFFFFFL;

    // COTAS DE VALIDACION: LISTA DE DNS ACOTADA Y NOMBRE NetBIOS DE 15 CARACTERES
    public static final int MAX_DNS = 8;
    public static final long CONFIG_WATCHDOG_MS = 30_000;
    private static final long PROCESS_TIMEOUT_MS = 10_000;
    private static final int ERROR_TIMEOUT = 1460;

    // MIB_UNICASTIPADDRESS_ROW x64 (80 BYTES): SOCKADDR_INET Address@0 (28, ALINEACION 4), InterfaceLuid@32,
    // InterfaceIndex@40, ValidLifetime@52, PreferredLifetime@56, OnLinkPrefixLength@60, SkipAsSource@61
    private static final long UNI_ROW_SIZE = 80;
    private static final long OFF_UNI_IFINDEX = 40, OFF_UNI_VALID = 52, OFF_UNI_PREF = 56,
            OFF_UNI_PREFIXLEN = 60, OFF_UNI_SKIP = 61;
    private static final long OFF_SIN_V4ADDR = 4, OFF_SIN_V6ADDR = 8;

    // MIB_IFROW (IPv4 MIB CLASICO): wszName[256]@0 (512 BYTES), dwIndex@512, dwAdminStatus@540. SE SOBREASIGNA
    // A 1024 PARA NO LEER FUERA; SetIfEntry/GetIfEntry SOLO TOCAN SUS CAMPOS FIJOS
    private static final long IFROW_ALLOC = 1024, OFF_IFROW_INDEX = 512, OFF_IFROW_ADMIN = 540;

    // GUID x64 (16 BYTES): Data1(int LE) Data2(short) Data3(short) Data4[8]; SetInterfaceDnsSettings LO PASA POR VALOR
    private static final StructLayout GUID_LAYOUT = MemoryLayout.structLayout(
            JAVA_INT.withName("Data1"), JAVA_SHORT.withName("Data2"), JAVA_SHORT.withName("Data3"),
            MemoryLayout.sequenceLayout(8, JAVA_BYTE).withName("Data4"));

    // DNS_INTERFACE_SETTINGS x64 (64 BYTES): Version@0 Flags@8 Domain@16 NameServer@24 SearchList@32 ...
    private static final long DNS_SET_SIZE = 64, OFF_DNS_VERSION = 0, OFF_DNS_FLAGS = 8, OFF_DNS_NAMESERVER = 24;

    // SECURITY_ATTRIBUTES x64 (24): nLength@0 lpSecurityDescriptor@8 bInheritHandle@16. SDDL PROTEGIDO: DUEÑO
    // ADMINISTRADORES (O:BA), DACL SOLO Admins (BA) Y SYSTEM (SY) CON HERENCIA. NIEGA A Users ESCRIBIR/LEER LA CLAVE
    private static final long SA_SIZE = 24, SA_OFF_LEN = 0, SA_OFF_SD = 8, SA_OFF_INHERIT = 16;
    private static final int SDDL_REVISION_1 = 1;
    private static final String NEXUS_DIR_SDDL = "O:BAG:BAD:P(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)";
    // GetNamedSecurityInfoW: SE_FILE_OBJECT y OWNER_SECURITY_INFORMATION. SIDs DE CONFIANZA DEL DUEÑO DEL DIRECTORIO
    private static final int SE_FILE_OBJECT = 1, OWNER_SECURITY_INFORMATION = 0x00000001;
    private static final String SID_LOCAL_SYSTEM = "S-1-5-18", SID_BUILTIN_ADMINS = "S-1-5-32-544";

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        // InitializeUnicastIpAddressEntry(PROW)
        public static final FunctionDescriptor INIT_UNI = FunctionDescriptor.ofVoid(ADDRESS);
        // CreateUnicastIpAddressEntry / DeleteUnicastIpAddressEntry(const ROW*) -> DWORD; GetIfEntry / SetIfEntry(PMIB_IFROW)
        public static final FunctionDescriptor ROW_OP = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        // SetInterfaceDnsSettings(GUID byVal, const DNS_INTERFACE_SETTINGS*) -> DWORD
        public static final FunctionDescriptor SET_DNS = FunctionDescriptor.of(JAVA_INT, GUID_LAYOUT, ADDRESS);
        // SetComputerNameExW(COMPUTER_NAME_FORMAT, LPCWSTR) -> BOOL
        public static final FunctionDescriptor SET_NAME = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS);
        // CreateDirectoryW(LPCWSTR, LPSECURITY_ATTRIBUTES) -> BOOL
        public static final FunctionDescriptor CREATE_DIR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        // ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR, DWORD, PSD*, PULONG) -> BOOL
        public static final FunctionDescriptor STR_TO_SD = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor LOCAL_FREE = FunctionDescriptor.of(ADDRESS, ADDRESS);
        // GetNamedSecurityInfoW(LPCWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID*, PSID*, PACL*, PACL*, PSD*) -> DWORD
        public static final FunctionDescriptor GET_SEC_INFO = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        // ConvertSidToStringSidW(PSID, LPWSTR*) -> BOOL
        public static final FunctionDescriptor SID_TO_STR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);

        private Desc() {
        }
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle INIT_UNI, CREATE_UNI, DELETE_UNI, SET_DNS_H, SET_NAME_H,
            GET_IF, SET_IF, CREATE_DIR, STR_TO_SD, LOCAL_FREE, GET_SEC_INFO, SID_TO_STR;

    static {
        MethodHandle initUni = null, createUni = null, deleteUni = null, setDns = null, setName = null,
                getIf = null, setIf = null, createDir = null, strToSd = null, localFree = null,
                getSecInfo = null, sidToStr = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            initUni = LINKER.downcallHandle(ip.findOrThrow("InitializeUnicastIpAddressEntry"), Desc.INIT_UNI);
            createUni = LINKER.downcallHandle(ip.findOrThrow("CreateUnicastIpAddressEntry"), Desc.ROW_OP);
            deleteUni = LINKER.downcallHandle(ip.findOrThrow("DeleteUnicastIpAddressEntry"), Desc.ROW_OP);
            setDns = LINKER.downcallHandle(ip.findOrThrow("SetInterfaceDnsSettings"), Desc.SET_DNS);
            getIf = LINKER.downcallHandle(ip.findOrThrow("GetIfEntry"), Desc.ROW_OP);
            setIf = LINKER.downcallHandle(ip.findOrThrow("SetIfEntry"), Desc.ROW_OP);
            setName = LINKER.downcallHandle(k32.findOrThrow("SetComputerNameExW"), Desc.SET_NAME);
            createDir = LINKER.downcallHandle(k32.findOrThrow("CreateDirectoryW"), Desc.CREATE_DIR);
            localFree = LINKER.downcallHandle(k32.findOrThrow("LocalFree"), Desc.LOCAL_FREE);
            strToSd = LINKER.downcallHandle(adv.findOrThrow("ConvertStringSecurityDescriptorToSecurityDescriptorW"), Desc.STR_TO_SD);
            getSecInfo = LINKER.downcallHandle(adv.findOrThrow("GetNamedSecurityInfoW"), Desc.GET_SEC_INFO);
            sidToStr = LINKER.downcallHandle(adv.findOrThrow("ConvertSidToStringSidW"), Desc.SID_TO_STR);
            LOGGER.info(IT, "Native net-config write path bound (iphlpapi unicast/DNS/if + kernel32 name/dir + advapi32 SD/owner)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native net-config write path unavailable: {}", t.toString());
        }
        INIT_UNI = initUni;
        CREATE_UNI = createUni;
        DELETE_UNI = deleteUni;
        SET_DNS_H = setDns;
        SET_NAME_H = setName;
        GET_IF = getIf;
        SET_IF = setIf;
        CREATE_DIR = createDir;
        STR_TO_SD = strToSd;
        LOCAL_FREE = localFree;
        GET_SEC_INFO = getSecInfo;
        SID_TO_STR = sidToStr;
    }

    private NetConfig() {
    }

    // ===================== MODELO DE DATOS DE LA RUTA DE ESCRITURA =====================

    /**
     * Peticion de aplicacion de una sola operacion {@code SET_*}. El opcode elige que campos se leen: familia,
     * direccion, prefijo y lifetimes para las de direccion; la lista de DNS para {@code SET_DNS}; el nombre para
     * {@code SET_NAME}. {@code ifIndex} identifica el adaptador para las tablas de direccion; {@code ifGuid}
     * (formato {@code {8-4-4-4-12}}) nombra la instantanea de reversion y la interfaz de {@code SetInterfaceDnsSettings}.
     * {@code enabled} activa privacidad en {@code SET_IPV6_PRIVACY} y selecciona el almacen activo en una
     * {@code SET_IPV6} temporal.
     */
    public record Apply(Op op, int ifIndex, String ifGuid, int family, String address, String gatewayV4, int prefixLen,
                        long validLifetime, long preferredLifetime, List<String> dns, String name, boolean enabled) {
        public Apply {
            dns = dns == null ? List.of() : List.copyOf(dns);
        }

    }

    /**
     * Adaptador local que delimita una transaccion de configuracion.
     */
    public record Target(int ifIndex, String ifGuid) {
    }

    /**
     * Instantanea del estado del adaptador previa a cualquier escritura: direcciones v4/v6 (cada una {@code ip/prefijo}),
     * servidores DNS por familia y nombre de equipo. Es la memoria de reversion; se serializa firmada y se relee
     * revalidando campo a campo, nunca se aplica a ciegas.
     */
    public record Snapshot(String ifGuid, int ifIndex, String name, boolean dhcpV4Enabled,
                           boolean dnsDhcpV4Enabled, boolean dnsDhcpV6Enabled,
                           boolean temporaryAddressesActiveEnabled, boolean temporaryAddressesActiveKnown,
                           boolean temporaryAddressesPersistentEnabled, boolean temporaryAddressesPersistentKnown,
                           String gatewayV4, String gatewayV6, int gatewayV6Metric, String introducedGatewayV6,
                           List<String> v4, List<String> v6, List<String> dnsV4, List<String> dnsV6,
                           List<String> introducedV4, List<String> introducedV6,
                           List<String> introducedTemporaryV6) {
        public Snapshot {
            v4 = copy(v4);
            v6 = copy(v6);
            dnsV4 = copy(dnsV4);
            dnsV6 = copy(dnsV6);
            introducedV4 = copy(introducedV4);
            introducedV6 = copy(introducedV6);
            introducedTemporaryV6 = copy(introducedTemporaryV6);
        }

        private static List<String> copy(List<String> values) {
            return values == null ? List.of() : List.copyOf(values);
        }
    }

    /**
     * Plan de retirada del direccionamiento estatico conservando la lista de DNS, salvo que se pida el reinicio de
     * DNS a los provistos por DHCP. OJO: {@code staticRemoved} indica que la operacion vuelve a habilitar DHCP y
     * retira el direccionamiento estatico.
     */
    public record DhcpPlan(int ifIndex, String ifGuid, boolean staticRemoved, List<String> preservedDns,
                           boolean dnsReset) {
    }

    /**
     * Resultado de una operacion de escritura: exito, codigo Win32 exacto y motivo de rechazo cuando falla.
     */
    public record ApplyResult(Op op, boolean ok, int win32, String reason) {
    }

    /**
     * Estado de privacidad IPv6 en ambos stores; cualquier desconocido bloquea una escritura para preservar rollback exacto.
     */
    public record TemporaryAddressState(boolean activeKnown, boolean activeEnabled,
                                        boolean persistentKnown, boolean persistentEnabled) {
    }

    /**
     * Resultado agregado de una transaccion elevada Nexus.
     */
    public record BatchResult(List<ApplyResult> results, boolean committed, boolean reverted, String reason) {
        public BatchResult {
            results = results == null ? List.of() : List.copyOf(results);
            reason = reason == null ? "" : reason;
        }
    }

    /**
     * Respuesta ya enmarcada para el {@link Helper}: estado del protocolo y payload acotado.
     */
    public record Served(Status status, byte[] payload) {
    }

    /**
     * Indica si los bindings de escritura quedaron enlazados y las llamadas nativas son invocables.
     */
    public static boolean available() {
        return CREATE_UNI != null && SET_DNS_H != null && SET_NAME_H != null;
    }

    // ===================== CODEC DE PETICION (JSON PLANO, COMPARTIDO PADRE/HELPER) =====================

    // SERIALIZA UNA Apply A JSON PLANO (LISTA DNS UNIDA POR COMAS); ES EL PAYLOAD DE LA TRAMA SET_*
    public static byte[] encode(Apply a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", a.op() == null ? "" : a.op().name());
        m.put("ifIndex", (long) a.ifIndex());
        m.put("ifGuid", a.ifGuid() == null ? "" : a.ifGuid());
        m.put("family", (long) a.family());
        m.put("addr", a.address() == null ? "" : a.address());
        m.put("gatewayV4", a.gatewayV4() == null ? "" : a.gatewayV4());
        m.put("prefix", (long) a.prefixLen());
        m.put("validLife", a.validLifetime());
        m.put("prefLife", a.preferredLifetime());
        m.put("dns", join(a.dns()));
        m.put("name", a.name() == null ? "" : a.name());
        m.put("enabled", a.enabled());
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    // DECODIFICA EL PAYLOAD A Apply; null SI EL JSON ES INVALIDO O NO ES UN OBJETO (NUNCA LANZA)
    public static Apply decode(byte[] payload) {
        if (payload == null) return null;
        Map<String, Object> m = Json.object(new String(payload, StandardCharsets.UTF_8));
        if (m == null) return null;
        Op op = opOf(Json.str(m, "op"));
        return new Apply(op, (int) lng(m, "ifIndex"), Json.str(m, "ifGuid"), (int) lng(m, "family"),
                Json.str(m, "addr"), Json.str(m, "gatewayV4"), (int) lng(m, "prefix"),
                lng(m, "validLife"), lng(m, "prefLife"),
                split(Json.str(m, "dns")), Json.str(m, "name"), Json.bool(m, "enabled"));
    }

    /**
     * Serializa el adaptador objetivo para BEGIN/COMMIT/REVERT/RESTORE_CONFIG.
     */
    public static byte[] encode(Target target) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ifIndex", target == null ? 0L : (long) target.ifIndex());
        m.put("ifGuid", target == null || target.ifGuid() == null ? "" : target.ifGuid());
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Decodifica y valida la identidad local de un adaptador.
     */
    public static Target decodeTarget(byte[] payload) {
        if (payload == null) return null;
        Map<String, Object> m = Json.object(new String(payload, StandardCharsets.UTF_8));
        if (m == null) return null;
        Target target = new Target((int) lng(m, "ifIndex"), Json.str(m, "ifGuid"));
        return validTarget(target) ? target : null;
    }

    // ===================== VALIDACION (HELPER-SIDE, ANTES DE LA PRIMERA ESCRITURA) =====================

    /**
     * Valida una peticion antes de cualquier escritura y devuelve el motivo del rechazo, o null si es aceptable.
     * El padre no es frontera de confianza: el helper elevado se valida a si mismo. Comprueba lo acotable sin tocar
     * el sistema (formato del GUID contra traversal, familia/direccion/prefijo/lifetimes, nombre NetBIOS, lista DNS);
     * la pertenencia del ifIndex a un adaptador real se comprueba aparte con {@link #realAdapter}.
     */
    public static String validate(Apply a) {
        if (a == null) return "peticion nula";
        if (a.op() == null) return "operacion desconocida";
        // GUID VALIDO PARA TODAS: NOMBRA LA INSTANTANEA DE REVERSION Y BLINDA EL NOMBRE DE FICHERO CONTRA TRAVERSAL
        if (!validGuid(a.ifGuid())) return "GUID de interfaz inválido";
        return switch (a.op()) {
            case SET_IPV4 -> validAddressOp(a, 4);
            case SET_IPV6 -> validAddressOp(a, 6);
            case SET_DNS -> validDnsList(a.dns());
            case SET_IPV6_PRIVACY -> validPrivacy(a);
            case SET_IPV6_GATEWAY -> validIpv6Gateway(a);
            case SET_NAME -> IpTools.validHostName(a.name());
            case ADAPTER_BOUNCE -> a.ifIndex() > 0 ? null : "índice de interfaz fuera de rango";
            case TO_DHCP -> validDhcpIpv4(a);
            default -> "operacion no es de escritura";
        };
    }

    // ifIndex EN RANGO, FAMILIA COINCIDENTE, DIRECCION ASIGNABLE, PREFIJO EN RANGO Y LIFETIMES ACOTADOS
    private static String validAddressOp(Apply a, int fam) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        if (a.family() != fam) return "familia no coincide con la operacion";
        InetAddress ia = IpTools.parseIp(a.address());
        if (ia == null) return "direccion no es un literal valido";
        boolean v6 = ia instanceof Inet6Address;
        if ((fam == 6) != v6) return "familia de la direccion no coincide";
        if (ia.isAnyLocalAddress() || ia.isLoopbackAddress() || ia.isMulticastAddress())
            return "direccion no asignable";
        int max = fam == 6 ? 128 : 32;
        if (a.prefixLen() < 1 || a.prefixLen() > max) return "prefijo fuera de rango";
        if (!boundedLifetime(a.validLifetime()) || !boundedLifetime(a.preferredLifetime()))
            return "tiempo de vida fuera de rango";
        if (a.preferredLifetime() > a.validLifetime()) return "el tiempo preferido supera al tiempo válido";
        if (fam == 4) {
            InetAddress gateway = IpTools.parseIp(a.gatewayV4());
            if (!(gateway instanceof Inet4Address) || gateway.isAnyLocalAddress() || gateway.isLoopbackAddress()
                    || gateway.isMulticastAddress()) return "puerta de enlace IPv4 inválida";
            if ((IpTools.v4Int(a.address()) & IpTools.maskOf(a.prefixLen()))
                    != (IpTools.v4Int(a.gatewayV4()) & IpTools.maskOf(a.prefixLen())))
                return "puerta de enlace IPv4 fuera del prefijo asignado";
            if (ia.equals(gateway)) return "la dirección IPv4 no puede ser la puerta de enlace";
        } else if (a.gatewayV4() != null && !a.gatewayV4().isBlank()) {
            return "la puerta de enlace IPv4 no corresponde a la operación IPv6";
        }
        return null;
    }

    // LISTA DNS VACIA = VUELTA A AUTOMATICO; SI NO, CADA ENTRADA ES UN LITERAL IP BIEN FORMADO
    private static String validDnsList(List<String> dns) {
        if (dns == null || dns.isEmpty()) return null;
        if (dns.size() > MAX_DNS) return "demasiados servidores DNS";
        for (String s: dns) if (IpTools.parseIp(s) == null) return "servidor DNS inválido: " + s;
        return null;
    }

    // NameServer ES UNA LISTA MIXTA: SOLO LA PRESENCIA ESTATICA DE LA FAMILIA CORRESPONDIENTE ANULA DHCP.
    static boolean dnsAutomatic(String nameServer, boolean ipv6) {
        if (nameServer == null || nameServer.isBlank()) return true;
        for (String token: nameServer.split(",")) {
            InetAddress parsed = IpTools.parseIp(token.trim());
            if (parsed != null && (parsed instanceof Inet6Address) == ipv6) return false;
        }
        return true;
    }

    // PRIVACIDAD ES GLOBAL, PERO EL OBJETIVO FIRMA LA TRANSACCION Y DELIMITA SU JOURNAL
    private static String validPrivacy(Apply a) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        if (a.family() != 0 || !blank(a.address()) || !blank(a.gatewayV4()) || a.prefixLen() != 0
                || a.validLifetime() != 0 || a.preferredLifetime() != 0 || !a.dns().isEmpty() || !blank(a.name()))
            return "parámetros de privacidad inválidos";
        return null;
    }

    private static String validDhcpIpv4(Apply a) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        if (a.family() != 0 || !blank(a.address()) || !blank(a.gatewayV4()) || a.prefixLen() != 0
                || a.validLifetime() != 0 || a.preferredLifetime() != 0 || !a.dns().isEmpty() || !blank(a.name())
                || a.enabled()) return "parámetros DHCP IPv4 inválidos";
        return null;
    }

    // PARA ESTA OPERACION address ES EL NEXT-HOP Y prefixLen ES LA METRICA DE LA RUTA ::/0.
    private static String validIpv6Gateway(Apply a) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        InetAddress gateway = IpTools.parseIp(a.address());
        if (!(gateway instanceof Inet6Address v6) || !v6.isLinkLocalAddress() && !IpTools.isGlobalV6(a.address()))
            return "puerta de enlace IPv6 inválida";
        if (a.family() != 6 || !blank(a.gatewayV4()) || a.prefixLen() < 0 || a.prefixLen() > 9_999
                || a.validLifetime() != 0 || a.preferredLifetime() != 0 || !a.dns().isEmpty() || !blank(a.name())
                || a.enabled()) return "parámetros de puerta de enlace IPv6 inválidos";
        return null;
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    // GUID {8-4-4-4-12} EN HEX: EL UNICO FORMATO ACEPTADO. RECHAZA SEPARADORES, PUNTOS Y '..' (NADA QUE ESCAPE LA RUTA)
    public static boolean validGuid(String g) {
        if (g == null || g.length() != 38 || g.charAt(0) != '{' || g.charAt(37) != '}') return false;
        for (int i = 1; i < 37; i++) {
            char c = g.charAt(i);
            boolean dash = (i == 9 || i == 14 || i == 19 || i == 24);
            if (dash) {
                if (c != '-') return false;
            } else {
                boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) return false;
            }
        }
        return true;
    }

    /**
     * Valida la forma de un objetivo sin consultar el sistema.
     */
    public static boolean validTarget(Target target) {
        return target != null && target.ifIndex() > 0 && validGuid(target.ifGuid());
    }

    /**
     * Exige que todas las operaciones de un lote pertenezcan al mismo adaptador local.
     */
    public static boolean targetMatches(Target target, Apply apply) {
        return validTarget(target) && apply != null && apply.ifIndex() == target.ifIndex()
                && target.ifGuid().equalsIgnoreCase(apply.ifGuid());
    }

    /**
     * Obtiene el objetivo unico de un lote ya formado, o null si mezcla adaptadores.
     */
    public static Target targetOf(List<Apply> applies) {
        if (applies == null || applies.isEmpty() || applies.getFirst() == null) return null;
        Target target = new Target(applies.getFirst().ifIndex(), applies.getFirst().ifGuid());
        if (!validTarget(target)) return null;
        for (Apply apply: applies) if (!targetMatches(target, apply)) return null;
        return target;
    }

    /**
     * Comprueba que el ifIndex pertenece a un adaptador real de la familia dada; lectura de solo lectura via {@link Iphlp}.
     */
    public static boolean realAdapter(int ifIndex, int family) {
        if (ifIndex <= 0) return false;
        for (IphlpAdapter ad: Iphlp.adapters()) {
            if (family == 6) {
                if (ad.ipv6IfIndex() == ifIndex) return true;
            } else if (ad.ifIndex() == ifIndex) {
                return true;
            }
        }
        return false;
    }

    // ===================== INSTANTANEA FIRMADA (%ProgramData%\Nexus) =====================

    /**
     * Directorio de instantaneas y clave HMAC bajo {@code %ProgramData%\Nexus} (ACL de administrador, NO %TEMP%).
     */
    public static Path snapshotDir() {
        String pd = System.getenv("ProgramData");
        return Path.of(pd == null || pd.isBlank() ? "C:\\ProgramData" : pd, "Nexus");
    }

    // CUERPO DE LA INSTANTANEA EN JSON PLANO (LISTAS UNIDAS POR COMAS); ES LO QUE SE FIRMA
    static String bodyJson(Snapshot s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("v", 7L);
        m.put("ifGuid", s.ifGuid());
        m.put("ifIndex", (long) s.ifIndex());
        m.put("name", s.name() == null ? "" : s.name());
        m.put("dhcpV4Enabled", s.dhcpV4Enabled());
        m.put("dnsDhcpV4Enabled", s.dnsDhcpV4Enabled());
        m.put("dnsDhcpV6Enabled", s.dnsDhcpV6Enabled());
        m.put("temporaryAddressesActiveEnabled", s.temporaryAddressesActiveEnabled());
        m.put("temporaryAddressesActiveKnown", s.temporaryAddressesActiveKnown());
        m.put("temporaryAddressesPersistentEnabled", s.temporaryAddressesPersistentEnabled());
        m.put("temporaryAddressesPersistentKnown", s.temporaryAddressesPersistentKnown());
        m.put("gatewayV4", s.gatewayV4() == null ? "" : s.gatewayV4());
        m.put("gatewayV6", s.gatewayV6() == null ? "" : s.gatewayV6());
        m.put("gatewayV6Metric", (long) s.gatewayV6Metric());
        m.put("introducedGatewayV6", s.introducedGatewayV6() == null ? "" : s.introducedGatewayV6());
        m.put("v4", join(s.v4()));
        m.put("v6", join(s.v6()));
        m.put("dnsV4", join(s.dnsV4()));
        m.put("dnsV6", join(s.dnsV6()));
        m.put("introducedV4", join(s.introducedV4()));
        m.put("introducedV6", join(s.introducedV6()));
        m.put("introducedTemporaryV6", join(s.introducedTemporaryV6()));
        return Json.write(m);
    }

    // RECONSTRUYE UNA Snapshot DE UN CUERPO JSON; null SI FALTA EL ifGuid O EL JSON ES INVALIDO
    static Snapshot parseBody(String body) {
        Map<String, Object> m = Json.object(body);
        if (m == null) return null;
        if (!(m.get("v") instanceof Long version) || version != 7L
                || !(m.get("dhcpV4Enabled") instanceof Boolean)
                || !(m.get("dnsDhcpV4Enabled") instanceof Boolean)
                || !(m.get("dnsDhcpV6Enabled") instanceof Boolean)
                || !(m.get("temporaryAddressesActiveEnabled") instanceof Boolean)
                || !(m.get("temporaryAddressesActiveKnown") instanceof Boolean)
                || !(m.get("temporaryAddressesPersistentEnabled") instanceof Boolean)
                || !(m.get("temporaryAddressesPersistentKnown") instanceof Boolean)) return null;
        String guid = Json.str(m, "ifGuid");
        if (guid == null) return null;
        return new Snapshot(guid, (int) lng(m, "ifIndex"), Json.str(m, "name"),
                Json.bool(m, "dhcpV4Enabled"), Json.bool(m, "dnsDhcpV4Enabled"), Json.bool(m, "dnsDhcpV6Enabled"),
                Json.bool(m, "temporaryAddressesActiveEnabled"), Json.bool(m, "temporaryAddressesActiveKnown"),
                Json.bool(m, "temporaryAddressesPersistentEnabled"), Json.bool(m, "temporaryAddressesPersistentKnown"),
                Json.str(m, "gatewayV4"), Json.str(m, "gatewayV6"), (int) lng(m, "gatewayV6Metric"),
                Json.str(m, "introducedGatewayV6"),
                split(Json.str(m, "v4")), split(Json.str(m, "v6")),
                split(Json.str(m, "dnsV4")), split(Json.str(m, "dnsV6")),
                split(Json.str(m, "introducedV4")), split(Json.str(m, "introducedV6")),
                split(Json.str(m, "introducedTemporaryV6")));
    }

    // SOBRE FIRMADO: {v, mac, body} DONDE mac = HMAC-SHA256(clave, bytes DEL body). SE FIRMA LA CADENA EXACTA, SIN CANONIZAR
    static String envelope(Snapshot s, byte[] key) {
        String body = bodyJson(s);
        byte[] mac = Hmac.sha256(key, body.getBytes(StandardCharsets.UTF_8));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("v", 7L);
        out.put("mac", mac == null ? "" : Hex.hex(mac));
        out.put("body", body);
        return Json.write(out);
    }

    // VERIFICA EL SOBRE Y DEVUELVE LA Snapshot, O null SI LA MAC NO CUADRA (FICHERO EDITADO) O ESTA MALFORMADO
    static Snapshot readVerified(String fileText, byte[] key) {
        Map<String, Object> out = Json.object(fileText);
        if (out == null) return null;
        if (!(out.get("v") instanceof Long version) || version != 7L) return null;
        String macHex = Json.str(out, "mac"), body = Json.str(out, "body");
        if (macHex == null || body == null) return null;
        byte[] expected = Hmac.sha256(key, body.getBytes(StandardCharsets.UTF_8));
        byte[] got = Hex.unhex(macHex);
        // MessageDigest.isEqual COMPARA EN TIEMPO CONSTANTE; UNA MAC QUE NO CUADRA = FICHERO ADULTERADO, SE RECHAZA
        if (expected == null || got == null || !MessageDigest.isEqual(expected, got)) return null;
        return parseBody(body);
    }

    /**
     * Escribe la instantanea firmada en {@code dir/revert-<ifguid>.json}; valida el ifGuid contra traversal antes.
     */
    public static Path writeSnapshot(Path dir, Snapshot s, byte[] key) throws IOException {
        if (!validGuid(s.ifGuid())) throw new IOException("GUID de interfaz inválido para la instantánea");
        Files.createDirectories(dir);
        Path file = dir.resolve("revert-" + s.ifGuid() + ".json");
        Files.writeString(file, envelope(s, key), StandardCharsets.UTF_8);
        return file;
    }

    /**
     * Relee y verifica la instantanea de un ifGuid; null si no existe, esta adulterada o el ifGuid es invalido.
     */
    public static Snapshot readSnapshot(Path dir, String ifGuid, byte[] key) {
        if (!validGuid(ifGuid)) return null;
        Path file = dir.resolve("revert-" + ifGuid + ".json");
        try {
            if (!Files.isRegularFile(file)) return null;
            return readVerified(Files.readString(file, StandardCharsets.UTF_8), key);
        } catch (IOException e) {
            LOGGER.warn(IT, "no se pudo releer la instantanea de {}: {}", ifGuid, e.toString());
            return null;
        }
    }

    /**
     * Carga la clave HMAC de las instantaneas de {@code dir/revert.key}, o la crea con 32 bytes aleatorios si falta.
     * Vive junto a las instantaneas bajo la ACL de administrador, de modo que un usuario local no la puede leer para
     * forjar una MAC. Devuelve null si no se puede leer ni crear.
     */
    public static byte[] loadOrCreateKey(Path dir) {
        Path keyFile = dir.resolve("revert.key");
        try {
            if (Files.isRegularFile(keyFile)) {
                byte[] k = Hex.unhex(Files.readString(keyFile, StandardCharsets.US_ASCII).trim());
                if (k != null && k.length == Hmac.LEN) return k;
                LOGGER.warn(IT, "clave de reversion malformada; se regenera");
            }
            Files.createDirectories(dir);
            byte[] k = new byte[Hmac.LEN];
            new SecureRandom().nextBytes(k);
            Files.writeString(keyFile, Hex.hex(k), StandardCharsets.US_ASCII);
            return k;
        } catch (IOException e) {
            LOGGER.warn(IT, "no se pudo cargar ni crear la clave de reversion: {}", e.toString());
            return null;
        }
    }

    // DIRECTORIO DE REVERSION VERIFICADO O null (FAIL-CLOSED). C:\ProgramData DEJA A Users CREAR SUBCARPETAS, ASI QUE
    // UN NO-ADMIN PODRIA PRE-CREAR ...\Nexus (QUEDANDO DE DUEÑO) Y PLANTAR revert.key + UNA INSTANTANEA CON MAC VALIDA
    // QUE EL HELPER ELEVADO CONSUMIRIA. POR ESO, EXISTA O NO, SE EXIGE QUE EL DUEÑO SEA Admins/SYSTEM ANTES DE FIARSE
    private static Path secureDir() {
        Path dir = snapshotDir();
        if (CREATE_DIR == null || STR_TO_SD == null || GET_SEC_INFO == null || SID_TO_STR == null) return null;
        if (!Files.isDirectory(dir)) createProtectedDir(dir);   // BEST-EFFORT; EL GUARDA REAL ES EL CHEQUEO DE DUEÑO
        String owner = ownerSid(dir);
        if (!trustedOwnerSid(owner)) {
            LOGGER.warn(IT, "directorio de reversion {} con dueño no confiable {}; fail-closed", dir, owner);
            return null;
        }
        return dir;
    }

    // CREA dir CON EL DESCRIPTOR PROTEGIDO (DUEÑO Admins, DACL Admins+SYSTEM). SI FALLA, EL CHEQUEO DE DUEÑO DECIDE
    private static void createProtectedDir(Path dir) {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment ppSD = ar.allocate(ADDRESS);
            int okSd = (int) STR_TO_SD.invokeExact(WinTools.wide(ar, NEXUS_DIR_SDDL), SDDL_REVISION_1, ppSD, MemorySegment.NULL);
            if (okSd == 0) return;
            MemorySegment pSD = ppSD.get(ADDRESS, 0);
            MemorySegment sa = ar.allocate(SA_SIZE);
            sa.set(JAVA_INT, SA_OFF_LEN, (int) SA_SIZE);
            sa.set(ADDRESS, SA_OFF_SD, pSD);
            sa.set(JAVA_INT, SA_OFF_INHERIT, 0);
            int ignored = (int) CREATE_DIR.invokeExact(WinTools.wide(ar, dir.toString()), sa);
            localFree(pSD);
        } catch (Throwable t) {
            LOGGER.warn(IT, "createProtectedDir fallo: {}", t.toString());
        }
    }

    // SID DEL DUEÑO DE dir VIA GetNamedSecurityInfoW(OWNER) + ConvertSidToStringSidW, O null SI FALLA
    private static String ownerSid(Path dir) {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment ppOwner = ar.allocate(ADDRESS);
            MemorySegment ppSD = ar.allocate(ADDRESS);
            int rc = (int) GET_SEC_INFO.invokeExact(WinTools.wide(ar, dir.toString()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                    ppOwner, MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL, ppSD);
            if (rc != 0) return null;
            MemorySegment pSD = ppSD.get(ADDRESS, 0);
            try {
                MemorySegment ownerPtr = ppOwner.get(ADDRESS, 0);
                if (ownerPtr.address() == 0) return null;
                MemorySegment strOut = ar.allocate(ADDRESS);
                if ((int) SID_TO_STR.invokeExact(ownerPtr, strOut) == 0) return null;
                MemorySegment strSid = strOut.get(ADDRESS, 0);
                String sid = WinTools.wstr(strSid);
                localFree(strSid);
                return sid;
            } finally {
                localFree(pSD);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "ownerSid fallo: {}", t.toString());
            return null;
        }
    }

    // SID DEL DUEÑO CONFIABLE: SOLO Local System O Administradores
    static boolean trustedOwnerSid(String sid) {
        return SID_LOCAL_SYSTEM.equals(sid) || SID_BUILTIN_ADMINS.equals(sid);
    }

    // ===================== REVERSION: TO_DHCP Y REPLAY DE LA INSTANTANEA =====================

    /**
     * Plan de vuelta a DHCP conservando los DNS. {@code resetDns=true} los reinicia a los provistos por DHCP.
     * Los DNS conservados se revalidan como literales; los malformados se descartan.
     */
    public static DhcpPlan toDhcp(Snapshot s, boolean resetDns) {
        List<String> dns = new ArrayList<>();
        if (!resetDns) {
            for (String d: s.dnsV4()) if (IpTools.parseIp(d) != null) dns.add(d);
            for (String d: s.dnsV6()) if (IpTools.parseIp(d) != null) dns.add(d);
        }
        return new DhcpPlan(s.ifIndex(), s.ifGuid(), true, dns, resetDns);
    }

    /**
     * Plan de deshacer explicito: reconstruye las operaciones {@code SET_*} que restauran la instantanea (direcciones,
     * DNS y nombre) y revalida cada campo. Devuelve null si algun campo de la instantanea no supera la validacion:
     * nunca se aplica a ciegas un fichero que un usuario local pudo editar.
     */
    public static List<Apply> replayPlan(Snapshot s) {
        List<Apply> plan = new ArrayList<>();
        if (!addressReplay(s.ifIndex(), s.ifGuid(), 4, s.gatewayV4(), s.v4(), plan)) return null;
        if (!addressReplay(s.ifIndex(), s.ifGuid(), 6, "", s.v6(), plan)) return null;
        if (!blank(s.gatewayV6())) {
            Apply route = ipv6Gateway(new Target(s.ifIndex(), s.ifGuid()), s.gatewayV6(), s.gatewayV6Metric());
            if (route == null) return null;
            plan.add(route);
        }
        List<String> dns = new ArrayList<>(s.dnsV4());
        dns.addAll(s.dnsV6());
        if (!dns.isEmpty()) {
            Apply d = new Apply(Op.SET_DNS, s.ifIndex(), s.ifGuid(), 0, "", "", 0, 0, 0, dns, "", false);
            if (validate(d) != null) return null;
            plan.add(d);
        }
        if (s.name() != null && !s.name().isEmpty()) {
            Apply n = new Apply(Op.SET_NAME, s.ifIndex(), s.ifGuid(), 0, "", "", 0, 0, 0, null, s.name(), false);
            if (validate(n) != null) return null;
            plan.add(n);
        }
        return plan;
    }

    // EXPANDE UNA LISTA "ip/prefijo" A OPERACIONES SET_IPVx VALIDADAS; false SI ALGUNA ENTRADA NO CUADRA
    private static boolean addressReplay(int ifIndex, String guid, int fam, String gateway, List<String> entries,
                                         List<Apply> plan) {
        Op op = fam == 6 ? Op.SET_IPV6 : Op.SET_IPV4;
        for (String e: entries) {
            int slash = e.lastIndexOf('/');
            if (slash <= 0) return false;
            int prefix;
            try {
                prefix = Integer.parseInt(e.substring(slash + 1));
            } catch (NumberFormatException ex) {
                return false;
            }
            Apply a = new Apply(op, ifIndex, guid, fam, e.substring(0, slash), gateway, prefix,
                    LIFETIME_INFINITE, LIFETIME_INFINITE, null, "", false);
            if (validate(a) != null) return false;   // RECHAZA TODA LA REVERSION SI UNA ENTRADA ES INVALIDA
            plan.add(a);
        }
        return true;
    }

    // ===================== TRANSACCION ELEVADA: UNA INSTANTANEA, SET_* Y COMMIT/ROLLBACK =====================

    interface Backend {
        Snapshot snapshot(Target target);

        boolean persist(Snapshot snapshot);

        Write apply(Target target, Apply apply);

        ApplyResult restore(Snapshot snapshot, List<Apply> applied);
    }

    record Write(ApplyResult result, boolean changed) {
    }

    record Begin(ConfigTransaction transaction, String reason) {
    }

    static final class ConfigTransaction {
        private final Target target;
        private final Snapshot snapshot;
        private final Backend backend;
        private final long watchdogNanos;
        private final List<Apply> applied = new ArrayList<>();
        private long deadline;
        private boolean committed, reverted;
        private String reason = "";

        private ConfigTransaction(Target target, Snapshot snapshot, Backend backend, long watchdogMs) {
            this.target = target;
            this.snapshot = snapshot;
            this.backend = backend;
            watchdogNanos = TimeUnit.MILLISECONDS.toNanos(watchdogMs);
            deadline = System.nanoTime() + watchdogNanos;
        }

        synchronized ApplyResult apply(Apply apply) {
            if (committed || reverted) return new ApplyResult(apply == null ? null : apply.op(), false, 0,
                    committed ? "transaccion ya confirmada" : "transaccion ya revertida");
            if (expired()) {
                rollbackLocked("watchdog de configuracion agotado");
                return new ApplyResult(apply == null ? null : apply.op(), false, ERROR_TIMEOUT, reason);
            }
            if (!targetMatches(target, apply)) {
                rollbackLocked("operacion dirigida a otro adaptador");
                return new ApplyResult(apply == null ? null : apply.op(), false, 0, reason);
            }
            String invalid = validate(apply);
            if (invalid != null) {
                rollbackLocked(invalid);
                return new ApplyResult(apply.op(), false, 0, invalid + "; reversión " + rollbackWord());
            }
            if (apply.op() == Op.SET_IPV6_PRIVACY && (!snapshot.temporaryAddressesActiveKnown()
                    || !snapshot.temporaryAddressesPersistentKnown())) {
                rollbackLocked("estado previo de privacidad IPv6 no verificable");
                return new ApplyResult(apply.op(), false, 0, reason);
            }
            Write write = backend.apply(target, apply);
            ApplyResult result = write.result();
            if (write.changed()) applied.add(apply);
            if (result.ok()) {
                deadline = System.nanoTime() + watchdogNanos;
                return result;
            }
            rollbackLocked(result.reason() == null ? "fallo de escritura" : result.reason());
            return new ApplyResult(result.op(), false, result.win32(), reason);
        }

        synchronized boolean commit() {
            if (committed) return true;
            if (reverted) return false;
            if (expired()) {
                rollbackLocked("watchdog de configuracion agotado");
                return false;
            }
            Snapshot journal = journal(snapshot, applied);
            if (!backend.persist(journal)) {
                rollbackLocked("no se pudo persistir el diario de reversion");
                return false;
            }
            committed = true;
            reason = "configuracion confirmada";
            return true;
        }

        synchronized boolean rollback(String why) {
            if (reverted) return true;
            if (committed) return false;
            rollbackLocked(why);
            return reverted;
        }

        synchronized boolean rollbackIfExpired() {
            if (committed || reverted || !expired()) return false;
            rollbackLocked("watchdog de configuracion agotado");
            return true;
        }

        synchronized boolean committed() {
            return committed;
        }

        synchronized boolean reverted() {
            return reverted;
        }

        synchronized String reason() {
            return reason;
        }

        Target target() {
            return target;
        }

        private boolean expired() {
            return System.nanoTime() - deadline >= 0;
        }

        private void rollbackLocked(String why) {
            ApplyResult restored = backend.restore(snapshot, List.copyOf(applied));
            reverted = restored.ok();
            reason = why + "; reversión " + (reverted ? "completada" : "fallida: " + restored.reason());
        }

        private String rollbackWord() {
            return reverted ? "completada" : "fallida";
        }
    }

    static Begin begin(Target target) {
        if (!validTarget(target)) return new Begin(null, "objetivo inválido");
        if (!Privilege.elevated()) return new Begin(null, "asistente sin elevación");
        if (!available()) return new Begin(null, "componentes de configuración ausentes");
        Path dir = secureDir();
        if (dir == null) return new Begin(null, "directorio de reversión no protegido (bloqueo seguro)");
        byte[] key = loadOrCreateKey(dir);
        if (key == null) return new Begin(null, "sin clave de reversion");
        return begin(target, new RealBackend(dir, key), CONFIG_WATCHDOG_MS);
    }

    static Begin begin(Target target, Backend backend, long watchdogMs) {
        if (!validTarget(target) || backend == null || watchdogMs <= 0) return new Begin(null, "inicio inválido");
        Snapshot snapshot = backend.snapshot(target);
        if (!snapshotMatches(target, snapshot))
            return new Begin(null, "no se pudo capturar el adaptador");
        if (!backend.persist(snapshot)) return new Begin(null, "no se pudo persistir la instantanea");
        return new Begin(new ConfigTransaction(target, snapshot, backend, watchdogMs), "instantanea preparada");
    }

    static Served handle(ConfigTransaction transaction, Op frameOp, byte[] payload) {
        if (transaction == null) return served(Status.BAD_REQUEST, "BEGIN_CONFIG requerido");
        Apply apply = decode(payload);
        if (apply == null || apply.op() != frameOp) return served(Status.BAD_REQUEST, "opcode y payload no coinciden");
        ApplyResult result = transaction.apply(apply);
        return served(result.ok() ? Status.OK : Status.ERROR, resultPayload(result));
    }

    static Served restore(Target target) {
        if (!validTarget(target)) return served(Status.BAD_REQUEST, "objetivo inválido");
        if (!Privilege.elevated()) return served(Status.REQUIRES_ELEVATION, "asistente sin elevación");
        Path dir = secureDir();
        if (dir == null) return served(Status.ERROR, "directorio de reversion no protegido");
        byte[] key = loadOrCreateKey(dir);
        if (key == null) return served(Status.ERROR, "sin clave de reversion");
        Snapshot snapshot = retarget(readSnapshot(dir, target.ifGuid(), key), target);
        if (!snapshotMatches(target, snapshot))
            return served(Status.BAD_REQUEST, "instantanea ausente o de otro adaptador");
        ApplyResult result = new RealBackend(dir, key).restore(snapshot, List.of());
        return served(result.ok() ? Status.OK : Status.ERROR, resultPayload(result));
    }

    private record RealBackend(Path dir, byte[] key) implements Backend {

        @Override
            public Snapshot snapshot(Target target) {
                Snapshot now = snapshotNow(target);
                if (now == null) return null;
                Snapshot prior = readSnapshot(dir, target.ifGuid(), key);
                if (prior == null || !snapshotMatches(target, retarget(prior, target))) return now;
                List<String> carried = new ArrayList<>();
                for (String entry: prior.introducedV6()) if (now.v6().contains(entry)) carried.add(entry);
                List<String> carriedTemporary = new ArrayList<>();
                for (String entry: prior.introducedTemporaryV6())
                    if (carried.contains(entry)) carriedTemporary.add(entry);
                return new Snapshot(now.ifGuid(), now.ifIndex(), now.name(), now.dhcpV4Enabled(), now.dnsDhcpV4Enabled(),
                        now.dnsDhcpV6Enabled(), now.temporaryAddressesActiveEnabled(), now.temporaryAddressesActiveKnown(),
                        now.temporaryAddressesPersistentEnabled(), now.temporaryAddressesPersistentKnown(),
                        now.gatewayV4(), now.gatewayV6(), now.gatewayV6Metric(), now.introducedGatewayV6(),
                        now.v4(), now.v6(), now.dnsV4(), now.dnsV6(),
                        now.introducedV4(), carried, carriedTemporary);
            }

            @Override
            public boolean persist(Snapshot snapshot) {
                try {
                    writeSnapshot(dir, snapshot, key);
                    return true;
                } catch (IOException e) {
                    LOGGER.warn(IT, "no se pudo persistir la instantanea de {}", snapshot.ifGuid(), e);
                    return false;
                }
            }

            @Override
            public Write apply(Target target, Apply apply) {
                return executeRaw(target, apply);
            }

            @Override
            public ApplyResult restore(Snapshot snapshot, List<Apply> applied) {
                return restoreSnapshot(snapshot, applied);
            }
        }

    // CAPTURA UNA SOLA VEZ EL ESTADO PREVIO DEL ADAPTADOR; NameServer VACIO SIGNIFICA DNS AUTOMATICO POR DHCP
    private static Snapshot snapshotNow(Target target) {
        IphlpAdapter adapter = adapter(target);
        if (adapter == null) return null;
        List<String> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        for (IphlpUnicast u: adapter.unicastV4()) v4.add(u.ip() + "/" + u.prefix());
        for (IphlpUnicast u: adapter.unicastV6()) v6.add(u.ip() + "/" + u.prefix());
        String name = System.getenv("COMPUTERNAME");
        String tcpip = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" + adapter.guid();
        String staticDns = Registry.sz(HKLM, tcpip, "NameServer");
        boolean dnsAutomaticV4 = dnsAutomatic(staticDns, false);
        boolean dnsAutomaticV6 = dnsAutomatic(staticDns, true);
        TemporaryAddressState privacy = temporaryAddressState();
        return new Snapshot(adapter.guid(), target.ifIndex(), name == null ? "" : name, adapter.dhcpV4Enabled(),
                dnsAutomaticV4, dnsAutomaticV6, privacy.activeEnabled(), privacy.activeKnown(),
                privacy.persistentEnabled(), privacy.persistentKnown(), adapter.gatewayV4(), adapter.gatewayV6(),
                gatewayV6Metric(adapter), "", v4, v6,
                adapter.dnsV4(), adapter.dnsV6(), List.of(), List.of(), List.of());
    }

    // ===================== LLAMADAS NATIVAS DE ESCRITURA (COMPILADAS; INVOCABLES SOLO ELEVADO) =====================

    private static Write executeRaw(Target target, Apply requested) {
        if (!Privilege.elevated()) return unchanged(requested.op(), 0, "asistente sin elevación");
        IphlpAdapter adapter = adapter(target);
        if (adapter == null) return unchanged(requested.op(), 0, "objetivo no pertenece a un adaptador real");
        if (requested.op() == Op.SET_IPV4 && !dadEnabled(target.ifIndex()))
            return unchanged(requested.op(), 0, "DAD IPv4 no disponible o deshabilitado");
        if (requested.op() == Op.SET_IPV6 && !matchesObservedIpv6Prefix(adapter, requested.address(), requested.prefixLen()))
            return unchanged(requested.op(), 0, "la IPv6 no conserva el prefijo observado del adaptador");
        Apply apply = requested.op() == Op.SET_IPV6 && adapter.ipv6IfIndex() > 0
                ? new Apply(requested.op(), adapter.ipv6IfIndex(), requested.ifGuid(), requested.family(),
                requested.address(), requested.gatewayV4(), requested.prefixLen(), requested.validLifetime(),
                requested.preferredLifetime(), requested.dns(), requested.name(), requested.enabled()) : requested;
        int code = switch (apply.op()) {
            case SET_IPV4 -> runNetsh(staticIpv4Command(apply));
            case SET_IPV6 -> runNetsh(staticIpv6Command(apply));
            case SET_DNS -> dns(apply.ifGuid(), apply.dns());
            case SET_IPV6_PRIVACY -> privacy(apply.enabled(), apply.enabled());
            case SET_IPV6_GATEWAY -> setIpv6Gateway(target, adapter, apply);
            case SET_NAME -> name(apply.name());
            case ADAPTER_BOUNCE -> bounce(target.ifIndex());
            case TO_DHCP -> runNetsh(dhcpIpv4Command(target));
            default -> -1;
        };
        if (code != 0) return unchanged(requested.op(), code, "codigo de escritura " + code);
        if (code == 0 && (apply.op() == Op.SET_IPV4 || apply.op() == Op.SET_IPV6)) {
            ApplyResult dad = verifyDad(target, apply);
            if (dad != null) return new Write(dad, true);
        }
        String detail = apply.op() == Op.SET_NAME ? "aplicado; reinicio requerido" : "aplicado";
        return new Write(new ApplyResult(requested.op(), true, 0, detail), true);
    }

    private static Write unchanged(Op op, int code, String reason) {
        return new Write(new ApplyResult(op, false, code, reason), false);
    }

    // DAD DEBE ESTAR ACTIVO ANTES DE ESCRIBIR IPv4; PARA IPv6 LA CONFIRMACION POSTERIOR CUBRE EL ESTADO NDP
    private static boolean dadEnabled(int ifIndex) {
        for (Iphlp.IfRow row: Iphlp.interfaces())
            if (row.family() == AF_INET && row.ifIndex() == ifIndex) return row.dadTransmits() > 0;
        return false;
    }

    // ESPERA A QUE WINDOWS TERMINE DAD; DUPLICATE O UNA DIRECCION QUE NO LLEGA A PREFERRED ABORTAN EL LOTE
    private static ApplyResult verifyDad(Target target, Apply apply) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(dadTimeout(target.ifIndex()));
        while (System.nanoTime() < deadline) {
            IphlpAdapter current = adapter(target);
            if (current != null) for (IphlpUnicast address : apply.op() == Op.SET_IPV6
                    ? current.unicastV6() : current.unicastV4()) {
                if (!IpTools.sameIp(apply.address(), address.ip())) continue;
                if (address.duplicate())
                    return new ApplyResult(apply.op(), false, 52, "Windows detecto una direccion duplicada");
                if (address.dadState() == 4) return null;
                if (address.dadState() == 3)
                    return new ApplyResult(apply.op(), false, 1168, "la direccion quedo obsoleta durante DAD");
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return new ApplyResult(apply.op(), false, ERROR_TIMEOUT, "espera DAD interrumpida");
            }
        }
        return new ApplyResult(apply.op(), false, ERROR_TIMEOUT, "Windows no confirmo la direccion mediante DAD");
    }

    private static long dadTimeout(int ifIndex) {
        return dadTimeout(Iphlp.interfaces(), ifIndex);
    }

    static long dadTimeout(List<Iphlp.IfRow> rows, int ifIndex) {
        if (rows == null) return 10_000L;
        for (Iphlp.IfRow row: rows) {
            if (row.family() != AF_INET || row.ifIndex() != ifIndex) continue;
            long retransmit = row.retransmitTimeMs() > 0 ? row.retransmitTimeMs() : 1_000L;
            return Math.min(15_000L, Math.max(8_000L, row.dadTransmits() * retransmit + 2_000L));
        }
        return 10_000L;
    }

    private static ApplyResult restoreSnapshot(Snapshot snapshot, List<Apply> applied) {
        Target target = new Target(snapshot.ifIndex(), snapshot.ifGuid());
        IphlpAdapter adapter = adapter(target);
        if (!Privilege.elevated() || adapter == null || !snapshotValid(snapshot))
            return new ApplyResult(Op.REVERT_CONFIG, false, 0, "instantanea o adaptador no validos");

        int worst = 0;
        // EN ROLLBACK DE UNA TRANSACCION SE CONSERVAN LAS MANUALES QUE YA EXISTIAN ANTES DEL BEGIN.
        // RESTORE_CONFIG (applied VACIO) ES LA PETICION EXPLICITA DE RETORNAR AL JOURNAL BASE Y SI LAS RETIRA.
        List<String> introducedV6 = applied == null || applied.isEmpty() ? new ArrayList<>(snapshot.introducedV6())
                : new ArrayList<>();
        Set<String> temporaryV6 = applied == null || applied.isEmpty()
                ? new LinkedHashSet<>(snapshot.introducedTemporaryV6()) : new LinkedHashSet<>();
        if (applied != null) for (Apply apply : applied) {
            if (apply != null && apply.op() == Op.SET_IPV6) {
                String entry = apply.address() + '/' + apply.prefixLen();
                if (!snapshot.v6().contains(entry) && !introducedV6.contains(entry)) introducedV6.add(entry);
                if (apply.enabled()) temporaryV6.add(entry);
            }
        }
        int v6Index = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : target.ifIndex();
        for (String entry: introducedV6) {
            boolean temporary = temporaryV6.contains(entry);
            // LAS DIRECCIONES DEL ALMACEN ACTIVO DESAPARECEN AL REINICIAR; AUSENTES YA CUMPLEN LA RESTAURACION.
            worst = orFirst(worst, deleteIntroducedIpv6(entry, temporary, adapter.unicastV6(),
                    () -> deleteIpv6Entry(v6Index, entry, temporary)));
        }

        String introducedGateway = applied == null || applied.isEmpty() ? snapshot.introducedGatewayV6() : "";
        if (applied != null) for (Apply apply : applied) {
            if (apply != null && apply.op() == Op.SET_IPV6_GATEWAY) introducedGateway = apply.address();
        }
        if (introducedGateway != null && !introducedGateway.isBlank())
            worst = orFirst(worst, runNetsh(deleteIpv6DefaultRouteCommand(v6Index, introducedGateway)));
        if (snapshot.gatewayV6() != null && !snapshot.gatewayV6().isBlank())
            worst = orFirst(worst, runNetsh(addIpv6DefaultRouteCommand(v6Index, snapshot.gatewayV6(), snapshot.gatewayV6Metric())));

        if (snapshot.dhcpV4Enabled()) {
            worst = orFirst(worst, runNetsh(dhcpIpv4Command(target)));
        } else if (!snapshot.v4().isEmpty()) {
            String primaryEntry = staticV4(snapshot);
            Apply primary = entryApply(target, 4, primaryEntry, snapshot.gatewayV4());
            worst = orFirst(worst, primary == null ? -1 : runNetsh(staticIpv4Command(primary)));
            for (String entry: snapshot.v4()) {
                if (entry.equals(primaryEntry)) continue;
                Apply extra = entryApply(target, 4, entry, "");
                if (extra == null) worst = orFirst(worst, -1);
                else worst = orFirst(worst, runNetsh(addIpv4Command(extra)));
            }
        } else {
            worst = orFirst(worst, -1);
        }

        if (snapshot.dnsDhcpV4Enabled()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(target, false)));
        else if (!snapshot.dnsV4().isEmpty())
            worst = orFirst(worst, setDnsFamily(snapshot.ifGuid(), snapshot.dnsV4(), false));
        if (snapshot.dnsDhcpV6Enabled()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(target, true)));
        else if (!snapshot.dnsV6().isEmpty())
            worst = orFirst(worst, setDnsFamily(snapshot.ifGuid(), snapshot.dnsV6(), true));
        if (snapshot.temporaryAddressesActiveKnown() && snapshot.temporaryAddressesPersistentKnown())
            worst = orFirst(worst, privacy(snapshot.temporaryAddressesActiveEnabled(), snapshot.temporaryAddressesPersistentEnabled()));
        if (snapshot.name() != null && !snapshot.name().isBlank()) worst = orFirst(worst, name(snapshot.name()));
        return new ApplyResult(Op.REVERT_CONFIG, worst == 0, worst,
                worst == 0 ? "configuración anterior restaurada" : "la reversión falló con código " + worst);
    }

    static List<String> staticIpv4Command(Apply apply) {
        return List.of(netsh(), "interface", "ipv4", "set", "address", "name=" + apply.ifIndex(), "source=static",
                "address=" + apply.address(), "mask=" + maskV4(apply.prefixLen()), "gateway=" + apply.gatewayV4(),
                "gwmetric=1", "store=persistent");
    }

    static List<String> dhcpIpv4Command(Target target) {
        return List.of(netsh(), "interface", "ipv4", "set", "address", "name=" + target.ifIndex(), "source=dhcp");
    }

    static List<String> dhcpDnsCommand(Target target, boolean ipv6) {
        int ifIndex = target.ifIndex();
        if (ipv6) {
            IphlpAdapter adapter = adapter(target);
            if (adapter != null && adapter.ipv6IfIndex() > 0) ifIndex = adapter.ipv6IfIndex();
        }
        return List.of(netsh(), "interface", ipv6 ? "ipv6" : "ipv4", "set", "dnsservers", "name=" + ifIndex,
                "source=dhcp", "validate=no");
    }

    static List<String> addIpv4Command(Apply apply) {
        return List.of(netsh(), "interface", "ipv4", "add", "address", "name=" + apply.ifIndex(),
                "address=" + apply.address(), "mask=" + maskV4(apply.prefixLen()), "store=persistent");
    }

    /**
     * Direccion IPv6 manual; {@code enabled} selecciona el almacen activo para una GUA temporal.
     */
    static List<String> staticIpv6Command(Apply apply) {
        return List.of(netsh(), "interface", "ipv6", "add", "address", "interface=" + apply.ifIndex(),
                "address=" + apply.address() + '/' + apply.prefixLen(), "type=unicast",
                "validlifetime=infinite", "preferredlifetime=infinite",
                "store=" + (apply.enabled() ? "active" : "persistent"), "skipassource=false");
    }

    static List<String> deleteIpv6Command(int ifIndex, String address, boolean temporary) {
        return List.of(netsh(), "interface", "ipv6", "delete", "address", "interface=" + ifIndex,
                "address=" + address, "store=" + (temporary ? "active" : "persistent"));
    }

    static List<String> privacyCommand(boolean enabled, String store) {
        return List.of(netsh(), "interface", "ipv6", "set", "privacy", "state=" + (enabled ? "enabled" : "disabled"),
                "store=" + store);
    }

    static List<String> addIpv6DefaultRouteCommand(int ifIndex, String gateway, int metric) {
        return List.of(netsh(), "interface", "ipv6", "add", "route", "prefix=::/0", "interface=" + ifIndex,
                "nexthop=" + IpTools.stripZone(gateway), "metric=" + metric, "publish=no",
                "validlifetime=infinite", "preferredlifetime=infinite", "store=persistent");
    }

    static List<String> setIpv6DefaultRouteCommand(int ifIndex, String gateway, int metric) {
        return List.of(netsh(), "interface", "ipv6", "set", "route", "prefix=::/0", "interface=" + ifIndex,
                "nexthop=" + IpTools.stripZone(gateway), "metric=" + metric, "publish=no",
                "validlifetime=infinite", "preferredlifetime=infinite", "store=persistent");
    }

    static List<String> deleteIpv6DefaultRouteCommand(int ifIndex, String gateway) {
        return List.of(netsh(), "interface", "ipv6", "delete", "route", "prefix=::/0", "interface=" + ifIndex,
                "nexthop=" + IpTools.stripZone(gateway), "store=persistent");
    }

    private static int runNetsh(List<String> command) {
        if (command == null || command.isEmpty() || command.getFirst().isBlank()) return -1;
        try {
            Process process = new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            if (process.waitFor(PROCESS_TIMEOUT_MS, TimeUnit.MILLISECONDS)) return process.exitValue();
            process.destroy();
            if (!process.waitFor(500, TimeUnit.MILLISECONDS)) process.destroyForcibly();
            return ERROR_TIMEOUT;
        } catch (IOException e) {
            LOGGER.warn(IT, "no se pudo iniciar netsh elevado", e);
            return -1;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ERROR_TIMEOUT;
        }
    }

    // CONSULTA CORTA, SIN SHELL: netsh ES LOCALIZADO, POR ESO SOLO SE BUSCAN LOS TOKENS ESTABLES DE ESTADO
    private static String runNetshText(List<String> command) {
        if (command == null || command.isEmpty() || command.getFirst().isBlank()) return "";
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            if (!process.waitFor(PROCESS_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                return "";
            }
            byte[] out = process.getInputStream().readNBytes(16 * 1024);
            return process.exitValue() == 0 ? new String(out, StandardCharsets.UTF_8).toLowerCase() : "";
        } catch (IOException e) {
            LOGGER.warn(IT, "no se pudo consultar netsh elevado", e);
            return "";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "";
        }
    }

    // 1=ACTIVO, 0=INACTIVO, -1=NO DETERMINABLE. SI EL IDIOMA NO ES RECONOCIBLE, PRIVACIDAD NO SE TOCA.

    /**
     * Consulta sin privilegios ambos stores de privacidad IPv6 para precargar el editor.
     */
    public static TemporaryAddressState temporaryAddressState() {
        int active = temporaryAddressStateRaw("active");
        int persistent = temporaryAddressStateRaw("persistent");
        return new TemporaryAddressState(active >= 0, active == 1, persistent >= 0, persistent == 1);
    }

    private static int temporaryAddressStateRaw(String store) {
        String text = runNetshText(List.of(netsh(), "interface", "ipv6", "show", "privacy", "store=" + store));
        if (text.isBlank()) return -1;
        String key = "(state|estado|temporary\\s+addresses|direcciones\\s+temporales)";
        if (text.matches("(?s).*?" + key + "\\s*[:=]\\s*(enabled|habilitado).*")) return 1;
        if (text.matches("(?s).*?" + key + "\\s*[:=]\\s*(disabled|deshabilitado).*")) return 0;
        return -1;
    }

    private static int privacy(boolean activeEnabled, boolean persistentEnabled) {
        int active = runNetsh(privacyCommand(activeEnabled, "active"));
        if (active != 0) return active;
        int persistent = runNetsh(privacyCommand(persistentEnabled, "persistent"));
        if (persistent != 0) return persistent;
        TemporaryAddressState actual = temporaryAddressState();
        return actual.activeKnown() && actual.persistentKnown() && actual.activeEnabled() == activeEnabled
                && actual.persistentEnabled() == persistentEnabled ? 0 : -1;
    }

    // SOLO RETIRA EL DEFAULT V6 ACTUAL DEL MISMO ADAPTADOR; NUNCA RUTAS ESPECIFICAS NI DE OTRAS INTERFACES.
    private static int setIpv6Gateway(Target target, IphlpAdapter adapter, Apply apply) {
        int ifIndex = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : target.ifIndex();
        String current = adapter.gatewayV6();
        if (IpTools.sameIp(current, apply.address()))
            return runNetsh(setIpv6DefaultRouteCommand(ifIndex, apply.address(), apply.prefixLen()));
        if (current != null && !current.isBlank()) {
            int removed = runNetsh(deleteIpv6DefaultRouteCommand(ifIndex, current));
            if (removed != 0) return removed;
        }
        return runNetsh(addIpv6DefaultRouteCommand(ifIndex, apply.address(), apply.prefixLen()));
    }

    private static int gatewayV6Metric(IphlpAdapter adapter) {
        if (adapter == null || adapter.gatewayV6() == null || adapter.gatewayV6().isBlank()) return 0;
        int ifIndex = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : adapter.ifIndex();
        long best = Long.MAX_VALUE;
        for (var route: Iphlp.routes()) {
            if (!route.isDefault() || route.ifIndex() != ifIndex || !IpTools.stripZone(adapter.gatewayV6())
                    .equalsIgnoreCase(IpTools.stripZone(route.nextHop()))) continue;
            best = Math.min(best, route.metric());
        }
        return best == Long.MAX_VALUE || best < 0 || best > 9_999 ? 0 : (int) best;
    }

    // EL HELPER VUELVE A COMPROBAR EL PREFIJO REAL: EL PADRE NO PUEDE CONVERTIR UNA UI EN FRONTERA DE CONFIANZA.
    static boolean matchesObservedIpv6Prefix(IphlpAdapter adapter, String address, int prefix) {
        if (adapter == null) return false;
        for (IphlpUnicast observed: adapter.unicastV6()) {
            if (observed.prefix() == prefix && sameIpv6Prefix(address, observed.ip(), prefix)) return true;
        }
        return false;
    }

    /**
     * Indica si dos IPv6 comparten exactamente los {@code prefix} bits de red, incluso a mitad de hexteto.
     */
    public static boolean sameIpv6Prefix(String first, String second, int prefix) {
        if (prefix < 1 || prefix > 128) return false;
        InetAddress a = IpTools.parseIp(first), b = IpTools.parseIp(second);
        if (!(a instanceof Inet6Address) || !(b instanceof Inet6Address)) return false;
        byte[] left = a.getAddress(), right = b.getAddress();
        int whole = prefix >>> 3, rem = prefix & 7;
        for (int i = 0; i < whole; i++) if (left[i] != right[i]) return false;
        return rem == 0 || (left[whole] & (0xFF << (8 - rem))) == (right[whole] & (0xFF << (8 - rem)));
    }

    /**
     * Renderiza los bits fijos de una IPv6 como hex, sin inventar un corte por hextetos.
     */
    public static String ipv6FixedPrefixHex(String address, int prefix) {
        InetAddress parsed = IpTools.parseIp(address);
        if (!(parsed instanceof Inet6Address) || prefix < 1 || prefix > 128) return "";
        byte[] bytes = parsed.getAddress();
        int digits = (prefix + 3) >>> 2;
        StringBuilder out = new StringBuilder(digits);
        for (int i = 0; i < digits; i++) {
            int value = (bytes[i >>> 1] >>> ((i & 1) == 0 ? 4 : 0)) & 0xF;
            if (i == digits - 1 && (prefix & 3) != 0) value &= 0xF << (4 - (prefix & 3));
            out.append(Character.forDigit(value, 16));
        }
        return out.toString();
    }

    /**
     * Extrae los bits host como hex lineal; el ultimo nibble se rellena con cero cuando el corte no es de cuatro bits.
     */
    public static String ipv6SuffixHex(String address, int prefix) {
        InetAddress parsed = IpTools.parseIp(address);
        if (!(parsed instanceof Inet6Address) || prefix < 1 || prefix >= 128) return "";
        byte[] bytes = parsed.getAddress();
        int hostBits = 128 - prefix, digits = (hostBits + 3) >>> 2;
        StringBuilder out = new StringBuilder(digits);
        for (int digit = 0; digit < digits; digit++) {
            int value = 0;
            for (int bit = 0; bit < 4; bit++) {
                int source = digit * 4 + bit;
                if (source >= hostBits) continue;
                int at = prefix + source;
                if ((bytes[at >>> 3] & (1 << (7 - (at & 7)))) != 0) value |= 1 << (3 - bit);
            }
            out.append(Character.forDigit(value, 16));
        }
        return out.toString();
    }

    /**
     * Inserta dos puntos cada cuatro digitos sin alterar los bits; util para prefijos y sufijos de longitud parcial.
     */
    public static String colonizeIpv6Hex(String hex) {
        if (hex == null || hex.isBlank() || !hex.chars().allMatch(c -> Character.digit(c, 16) >= 0)) return "";
        StringBuilder out = new StringBuilder(hex.length() + hex.length() / 4);
        for (int i = 0; i < hex.length(); i++) {
            if (i > 0 && i % 4 == 0) out.append(':');
            out.append(Character.toLowerCase(hex.charAt(i)));
        }
        return out.toString();
    }

    /**
     * Combina el sufijo hexadecimal con los bits de red observados, sin asumir que el prefijo es /64.
     */
    public static String combineIpv6Suffix(String observed, int prefix, String suffix) {
        InetAddress parsed = IpTools.parseIp(observed);
        if (!(parsed instanceof Inet6Address) || prefix < 1 || prefix >= 128 || suffix == null) return "";
        String hex = suffix.replace(":", "").trim();
        int hostBits = 128 - prefix, digits = (hostBits + 3) >>> 2;
        if (hex.length() != digits || !hex.chars().allMatch(c -> Character.digit(c, 16) >= 0)) return "";
        int unused = digits * 4 - hostBits;
        if (unused > 0 && (Character.digit(hex.charAt(hex.length() - 1), 16) & ((1 << unused) - 1)) != 0) return "";
        byte[] result = parsed.getAddress();
        for (int bit = prefix; bit < 128; bit++) result[bit >>> 3] &= (byte) ~(1 << (7 - (bit & 7)));
        for (int bit = 0; bit < hostBits; bit++) {
            int digit = Character.digit(hex.charAt(bit >>> 2), 16);
            if ((digit & (1 << (3 - (bit & 3)))) != 0) {
                int at = prefix + bit;
                result[at >>> 3] |= (byte) (1 << (7 - (at & 7)));
            }
        }
        try {
            return InetAddress.getByAddress(result).getHostAddress();
        } catch (UnknownHostException e) {
            return "";
        }
    }

    /**
     * Construye una escritura IPv6 manual estable desde un sufijo que empieza justo al terminar el prefijo observado.
     */
    public static Apply manualIpv6(Target target, String observed, int prefix, String suffix) {
        if (!validTarget(target)) return null;
        String full = combineIpv6Suffix(observed, prefix, suffix);
        if (full.isBlank() || !sameIpv6Prefix(full, observed, prefix)) return null;
        Apply apply = new Apply(Op.SET_IPV6, target.ifIndex(), target.ifGuid(), 6, full, "", prefix,
                LIFETIME_INFINITE, LIFETIME_INFINITE, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    /**
     * Construye la IPv4 estatica y su gateway on-link para el editor local.
     */
    public static Apply staticIpv4(Target target, String address, String gateway, int prefix) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_IPV4, target.ifIndex(), target.ifGuid(), 4, address, gateway, prefix,
                LIFETIME_INFINITE, LIFETIME_INFINITE, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    /**
     * Construye DNS estatico por las familias presentes; una lista vacia restaura ambas familias a automatico.
     */
    public static Apply dnsServers(Target target, List<String> servers) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_DNS, target.ifIndex(), target.ifGuid(), 0, "", "", 0,
                0, 0, servers, "", false);
        return validate(apply) == null ? apply : null;
    }

    /**
     * Construye el retorno seguro de IPv4 a DHCP sin alterar DNS ni aceptar campos adicionales.
     */
    public static Apply dhcpIpv4(Target target) {
        if (!validTarget(target)) return null;
        return new Apply(Op.TO_DHCP, target.ifIndex(), target.ifGuid(), 0, "", "", 0,
                0, 0, List.of(), "", false);
    }

    /**
     * Construye la ruta IPv6 predeterminada; {@code metric} viaja en {@code prefixLen} solo dentro del opcode cerrado.
     */
    public static Apply ipv6Gateway(Target target, String gateway, int metric) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_IPV6_GATEWAY, target.ifIndex(), target.ifGuid(), 6, gateway, "", metric,
                0, 0, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    /**
     * Construye la unica opcion global para las direcciones IPv6 temporales.
     */
    public static Apply temporaryAddresses(Target target, boolean enabled) {
        if (!validTarget(target)) return null;
        return new Apply(Op.SET_IPV6_PRIVACY, target.ifIndex(), target.ifGuid(), 0, "", "", 0,
                0, 0, List.of(), "", enabled);
    }

    private static String netsh() {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank())
            root = Registry.sz(HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "SystemRoot");
        if (root == null || root.isBlank()) return "";
        Path executable = Path.of(root, "System32", "netsh.exe").toAbsolutePath().normalize();
        return Files.isRegularFile(executable) ? executable.toString() : "";
    }

    private static String maskV4(int prefix) {
        int mask = prefix == 0 ? 0 : -1 << (32 - prefix);
        return (mask >>> 24) + "." + (mask >>> 16 & 0xFF) + "." + (mask >>> 8 & 0xFF) + "." + (mask & 0xFF);
    }

    // MIB_UNICASTIPADDRESS_ROW: Initialize FIJA DEFAULTS, LUEGO SE SOBREESCRIBE DIRECCION/IFINDEX/PREFIJO/LIFETIMES
    private static int unicast(Apply a, boolean delete) {
        InetAddress ia = IpTools.parseIp(a.address());
        if (ia == null) return -1;
        int af = a.op() == Op.SET_IPV6 ? AF_INET6 : AF_INET;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment row = ar.allocate(UNI_ROW_SIZE);
            INIT_UNI.invokeExact(row);
            row.set(JAVA_SHORT, 0, (short) af);
            byte[] ab = ia.getAddress();
            if (af == AF_INET) MemorySegment.copy(ab, 0, row, JAVA_BYTE, OFF_SIN_V4ADDR, 4);
            else MemorySegment.copy(ab, 0, row, JAVA_BYTE, OFF_SIN_V6ADDR, 16);
            row.set(JAVA_INT, OFF_UNI_IFINDEX, a.ifIndex());
            row.set(JAVA_INT, OFF_UNI_VALID, (int) a.validLifetime());
            row.set(JAVA_INT, OFF_UNI_PREF, (int) a.preferredLifetime());
            row.set(JAVA_BYTE, OFF_UNI_PREFIXLEN, (byte) a.prefixLen());
            row.set(JAVA_BYTE, OFF_UNI_SKIP, (byte) 0);
            int rc;
            if (delete) rc = (int) DELETE_UNI.invokeExact(row);
            else rc = (int) CREATE_UNI.invokeExact(row);
            return rc;
        } catch (Throwable t) {
            LOGGER.warn(IT, "unicast write threw", t);
            return -1;
        }
    }

    // SetInterfaceDnsSettings POR FAMILIA: LAS FAMILIAS AUSENTES VUELVEN A DHCP, NO QUEDAN CON UNA LISTA ESTATICA VIEJA
    private static int dns(String guid, List<String> servers) {
        List<String> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        for (String s: servers) {
            InetAddress ia = IpTools.parseIp(s);
            if (ia == null) continue;
            (ia instanceof Inet6Address ? v6 : v4).add(s);
        }
        int worst = 0;
        IphlpAdapter adapter = null;
        for (IphlpAdapter candidate: Iphlp.adapters())
            if (guid.equalsIgnoreCase(candidate.guid())) {
                adapter = candidate;
                break;
            }
        if (adapter == null) return -1;
        if (v4.isEmpty()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(new Target(adapter.ifIndex(), guid), false)));
        else worst = orFirst(worst, setDnsFamily(guid, v4, false));
        if (v6.isEmpty()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(new Target(adapter.ifIndex(), guid), true)));
        else worst = orFirst(worst, setDnsFamily(guid, v6, true));
        return worst;
    }

    // UNA LLAMADA A SetInterfaceDnsSettings PARA UNA FAMILIA: GUID POR VALOR, version 1, LOS FLAGS DE dnsFlags Y LA LISTA
    private static int setDnsFamily(String guid, List<String> servers, boolean ipv6) {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment g = ar.allocate(GUID_LAYOUT);
            fillGuid(g, guid);
            MemorySegment set = ar.allocate(DNS_SET_SIZE);
            set.set(JAVA_INT, OFF_DNS_VERSION, DNS_INTERFACE_SETTINGS_VERSION1);
            set.set(JAVA_LONG, OFF_DNS_FLAGS, dnsFlags(ipv6));
            set.set(ADDRESS, OFF_DNS_NAMESERVER, WinTools.wide(ar, String.join(",", servers)));
            return (int) SET_DNS_H.invokeExact(g, set);
        } catch (Throwable t) {
            LOGGER.warn(IT, "SetInterfaceDnsSettings threw", t);
            return -1;
        }
    }

    // FLAGS DE {@code DNS_INTERFACE_SETTINGS}: v4=NAMESERVER, v6=NAMESERVER|IPV6
    static long dnsFlags(boolean ipv6) {
        return ipv6 ? DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6 : DNS_SETTING_NAMESERVER;
    }

    // SetComputerNameExW(ComputerNamePhysicalDnsHostname, name); BOOL -> 0 EN EXITO PARA UNIFICAR CON LOS DWORD
    private static int name(String value) {
        try (Arena ar = Arena.ofConfined()) {
            int ok = (int) SET_NAME_H.invokeExact(COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME, WinTools.wide(ar, value));
            return ok != 0 ? 0 : -1;
        } catch (Throwable t) {
            LOGGER.warn(IT, "SetComputerNameExW threw", t);
            return -1;
        }
    }

    // REBOTE ADMINISTRATIVO: GetIfEntry LLENA LA FILA, dwAdminStatus BAJA Y SUBE VIA SetIfEntry
    private static int bounce(int ifIndex) {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment row = ar.allocate(IFROW_ALLOC);
            row.set(JAVA_INT, OFF_IFROW_INDEX, ifIndex);
            if ((int) GET_IF.invokeExact(row) != 0) return -1;
            row.set(JAVA_INT, OFF_IFROW_ADMIN, IF_ADMIN_DOWN);
            int down = (int) SET_IF.invokeExact(row);
            if (down != 0) return down;
            row.set(JAVA_INT, OFF_IFROW_ADMIN, IF_ADMIN_UP);
            return (int) SET_IF.invokeExact(row);
        } catch (Throwable t) {
            LOGGER.warn(IT, "adapter bounce threw", t);
            return -1;
        }
    }

    // BORRA UNA DIRECCION INTRODUCIDA POR EL LOTE; LA RESTAURACION DE DHCP/ESTATICA SE HACE DESPUES
    private static int deleteEntry(int ifIndex, int fam, String entry) {
        int slash = entry.lastIndexOf('/');
        if (slash <= 0) return -1;
        int prefix;
        try {
            prefix = Integer.parseInt(entry.substring(slash + 1));
        } catch (NumberFormatException e) {
            return -1;
        }
        Op op = fam == 6 ? Op.SET_IPV6 : Op.SET_IPV4;
        Apply a = new Apply(op, ifIndex, "{00000000-0000-0000-0000-000000000000}", fam,
                entry.substring(0, slash), "", prefix, LIFETIME_INFINITE, LIFETIME_INFINITE, null, "", false);
        return unicast(a, true);
    }

    private static int deleteIpv6Entry(int ifIndex, String entry, boolean temporary) {
        int slash = entry.lastIndexOf('/');
        if (slash <= 0 || IpTools.parseIp(entry.substring(0, slash)) == null) return -1;
        return runNetsh(deleteIpv6Command(ifIndex, entry.substring(0, slash), temporary));
    }

    static int deleteIntroducedIpv6(String entry, boolean temporary, List<IphlpUnicast> current,
                                    IntSupplier delete) {
        if (temporary && !ipv6EntryPresent(entry, current)) return 0;
        return delete.getAsInt();
    }

    private static boolean ipv6EntryPresent(String entry, List<IphlpUnicast> current) {
        if (current == null) return true;
        int slash = entry == null ? -1 : entry.lastIndexOf('/');
        if (slash <= 0 || !(IpTools.parseIp(entry.substring(0, slash)) instanceof Inet6Address)) return true;
        String ip = entry.substring(0, slash);
        for (IphlpUnicast address: current)
            if (address != null && IpTools.sameIp(ip, address.ip())) return true;
        return false;
    }

    // ===================== ORQUESTACION DEL PADRE: UN UAC Y LA MISMA TUBERIA DURANTE EL WATCHDOG =====================

    /**
     * Aplica un lote con una sola elevacion. Tras las escrituras ejecuta {@code afterApplied} y conserva la tuberia
     * elevada hasta que {@code rehomed} confirme el nuevo camino; sin confirmacion ordena rollback antes de 20 segundos.
     */
    public static BatchResult applyViaHelper(List<Apply> reqs, Runnable afterApplied, CountDownLatch rehomed) {
        if (reqs == null || reqs.isEmpty()) return new BatchResult(List.of(), false, false, "lote vacio");
        Target target = targetOf(reqs);
        if (target == null) return failBatch(reqs, 0, "el lote mezcla adaptadores o el objetivo es inválido");
        boolean anyInvalid = false;
        String[] reasons = new String[reqs.size()];
        for (int i = 0; i < reqs.size(); i++) {
            reasons[i] = validate(reqs.get(i));
            if (reasons[i] != null) anyInvalid = true;
        }
        if (anyInvalid) {
            List<ApplyResult> out = new ArrayList<>(reqs.size());
            for (int i = 0; i < reqs.size(); i++) {
                out.add(new ApplyResult(reqs.get(i).op(), false, 0,
                        reasons[i] != null ? reasons[i] : "lote rechazado: otra operación es inválida"));
            }
            return new BatchResult(out, false, false, "validacion del lote fallida");
        }
        if (afterApplied == null || rehomed == null) return failBatch(reqs, 0, "coordinacion de re-home ausente");
        Elevated.Session<BatchResult> s = Elevated.run(peer -> parentBatch(target, reqs, afterApplied, rehomed, peer));
        return switch (s.outcome()) {
            case OK -> s.value();
            case DECLINED -> failBatch(reqs, 0, "elevacion rechazada por el usuario");
            case UNAVAILABLE_IN_DEV -> failBatch(reqs, 0, "elevacion no disponible en desarrollo");
            case FAILED -> failBatch(reqs, s.code(), "elevacion fallida");
        };
    }

    /**
     * Restaura manualmente la ultima instantanea firmada del adaptador mediante una sola elevacion.
     */
    public static BatchResult revertViaHelper(Target target) {
        if (!validTarget(target)) return new BatchResult(List.of(), false, false, "objetivo inválido");
        Elevated.Session<BatchResult> session = Elevated.run(peer -> {
            try {
                HelperProtocol.Response response = request(peer, Op.RESTORE_CONFIG, encode(target));
                boolean ok = response != null && response.status() == Status.OK;
                return new BatchResult(List.of(), false, ok, responseReason(response));
            } catch (IOException e) {
                return new BatchResult(List.of(), false, false, "intercambio fallido: " + e.getMessage());
            }
        });
        return switch (session.outcome()) {
            case OK -> session.value();
            case DECLINED -> new BatchResult(List.of(), false, false, "elevacion rechazada por el usuario");
            case UNAVAILABLE_IN_DEV ->
                    new BatchResult(List.of(), false, false, "elevacion no disponible en desarrollo");
            case FAILED -> new BatchResult(List.of(), false, false, "elevacion fallida: " + session.code());
        };
    }

    private static BatchResult parentBatch(Target target, List<Apply> reqs, Runnable afterApplied,
                                           CountDownLatch rehomed, HelperPipe.Peer peer) {
        List<ApplyResult> out = new ArrayList<>(reqs.size());
        try {
            HelperProtocol.Response begin = request(peer, Op.BEGIN_CONFIG, encode(target));
            if (begin == null || begin.status() != Status.OK)
                return failRemaining(reqs, out, "BEGIN_CONFIG rechazado: " + responseReason(begin), false);
            for (Apply req: reqs) {
                ApplyResult result = resultOf(req, request(peer, req.op(), encode(req)));
                out.add(result);
                if (!result.ok()) {
                    HelperProtocol.Response reverted = request(peer, Op.REVERT_CONFIG, encode(target));
                    return failRemaining(reqs, out, result.reason(), reverted != null && reverted.status() == Status.OK);
                }
            }
            try {
                afterApplied.run();
            } catch (RuntimeException e) {
                HelperProtocol.Response reverted = request(peer, Op.REVERT_CONFIG, encode(target));
                return new BatchResult(out, false, reverted != null && reverted.status() == Status.OK,
                        "Falló la acción posterior a la aplicación: " + e.getMessage());
            }
            boolean connected = rehomed.await(CONFIG_WATCHDOG_MS - 1_000, TimeUnit.MILLISECONDS);
            Op decision = connected ? Op.COMMIT_CONFIG : Op.REVERT_CONFIG;
            HelperProtocol.Response response = request(peer, decision, encode(target));
            boolean ok = response != null && response.status() == Status.OK;
            return new BatchResult(out, connected && ok, !connected && ok, responseReason(response));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            try {
                HelperProtocol.Response reverted = request(peer, Op.REVERT_CONFIG, encode(target));
                return new BatchResult(out, false, reverted != null && reverted.status() == Status.OK,
                        "espera de re-home interrumpida");
            } catch (IOException ignored) {
                return new BatchResult(out, false, false, "espera interrumpida; el asistente cerrará con reversión");
            }
        } catch (IOException e) {
            return failRemaining(reqs, out, "intercambio fallido: " + e.getMessage(), false);
        }
    }

    private static HelperProtocol.Response request(HelperPipe.Peer peer, Op op, byte[] payload) throws IOException {
        HelperProtocol.writeRequest(peer, op, payload);
        return HelperProtocol.readResponse(peer);
    }

    private static ApplyResult resultOf(Apply req, HelperProtocol.Response r) {
        if (r == null) return new ApplyResult(req.op(), false, 0, "el asistente cerró la conexión inesperadamente");
        Map<String, Object> body = Json.object(new String(r.payload(), StandardCharsets.UTF_8));
        int code = body == null ? 0 : (int) lng(body, "code");
        String why = body == null ? responseReason(r) : Json.str(body, "reason");
        return new ApplyResult(req.op(), r.status() == Status.OK, code, why);
    }

    private static BatchResult failBatch(List<Apply> reqs, int code, String reason) {
        List<ApplyResult> out = new ArrayList<>(reqs.size());
        for (Apply req: reqs) out.add(new ApplyResult(req.op(), false, code, reason));
        return new BatchResult(out, false, false, reason);
    }

    private static BatchResult failRemaining(List<Apply> reqs, List<ApplyResult> results, String reason,
                                             boolean reverted) {
        for (int i = results.size(); i < reqs.size(); i++)
            results.add(new ApplyResult(reqs.get(i).op(), false, 0, "lote abortado: " + reason));
        return new BatchResult(results, false, reverted, reason);
    }

    // ===================== HELPERS PUROS =====================

    static Snapshot journal(Snapshot snapshot, List<Apply> applied) {
        List<String> v4 = new ArrayList<>(snapshot.introducedV4());
        List<String> v6 = new ArrayList<>(snapshot.introducedV6());
        Set<String> temporaryV6 = new LinkedHashSet<>(snapshot.introducedTemporaryV6());
        String introducedGateway = snapshot.introducedGatewayV6();
        for (Apply apply: applied) {
            if (apply.op() == Op.SET_IPV6_GATEWAY) {
                introducedGateway = apply.address();
                continue;
            }
            if (apply.op() != Op.SET_IPV4 && apply.op() != Op.SET_IPV6) continue;
            String entry = apply.address() + '/' + apply.prefixLen();
            List<String> original = apply.op() == Op.SET_IPV4 ? snapshot.v4() : snapshot.v6();
            List<String> introduced = apply.op() == Op.SET_IPV4 ? v4 : v6;
            if (!original.contains(entry) && !introduced.contains(entry)) introduced.add(entry);
            if (apply.op() == Op.SET_IPV6) {
                if (apply.enabled() && introduced.contains(entry)) temporaryV6.add(entry);
                else temporaryV6.remove(entry);
            }
        }
        return new Snapshot(snapshot.ifGuid(), snapshot.ifIndex(), snapshot.name(), snapshot.dhcpV4Enabled(),
                snapshot.dnsDhcpV4Enabled(), snapshot.dnsDhcpV6Enabled(), snapshot.temporaryAddressesActiveEnabled(),
                snapshot.temporaryAddressesActiveKnown(), snapshot.temporaryAddressesPersistentEnabled(),
                snapshot.temporaryAddressesPersistentKnown(), snapshot.gatewayV4(), snapshot.gatewayV6(), snapshot.gatewayV6Metric(),
                introducedGateway, snapshot.v4(), snapshot.v6(),
                snapshot.dnsV4(), snapshot.dnsV6(), v4, v6, List.copyOf(temporaryV6));
    }

    static Snapshot retarget(Snapshot snapshot, Target target) {
        if (snapshot == null || !validTarget(target) || !target.ifGuid().equalsIgnoreCase(snapshot.ifGuid()))
            return null;
        if (snapshot.ifIndex() == target.ifIndex()) return snapshot;
        return new Snapshot(snapshot.ifGuid(), target.ifIndex(), snapshot.name(), snapshot.dhcpV4Enabled(),
                snapshot.dnsDhcpV4Enabled(), snapshot.dnsDhcpV6Enabled(), snapshot.temporaryAddressesActiveEnabled(),
                snapshot.temporaryAddressesActiveKnown(), snapshot.temporaryAddressesPersistentEnabled(),
                snapshot.temporaryAddressesPersistentKnown(), snapshot.gatewayV4(), snapshot.gatewayV6(), snapshot.gatewayV6Metric(),
                snapshot.introducedGatewayV6(), snapshot.v4(), snapshot.v6(),
                snapshot.dnsV4(), snapshot.dnsV6(), snapshot.introducedV4(), snapshot.introducedV6(),
                snapshot.introducedTemporaryV6());
    }

    private static boolean snapshotMatches(Target target, Snapshot snapshot) {
        return snapshot != null && validTarget(target) && snapshot.ifIndex() == target.ifIndex()
                && target.ifGuid().equalsIgnoreCase(snapshot.ifGuid()) && snapshotValid(snapshot);
    }

    private static boolean snapshotValid(Snapshot snapshot) {
        if (snapshot == null || snapshot.ifIndex() <= 0 || !validGuid(snapshot.ifGuid())) return false;
        Target target = new Target(snapshot.ifIndex(), snapshot.ifGuid());
        if (!snapshot.dhcpV4Enabled()) {
            if (snapshot.v4().isEmpty() || staticV4(snapshot) == null)
                return false;
        }
        for (String entry: snapshot.v4()) if (entryApply(target, 4, entry, "") == null) return false;
        for (String entry: snapshot.v6()) if (entryApply(target, 6, entry, "") == null) return false;
        for (String entry: snapshot.introducedV4()) if (entryApply(target, 4, entry, "") == null) return false;
        for (String entry: snapshot.introducedV6()) if (entryApply(target, 6, entry, "") == null) return false;
        if (!snapshot.introducedV6().containsAll(snapshot.introducedTemporaryV6())) return false;
        List<String> servers = new ArrayList<>(snapshot.dnsV4());
        servers.addAll(snapshot.dnsV6());
        if (!servers.isEmpty() && validDnsList(servers) != null) return false;
        if (!blank(snapshot.gatewayV6()) && ipv6Gateway(target, snapshot.gatewayV6(), snapshot.gatewayV6Metric()) == null)
            return false;
        if (!blank(snapshot.introducedGatewayV6()) && ipv6Gateway(target, snapshot.introducedGatewayV6(), 0) == null)
            return false;
        return snapshot.name() == null || snapshot.name().isBlank() || IpTools.validHostName(snapshot.name()) == null;
    }

    private static IphlpAdapter adapter(Target target) {
        if (!validTarget(target)) return null;
        for (IphlpAdapter adapter: Iphlp.adapters()) {
            if (adapter.ifIndex() == target.ifIndex() && target.ifGuid().equalsIgnoreCase(adapter.guid()))
                return adapter;
        }
        return null;
    }

    private static Apply entryApply(Target target, int family, String entry, String gateway) {
        if (entry == null) return null;
        int slash = entry.lastIndexOf('/');
        if (slash <= 0) return null;
        int prefix;
        try {
            prefix = Integer.parseInt(entry.substring(slash + 1));
        } catch (NumberFormatException e) {
            return null;
        }
        Apply apply = new Apply(family == 6 ? Op.SET_IPV6 : Op.SET_IPV4, target.ifIndex(), target.ifGuid(), family,
                entry.substring(0, slash), family == 4 ? gateway : "", prefix, LIFETIME_INFINITE,
                LIFETIME_INFINITE, List.of(), "", false);
        if (family == 4 && (gateway == null || gateway.isBlank())) {
            InetAddress address = IpTools.parseIp(apply.address());
            return address instanceof Inet4Address && prefix > 0 && prefix <= 32 ? apply : null;
        }
        return validate(apply) == null ? apply : null;
    }

    private static String staticV4(Snapshot snapshot) {
        if (snapshot == null) return null;
        Target target = new Target(snapshot.ifIndex(), snapshot.ifGuid());
        for (String entry: snapshot.v4()) {
            if (entryApply(target, 4, entry, snapshot.gatewayV4()) != null) return entry;
        }
        return null;
    }

    private static Served served(Status status, String detail) {
        return new Served(status, (detail == null ? "" : detail).getBytes(StandardCharsets.UTF_8));
    }

    private static Served served(Status status, byte[] payload) {
        return new Served(status, payload == null ? new byte[0] : payload);
    }

    private static byte[] resultPayload(ApplyResult result) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", (long) result.win32());
        body.put("reason", result.reason() == null ? "" : result.reason());
        return Json.write(body).getBytes(StandardCharsets.UTF_8);
    }

    private static String responseReason(HelperProtocol.Response response) {
        if (response == null) return "el asistente cerró la conexión inesperadamente";
        if (response.payload() == null || response.payload().length == 0) return response.status().name();
        String text = new String(response.payload(), StandardCharsets.UTF_8);
        Map<String, Object> body = Json.object(text);
        String reason = body == null ? text : Json.str(body, "reason");
        return reason == null || reason.isBlank() ? response.status().name() : reason;
    }

    private static boolean boundedLifetime(long v) {
        return v >= 0 && v <= LIFETIME_INFINITE;
    }

    private static Op opOf(String name) {
        if (name == null) return null;
        try {
            return Op.valueOf(name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static long lng(Map<String, Object> m, String key) {
        return m.get(key) instanceof Long l ? l : 0L;
    }

    // UNE UNA LISTA CON COMAS (LISTA NULA O VACIA -> CADENA VACIA)
    private static String join(List<String> list) {
        return list == null || list.isEmpty() ? "" : String.join(",", list);
    }

    // PARTE UNA CADENA POR COMAS DESCARTANDO VACIOS; NUNCA null
    private static List<String> split(String s) {
        List<String> out = new ArrayList<>();
        if (s == null || s.isBlank()) return out;
        for (String p: s.split(",")) {
            String t = p.trim();
            if (!t.isEmpty()) out.add(t);
        }
        return out;
    }

    // GUID {8-4-4-4-12} -> 16 BYTES EN MEMORIA (Data1 int, Data2/Data3 short, Data4[8] EN ORDEN DE ESCRITURA)
    private static void fillGuid(MemorySegment g, String guid) {
        String h = guid.replace("{", "").replace("}", "");
        String[] p = h.split("-");
        g.set(JAVA_INT, 0, (int) Long.parseLong(p[0], 16));
        g.set(JAVA_SHORT, 4, (short) Integer.parseInt(p[1], 16));
        g.set(JAVA_SHORT, 6, (short) Integer.parseInt(p[2], 16));
        byte[] tail = new byte[8];
        for (int i = 0; i < 2; i++) tail[i] = (byte) Integer.parseInt(p[3].substring(i * 2, i * 2 + 2), 16);
        for (int i = 0; i < 6; i++) tail[2 + i] = (byte) Integer.parseInt(p[4].substring(i * 2, i * 2 + 2), 16);
        MemorySegment.copy(tail, 0, g, JAVA_BYTE, 8, 8);
    }

    private static int orFirst(int acc, int code) {
        return acc != 0 ? acc : code;
    }

    private static void localFree(MemorySegment p) {
        if (p == null || p.address() == 0 || LOCAL_FREE == null) return;
        try {
            MemorySegment ignored = (MemorySegment) LOCAL_FREE.invokeExact(p);
        } catch (Throwable t) {
            LOGGER.debug(IT, "LocalFree fallo", t);
        }
    }

}
