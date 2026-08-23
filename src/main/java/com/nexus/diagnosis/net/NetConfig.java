package com.nexus.diagnosis.net;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpUnicast;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Status;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.Privilege;
import com.nexus.diagnosis.win.Registry;
import com.nexus.diagnosis.win.WinTools;

import static com.nexus.diagnosis.win.Registry.HKLM;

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
        private Desc() {}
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

    private NetConfig() {}

    // ===================== MODELO DE DATOS DE LA RUTA DE ESCRITURA =====================

    /**
     * Peticion de aplicacion de una sola operacion {@code SET_*}. El opcode elige que campos se leen: familia,
     * direccion, prefijo y lifetimes para las de direccion; la lista de DNS para {@code SET_DNS}; el nombre para
     * {@code SET_NAME}. {@code ifIndex} identifica el adaptador para las tablas de direccion; {@code ifGuid}
     * (formato {@code {8-4-4-4-12}}) nombra la instantanea de reversion y la interfaz de {@code SetInterfaceDnsSettings}.
     */
    public record Apply(Op op, int ifIndex, String ifGuid, int family, String address, String gatewayV4, int prefixLen,
                        long validLifetime, long preferredLifetime, List<String> dns, String name) {
        public Apply {
            dns = dns == null ? List.of() : List.copyOf(dns);
        }
    }

    /** Adaptador local que delimita una transaccion de configuracion. */
    public record Target(int ifIndex, String ifGuid) {}

    /**
     * Instantanea del estado del adaptador previa a cualquier escritura: direcciones v4/v6 (cada una {@code ip/prefijo}),
     * servidores DNS por familia y nombre de equipo. Es la memoria de reversion; se serializa firmada y se relee
     * revalidando campo a campo, nunca se aplica a ciegas.
     */
    public record Snapshot(String ifGuid, int ifIndex, String name, boolean dhcpV4Enabled,
                           boolean dnsDhcpV4Enabled, String gatewayV4, String gatewayV6,
                           List<String> v4, List<String> v6, List<String> dnsV4, List<String> dnsV6,
                           List<String> introducedV4, List<String> introducedV6) {
        public Snapshot {
            v4 = copy(v4);
            v6 = copy(v6);
            dnsV4 = copy(dnsV4);
            dnsV6 = copy(dnsV6);
            introducedV4 = copy(introducedV4);
            introducedV6 = copy(introducedV6);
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
    public record DhcpPlan(int ifIndex, String ifGuid, boolean staticRemoved, List<String> preservedDns, boolean dnsReset) {}

    /** Resultado de una operacion de escritura: exito, codigo Win32 exacto y motivo de rechazo cuando falla. */
    public record ApplyResult(Op op, boolean ok, int win32, String reason) {}

    /** Resultado agregado de una transaccion elevada Nexus. */
    public record BatchResult(List<ApplyResult> results, boolean committed, boolean reverted, String reason) {
        public BatchResult {
            results = results == null ? List.of() : List.copyOf(results);
            reason = reason == null ? "" : reason;
        }
    }

    /** Respuesta ya enmarcada para el {@link Helper}: estado del protocolo y payload acotado. */
    public record Served(Status status, byte[] payload) {}

    /** Indica si los bindings de escritura quedaron enlazados y las llamadas nativas son invocables. */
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
                split(Json.str(m, "dns")), Json.str(m, "name"));
    }

    /** Serializa el adaptador objetivo para BEGIN/COMMIT/REVERT/RESTORE_CONFIG. */
    public static byte[] encode(Target target) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ifIndex", target == null ? 0L : (long) target.ifIndex());
        m.put("ifGuid", target == null || target.ifGuid() == null ? "" : target.ifGuid());
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    /** Decodifica y valida la identidad local de un adaptador. */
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
        if (!validGuid(a.ifGuid())) return "ifGuid invalido";
        return switch (a.op()) {
            case SET_IPV4 -> validAddressOp(a, 4);
            case SET_IPV6 -> validAddressOp(a, 6);
            case SET_DNS -> validDnsList(a.dns());
            case SET_NAME -> IpTools.validHostName(a.name());
            case ADAPTER_BOUNCE, TO_DHCP -> a.ifIndex() > 0 ? null : "ifIndex fuera de rango";
            default -> "operacion no es de escritura";
        };
    }

    // ifIndex EN RANGO, FAMILIA COINCIDENTE, DIRECCION ASIGNABLE, PREFIJO EN RANGO Y LIFETIMES ACOTADOS
    private static String validAddressOp(Apply a, int fam) {
        if (a.ifIndex() <= 0) return "ifIndex fuera de rango";
        if (a.family() != fam) return "familia no coincide con la operacion";
        InetAddress ia = IpTools.parseIp(a.address());
        if (ia == null) return "direccion no es un literal valido";
        boolean v6 = ia instanceof Inet6Address;
        if ((fam == 6) != v6) return "familia de la direccion no coincide";
        if (ia.isAnyLocalAddress() || ia.isLoopbackAddress() || ia.isMulticastAddress()) return "direccion no asignable";
        int max = fam == 6 ? 128 : 32;
        if (a.prefixLen() < 1 || a.prefixLen() > max) return "prefijo fuera de rango";
        if (!boundedLifetime(a.validLifetime()) || !boundedLifetime(a.preferredLifetime())) return "lifetime fuera de rango";
        if (a.preferredLifetime() > a.validLifetime()) return "preferred mayor que valid";
        if (fam == 4) {
            InetAddress gateway = IpTools.parseIp(a.gatewayV4());
            if (!(gateway instanceof Inet4Address) || gateway.isAnyLocalAddress() || gateway.isLoopbackAddress()
                    || gateway.isMulticastAddress()) return "gateway IPv4 invalido";
            if ((IpTools.v4Int(a.address()) & IpTools.maskOf(a.prefixLen()))
                    != (IpTools.v4Int(a.gatewayV4()) & IpTools.maskOf(a.prefixLen())))
                return "gateway IPv4 fuera del prefijo asignado";
        } else if (a.gatewayV4() != null && !a.gatewayV4().isBlank()) {
            return "gateway IPv4 no corresponde a SET_IPV6";
        }
        return null;
    }

    // LISTA DE DNS: 1..MAX_DNS SERVIDORES, CADA UNO UN LITERAL IP BIEN FORMADO (v4 O v6, GLOBAL AL ADAPTADOR)
    private static String validDnsList(List<String> dns) {
        if (dns == null || dns.isEmpty()) return "lista de DNS vacia";
        if (dns.size() > MAX_DNS) return "demasiados servidores DNS";
        for (String s: dns) if (IpTools.parseIp(s) == null) return "servidor DNS invalido: " + s;
        return null;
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

    /** Valida la forma de un objetivo sin consultar el sistema. */
    public static boolean validTarget(Target target) {
        return target != null && target.ifIndex() > 0 && validGuid(target.ifGuid());
    }

    /** Exige que todas las operaciones de un lote pertenezcan al mismo adaptador local. */
    public static boolean targetMatches(Target target, Apply apply) {
        return validTarget(target) && apply != null && apply.ifIndex() == target.ifIndex()
                && target.ifGuid().equalsIgnoreCase(apply.ifGuid());
    }

    /** Obtiene el objetivo unico de un lote ya formado, o null si mezcla adaptadores. */
    public static Target targetOf(List<Apply> applies) {
        if (applies == null || applies.isEmpty() || applies.getFirst() == null) return null;
        Target target = new Target(applies.getFirst().ifIndex(), applies.getFirst().ifGuid());
        if (!validTarget(target)) return null;
        for (Apply apply: applies) if (!targetMatches(target, apply)) return null;
        return target;
    }

    /** Comprueba que el ifIndex pertenece a un adaptador real de la familia dada; lectura de solo lectura via {@link Iphlp}. */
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

    /** Directorio de instantaneas y clave HMAC bajo {@code %ProgramData%\Nexus} (ACL de administrador, NO %TEMP%). */
    public static Path snapshotDir() {
        String pd = System.getenv("ProgramData");
        return Path.of(pd == null || pd.isBlank() ? "C:\\ProgramData" : pd, "Nexus");
    }

    // CUERPO DE LA INSTANTANEA EN JSON PLANO (LISTAS UNIDAS POR COMAS); ES LO QUE SE FIRMA
    static String bodyJson(Snapshot s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("v", 2L);
        m.put("ifGuid", s.ifGuid());
        m.put("ifIndex", (long) s.ifIndex());
        m.put("name", s.name() == null ? "" : s.name());
        m.put("dhcpV4Enabled", s.dhcpV4Enabled());
        m.put("dnsDhcpV4Enabled", s.dnsDhcpV4Enabled());
        m.put("gatewayV4", s.gatewayV4() == null ? "" : s.gatewayV4());
        m.put("gatewayV6", s.gatewayV6() == null ? "" : s.gatewayV6());
        m.put("v4", join(s.v4()));
        m.put("v6", join(s.v6()));
        m.put("dnsV4", join(s.dnsV4()));
        m.put("dnsV6", join(s.dnsV6()));
        m.put("introducedV4", join(s.introducedV4()));
        m.put("introducedV6", join(s.introducedV6()));
        return Json.write(m);
    }

    // RECONSTRUYE UNA Snapshot DE UN CUERPO JSON; null SI FALTA EL ifGuid O EL JSON ES INVALIDO
    static Snapshot parseBody(String body) {
        Map<String, Object> m = Json.object(body);
        if (m == null) return null;
        if (!(m.get("v") instanceof Long version) || version != 2L
                || !(m.get("dhcpV4Enabled") instanceof Boolean)
                || !(m.get("dnsDhcpV4Enabled") instanceof Boolean)) return null;
        String guid = Json.str(m, "ifGuid");
        if (guid == null) return null;
        return new Snapshot(guid, (int) lng(m, "ifIndex"), Json.str(m, "name"),
                Json.bool(m, "dhcpV4Enabled"), Json.bool(m, "dnsDhcpV4Enabled"),
                Json.str(m, "gatewayV4"), Json.str(m, "gatewayV6"),
                split(Json.str(m, "v4")), split(Json.str(m, "v6")),
                split(Json.str(m, "dnsV4")), split(Json.str(m, "dnsV6")),
                split(Json.str(m, "introducedV4")), split(Json.str(m, "introducedV6")));
    }

    // SOBRE FIRMADO: {v, mac, body} DONDE mac = HMAC-SHA256(clave, bytes DEL body). SE FIRMA LA CADENA EXACTA, SIN CANONIZAR
    static String envelope(Snapshot s, byte[] key) {
        String body = bodyJson(s);
        byte[] mac = Hmac.sha256(key, body.getBytes(StandardCharsets.UTF_8));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("v", 2L);
        out.put("mac", mac == null ? "" : Hex.hex(mac));
        out.put("body", body);
        return Json.write(out);
    }

    // VERIFICA EL SOBRE Y DEVUELVE LA Snapshot, O null SI LA MAC NO CUADRA (FICHERO EDITADO) O ESTA MALFORMADO
    static Snapshot readVerified(String fileText, byte[] key) {
        Map<String, Object> out = Json.object(fileText);
        if (out == null) return null;
        if (!(out.get("v") instanceof Long version) || version != 2L) return null;
        String macHex = Json.str(out, "mac"), body = Json.str(out, "body");
        if (macHex == null || body == null) return null;
        byte[] expected = Hmac.sha256(key, body.getBytes(StandardCharsets.UTF_8));
        byte[] got = Hex.unhex(macHex);
        // MessageDigest.isEqual COMPARA EN TIEMPO CONSTANTE; UNA MAC QUE NO CUADRA = FICHERO ADULTERADO, SE RECHAZA
        if (expected == null || got == null || !MessageDigest.isEqual(expected, got)) return null;
        return parseBody(body);
    }

    /** Escribe la instantanea firmada en {@code dir/revert-<ifguid>.json}; valida el ifGuid contra traversal antes. */
    public static Path writeSnapshot(Path dir, Snapshot s, byte[] key) throws IOException {
        if (!validGuid(s.ifGuid())) throw new IOException("ifGuid invalido para la instantanea");
        Files.createDirectories(dir);
        Path file = dir.resolve("revert-" + s.ifGuid() + ".json");
        Files.writeString(file, envelope(s, key), StandardCharsets.UTF_8);
        return file;
    }

    /** Relee y verifica la instantanea de un ifGuid; null si no existe, esta adulterada o el ifGuid es invalido. */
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
        List<String> dns = new ArrayList<>(s.dnsV4());
        dns.addAll(s.dnsV6());
        if (!dns.isEmpty()) {
            Apply d = new Apply(Op.SET_DNS, s.ifIndex(), s.ifGuid(), 0, "", "", 0, 0, 0, dns, "");
            if (validate(d) != null) return null;
            plan.add(d);
        }
        if (s.name() != null && !s.name().isEmpty()) {
            Apply n = new Apply(Op.SET_NAME, s.ifIndex(), s.ifGuid(), 0, "", "", 0, 0, 0, null, s.name());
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
                    LIFETIME_INFINITE, LIFETIME_INFINITE, null, "");
            if (validate(a) != null) return false;   // RECHAZA TODA LA REVERSION SI UNA ENTRADA ES INVALIDA
            plan.add(a);
        }
        return true;
    }

    // ===================== TRANSACCION ELEVADA: UNA INSTANTANEA, SET_* Y COMMIT/ROLLBACK =====================

    interface Backend {
        Snapshot snapshot(Target target);
        boolean persist(Snapshot snapshot);
        ApplyResult apply(Target target, Apply apply);
        ApplyResult restore(Snapshot snapshot, List<Apply> applied);
    }

    static record Begin(ConfigTransaction transaction, String reason) {}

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
                return new ApplyResult(apply.op(), false, 0, invalid + "; rollback " + rollbackWord());
            }
            ApplyResult result = backend.apply(target, apply);
            if (result.ok()) {
                applied.add(apply);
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

        synchronized boolean committed() { return committed; }
        synchronized boolean reverted() { return reverted; }
        synchronized String reason() { return reason; }
        Target target() { return target; }

        private boolean expired() {
            return System.nanoTime() - deadline >= 0;
        }

        private void rollbackLocked(String why) {
            ApplyResult restored = backend.restore(snapshot, List.copyOf(applied));
            reverted = restored.ok();
            reason = why + "; rollback " + (reverted ? "completado" : "fallido: " + restored.reason());
        }

        private String rollbackWord() {
            return reverted ? "completado" : "fallido";
        }
    }

    static Begin begin(Target target) {
        if (!validTarget(target)) return new Begin(null, "objetivo invalido");
        if (!Privilege.elevated()) return new Begin(null, "helper no elevado");
        if (!available()) return new Begin(null, "bindings de configuracion ausentes");
        Path dir = secureDir();
        if (dir == null) return new Begin(null, "directorio de reversion no protegido (fail-closed)");
        byte[] key = loadOrCreateKey(dir);
        if (key == null) return new Begin(null, "sin clave de reversion");
        return begin(target, new RealBackend(dir, key), CONFIG_WATCHDOG_MS);
    }

    static Begin begin(Target target, Backend backend, long watchdogMs) {
        if (!validTarget(target) || backend == null || watchdogMs <= 0) return new Begin(null, "inicio invalido");
        Snapshot snapshot = backend.snapshot(target);
        if (snapshot == null || !snapshotMatches(target, snapshot)) return new Begin(null, "no se pudo capturar el adaptador");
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
        if (!validTarget(target)) return served(Status.BAD_REQUEST, "objetivo invalido");
        if (!Privilege.elevated()) return served(Status.REQUIRES_ELEVATION, "helper no elevado");
        Path dir = secureDir();
        if (dir == null) return served(Status.ERROR, "directorio de reversion no protegido");
        byte[] key = loadOrCreateKey(dir);
        if (key == null) return served(Status.ERROR, "sin clave de reversion");
        Snapshot snapshot = retarget(readSnapshot(dir, target.ifGuid(), key), target);
        if (!snapshotMatches(target, snapshot)) return served(Status.BAD_REQUEST, "instantanea ausente o de otro adaptador");
        ApplyResult result = new RealBackend(dir, key).restore(snapshot, List.of());
        return served(result.ok() ? Status.OK : Status.ERROR, resultPayload(result));
    }

    private static final class RealBackend implements Backend {
        private final Path dir;
        private final byte[] key;

        private RealBackend(Path dir, byte[] key) {
            this.dir = dir;
            this.key = key;
        }

        @Override public Snapshot snapshot(Target target) {
            return snapshotNow(target);
        }

        @Override public boolean persist(Snapshot snapshot) {
            try {
                writeSnapshot(dir, snapshot, key);
                return true;
            } catch (IOException e) {
                LOGGER.warn(IT, "no se pudo persistir la instantanea de {}", snapshot.ifGuid(), e);
                return false;
            }
        }

        @Override public ApplyResult apply(Target target, Apply apply) {
            return executeRaw(target, apply);
        }

        @Override public ApplyResult restore(Snapshot snapshot, List<Apply> applied) {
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
        return new Snapshot(adapter.guid(), target.ifIndex(), name == null ? "" : name, adapter.dhcpV4Enabled(),
                staticDns == null || staticDns.isBlank(), adapter.gatewayV4(), adapter.gatewayV6(), v4, v6,
                adapter.dnsV4(), adapter.dnsV6(), List.of(), List.of());
    }

    // ===================== LLAMADAS NATIVAS DE ESCRITURA (COMPILADAS; INVOCABLES SOLO ELEVADO) =====================

    private static ApplyResult executeRaw(Target target, Apply requested) {
        if (!Privilege.elevated()) return new ApplyResult(requested.op(), false, 0, "helper no elevado");
        IphlpAdapter adapter = adapter(target);
        if (adapter == null) return new ApplyResult(requested.op(), false, 0, "objetivo no pertenece a un adaptador real");
        if (requested.op() == Op.SET_IPV4 && !dadEnabled(target.ifIndex()))
            return new ApplyResult(requested.op(), false, 0, "DAD IPv4 no disponible o deshabilitado");
        Apply apply = requested.op() == Op.SET_IPV6 && adapter.ipv6IfIndex() > 0
                ? new Apply(requested.op(), adapter.ipv6IfIndex(), requested.ifGuid(), requested.family(),
                requested.address(), requested.gatewayV4(), requested.prefixLen(), requested.validLifetime(),
                requested.preferredLifetime(), requested.dns(), requested.name()) : requested;
        int code = switch (apply.op()) {
            case SET_IPV4 -> runNetsh(staticIpv4Command(apply));
            case SET_IPV6 -> unicast(apply, false);
            case SET_DNS -> dns(apply.ifGuid(), apply.dns());
            case SET_NAME -> name(apply.name());
            case ADAPTER_BOUNCE -> bounce(target.ifIndex());
            case TO_DHCP -> orFirst(runNetsh(dhcpIpv4Command(target)),
                    orFirst(runNetsh(dhcpDnsCommand(target, false)), runNetsh(dhcpDnsCommand(target, true))));
            default -> -1;
        };
        if (code == 0 && apply.op() == Op.SET_IPV4) {
            ApplyResult dad = verifyDad(target, apply);
            if (dad != null) return dad;
        }
        String detail = code == 0 && apply.op() == Op.SET_NAME ? "aplicado; reinicio requerido"
                : code == 0 ? "aplicado" : "codigo de escritura " + code;
        return new ApplyResult(requested.op(), code == 0, code, detail);
    }

    // DAD DEBE ESTAR ACTIVO ANTES DE ESCRIBIR; SI WINDOWS LO DESHABILITO, "PREFERRED" NO PRUEBA NADA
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
            if (current != null) for (IphlpUnicast address: current.unicastV4()) {
                if (!apply.address().equals(address.ip())) continue;
                if (address.duplicate())
                    return new ApplyResult(apply.op(), false, 52, "Windows detecto la IPv4 duplicada");
                if (address.dadState() == 4) return null;
                if (address.dadState() == 3)
                    return new ApplyResult(apply.op(), false, 1168, "la IPv4 quedo obsoleta durante DAD");
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return new ApplyResult(apply.op(), false, ERROR_TIMEOUT, "espera DAD interrumpida");
            }
        }
        return new ApplyResult(apply.op(), false, ERROR_TIMEOUT, "Windows no confirmo la IPv4 mediante DAD");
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
        List<String> introducedV6 = new ArrayList<>(snapshot.introducedV6());
        if (applied != null) for (Apply apply: applied) {
            if (apply != null && apply.op() == Op.SET_IPV6) {
                String entry = apply.address() + '/' + apply.prefixLen();
                if (!snapshot.v6().contains(entry) && !introducedV6.contains(entry)) introducedV6.add(entry);
            }
        }
        int v6Index = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : target.ifIndex();
        for (String entry: introducedV6) worst = orFirst(worst, deleteEntry(v6Index, 6, entry));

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

        List<String> servers = new ArrayList<>(snapshot.dnsV4());
        servers.addAll(snapshot.dnsV6());
        if (snapshot.dnsDhcpV4Enabled()) {
            worst = orFirst(worst, runNetsh(dhcpDnsCommand(target, false)));
            worst = orFirst(worst, runNetsh(dhcpDnsCommand(target, true)));
        }
        else if (!servers.isEmpty()) worst = orFirst(worst, dns(snapshot.ifGuid(), servers));
        if (snapshot.name() != null && !snapshot.name().isBlank()) worst = orFirst(worst, name(snapshot.name()));
        return new ApplyResult(Op.REVERT_CONFIG, worst == 0, worst,
                worst == 0 ? "configuracion anterior restaurada" : "rollback fallo con codigo " + worst);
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

    // SetInterfaceDnsSettings POR FAMILIA: v4 CON NAMESERVER, v6 CON NAMESERVER|IPV6. AMONTONAR AMBAS EN UNA SOLA LISTA
    // Y UN FLAG 0x1 HARIA QUE LA API IGNORE NameServer Y DEVUELVA EXITO SIN APLICAR NADA (LA CLASE DEL FALLO WFP-C1)
    private static int dns(String guid, List<String> servers) {
        List<String> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        for (String s: servers) {
            InetAddress ia = IpTools.parseIp(s);
            if (ia == null) continue;
            (ia instanceof Inet6Address ? v6 : v4).add(s);
        }
        int worst = 0;
        if (!v4.isEmpty()) worst = orFirst(worst, setDnsFamily(guid, v4, false));
        if (!v6.isEmpty()) worst = orFirst(worst, setDnsFamily(guid, v6, true));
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
                entry.substring(0, slash), "", prefix, LIFETIME_INFINITE, LIFETIME_INFINITE, null, "");
        return unicast(a, true);
    }

    // ===================== ORQUESTACION DEL PADRE: UN UAC Y LA MISMA TUBERIA DURANTE EL WATCHDOG =====================

    /**
     * Aplica un lote con una sola elevacion. Tras las escrituras ejecuta {@code afterApplied} y conserva la tuberia
     * elevada hasta que {@code rehomed} confirme el nuevo camino; sin confirmacion ordena rollback antes de 20 segundos.
     */
    public static BatchResult applyViaHelper(List<Apply> reqs, Runnable afterApplied, CountDownLatch rehomed) {
        if (reqs == null || reqs.isEmpty()) return new BatchResult(List.of(), false, false, "lote vacio");
        Target target = targetOf(reqs);
        if (target == null) return failBatch(reqs, 0, "el lote mezcla adaptadores o el objetivo es invalido");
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
                        reasons[i] != null ? reasons[i] : "lote rechazado: otra operacion es invalida"));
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

    /** Restaura manualmente la ultima instantanea firmada del adaptador mediante una sola elevacion. */
    public static BatchResult revertViaHelper(Target target) {
        if (!validTarget(target)) return new BatchResult(List.of(), false, false, "objetivo invalido");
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
            case UNAVAILABLE_IN_DEV -> new BatchResult(List.of(), false, false, "elevacion no disponible en desarrollo");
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
                        "afterApplied fallo: " + e.getMessage());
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
                return new BatchResult(out, false, false, "espera interrumpida; helper cerrara con rollback");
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
        if (r == null) return new ApplyResult(req.op(), false, 0, "EOF del helper");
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

    private static Snapshot journal(Snapshot snapshot, List<Apply> applied) {
        List<String> v4 = new ArrayList<>(snapshot.introducedV4());
        List<String> v6 = new ArrayList<>(snapshot.introducedV6());
        for (Apply apply: applied) {
            if (apply.op() != Op.SET_IPV4 && apply.op() != Op.SET_IPV6) continue;
            String entry = apply.address() + '/' + apply.prefixLen();
            List<String> original = apply.op() == Op.SET_IPV4 ? snapshot.v4() : snapshot.v6();
            List<String> introduced = apply.op() == Op.SET_IPV4 ? v4 : v6;
            if (!original.contains(entry) && !introduced.contains(entry)) introduced.add(entry);
        }
        return new Snapshot(snapshot.ifGuid(), snapshot.ifIndex(), snapshot.name(), snapshot.dhcpV4Enabled(),
                snapshot.dnsDhcpV4Enabled(), snapshot.gatewayV4(), snapshot.gatewayV6(), snapshot.v4(), snapshot.v6(),
                snapshot.dnsV4(), snapshot.dnsV6(), v4, v6);
    }

    static Snapshot retarget(Snapshot snapshot, Target target) {
        if (snapshot == null || !validTarget(target) || !target.ifGuid().equalsIgnoreCase(snapshot.ifGuid())) return null;
        if (snapshot.ifIndex() == target.ifIndex()) return snapshot;
        return new Snapshot(snapshot.ifGuid(), target.ifIndex(), snapshot.name(), snapshot.dhcpV4Enabled(),
                snapshot.dnsDhcpV4Enabled(), snapshot.gatewayV4(), snapshot.gatewayV6(), snapshot.v4(), snapshot.v6(),
                snapshot.dnsV4(), snapshot.dnsV6(), snapshot.introducedV4(), snapshot.introducedV6());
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
        List<String> servers = new ArrayList<>(snapshot.dnsV4());
        servers.addAll(snapshot.dnsV6());
        if (!servers.isEmpty() && validDnsList(servers) != null) return false;
        return snapshot.name() == null || snapshot.name().isBlank() || IpTools.validHostName(snapshot.name()) == null;
    }

    private static IphlpAdapter adapter(Target target) {
        if (!validTarget(target)) return null;
        for (IphlpAdapter adapter: Iphlp.adapters()) {
            if (adapter.ifIndex() == target.ifIndex() && target.ifGuid().equalsIgnoreCase(adapter.guid())) return adapter;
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
                LIFETIME_INFINITE, List.of(), "");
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
        if (response == null) return "EOF del helper";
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
