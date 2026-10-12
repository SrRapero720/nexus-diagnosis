package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.helper.HelperProtocol.Op;
import mx.nexus.diagnosis.helper.HelperProtocol.Status;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Adapter.Target;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.helper.Elevated;
import mx.nexus.diagnosis.helper.HelperPipe;
import mx.nexus.diagnosis.helper.HelperProtocol;
import mx.nexus.diagnosis.support.Hex;
import mx.nexus.diagnosis.support.Hmac;
import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Registry;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.IntSupplier;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.nativebridge.Registry.HKLM;
import static java.lang.foreign.ValueLayout.*;

// RUTA PRIVILEGIADA DE CONFIGURACION: EL HELPER ELEVADO EJECUTA OPERACIONES SET_* SOBRE DIRECCION, GATEWAY, DHCP, DNS Y NOMBRE.
// CADA ESCRITURA VALIDA CAMPOS Y GUARDA INSTANTANEA HMAC PARA REVERSION; PADRE Y HELPER COMPARTEN CODEC Y VALIDACION.
@SuppressWarnings("restricted")
public final class NetConfig {
    private static final Marker IT = MarkerManager.getMarker(NetConfig.class.getSimpleName());

    private static final int AF_INET = 2;
    // COMPUTER_NAME_FORMAT.ComputerNamePhysicalDnsHostname; SetComputerNameExW SURTE EFECTO AL REINICIAR
    private static final int COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME = 5;
    // DNS_INTERFACE_SETTINGS VERSION 1 CON flags POR FAMILIA (offsetof DEL SDK): NAMESERVER ES 0x0002 Y 0x0001 ES IPV6.
    // CON 0x1 SetInterfaceDnsSettings IGNORA NameServer Y FINGE EXITO
    private static final int DNS_INTERFACE_SETTINGS_VERSION1 = 1;
    private static final long DNS_SETTING_NAMESERVER = 0x0002L, DNS_SETTING_IPV6 = 0x0001L;
    // MIB_IF_ADMIN_STATUS: EL REBOTE ADMINISTRATIVO BAJA Y SUBE LA INTERFAZ (VENTANA DE COORDINACION, NO RESET DURO)
    private static final int IF_ADMIN_UP = 1, IF_ADMIN_DOWN = 2;
    // LIFETIME INFINITO DE UNA DIRECCION ESTATICA (0xFFFFFFFF); EL DEFAULT DE InitializeUnicastIpAddressEntry
    public static final long LIFETIME_INFINITE = 0xFFFFFFFFL;

    // COTAS DE VALIDACION: LISTA DE DNS ACOTADA Y NOMBRE NetBIOS DE 15 CARACTERES
    public static final int MAX_DNS = 8;
    public static final long CONFIG_WATCHDOG_MS = 30_000;
    private static final long PROCESS_TIMEOUT_MS = 10_000;
    private static final int ERROR_TIMEOUT = 1460;

    // MIB_IFROW (IPv4 MIB CLASICO): wszName[256]@0 (512 BYTES), dwIndex@512, dwAdminStatus@540. SE SOBREASIGNA
    // A 1024 PARA NO LEER FUERA; SetIfEntry/GetIfEntry SOLO TOCAN SUS CAMPOS FIJOS
    private static final long IFROW_ALLOC = 1024, OFF_IFROW_INDEX = 512, OFF_IFROW_ADMIN = 540;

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
        // GUID x64 POR VALOR: EL LAYOUT PERTENECE AL DESCRIPTOR Y NO INICIALIZA LOS BINDINGS EXTERIORES.
        private static final StructLayout GUID_LAYOUT = MemoryLayout.structLayout(
                JAVA_INT.withName("Data1"), JAVA_SHORT.withName("Data2"), JAVA_SHORT.withName("Data3"),
                MemoryLayout.sequenceLayout(8, JAVA_BYTE).withName("Data4"));

        // GetIfEntry / SetIfEntry(PMIB_IFROW) -> DWORD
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
    private static final MethodHandle SET_DNS_H, SET_NAME_H,
            GET_IF, SET_IF, CREATE_DIR, STR_TO_SD, LOCAL_FREE, GET_SEC_INFO, SID_TO_STR;

    static {
        MethodHandle setDns = null, setName = null,
                getIf = null, setIf = null, createDir = null, strToSd = null, localFree = null,
                getSecInfo = null, sidToStr = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            setDns = LINKER.downcallHandle(ip.findOrThrow("SetInterfaceDnsSettings"), Desc.SET_DNS);
            getIf = LINKER.downcallHandle(ip.findOrThrow("GetIfEntry"), Desc.ROW_OP);
            setIf = LINKER.downcallHandle(ip.findOrThrow("SetIfEntry"), Desc.ROW_OP);
            setName = LINKER.downcallHandle(k32.findOrThrow("SetComputerNameExW"), Desc.SET_NAME);
            createDir = LINKER.downcallHandle(k32.findOrThrow("CreateDirectoryW"), Desc.CREATE_DIR);
            localFree = LINKER.downcallHandle(k32.findOrThrow("LocalFree"), Desc.LOCAL_FREE);
            strToSd = LINKER.downcallHandle(adv.findOrThrow("ConvertStringSecurityDescriptorToSecurityDescriptorW"), Desc.STR_TO_SD);
            getSecInfo = LINKER.downcallHandle(adv.findOrThrow("GetNamedSecurityInfoW"), Desc.GET_SEC_INFO);
            sidToStr = LINKER.downcallHandle(adv.findOrThrow("ConvertSidToStringSidW"), Desc.SID_TO_STR);
            LOGGER.info(IT, "Native net-config write path bound (iphlpapi DNS/if + kernel32 name/dir + advapi32 SD/owner)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native net-config write path unavailable: {}", t.toString());
        }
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

    // PETICION SET_*: OP, FAMILIA, DIRECCION, PREFIJO, LIFETIMES, DNS O NOMBRE; IFINDEX/IFGUID IDENTIFICAN ADAPTADOR E
    // INSTANTANEA Y ENABLED LA PRIVACIDAD IPV6. LAS IP SON TIPADAS (null SI NO SE USAN); WINDOWS RECIBE SU TEXTO CANONICO
    public record Apply(Op op, int ifIndex, String ifGuid, int family, Ip address, Ip gatewayV4, int prefixLen,
                        long validLifetime, long preferredLifetime, List<Ip> dns, String name, boolean enabled) {
        public Apply {
            dns = dns == null ? List.of() : List.copyOf(dns);
        }
    }

    // INSTANTANEA PREVIA DEL ADAPTADOR, FIRMADA PARA REVERSION Y REVALIDADA CAMPO A CAMPO. LAS DIRECCIONES SON
    // AssignedIp.of (SIN DAD NI ORIGEN) PARA QUE UNA CAPTURA Y UNA PETICION DE LA MISMA ASIGNACION SEAN IGUALES
    public record Snapshot(String ifGuid, int ifIndex, String name, boolean dhcpV4Enabled,
                           boolean dnsDhcpV4Enabled, boolean dnsDhcpV6Enabled,
                           boolean temporaryAddressesActiveEnabled, boolean temporaryAddressesActiveKnown,
                           boolean temporaryAddressesPersistentEnabled, boolean temporaryAddressesPersistentKnown,
                           Ip gatewayV4, Ip gatewayV6, int gatewayV6Metric, Ip introducedGatewayV6,
                           List<AssignedIp> v4, List<AssignedIp> v6, List<Ip> dnsV4, List<Ip> dnsV6,
                           List<AssignedIp> introducedV4, List<AssignedIp> introducedV6,
                           List<AssignedIp> introducedTemporaryV6) {
        public Snapshot {
            v4 = copy(v4);
            v6 = copy(v6);
            dnsV4 = copy(dnsV4);
            dnsV6 = copy(dnsV6);
            introducedV4 = copy(introducedV4);
            introducedV6 = copy(introducedV6);
            introducedTemporaryV6 = copy(introducedTemporaryV6);
        }

        private static <T> List<T> copy(List<T> values) {
            return values == null ? List.of() : List.copyOf(values);
        }
    }

    // RESULTADO DE UNA OPERACION DE ESCRITURA: EXITO, CODIGO WIN32 EXACTO Y MOTIVO DE RECHAZO CUANDO FALLA.
    public record ApplyResult(Op op, boolean ok, int win32, String reason) {}

    // ESTADO DE PRIVACIDAD IPV6 EN AMBOS STORES; CUALQUIER DESCONOCIDO BLOQUEA UNA ESCRITURA PARA PRESERVAR ROLLBACK EXACTO.
    public record TemporaryAddressState(boolean activeKnown, boolean activeEnabled,
                                        boolean persistentKnown, boolean persistentEnabled) {}

    // RESULTADO AGREGADO DE UNA TRANSACCION ELEVADA NEXUS.
    public record BatchResult(List<ApplyResult> results, boolean committed, boolean reverted, String reason) {
        public BatchResult {
            results = results == null ? List.of() : List.copyOf(results);
            reason = reason == null ? "" : reason;
        }
    }

    // RESPUESTA YA ENMARCADA PARA EL HELPER: ESTADO DEL PROTOCOLO Y PAYLOAD ACOTADO.
    public record Served(Status status, byte[] payload) {}

    // INDICA SI LOS BINDINGS DE ESCRITURA QUEDARON ENLAZADOS Y LAS LLAMADAS NATIVAS SON INVOCABLES.
    public static boolean available() {
        return SET_DNS_H != null && SET_NAME_H != null && GET_IF != null && SET_IF != null;
    }

    // ===================== CODEC DE PETICION (JSON PLANO, COMPARTIDO PADRE/HELPER) =====================

    // SERIALIZA UNA Apply A JSON PLANO (LISTA DNS UNIDA POR COMAS); ES EL PAYLOAD DE LA TRAMA SET_*
    public static byte[] encode(Apply a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", a.op() == null ? "" : a.op().name());
        m.put("ifIndex", (long) a.ifIndex());
        m.put("ifGuid", a.ifGuid() == null ? "" : a.ifGuid());
        m.put("family", (long) a.family());
        m.put("addr", Objects.toString(a.address(), ""));
        m.put("gatewayV4", Objects.toString(a.gatewayV4(), ""));
        m.put("prefix", (long) a.prefixLen());
        m.put("validLife", a.validLifetime());
        m.put("prefLife", a.preferredLifetime());
        m.put("dns", join(a.dns(), Ip::text));
        m.put("name", a.name() == null ? "" : a.name());
        m.put("enabled", a.enabled());
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    // DECODIFICA EL PAYLOAD A Apply; null SI EL JSON ES INVALIDO, NO ES UN OBJETO O UN CAMPO IP NO ES UN LITERAL
    public static Apply decode(byte[] payload) {
        if (payload == null) return null;
        Map<String, Object> m = Json.object(new String(payload, StandardCharsets.UTF_8));
        if (m == null) return null;
        try {
            return new Apply(opOf(Json.str(m, "op")), (int) lng(m, "ifIndex"), Json.str(m, "ifGuid"), (int) lng(m, "family"),
                    literal(Json.str(m, "addr")), literal(Json.str(m, "gatewayV4")), (int) lng(m, "prefix"),
                    lng(m, "validLife"), lng(m, "prefLife"),
                    parsed(Json.str(m, "dns"), Ip::parse), Json.str(m, "name"), Json.bool(m, "enabled"));
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    // SERIALIZA EL ADAPTADOR OBJETIVO PARA BEGIN/COMMIT/REVERT/RESTORE_CONFIG.
    public static byte[] encode(Target target) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ifIndex", target == null ? 0L : (long) target.ifIndex());
        m.put("ifGuid", target == null || target.ifGuid() == null ? "" : target.ifGuid());
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    // DECODIFICA Y VALIDA LA IDENTIDAD LOCAL DE UN ADAPTADOR.
    public static Target decodeTarget(byte[] payload) {
        if (payload == null) return null;
        Map<String, Object> m = Json.object(new String(payload, StandardCharsets.UTF_8));
        if (m == null) return null;
        Target target = new Target((int) lng(m, "ifIndex"), Json.str(m, "ifGuid"));
        return validTarget(target) ? target : null;
    }

    // ===================== VALIDACION (HELPER-SIDE, ANTES DE LA PRIMERA ESCRITURA) =====================

    // VALIDA UNA PETICION ANTES DE CUALQUIER ESCRITURA Y DEVUELVE EL MOTIVO DEL RECHAZO, O NULL SI ES ACEPTABLE.
    public static String validate(Apply a) {
        if (a == null) return "peticion nula";
        if (a.op() == null) return "operacion desconocida";
        // GUID VALIDO PARA TODAS: NOMBRA LA INSTANTANEA DE REVERSION Y BLINDA EL NOMBRE DE FICHERO CONTRA TRAVERSAL
        if (!validGuid(a.ifGuid())) return "GUID de interfaz inválido";
        return switch (a.op()) {
            case SET_IPV4 -> validAddressOp(a, 4);
            case SET_IPV6 -> validAddressOp(a, 6);
            case SET_DNS -> validDnsList(a.dns());
            case SET_IPV6_PRIVACY -> validTargetOnly(a, true);
            case SET_IPV6_GATEWAY -> validIpv6Gateway(a);
            case SET_NAME -> validComputerName(a.name());
            case ADAPTER_BOUNCE -> a.ifIndex() > 0 ? null : "índice de interfaz fuera de rango";
            case TO_DHCP -> validTargetOnly(a, false);
            default -> "operacion no es de escritura";
        };
    }

    // ifIndex EN RANGO, FAMILIA COINCIDENTE, DIRECCION ASIGNABLE, PREFIJO EN RANGO Y LIFETIMES ACOTADOS
    private static String validAddressOp(Apply a, int fam) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        if (a.family() != fam) return "familia no coincide con la operacion";
        Ip ia = a.address();
        if (ia == null) return "falta la direccion";
        if ((fam == 6) != ia.v6()) return "familia de la direccion no coincide";
        // 0.0.0.0/::, LOOPBACK Y MULTICAST NUNCA SON LA DIRECCION DE UNA INTERFAZ
        if (ia.scope() == Ip.Scope.UNSPECIFIED || ia.scope() == Ip.Scope.LOOPBACK || ia.scope() == Ip.Scope.MULTICAST)
            return "direccion no asignable";
        int max = fam == 6 ? 128 : 32;
        if (a.prefixLen() < 1 || a.prefixLen() > max) return "prefijo fuera de rango";
        if (a.validLifetime() < 0 || a.validLifetime() > LIFETIME_INFINITE || a.preferredLifetime() < 0
                || a.preferredLifetime() > LIFETIME_INFINITE)
            return "tiempo de vida fuera de rango";
        if (a.preferredLifetime() > a.validLifetime()) return "el tiempo preferido supera al tiempo válido";
        if (fam == 4) {
            Ip gateway = a.gatewayV4();
            if (gateway == null || gateway.v6() || gateway.scope() == Ip.Scope.UNSPECIFIED || gateway.scope() == Ip.Scope.LOOPBACK
                    || gateway.scope() == Ip.Scope.MULTICAST) return "puerta de enlace IPv4 inválida";
            // LA PUERTA DE ENLACE DEBE ESTAR EN LA MISMA RED QUE LA DIRECCION: SIN ROUTER NO SE ALCANZARIA
            if (!new Prefix(ia, a.prefixLen()).contains(gateway))
                return "puerta de enlace IPv4 fuera del prefijo asignado";
            if (ia.equals(gateway)) return "la dirección IPv4 no puede ser la puerta de enlace";
        } else if (a.gatewayV4() != null) {
            return "la puerta de enlace IPv4 no corresponde a la operación IPv6";
        }
        return null;
    }

    // LISTA DNS VACIA = VUELTA A AUTOMATICO; SI NO, CADA SERVIDOR DEBE SER UN DESTINO UNICAST
    private static String validDnsList(List<Ip> dns) {
        if (dns.size() > MAX_DNS) return "demasiados servidores DNS";
        for (Ip server: dns)
            if (server.scope() == Ip.Scope.UNSPECIFIED || server.scope() == Ip.Scope.MULTICAST || server.equals(Ip.BROADCAST))
                return "servidor DNS no unicast: " + server.text();
        return null;
    }

    // NameServer ES UNA LISTA MIXTA: SOLO LA PRESENCIA ESTATICA DE LA FAMILIA CORRESPONDIENTE ANULA DHCP.
    static boolean dnsAutomatic(String nameServer, boolean ipv6) {
        if (nameServer == null || nameServer.isBlank()) return true;
        for (String token: nameServer.split(",")) {
            Ip parsed = Ip.parse(token);
            if (parsed != null && parsed.v6() == ipv6) return false;
        }
        return true;
    }

    // PRIVACIDAD Y DHCP IPV4 SOLO LLEVAN EL OBJETIVO: LA PRIVACIDAD ES GLOBAL, PERO EL OBJETIVO FIRMA LA TRANSACCION Y
    // DELIMITA SU JOURNAL. SOLO LA PRIVACIDAD USA enabled
    private static String validTargetOnly(Apply a, boolean privacy) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        if (a.family() != 0 || a.address() != null || a.gatewayV4() != null || a.prefixLen() != 0
                || a.validLifetime() != 0 || a.preferredLifetime() != 0 || !a.dns().isEmpty() || a.name() != null && !a.name().isBlank()
                || !privacy && a.enabled()) return privacy ? "parámetros de privacidad inválidos" : "parámetros DHCP IPv4 inválidos";
        return null;
    }

    // PARA ESTA OPERACION address ES EL NEXT-HOP Y prefixLen ES LA METRICA DE LA RUTA ::/0.
    private static String validIpv6Gateway(Apply a) {
        if (a.ifIndex() <= 0) return "índice de interfaz fuera de rango";
        Ip gateway = a.address();
        if (gateway == null || !gateway.v6() || gateway.scope() != Ip.Scope.LINK && !gateway.global())
            return "puerta de enlace IPv6 inválida";
        if (a.family() != 6 || a.gatewayV4() != null || a.prefixLen() < 0 || a.prefixLen() > 9_999
                || a.validLifetime() != 0 || a.preferredLifetime() != 0 || !a.dns().isEmpty() || a.name() != null && !a.name().isBlank()
                || a.enabled()) return "parámetros de puerta de enlace IPv6 inválidos";
        return null;
    }

    // NOMBRE DE EQUIPO: LIMITE NETBIOS DE 15 CARACTERES Y SOLO LETRAS, DIGITOS O GUIONES SIN GUION AL INICIO NI AL FINAL;
    // DEVUELVE EL MOTIVO DEL RECHAZO O null SI ES VALIDO
    private static String validComputerName(String name) {
        if (name == null || name.isEmpty() || name.length() > 15) return "nombre fuera de 1..15";
        if (name.charAt(0) == '-' || name.charAt(name.length() - 1) == '-') return "nombre empieza o acaba en guion";
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')) return "nombre con caracter invalido";
        }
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

    // VALIDA LA FORMA DE UN OBJETIVO SIN CONSULTAR EL SISTEMA.
    public static boolean validTarget(Target target) {
        return target != null && target.ifIndex() > 0 && validGuid(target.ifGuid());
    }

    // EXIGE QUE TODAS LAS OPERACIONES DE UN LOTE PERTENEZCAN AL MISMO ADAPTADOR LOCAL.
    public static boolean targetMatches(Target target, Apply apply) {
        return validTarget(target) && apply != null && apply.ifIndex() == target.ifIndex()
                && target.ifGuid().equalsIgnoreCase(apply.ifGuid());
    }

    // OBTIENE EL OBJETIVO UNICO DE UN LOTE YA FORMADO, O NULL SI MEZCLA ADAPTADORES.
    public static Target targetOf(List<Apply> applies) {
        if (applies == null || applies.isEmpty() || applies.getFirst() == null) return null;
        Target target = new Target(applies.getFirst().ifIndex(), applies.getFirst().ifGuid());
        if (!validTarget(target)) return null;
        for (Apply apply: applies) if (!targetMatches(target, apply)) return null;
        return target;
    }

    // ===================== INSTANTANEA FIRMADA (%ProgramData%\Nexus) =====================

    // DIRECTORIO DE INSTANTANEAS Y CLAVE HMAC BAJO %PROGRAMDATA%\NEXUS (ACL DE ADMINISTRADOR, NO %TEMP%).
    public static Path snapshotDir() {
        File data = UserFolders.programData();
        return Path.of(data == null ? "C:\\ProgramData" : data.getPath(), "Nexus");
    }

    // CUERPO DE LA INSTANTANEA EN JSON PLANO: IP EN TEXTO CANONICO, DIRECCIONES "ip/longitud" Y LISTAS UNIDAS POR
    // COMAS; ES LO QUE SE FIRMA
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
        m.put("gatewayV4", Objects.toString(s.gatewayV4(), ""));
        m.put("gatewayV6", Objects.toString(s.gatewayV6(), ""));
        m.put("gatewayV6Metric", (long) s.gatewayV6Metric());
        m.put("introducedGatewayV6", Objects.toString(s.introducedGatewayV6(), ""));
        m.put("v4", join(s.v4(), AssignedIp::text));
        m.put("v6", join(s.v6(), AssignedIp::text));
        m.put("dnsV4", join(s.dnsV4(), Ip::text));
        m.put("dnsV6", join(s.dnsV6(), Ip::text));
        m.put("introducedV4", join(s.introducedV4(), AssignedIp::text));
        m.put("introducedV6", join(s.introducedV6(), AssignedIp::text));
        m.put("introducedTemporaryV6", join(s.introducedTemporaryV6(), AssignedIp::text));
        return Json.write(m);
    }

    // RECONSTRUYE UNA Snapshot DE UN CUERPO JSON; null SI FALTA EL ifGuid, EL JSON ES INVALIDO O UNA IP NO SE INTERPRETA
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
        try {
            return new Snapshot(guid, (int) lng(m, "ifIndex"), Json.str(m, "name"),
                    Json.bool(m, "dhcpV4Enabled"), Json.bool(m, "dnsDhcpV4Enabled"), Json.bool(m, "dnsDhcpV6Enabled"),
                    Json.bool(m, "temporaryAddressesActiveEnabled"), Json.bool(m, "temporaryAddressesActiveKnown"),
                    Json.bool(m, "temporaryAddressesPersistentEnabled"), Json.bool(m, "temporaryAddressesPersistentKnown"),
                    literal(Json.str(m, "gatewayV4")), literal(Json.str(m, "gatewayV6")), (int) lng(m, "gatewayV6Metric"),
                    literal(Json.str(m, "introducedGatewayV6")),
                    parsed(Json.str(m, "v4"), AssignedIp::parse), parsed(Json.str(m, "v6"), AssignedIp::parse),
                    parsed(Json.str(m, "dnsV4"), Ip::parse), parsed(Json.str(m, "dnsV6"), Ip::parse),
                    parsed(Json.str(m, "introducedV4"), AssignedIp::parse), parsed(Json.str(m, "introducedV6"), AssignedIp::parse),
                    parsed(Json.str(m, "introducedTemporaryV6"), AssignedIp::parse));
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    // SOBRE FIRMADO: {v, mac, body} DONDE mac = HMAC-SHA256(CLAVE, BYTES DEL body). SE FIRMA LA CADENA EXACTA, SIN CANONIZAR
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

    // ESCRIBE LA INSTANTANEA FIRMADA EN DIR/REVERT-<IFGUID>.JSON; VALIDA EL IFGUID CONTRA TRAVERSAL ANTES.
    public static Path writeSnapshot(Path dir, Snapshot s, byte[] key) throws IOException {
        if (!validGuid(s.ifGuid())) throw new IOException("Invalid interface GUID for the snapshot");
        Files.createDirectories(dir);
        Path file = dir.resolve("revert-" + s.ifGuid() + ".json");
        Files.writeString(file, envelope(s, key), StandardCharsets.UTF_8);
        return file;
    }

    // RELEE Y VERIFICA LA INSTANTANEA DE UN IFGUID; NULL SI NO EXISTE, ESTA ADULTERADA O EL IFGUID ES INVALIDO.
    public static Snapshot readSnapshot(Path dir, String ifGuid, byte[] key) {
        if (!validGuid(ifGuid)) return null;
        Path file = dir.resolve("revert-" + ifGuid + ".json");
        try {
            if (!Files.isRegularFile(file)) return null;
            return readVerified(Files.readString(file, StandardCharsets.UTF_8), key);
        } catch (IOException e) {
            LOGGER.warn(IT, "Could not reread the snapshot of {}: {}", ifGuid, e.toString());
            return null;
        }
    }

    // CARGA LA CLAVE HMAC DE LAS INSTANTANEAS DE DIR/REVERT.KEY, O LA CREA CON
    // 32 BYTES ALEATORIOS SI FALTA. DEVUELVE NULL SI NO SE PUEDE LEER NI CREAR.
    public static byte[] loadOrCreateKey(Path dir) {
        Path keyFile = dir.resolve("revert.key");
        try {
            if (Files.isRegularFile(keyFile)) {
                byte[] k = Hex.unhex(Files.readString(keyFile, StandardCharsets.US_ASCII).trim());
                if (k != null && k.length == Hmac.LEN) return k;
                LOGGER.warn(IT, "Malformed revert key; regenerating it");
            }
            Files.createDirectories(dir);
            byte[] k = new byte[Hmac.LEN];
            new SecureRandom().nextBytes(k);
            Files.writeString(keyFile, Hex.hex(k), StandardCharsets.US_ASCII);
            return k;
        } catch (IOException e) {
            LOGGER.warn(IT, "Could not load or create the revert key: {}", e.toString());
            return null;
        }
    }

    // DIRECTORIO DE REVERSION VERIFICADO O null (FAIL-CLOSED): UN NO-ADMIN PUEDE PRE-CREAR ...\Nexus EN C:\ProgramData Y
    // PLANTAR revert.key + UNA INSTANTANEA VALIDA PARA EL HELPER ELEVADO; POR ESO SE EXIGE DUEÑO Admins/SYSTEM, EXISTA O NO
    private static Path secureDir() {
        Path dir = snapshotDir();
        if (CREATE_DIR == null || STR_TO_SD == null || GET_SEC_INFO == null || SID_TO_STR == null) return null;
        if (!Files.isDirectory(dir)) createProtectedDir(dir);   // BEST-EFFORT; EL GUARDA REAL ES EL CHEQUEO DE DUEÑO
        String owner = ownerSid(dir);
        if (!trustedOwnerSid(owner)) {
            LOGGER.warn(IT, "Revert directory {} has untrusted owner {}; failing closed", dir, owner);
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
            LOGGER.warn(IT, "createProtectedDir failed: {}", t.toString());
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
            LOGGER.warn(IT, "ownerSid failed: {}", t.toString());
            return null;
        }
    }

    // SID DEL DUEÑO CONFIABLE: SOLO Local System O Administradores
    static boolean trustedOwnerSid(String sid) {
        return SID_LOCAL_SYSTEM.equals(sid) || SID_BUILTIN_ADMINS.equals(sid);
    }

    // ===================== TRANSACCION ELEVADA: UNA INSTANTANEA, SET_* Y COMMIT/ROLLBACK =====================

    interface Backend {
        Snapshot snapshot(Target target);

        boolean persist(Snapshot snapshot);

        Write apply(Target target, Apply apply);

        ApplyResult restore(Snapshot snapshot, List<Apply> applied);
    }

    record Write(ApplyResult result, boolean changed) {}

    public record Begin(ConfigTransaction transaction, String reason) {}

    public static final class ConfigTransaction {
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
                return new ApplyResult(apply.op(), false, 0, invalid + "; reversión " + (reverted ? "completada" : "fallida"));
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

        public synchronized boolean commit() {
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

        public synchronized boolean rollback(String why) {
            if (reverted) return true;
            if (committed) return false;
            rollbackLocked(why);
            return reverted;
        }

        public synchronized boolean rollbackIfExpired() {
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

        public synchronized String reason() {
            return reason;
        }

        public Target target() {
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

    }

    public static Begin begin(Target target) {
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

    public static Served handle(ConfigTransaction transaction, Op frameOp, byte[] payload) {
        if (transaction == null) return served(Status.BAD_REQUEST, "BEGIN_CONFIG requerido");
        Apply apply = decode(payload);
        if (apply == null || apply.op() != frameOp) return served(Status.BAD_REQUEST, "opcode y payload no coinciden");
        ApplyResult result = transaction.apply(apply);
        return served(result.ok() ? Status.OK : Status.ERROR, resultPayload(result));
    }

    public static Served restore(Target target) {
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
                List<AssignedIp> carried = new ArrayList<>();
                for (AssignedIp entry: prior.introducedV6()) if (now.v6().contains(entry)) carried.add(entry);
                List<AssignedIp> carriedTemporary = new ArrayList<>();
                for (AssignedIp entry: prior.introducedTemporaryV6())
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
                    LOGGER.warn(IT, "Could not persist the snapshot of {}", snapshot.ifGuid(), e);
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
        Adapter adapter = adapter(target);
        if (adapter == null) return null;
        // "NV Hostname" ES EL NOMBRE DNS PERSISTENTE QUE ESCRIBE SetComputerNameExW: RESTAURARLO ES SU INVERSO EXACTO.
        // COMPUTERNAME ES NetBIOS (15 CARACTERES) Y CUALQUIER PROCESO DEL USUARIO LO REDEFINE EN HKCU\Environment
        String name = Registry.sz(HKLM, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname");
        String tcpip ="SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" + adapter.guid();
        String staticDns = Registry.sz(HKLM, tcpip, "NameServer");
        boolean dnsAutomaticV4 = dnsAutomatic(staticDns, false);
        boolean dnsAutomaticV6 = dnsAutomatic(staticDns, true);
        TemporaryAddressState privacy = temporaryAddressState();
        return new Snapshot(adapter.guid(), target.ifIndex(), name == null ? "" : name, adapter.dhcpV4Enabled(),
                dnsAutomaticV4, dnsAutomaticV6, privacy.activeEnabled(), privacy.activeKnown(),
                privacy.persistentEnabled(), privacy.persistentKnown(), adapter.gatewayV4(), adapter.gatewayV6(),
                gatewayV6Metric(adapter), null,
                adapter.unicastV4().stream().map(u -> AssignedIp.of(u.ip(), u.prefixLength())).toList(),
                adapter.unicastV6().stream().map(u -> AssignedIp.of(u.ip(), u.prefixLength())).toList(),
                adapter.dnsV4(), adapter.dnsV6(), List.of(), List.of(), List.of());
    }

    // ===================== LLAMADAS NATIVAS DE ESCRITURA (COMPILADAS; INVOCABLES SOLO ELEVADO) =====================

    private static Write executeRaw(Target target, Apply requested) {
        if (!Privilege.elevated()) return unchanged(requested.op(), 0, "asistente sin elevación");
        Adapter adapter = adapter(target);
        if (adapter == null) return unchanged(requested.op(), 0, "objetivo no pertenece a un adaptador real");
        // DAD DEBE ESTAR ACTIVO ANTES DE ESCRIBIR IPv4; PARA IPv6 LA CONFIRMACION POSTERIOR CUBRE EL ESTADO NDP
        if (requested.op() == Op.SET_IPV4 && Iphlp.interfaces().stream()
                .noneMatch(row -> row.family() == AF_INET && row.ifIndex() == target.ifIndex() && row.dadTransmits() > 0))
            return unchanged(requested.op(), 0, "DAD IPv4 no disponible o deshabilitado");
        // EL HELPER VUELVE A COMPROBAR EL PREFIJO REAL: EL PADRE NO PUEDE CONVERTIR UNA UI EN FRONTERA DE CONFIANZA
        if (requested.op() == Op.SET_IPV6 && adapter.unicastV6().stream().noneMatch(observed ->
                observed.prefixLength() == requested.prefixLen() && observed.network().contains(requested.address())))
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
            case SET_IPV6_GATEWAY -> ipv6Gateway(target, adapter, apply);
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

    // ESPERA A QUE WINDOWS TERMINE DAD; DUPLICATE O UNA DIRECCION QUE NO LLEGA A PREFERRED ABORTAN EL LOTE
    private static ApplyResult verifyDad(Target target, Apply apply) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(dadTimeout(target.ifIndex()));
        while (System.nanoTime() < deadline) {
            Adapter current = adapter(target);
            if (current != null) for (AssignedIp address: apply.op() == Op.SET_IPV6
                    ? current.unicastV6() : current.unicastV4()) {
                if (!address.ip().same(apply.address())) continue;
                if (address.duplicate())
                    return new ApplyResult(apply.op(), false, 52, "Windows detecto una direccion duplicada");
                if (address.preferred()) return null;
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

    // DAD ENVIA dadTransmits SONDAS ARP SEPARADAS POR retransmitTime; SE ESPERA ESO MAS 2 s DE MARGEN, ENTRE 8 Y 15 s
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
        Adapter adapter = adapter(target);
        if (!Privilege.elevated() || adapter == null || !snapshotValid(snapshot))
            return new ApplyResult(Op.REVERT_CONFIG, false, 0, "instantanea o adaptador no validos");

        int worst = 0;
        // EN ROLLBACK DE UNA TRANSACCION SE CONSERVAN LAS MANUALES QUE YA EXISTIAN ANTES DEL BEGIN.
        // RESTORE_CONFIG (applied VACIO) ES LA PETICION EXPLICITA DE RETORNAR AL JOURNAL BASE Y SI LAS RETIRA.
        List<AssignedIp> introducedV6 = applied == null || applied.isEmpty() ? new ArrayList<>(snapshot.introducedV6())
                : new ArrayList<>();
        Set<AssignedIp> temporaryV6 = applied == null || applied.isEmpty()
                ? new LinkedHashSet<>(snapshot.introducedTemporaryV6()) : new LinkedHashSet<>();
        if (applied != null) for (Apply apply: applied) {
            if (apply != null && apply.op() == Op.SET_IPV6) {
                AssignedIp entry = AssignedIp.of(apply.address(), apply.prefixLen());
                if (!snapshot.v6().contains(entry) && !introducedV6.contains(entry)) introducedV6.add(entry);
                if (apply.enabled()) temporaryV6.add(entry);
            }
        }
        int v6Index = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : target.ifIndex();
        for (AssignedIp entry: introducedV6) {
            boolean temporary = temporaryV6.contains(entry);
            // LAS DIRECCIONES DEL ALMACEN ACTIVO DESAPARECEN AL REINICIAR; AUSENTES YA CUMPLEN LA RESTAURACION.
            worst = orFirst(worst, deleteIntroducedIpv6(entry, temporary, adapter.unicastV6(),
                    () -> runNetsh(deleteIpv6Command(v6Index, entry.ip(), temporary))));
        }

        Ip introducedGateway = applied == null || applied.isEmpty() ? snapshot.introducedGatewayV6() : null;
        if (applied != null) for (Apply apply: applied) {
            if (apply != null && apply.op() == Op.SET_IPV6_GATEWAY) introducedGateway = apply.address();
        }
        if (introducedGateway != null)
            worst = orFirst(worst, runNetsh(deleteIpv6DefaultRouteCommand(v6Index, introducedGateway)));
        if (snapshot.gatewayV6() != null)
            worst = orFirst(worst, runNetsh(ipv6DefaultRouteCommand("add", v6Index, snapshot.gatewayV6(), snapshot.gatewayV6Metric())));

        if (snapshot.dhcpV4Enabled()) {
            worst = orFirst(worst, runNetsh(dhcpIpv4Command(target)));
        } else if (!snapshot.v4().isEmpty()) {
            AssignedIp primaryEntry = staticV4(snapshot);
            Apply primary = primaryEntry == null ? null : entryApply(target, primaryEntry, snapshot.gatewayV4());
            worst = orFirst(worst, primary == null ? -1 : runNetsh(staticIpv4Command(primary)));
            for (AssignedIp entry: snapshot.v4()) {
                if (entry.equals(primaryEntry)) continue;
                Apply extra = entryApply(target, entry, null);
                if (extra == null) worst = orFirst(worst, -1);
                else worst = orFirst(worst, runNetsh(List.of(netsh(), "interface", "ipv4", "add", "address", "name=" + extra.ifIndex(),
                        "address=" + extra.address().text(), "mask=" + new Prefix(Ip.ANY_V4, extra.prefixLen()).mask().text(),
                        "store=persistent")));
            }
        } else {
            worst = orFirst(worst, -1);
        }

        if (snapshot.dnsDhcpV4Enabled()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(target, false)));
        else if (!snapshot.dnsV4().isEmpty())
            worst = orFirst(worst, dnsFamily(snapshot.ifGuid(), snapshot.dnsV4(), false));
        if (snapshot.dnsDhcpV6Enabled()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(target, true)));
        else if (!snapshot.dnsV6().isEmpty())
            worst = orFirst(worst, dnsFamily(snapshot.ifGuid(), snapshot.dnsV6(), true));
        if (snapshot.temporaryAddressesActiveKnown() && snapshot.temporaryAddressesPersistentKnown())
            worst = orFirst(worst, privacy(snapshot.temporaryAddressesActiveEnabled(), snapshot.temporaryAddressesPersistentEnabled()));
        if (snapshot.name() != null && !snapshot.name().isBlank()) worst = orFirst(worst, name(snapshot.name()));
        return new ApplyResult(Op.REVERT_CONFIG, worst == 0, worst,
                worst == 0 ? "configuración anterior restaurada" : "la reversión falló con código " + worst);
    }

    // UNA IPV4 FIJA SIN PUERTA DE ENLACE (RED AISLADA) SE RESTAURA CON gateway=none, EL VALOR QUE netsh DOCUMENTA
    static List<String> staticIpv4Command(Apply apply) {
        List<String> command = new ArrayList<>(List.of(netsh(), "interface", "ipv4", "set", "address", "name=" + apply.ifIndex(),
                "source=static", "address=" + apply.address().text(), "mask=" + new Prefix(Ip.ANY_V4, apply.prefixLen()).mask().text()));
        if (apply.gatewayV4() == null) command.add("gateway=none");
        else command.addAll(List.of("gateway=" + apply.gatewayV4().text(), "gwmetric=1"));
        command.add("store=persistent");
        return command;
    }

    static List<String> dhcpIpv4Command(Target target) {
        return List.of(netsh(), "interface", "ipv4", "set", "address", "name=" + target.ifIndex(), "source=dhcp");
    }

    static List<String> dhcpDnsCommand(Target target, boolean ipv6) {
        int ifIndex = target.ifIndex();
        if (ipv6) {
            Adapter adapter = adapter(target);
            if (adapter != null && adapter.ipv6IfIndex() > 0) ifIndex = adapter.ipv6IfIndex();
        }
        return List.of(netsh(), "interface", ipv6 ? "ipv6" : "ipv4", "set", "dnsservers", "name=" + ifIndex,
                "source=dhcp", "validate=no");
    }

    // DIRECCION IPV6 MANUAL; ENABLED SELECCIONA EL ALMACEN ACTIVO PARA UNA GUA TEMPORAL. netsh RECIBE LA INTERFAZ
    // APARTE, ASI QUE LAS DIRECCIONES Y EL SIGUIENTE SALTO VAN SIN LA ZONA %n DE UNA LINK-LOCAL
    static List<String> staticIpv6Command(Apply apply) {
        return List.of(netsh(), "interface", "ipv6", "add", "address", "interface=" + apply.ifIndex(),
                "address=" + apply.address().unzoned().text() + '/' + apply.prefixLen(), "type=unicast",
                "validlifetime=infinite", "preferredlifetime=infinite",
                "store=" + (apply.enabled() ? "active" : "persistent"), "skipassource=false");
    }

    static List<String> deleteIpv6Command(int ifIndex, Ip address, boolean temporary) {
        return List.of(netsh(), "interface", "ipv6", "delete", "address", "interface=" + ifIndex,
                "address=" + address.unzoned().text(), "store=" + (temporary ? "active" : "persistent"));
    }

    static List<String> privacyCommand(boolean enabled, String store) {
        return List.of(netsh(), "interface", "ipv6", "set", "privacy", "state=" + (enabled ? "enabled" : "disabled"),
                "store=" + store);
    }

    // verb ES "add" PARA UNA RUTA ::/0 NUEVA O "set" PARA AJUSTAR LA METRICA DE LA QUE YA USA ESE GATEWAY
    static List<String> ipv6DefaultRouteCommand(String verb, int ifIndex, Ip gateway, int metric) {
        return List.of(netsh(), "interface", "ipv6", verb, "route", "prefix=::/0", "interface=" + ifIndex,
                "nexthop=" + gateway.unzoned().text(), "metric=" + metric, "publish=no",
                "validlifetime=infinite", "preferredlifetime=infinite", "store=persistent");
    }

    static List<String> deleteIpv6DefaultRouteCommand(int ifIndex, Ip gateway) {
        return List.of(netsh(), "interface", "ipv6", "delete", "route", "prefix=::/0", "interface=" + ifIndex,
                "nexthop=" + gateway.unzoned().text(), "store=persistent");
    }

    private static int runNetsh(List<String> command) {
        if (command == null || command.isEmpty() || command.getFirst().isBlank()) return -1;
        try {
            Process process = WinTools.process(command.toArray(String[]::new)).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            if (process.waitFor(PROCESS_TIMEOUT_MS, TimeUnit.MILLISECONDS)) return process.exitValue();
            process.destroy();
            if (!process.waitFor(500, TimeUnit.MILLISECONDS)) process.destroyForcibly();
            return ERROR_TIMEOUT;
        } catch (IOException e) {
            LOGGER.warn(IT, "Could not start elevated netsh", e);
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
            Process process = WinTools.process(command.toArray(String[]::new)).redirectErrorStream(true).start();
            if (!process.waitFor(PROCESS_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                return "";
            }
            byte[] out = process.getInputStream().readNBytes(16 * 1024);
            return process.exitValue() == 0 ? new String(out, StandardCharsets.UTF_8).toLowerCase() : "";
        } catch (IOException e) {
            LOGGER.warn(IT, "Could not query elevated netsh", e);
            return "";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "";
        }
    }

    // 1=ACTIVO, 0=INACTIVO, -1=NO DETERMINABLE. SI EL IDIOMA NO ES RECONOCIBLE, PRIVACIDAD NO SE TOCA.

    // CONSULTA SIN PRIVILEGIOS AMBOS STORES DE PRIVACIDAD IPV6 PARA PRECARGAR EL EDITOR.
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
    private static int ipv6Gateway(Target target, Adapter adapter, Apply apply) {
        int ifIndex = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : target.ifIndex();
        Ip current = adapter.gatewayV6();
        boolean same = current != null && current.same(apply.address());
        if (current != null && !same) {
            int removed = runNetsh(deleteIpv6DefaultRouteCommand(ifIndex, current));
            if (removed != 0) return removed;
        }
        return runNetsh(ipv6DefaultRouteCommand(same ? "set" : "add", ifIndex, apply.address(), apply.prefixLen()));
    }

    // METRICA DE LA RUTA ::/0 ACTUAL DE ESE GATEWAY EN LA INTERFAZ; 0 (AUTOMATICA) SI NO HAY UNA VALIDA PARA netsh
    private static int gatewayV6Metric(Adapter adapter) {
        if (adapter == null || adapter.gatewayV6() == null) return 0;
        int ifIndex = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : adapter.ifIndex();
        long best = Long.MAX_VALUE;
        for (var route: Iphlp.routes()) {
            if (!route.isDefault() || route.ifIndex() != ifIndex || !adapter.gatewayV6().same(route.nextHop())) continue;
            best = Math.min(best, route.metric());
        }
        return best == Long.MAX_VALUE || best < 0 || best > 9_999 ? 0 : (int) best;
    }

    // BITS DE RED DE UNA IPV6 COMO HEX: UN DIGITO POR CADA 4 BITS DEL PREFIJO. SI EL CORTE CAE A MITAD DE UN DIGITO,
    // SUS BITS DE HOST YA SALEN EN CERO PORQUE Prefix ENMASCARA LA RED
    public static String ipv6FixedPrefixHex(AssignedIp observed) {
        if (!observed.ip().v6() || observed.prefixLength() < 1) return "";
        return HexFormat.of().formatHex(observed.network().network().bytes()).substring(0, (observed.prefixLength() + 3) >>> 2);
    }

    // BITS DE HOST DE UNA IPV6 COMO HEX ALINEADO A LA IZQUIERDA: EMPIEZA JUSTO DONDE TERMINA EL PREFIJO Y, SI EL
    // CORTE NO CAE EN UN NIBBLE, EL ULTIMO DIGITO SE COMPLETA CON CEROS. ES LA FORMA QUE combineIpv6Suffix ACEPTA
    public static String ipv6SuffixHex(AssignedIp observed) {
        int prefix = observed.prefixLength(), hostBits = 128 - prefix, digits = (hostBits + 3) >>> 2;
        if (!observed.ip().v6() || prefix < 1 || prefix > 127) return "";
        // DIRECCION XOR RED = SOLO LOS BITS DE HOST; SE CORREN A LA IZQUIERDA PARA LLENAR DIGITOS HEX COMPLETOS
        BigInteger host = new BigInteger(1, observed.ip().bytes()).xor(new BigInteger(1, observed.network().network().bytes()));
        String hex = host.shiftLeft(digits * 4 - hostBits).toString(16);
        return "0".repeat(digits - hex.length()) + hex;
    }

    // INSERTA DOS PUNTOS CADA CUATRO DIGITOS SIN ALTERAR LOS BITS; UTIL PARA PREFIJOS Y SUFIJOS DE LONGITUD PARCIAL.
    public static String colonizeIpv6Hex(String hex) {
        if (hex == null || hex.isBlank() || !hex.chars().allMatch(c -> Character.digit(c, 16) >= 0)) return "";
        StringBuilder out = new StringBuilder(hex.length() + hex.length() / 4);
        for (int i = 0; i < hex.length(); i++) {
            if (i > 0 && i % 4 == 0) out.append(':');
            out.append(Character.toLowerCase(hex.charAt(i)));
        }
        return out.toString();
    }

    // UNE LOS BITS DE RED OBSERVADOS CON EL SUFIJO HEX ESCRITO, SIN ASUMIR /64; null SI EL SUFIJO NO CABE EN EL HOST.
    // SIN "::" EL SUFIJO VA ALINEADO A LA IZQUIERDA (COMO ipv6SuffixHex); CON "::" LOS CEROS RELLENAN POR LA IZQUIERDA
    public static Ip combineIpv6Suffix(AssignedIp observed, String suffix) {
        int prefix = observed.prefixLength(), hostBits = 128 - prefix;
        if (!observed.ip().v6() || prefix < 1 || prefix > 127 || suffix == null) return null;
        String text = suffix.strip();
        if (!text.matches("[0-9a-fA-F:]{1,39}")) return null;
        BigInteger host;
        if (text.contains("::")) {
            String[] sides = text.split("::", -1);
            if (sides.length != 2) return null;
            StringBuilder[] parts = {new StringBuilder(), new StringBuilder()};
            for (int side = 0; side < sides.length; side++) {
                if (sides[side].isEmpty()) continue;
                for (String group: sides[side].split(":", -1)) {
                    if (group.isEmpty() || group.length() > 4) return null;
                    parts[side].append("0".repeat(4 - group.length())).append(group);
                }
            }
            // CADA GRUPO OCUPA 16 BITS DEL HOST Y "::" DEBE CUBRIR AL MENOS UNO; ADMITE ::1 INCLUSO EN /127
            int slots = Math.max(2, (hostBits + 15) >>> 4), missing = slots * 4 - parts[0].length() - parts[1].length();
            if (missing < 4) return null;
            host = new BigInteger(parts[0] + "0".repeat(missing) + parts[1], 16);
        } else {
            if (text.contains(":") && !text.matches("[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})+")) return null;
            String hex = text.replace(":", "");
            int digits = (hostBits + 3) >>> 2, unused = digits * 4 - hostBits;
            if (hex.length() != digits) return null;
            // LOS BITS DE RELLENO DEL ULTIMO DIGITO NO SON DEL HOST Y DEBEN SER CERO
            BigInteger value = new BigInteger(hex, 16);
            if (value.signum() != 0 && value.getLowestSetBit() < unused) return null;
            host = value.shiftRight(unused);
        }
        // UN SUFIJO MAS LARGO QUE EL HOST INVADIRIA EL PREFIJO OBSERVADO
        if (host.bitLength() > hostBits) return null;
        Ip network = observed.network().network();
        return new Ip(network.high() | host.shiftRight(64).longValue(), network.low() | host.longValue(), true, 0);
    }

    // CONSTRUYE UNA ESCRITURA IPV6 MANUAL ESTABLE DESDE UN SUFIJO QUE EMPIEZA JUSTO AL TERMINAR EL PREFIJO OBSERVADO.
    public static Apply manualIpv6(Target target, AssignedIp observed, String suffix) {
        Ip full = observed == null ? null : combineIpv6Suffix(observed, suffix);
        if (!validTarget(target) || full == null) return null;
        Apply apply = new Apply(Op.SET_IPV6, target.ifIndex(), target.ifGuid(), 6, full, null, observed.prefixLength(),
                LIFETIME_INFINITE, LIFETIME_INFINITE, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    // CONSTRUYE LA IPV4 ESTATICA Y SU GATEWAY ON-LINK PARA EL EDITOR LOCAL.
    public static Apply staticIpv4(Target target, AssignedIp address, Ip gateway) {
        if (!validTarget(target) || address == null) return null;
        Apply apply = new Apply(Op.SET_IPV4, target.ifIndex(), target.ifGuid(), 4, address.ip(), gateway, address.prefixLength(),
                LIFETIME_INFINITE, LIFETIME_INFINITE, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    // CONSTRUYE DNS ESTATICO POR LAS FAMILIAS PRESENTES; UNA LISTA VACIA RESTAURA AMBAS FAMILIAS A AUTOMATICO.
    public static Apply dnsServers(Target target, List<Ip> servers) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_DNS, target.ifIndex(), target.ifGuid(), 0, null, null, 0,
                0, 0, servers, "", false);
        return validate(apply) == null ? apply : null;
    }

    // CONSTRUYE EL RETORNO SEGURO DE IPV4 A DHCP SIN ALTERAR DNS NI ACEPTAR CAMPOS ADICIONALES.
    public static Apply dhcpIpv4(Target target) {
        if (!validTarget(target)) return null;
        return new Apply(Op.TO_DHCP, target.ifIndex(), target.ifGuid(), 0, null, null, 0,
                0, 0, List.of(), "", false);
    }

    // CONSTRUYE LA RUTA IPV6 PREDETERMINADA; METRIC VIAJA EN PREFIXLEN SOLO DENTRO DEL OPCODE CERRADO.
    public static Apply ipv6Gateway(Target target, Ip gateway, int metric) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_IPV6_GATEWAY, target.ifIndex(), target.ifGuid(), 6, gateway, null, metric,
                0, 0, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    // CONSTRUYE LA UNICA OPCION GLOBAL PARA LAS DIRECCIONES IPV6 TEMPORALES.
    public static Apply temporaryAddresses(Target target, boolean enabled) {
        if (!validTarget(target)) return null;
        return new Apply(Op.SET_IPV6_PRIVACY, target.ifIndex(), target.ifGuid(), 0, null, null, 0,
                0, 0, List.of(), "", enabled);
    }

    private static String netsh() {
        File system = UserFolders.system();
        if (system == null) return "";
        Path executable = system.toPath().resolve("netsh.exe").toAbsolutePath().normalize();
        return Files.isRegularFile(executable) ? executable.toString() : "";
    }

    // SetInterfaceDnsSettings POR FAMILIA: LAS FAMILIAS AUSENTES VUELVEN A DHCP, NO QUEDAN CON UNA LISTA ESTATICA VIEJA
    private static int dns(String guid, List<Ip> servers) {
        List<Ip> v4 = servers.stream().filter(server -> !server.v6()).toList(), v6 = servers.stream().filter(Ip::v6).toList();
        int worst = 0;
        Adapter adapter = null;
        for (Adapter candidate: Iphlp.adapters())
            if (guid.equalsIgnoreCase(candidate.guid())) {
                adapter = candidate;
                break;
            }
        if (adapter == null) return -1;
        if (v4.isEmpty()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(new Target(adapter.ifIndex(), guid), false)));
        else worst = orFirst(worst, dnsFamily(guid, v4, false));
        if (v6.isEmpty()) worst = orFirst(worst, runNetsh(dhcpDnsCommand(new Target(adapter.ifIndex(), guid), true)));
        else worst = orFirst(worst, dnsFamily(guid, v6, true));
        return worst;
    }

    // UNA LLAMADA A SetInterfaceDnsSettings PARA UNA FAMILIA: GUID POR VALOR, VERSION 1, LOS FLAGS DE dnsFlags Y LA LISTA
    private static int dnsFamily(String guid, List<Ip> servers, boolean ipv6) {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment g = ar.allocate(Desc.GUID_LAYOUT);
            fillGuid(g, guid);
            MemorySegment set = ar.allocate(DNS_SET_SIZE);
            set.set(JAVA_INT, OFF_DNS_VERSION, DNS_INTERFACE_SETTINGS_VERSION1);
            set.set(JAVA_LONG, OFF_DNS_FLAGS, dnsFlags(ipv6));
            set.set(ADDRESS, OFF_DNS_NAMESERVER, WinTools.wide(ar, join(servers, Ip::text)));
            return (int) SET_DNS_H.invokeExact(g, set);
        } catch (Throwable t) {
            LOGGER.warn(IT, "SetInterfaceDnsSettings threw", t);
            return -1;
        }
    }

    // FLAGS DE DNS_INTERFACE_SETTINGS: V4=NAMESERVER, V6=NAMESERVER|IPV6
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

    // UNA TEMPORAL DEL ALMACEN ACTIVO YA AUSENTE CUMPLE LA RESTAURACION; CUALQUIER OTRA SE BORRA Y SU FALLO SE REPORTA
    static int deleteIntroducedIpv6(AssignedIp entry, boolean temporary, List<AssignedIp> current, IntSupplier delete) {
        if (temporary && current != null && current.stream().noneMatch(address -> address.ip().same(entry.ip()))) return 0;
        return delete.getAsInt();
    }

    // ===================== ORQUESTACION DEL PADRE: UN UAC Y LA MISMA TUBERIA DURANTE EL WATCHDOG =====================

    // APLICA UN LOTE CON UNA SOLA ELEVACION. TRAS LAS ESCRITURAS EJECUTA AFTERAPPLIED Y CONSERVA LA TUBERIA
    // ELEVADA HASTA QUE REHOMED CONFIRME EL NUEVO CAMINO; SIN CONFIRMACION ORDENA ROLLBACK ANTES DE 20 SEGUNDOS.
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

    // RESTAURA MANUALMENTE LA ULTIMA INSTANTANEA FIRMADA DEL ADAPTADOR MEDIANTE UNA SOLA ELEVACION.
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

    // DIARIO DE COMMIT: EL ESTADO PREVIO MAS LO QUE ESTE LOTE INTRODUJO (DIRECCIONES NUEVAS, SUS TEMPORALES Y EL GATEWAY
    // IPV6), PARA QUE UNA RESTAURACION POSTERIOR SEPA QUE BORRAR SIN TOCAR LO QUE YA EXISTIA
    static Snapshot journal(Snapshot snapshot, List<Apply> applied) {
        List<AssignedIp> v4 = new ArrayList<>(snapshot.introducedV4());
        List<AssignedIp> v6 = new ArrayList<>(snapshot.introducedV6());
        Set<AssignedIp> temporaryV6 = new LinkedHashSet<>(snapshot.introducedTemporaryV6());
        Ip introducedGateway = snapshot.introducedGatewayV6();
        for (Apply apply: applied) {
            if (apply.op() == Op.SET_IPV6_GATEWAY) {
                introducedGateway = apply.address();
                continue;
            }
            if (apply.op() != Op.SET_IPV4 && apply.op() != Op.SET_IPV6) continue;
            AssignedIp entry = AssignedIp.of(apply.address(), apply.prefixLen());
            List<AssignedIp> original = apply.op() == Op.SET_IPV4 ? snapshot.v4() : snapshot.v6();
            List<AssignedIp> introduced = apply.op() == Op.SET_IPV4 ? v4 : v6;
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
        // CADA DIRECCION DEBE SER DE SU FAMILIA Y PASAR LA MISMA VALIDACION QUE UNA PETICION NUEVA
        for (AssignedIp entry: snapshot.v4()) if (entry.ip().v6() || entryApply(target, entry, null) == null) return false;
        for (AssignedIp entry: snapshot.introducedV4()) if (entry.ip().v6() || entryApply(target, entry, null) == null) return false;
        for (AssignedIp entry: snapshot.v6()) if (!entry.ip().v6() || entryApply(target, entry, null) == null) return false;
        for (AssignedIp entry: snapshot.introducedV6()) if (!entry.ip().v6() || entryApply(target, entry, null) == null) return false;
        if (!snapshot.introducedV6().containsAll(snapshot.introducedTemporaryV6())) return false;
        List<Ip> servers = new ArrayList<>(snapshot.dnsV4());
        servers.addAll(snapshot.dnsV6());
        if (validDnsList(servers) != null) return false;
        if (snapshot.gatewayV6() != null && ipv6Gateway(target, snapshot.gatewayV6(), snapshot.gatewayV6Metric()) == null)
            return false;
        if (snapshot.introducedGatewayV6() != null && ipv6Gateway(target, snapshot.introducedGatewayV6(), 0) == null)
            return false;
        return snapshot.name() == null || snapshot.name().isBlank() || validComputerName(snapshot.name()) == null;
    }

    private static Adapter adapter(Target target) {
        if (!validTarget(target)) return null;
        for (Adapter adapter: Iphlp.adapters()) {
            if (adapter.ifIndex() == target.ifIndex() && target.ifGuid().equalsIgnoreCase(adapter.guid()))
                return adapter;
        }
        return null;
    }

    // ESCRITURA QUE RESTAURA UNA DIRECCION DEL DIARIO; UNA IPV4 SECUNDARIA (SIN GATEWAY) SOLO NECESITA UN PREFIJO VALIDO
    private static Apply entryApply(Target target, AssignedIp entry, Ip gateway) {
        int family = entry.ip().v6() ? 6 : 4;
        Apply apply = new Apply(family == 6 ? Op.SET_IPV6 : Op.SET_IPV4, target.ifIndex(), target.ifGuid(), family,
                entry.ip(), family == 4 ? gateway : null, entry.prefixLength(), LIFETIME_INFINITE,
                LIFETIME_INFINITE, List.of(), "", false);
        if (family == 4 && gateway == null) return entry.prefixLength() > 0 ? apply : null;
        return validate(apply) == null ? apply : null;
    }

    // PRIMERA IPV4 DEL DIARIO QUE FORMA UNA CONFIGURACION ESTATICA VALIDA CON LA PUERTA DE ENLACE GUARDADA (O SIN ELLA)
    private static AssignedIp staticV4(Snapshot snapshot) {
        Target target = new Target(snapshot.ifIndex(), snapshot.ifGuid());
        for (AssignedIp entry: snapshot.v4()) if (entryApply(target, entry, snapshot.gatewayV4()) != null) return entry;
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

    // UNE CON COMAS EL TEXTO DE CADA VALOR (LISTA VACIA -> CADENA VACIA)
    private static <T> String join(List<T> values, Function<T, String> text) {
        return String.join(",", values.stream().map(text).toList());
    }

    // LISTA "a,b,c" DEL JSON A VALORES TIPADOS; UN ELEMENTO QUE NO SE INTERPRETA INVALIDA TODO EL PAYLOAD
    private static <T> List<T> parsed(String joined, Function<String, T> parser) {
        List<T> out = new ArrayList<>();
        if (joined != null) for (String part: joined.split(",")) {
            if (part.isBlank()) continue;
            T value = parser.apply(part.strip());
            if (value == null) throw new IllegalArgumentException("Invalid entry: " + part);
            out.add(value);
        }
        return out;
    }

    // CAMPO IP OPCIONAL DEL JSON: VACIO ES null; UN TEXTO QUE NO ES LITERAL INVALIDA TODO EL PAYLOAD
    private static Ip literal(String text) {
        if (text == null || text.isBlank()) return null;
        Ip ip = Ip.parse(text);
        if (ip == null) throw new IllegalArgumentException("Invalid IP literal: " + text);
        return ip;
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
            LOGGER.debug(IT, "LocalFree failed", t);
        }
    }

}
