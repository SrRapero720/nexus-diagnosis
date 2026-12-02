package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.helper.HelperProtocol.Op;
import mx.nexus.diagnosis.helper.HelperProtocol.Status;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Adapter.Target;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.helper.Elevated;
import mx.nexus.diagnosis.helper.HelperPipe;
import mx.nexus.diagnosis.helper.HelperProtocol;
import mx.nexus.diagnosis.support.Hex;
import mx.nexus.diagnosis.support.Hmac;
import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NetTcpip;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Registry;
import mx.nexus.diagnosis.nativebridge.SecureFolder;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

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

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.nativebridge.Registry.HKLM;
import static java.lang.foreign.ValueLayout.*;

/**
 * Ruta privilegiada de configuración: el helper elevado ejecuta operaciones SET_* sobre dirección, gateway, DHCP, DNS y nombre.
 * Cada escritura valida campos y guarda una instantánea HMAC para reversión, padre y helper comparten códec y validación.
 */
@SuppressWarnings("restricted")
public final class NetConfig {
    private static final Marker IT = MarkerManager.getMarker(NetConfig.class.getSimpleName());

    private static final int AF_INET = 2;
    // NL_PREFIX_ORIGIN DE UNA DIRECCION: MANUAL O CONCEDIDA POR DHCP
    private static final int PREFIX_ORIGIN_MANUAL = 1, PREFIX_ORIGIN_DHCP = 3;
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
    private static final int ERROR_TIMEOUT = 1460;

    // MIB_IFROW (IPv4 MIB CLASICO): wszName[256]@0 (512 BYTES), dwIndex@512, dwAdminStatus@540. SE SOBREASIGNA
    // A 1024 PARA NO LEER FUERA; SetIfEntry/GetIfEntry SOLO TOCAN SUS CAMPOS FIJOS
    private static final long IFROW_ALLOC = 1024, OFF_IFROW_INDEX = 512, OFF_IFROW_ADMIN = 540;

    // DNS_INTERFACE_SETTINGS x64 (64 BYTES): Version@0 Flags@8 Domain@16 NameServer@24 SearchList@32 ...
    private static final long DNS_SET_SIZE = 64, OFF_DNS_VERSION = 0, OFF_DNS_FLAGS = 8, OFF_DNS_NAMESERVER = 24;



    /** Descriptores FFM puros, separados para que ForeignFeature los lea sin disparar la carga de la DLL. */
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

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle SET_DNS_H, SET_NAME_H, GET_IF, SET_IF;

    static {
        MethodHandle setDns = null, setName = null, getIf = null, setIf = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            setDns = LINKER.downcallHandle(ip.findOrThrow("SetInterfaceDnsSettings"), Desc.SET_DNS);
            getIf = LINKER.downcallHandle(ip.findOrThrow("GetIfEntry"), Desc.ROW_OP);
            setIf = LINKER.downcallHandle(ip.findOrThrow("SetIfEntry"), Desc.ROW_OP);
            setName = LINKER.downcallHandle(k32.findOrThrow("SetComputerNameExW"), Desc.SET_NAME);
            LOGGER.info(IT, "Native net-config write path bound (iphlpapi DNS/if + kernel32 name)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native net-config write path unavailable", t);
        }
        SET_DNS_H = setDns;
        SET_NAME_H = setName;
        GET_IF = getIf;
        SET_IF = setIf;
    }

    private NetConfig() {}

    // ===================== MODELO DE DATOS DE LA RUTA DE ESCRITURA =====================

    /**
     * Petición SET_*: operación, familia, dirección, prefijo, lifetimes, DNS o nombre, con ifIndex e ifGuid que identifican el adaptador y la instantánea y enabled la privacidad IPv6.
     * Las IP son tipadas (null si no se usan) y Windows recibe su texto canónico.
     */
    public record Apply(Op op, int ifIndex, String ifGuid, int family, Ip address, Ip gatewayV4, int prefixLen,
                        long validLifetime, long preferredLifetime, List<Ip> dns, String name, boolean enabled) {
        /** Valida y normaliza los campos de la petición. */
        public Apply {
            dns = dns == null ? List.of() : List.copyOf(dns);
        }
    }

    /**
     * Instantánea previa del adaptador, firmada para reversión y revalidada campo a campo.
     * Las direcciones son AssignedIp.of (sin DAD ni origen) para que una captura y una petición de la misma asignación sean iguales.
     */
    public record Snapshot(String ifGuid, int ifIndex, String name, boolean dhcpV4Enabled,
                           boolean dnsDhcpV4Enabled, boolean dnsDhcpV6Enabled,
                           boolean temporaryAddressesActiveEnabled, boolean temporaryAddressesActiveKnown,
                           boolean temporaryAddressesPersistentEnabled, boolean temporaryAddressesPersistentKnown,
                           Ip gatewayV4, Ip gatewayV6, int gatewayV6Metric, Ip introducedGatewayV6,
                           List<AssignedIp> v4, List<AssignedIp> v6, List<Ip> dnsV4, List<Ip> dnsV6,
                           List<AssignedIp> introducedV4, List<AssignedIp> introducedV6,
                           List<AssignedIp> introducedTemporaryV6) {
        /** Valida y copia los campos de la instantánea. */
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

    /** Resultado de una operación de escritura: éxito, código Win32 exacto y motivo de rechazo cuando falla. */
    public record ApplyResult(Op op, boolean ok, int win32, String reason) {}

    /** Estado de privacidad IPv6 en ambos stores. Cualquier valor desconocido bloquea una escritura para preservar un rollback exacto. */
    public record TemporaryAddressState(boolean activeKnown, boolean activeEnabled,
                                        boolean persistentKnown, boolean persistentEnabled) {}

    // RESULTADO AGREGADO DE UNA TRANSACCION ELEVADA NEXUS.
    public record BatchResult(List<ApplyResult> results, boolean committed, boolean reverted, String reason) {
        public BatchResult {
            results = results == null ? List.of() : List.copyOf(results);
            reason = reason == null ? "" : reason;
        }
    }

    /** Respuesta ya enmarcada para el helper: estado del protocolo y payload acotado. */
    public record Served(Status status, byte[] payload) {}

    /** Indica si los bindings de escritura quedaron enlazados y las llamadas nativas son invocables. */
    public static boolean available() {
        return SET_DNS_H != null && SET_NAME_H != null && GET_IF != null && SET_IF != null;
    }

    // ===================== CODEC DE PETICION (JSON PLANO, COMPARTIDO PADRE/HELPER) =====================

    /** Serializa una {@link Apply} a JSON plano (lista DNS unida por comas), es el payload de la trama SET_*. */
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

    /** Decodifica el payload a {@link Apply}, o null si el JSON es inválido, no es un objeto o un campo IP no es un literal. */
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

    /** Serializa el adaptador objetivo para BEGIN, COMMIT, REVERT y RESTORE_CONFIG. */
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

    /** Valida una petición antes de cualquier escritura y devuelve el motivo del rechazo, o null si es aceptable. */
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

    /**
     * Indica si el texto es un GUID {8-4-4-4-12} en hex, el único formato aceptado.
     * Rechaza separadores, puntos y ".." para que nada escape la ruta.
     */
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

    /** Indica si la operación pertenece al mismo adaptador local que el objetivo del lote. */
    public static boolean targetMatches(Target target, Apply apply) {
        return validTarget(target) && apply != null && apply.ifIndex() == target.ifIndex()
                && target.ifGuid().equalsIgnoreCase(apply.ifGuid());
    }

    /** Devuelve el objetivo único de un lote ya formado, o null si mezcla adaptadores. */
    public static Target targetOf(List<Apply> applies) {
        if (applies == null || applies.isEmpty() || applies.getFirst() == null) return null;
        Target target = new Target(applies.getFirst().ifIndex(), applies.getFirst().ifGuid());
        if (!validTarget(target)) return null;
        for (Apply apply: applies) if (!targetMatches(target, apply)) return null;
        return target;
    }

    // INSTANTANEA FIRMADA EN %ProgramData%\NeXus Diagnosis\revert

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

    /** Escribe la instantánea firmada en {@code dir/revert-<ifGuid>.json}, validando antes el ifGuid contra traversal. */
    public static Path writeSnapshot(Path dir, Snapshot s, byte[] key) throws IOException {
        if (!validGuid(s.ifGuid())) throw new IOException("Invalid interface GUID for the snapshot");
        Files.createDirectories(dir);
        Path file = dir.resolve("revert-" + s.ifGuid() + ".json");
        Files.writeString(file, envelope(s, key), StandardCharsets.UTF_8);
        return file;
    }

    /** Relee y verifica la instantánea de un ifGuid, o devuelve null si no existe, está adulterada o el ifGuid es inválido. */
    public static Snapshot readSnapshot(Path dir, String ifGuid, byte[] key) {
        if (!validGuid(ifGuid)) return null;
        Path file = dir.resolve("revert-" + ifGuid + ".json");
        try {
            if (!Files.isRegularFile(file)) return null;
            return readVerified(Files.readString(file, StandardCharsets.UTF_8), key);
        } catch (IOException e) {
            LOGGER.warn(IT, "Could not reread the snapshot of {}", ifGuid, e);
            return null;
        }
    }

    /**
     * Carga la clave HMAC de las instantáneas de {@code dir/revert.key}, o la crea con 32 bytes aleatorios si falta.
     * Devuelve null si no se puede leer ni crear.
     */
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
            LOGGER.warn(IT, "Could not load or create the revert key", e);
            return null;
        }
    }

    // DIRECTORIO DE REVERSION O null (BLOQUEO SEGURO): %ProgramData%\NeXus Diagnosis\revert SOLO LO TOCAN SYSTEM Y
    // ADMINISTRADORES, ASI NADIE SIN ELEVAR PLANTA revert.key NI UNA INSTANTANEA NI LA REDIRIGE CON UN ENLACE
    private static Path secureDir() {
        try {
            return SecureFolder.child(SecureFolder.root(note -> LOGGER.warn(IT, "{}", note)), "revert", null, note -> LOGGER.warn(IT, "{}", note));
        } catch (IOException unavailable) {
            LOGGER.warn(IT, "Revert directory unavailable, failing closed: {}", unavailable.getMessage());
            return null;
        }
    }

    // ===================== TRANSACCION ELEVADA: UNA INSTANTANEA, SET_* Y COMMIT/ROLLBACK =====================

    interface Backend {
        Snapshot snapshot(Target target);

        boolean persist(Snapshot snapshot);

        Write apply(Target target, Apply apply);

        ApplyResult restore(Snapshot snapshot, List<Apply> applied);
    }

    record Write(ApplyResult result, boolean changed) {}

    /** Resultado de abrir una transacción: la transacción o el motivo por el que no se pudo. */
    public record Begin(ConfigTransaction transaction, String reason) {}

    /** Transacción de escritura de configuración que se revierte sola si no se confirma a tiempo. */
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

        /** Confirma la transacción y persiste el diario de reversión, falso si expiró o no se pudo persistir. */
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

        /** Revierte los cambios aplicados, falso si la transacción ya estaba confirmada. */
        public synchronized boolean rollback(String why) {
            if (reverted) return true;
            if (committed) return false;
            rollbackLocked(why);
            return reverted;
        }

        /** Revierte si el watchdog expiró y devuelve si lo hizo. */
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

        /** Devuelve el motivo del último resultado de la transacción. */
        public synchronized String reason() {
            return reason;
        }

        /** Devuelve el adaptador objetivo de la transacción. */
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

    /** Inicia una transacción de configuración elevada para el adaptador, o devuelve el motivo si no es posible. */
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

    /** Atiende una operación SET_* dentro de la transacción, validando que el opcode y el payload coincidan. */
    public static Served handle(ConfigTransaction transaction, Op frameOp, byte[] payload) {
        if (transaction == null) return served(Status.BAD_REQUEST, "BEGIN_CONFIG requerido");
        Apply apply = decode(payload);
        if (apply == null || apply.op() != frameOp) return served(Status.BAD_REQUEST, "opcode y payload no coinciden");
        ApplyResult result = transaction.apply(apply);
        return served(result.ok() ? Status.OK : Status.ERROR, resultPayload(result));
    }

    /** Restaura la última instantánea firmada del adaptador y devuelve la respuesta para el helper. */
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

    // ===================== LLAMADAS NATIVAS DE ESCRITURA (COMPILADAS E INVOCABLES SOLO ELEVADO) =====================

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
            case SET_IPV4 -> staticIpv4(target, adapter, apply);
            case SET_IPV6 -> NetTcpip.addAddress(apply.ifIndex(), apply.address(), apply.prefixLen(), apply.enabled());
            case SET_DNS -> dns(apply.ifGuid(), apply.dns());
            case SET_IPV6_PRIVACY -> privacy(apply.enabled(), apply.enabled());
            case SET_IPV6_GATEWAY -> ipv6Gateway(target, adapter, apply);
            case SET_NAME -> name(apply.name());
            case ADAPTER_BOUNCE -> bounce(target.ifIndex());
            case TO_DHCP -> dhcpIpv4(target, adapter);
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
        // UNA DIRECCION YA AUSENTE (UNA TEMPORAL TRAS REINICIAR, POR EJEMPLO) YA CUMPLE LA RESTAURACION
        for (AssignedIp entry: introducedV6)
            worst = orFirst(worst, NetTcpip.deleteAddress(v6Index, entry.ip(), temporaryV6.contains(entry)));

        Ip introducedGateway = applied == null || applied.isEmpty() ? snapshot.introducedGatewayV6() : null;
        if (applied != null) for (Apply apply: applied) {
            if (apply != null && apply.op() == Op.SET_IPV6_GATEWAY) introducedGateway = apply.address();
        }
        Ip retired = introducedGateway;
        if (retired != null)
            worst = orFirst(worst, NetTcpip.deleteDefaultRoutes(v6Index, true, hop -> hop.same(retired)));
        if (snapshot.gatewayV6() != null)
            worst = orFirst(worst, defaultRoute(v6Index, snapshot.gatewayV6(), snapshot.gatewayV6Metric()));

        if (snapshot.dhcpV4Enabled()) {
            worst = orFirst(worst, dhcpIpv4(target, adapter));
        } else if (!snapshot.v4().isEmpty()) {
            AssignedIp primaryEntry = staticV4(snapshot);
            Apply primary = primaryEntry == null ? null : entryApply(target, primaryEntry, snapshot.gatewayV4());
            worst = orFirst(worst, primary == null ? -1 : staticIpv4(target, adapter, primary));
            for (AssignedIp entry: snapshot.v4()) {
                if (entry.equals(primaryEntry)) continue;
                Apply extra = entryApply(target, entry, null);
                worst = orFirst(worst, extra == null ? -1
                        : NetTcpip.addAddress(target.ifIndex(), extra.address(), extra.prefixLen(), false));
            }
        } else {
            worst = orFirst(worst, -1);
        }

        if (snapshot.dnsDhcpV4Enabled()) worst = orFirst(worst, dnsFamily(snapshot.ifGuid(), List.of(), false));
        else if (!snapshot.dnsV4().isEmpty())
            worst = orFirst(worst, dnsFamily(snapshot.ifGuid(), snapshot.dnsV4(), false));
        if (snapshot.dnsDhcpV6Enabled()) worst = orFirst(worst, dnsFamily(snapshot.ifGuid(), List.of(), true));
        else if (!snapshot.dnsV6().isEmpty())
            worst = orFirst(worst, dnsFamily(snapshot.ifGuid(), snapshot.dnsV6(), true));
        if (snapshot.temporaryAddressesActiveKnown() && snapshot.temporaryAddressesPersistentKnown())
            worst = orFirst(worst, privacy(snapshot.temporaryAddressesActiveEnabled(), snapshot.temporaryAddressesPersistentEnabled()));
        if (snapshot.name() != null && !snapshot.name().isBlank()) worst = orFirst(worst, name(snapshot.name()));
        return new ApplyResult(Op.REVERT_CONFIG, worst == 0, worst,
                worst == 0 ? "configuración anterior restaurada" : "la reversión falló con código " + worst);
    }

    // IPV4 FIJA CON SEMANTICA DE REEMPLAZO: DHCP APAGADO Y SOLO QUEDAN LA DIRECCION PEDIDA Y SU PUERTA DE ENLACE (SI LA
    // HAY, UNA RED AISLADA NO LA LLEVA). LO QUE YA COINCIDE SE CONSERVA PARA NO CORTAR LA CONEXION NI REPETIR DAD
    private static int staticIpv4(Target target, Adapter adapter, Apply apply) {
        int ifIndex = target.ifIndex();
        Ip gateway = apply.gatewayV4();
        int code = adapter.dhcpV4Enabled() ? NetTcpip.dhcp(ifIndex, false) : 0;
        if (code != 0) return code;
        Adapter current = adapter.dhcpV4Enabled() ? awaitDhcpRelease(target) : adapter;
        code = NetTcpip.deleteDefaultRoutes(ifIndex, false, hop -> !hop.same(gateway));
        if (code == 0) code = NetTcpip.deleteManualV4(ifIndex, apply.address(), apply.prefixLen());
        if (code == 0 && !assigned(current, apply.address(), apply.prefixLen()))
            code = NetTcpip.addAddress(ifIndex, apply.address(), apply.prefixLen(), false);
        if (code == 0 && gateway != null) code = defaultRoute(ifIndex, gateway, 1);
        return code;
    }

    // VUELTA A DHCP IPV4: LAS DIRECCIONES Y RUTAS MANUALES SE RETIRAN ANTES DE ENCENDERLO PARA QUE NO CONVIVAN CON LA
    // CONCESION; UN ADAPTADOR QUE YA ESTA EN DHCP NO SE TOCA
    private static int dhcpIpv4(Target target, Adapter adapter) {
        if (adapter.dhcpV4Enabled()) return 0;
        int code = NetTcpip.deleteDefaultRoutes(target.ifIndex(), false, hop -> true);
        if (code == 0) code = NetTcpip.deleteManualV4(target.ifIndex(), null, 0);
        return code == 0 ? NetTcpip.dhcp(target.ifIndex(), true) : code;
    }

    // AL APAGAR DHCP SU CLIENTE LIBERA LA CONCESION EN SEGUNDO PLANO; SE ESPERA HASTA 3 s A QUE LA DIRECCION DHCP
    // DESAPAREZCA PARA QUE NO CHOQUE CON LA FIJA NI SOBREVIVA SU RUTA
    private static Adapter awaitDhcpRelease(Target target) {
        long deadline = System.nanoTime() + 3_000_000_000L;
        Adapter current = adapter(target);
        while (current != null && System.nanoTime() < deadline
                && current.unicastV4().stream().anyMatch(entry -> entry.prefixOrigin() == PREFIX_ORIGIN_DHCP)) {
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            current = adapter(target);
        }
        return current;
    }

    // UNA DIRECCION MANUAL YA ASIGNADA CON ESE PREFIJO NO SE VUELVE A CREAR
    private static boolean assigned(Adapter adapter, Ip address, int prefixLength) {
        return adapter != null && adapter.unicastV4().stream().anyMatch(entry -> entry.prefixOrigin() == PREFIX_ORIGIN_MANUAL
                && entry.prefixLength() == prefixLength && entry.ip().same(address));
    }

    // RUTA POR DEFECTO HACIA nextHop EN LA INTERFAZ: SE CREA, O SOLO SE AJUSTA SU METRICA SI YA EXISTE
    private static int defaultRoute(int ifIndex, Ip nextHop, int metric) {
        for (Route route: Iphlp.routes()) {
            if (!route.isDefault() || route.ifIndex() != ifIndex || !nextHop.same(route.nextHop())) continue;
            return route.metric() == metric ? 0 : NetTcpip.defaultRouteMetric(ifIndex, nextHop, metric);
        }
        return NetTcpip.addDefaultRoute(ifIndex, nextHop, metric);
    }

    /** Consulta sin privilegios ambos almacenes de las direcciones IPv6 temporales para precargar el editor. */
    public static TemporaryAddressState temporaryAddressState() {
        int active = NetTcpip.temporaryAddresses(false), persistent = NetTcpip.temporaryAddresses(true);
        return new TemporaryAddressState(active >= 0, active == 1, persistent >= 0, persistent == 1);
    }

    // ESCRIBE AMBOS ALMACENES Y RELEE: SOLO CUENTA COMO EXITO LO QUE WINDOWS CONFIRMA
    private static int privacy(boolean activeEnabled, boolean persistentEnabled) {
        int active = NetTcpip.useTemporaryAddresses(false, activeEnabled);
        if (active != 0) return active;
        int persistent = NetTcpip.useTemporaryAddresses(true, persistentEnabled);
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
            int removed = NetTcpip.deleteDefaultRoutes(ifIndex, true, hop -> hop.same(current));
            if (removed != 0) return removed;
        }
        return same ? NetTcpip.defaultRouteMetric(ifIndex, apply.address(), apply.prefixLen())
                : NetTcpip.addDefaultRoute(ifIndex, apply.address(), apply.prefixLen());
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

    /**
     * Devuelve los bits de red de una IPv6 como hex, un dígito por cada 4 bits del prefijo.
     * Si el corte cae a mitad de un dígito, sus bits de host ya salen en cero porque Prefix enmascara la red.
     */
    public static String ipv6FixedPrefixHex(AssignedIp observed) {
        if (!observed.ip().v6() || observed.prefixLength() < 1) return "";
        return HexFormat.of().formatHex(observed.network().network().bytes()).substring(0, (observed.prefixLength() + 3) >>> 2);
    }

    /**
     * Devuelve los bits de host de una IPv6 como hex alineado a la izquierda, empieza donde termina el prefijo.
     * Si el corte no cae en un nibble, el último dígito se completa con ceros, es la forma que {@code combineIpv6Suffix} acepta.
     */
    public static String ipv6SuffixHex(AssignedIp observed) {
        int prefix = observed.prefixLength(), hostBits = 128 - prefix, digits = (hostBits + 3) >>> 2;
        if (!observed.ip().v6() || prefix < 1 || prefix > 127) return "";
        // DIRECCION XOR RED = SOLO LOS BITS DE HOST; SE CORREN A LA IZQUIERDA PARA LLENAR DIGITOS HEX COMPLETOS
        BigInteger host = new BigInteger(1, observed.ip().bytes()).xor(new BigInteger(1, observed.network().network().bytes()));
        String hex = host.shiftLeft(digits * 4 - hostBits).toString(16);
        return "0".repeat(digits - hex.length()) + hex;
    }

    /** Inserta dos puntos cada cuatro dígitos sin alterar los bits, útil para prefijos y sufijos de longitud parcial. */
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
     * Une los bits de red observados con el sufijo hex escrito sin asumir /64, o devuelve null si el sufijo no cabe en el host.
     * Sin "::" el sufijo va alineado a la izquierda (como {@code ipv6SuffixHex}) y con "::" los ceros rellenan por la izquierda.
     */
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

    /** Construye una escritura IPv6 manual estable desde un sufijo que empieza justo al terminar el prefijo observado. */
    public static Apply manualIpv6(Target target, AssignedIp observed, String suffix) {
        Ip full = observed == null ? null : combineIpv6Suffix(observed, suffix);
        if (!validTarget(target) || full == null) return null;
        Apply apply = new Apply(Op.SET_IPV6, target.ifIndex(), target.ifGuid(), 6, full, null, observed.prefixLength(),
                LIFETIME_INFINITE, LIFETIME_INFINITE, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    /** Construye la IPv4 estática y su gateway on-link para el editor local. */
    public static Apply staticIpv4(Target target, AssignedIp address, Ip gateway) {
        if (!validTarget(target) || address == null) return null;
        Apply apply = new Apply(Op.SET_IPV4, target.ifIndex(), target.ifGuid(), 4, address.ip(), gateway, address.prefixLength(),
                LIFETIME_INFINITE, LIFETIME_INFINITE, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    /** Construye DNS estático por las familias presentes, una lista vacía restaura ambas familias a automático. */
    public static Apply dnsServers(Target target, List<Ip> servers) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_DNS, target.ifIndex(), target.ifGuid(), 0, null, null, 0,
                0, 0, servers, "", false);
        return validate(apply) == null ? apply : null;
    }

    /** Construye el retorno seguro de IPv4 a DHCP sin alterar DNS ni aceptar campos adicionales. */
    public static Apply dhcpIpv4(Target target) {
        if (!validTarget(target)) return null;
        return new Apply(Op.TO_DHCP, target.ifIndex(), target.ifGuid(), 0, null, null, 0,
                0, 0, List.of(), "", false);
    }

    /** Construye la ruta IPv6 predeterminada, la métrica viaja en prefixLen solo dentro del opcode cerrado. */
    public static Apply ipv6Gateway(Target target, Ip gateway, int metric) {
        if (!validTarget(target)) return null;
        Apply apply = new Apply(Op.SET_IPV6_GATEWAY, target.ifIndex(), target.ifGuid(), 6, gateway, null, metric,
                0, 0, List.of(), "", false);
        return validate(apply) == null ? apply : null;
    }

    /** Construye la única opción global para las direcciones IPv6 temporales. */
    public static Apply temporaryAddresses(Target target, boolean enabled) {
        if (!validTarget(target)) return null;
        return new Apply(Op.SET_IPV6_PRIVACY, target.ifIndex(), target.ifGuid(), 0, null, null, 0,
                0, 0, List.of(), "", enabled);
    }

    // SetInterfaceDnsSettings POR FAMILIA: UNA FAMILIA SIN SERVIDORES VUELVE A DHCP, NO QUEDA CON UNA LISTA ESTATICA VIEJA
    private static int dns(String guid, List<Ip> servers) {
        List<Ip> v4 = servers.stream().filter(server -> !server.v6()).toList(), v6 = servers.stream().filter(Ip::v6).toList();
        return orFirst(dnsFamily(guid, v4, false), dnsFamily(guid, v6, true));
    }

    // UNA LLAMADA A SetInterfaceDnsSettings PARA UNA FAMILIA: GUID POR VALOR, VERSION 1, LOS FLAGS DE dnsFlags Y LA LISTA;
    // CON EL FLAG NAMESERVER Y UNA LISTA VACIA WINDOWS BORRA LOS SERVIDORES FIJOS DE ESA FAMILIA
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

    // ===================== ORQUESTACION DEL PADRE: UN UAC Y LA MISMA TUBERIA DURANTE EL WATCHDOG =====================

    /**
     * Aplica un lote con una sola elevación. Tras las escrituras ejecuta {@code afterApplied} y conserva la tubería elevada hasta que {@code rehomed} confirme el nuevo camino.
     * Sin confirmación ordena rollback antes de 20 segundos.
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

    /** Restaura manualmente la última instantánea firmada del adaptador mediante una sola elevación. */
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
}
