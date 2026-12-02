package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Prueba del árbol de diagnóstico. Cada una tiene un identificador estable (el id de su aviso), un nombre visible, un
 * padre que el árbol dibuja y, opcionalmente, prerrequisitos extra que no se dibujan. Si alguno falla o no aplica, la
 * prueba queda deshabilitada y señala la causa real.
 */
public enum Check {
    // EQUIPO, ENLACE Y RED LOCAL
    NIC("nic", "Adaptador", null, false),
    LINK("link", "Enlace físico", NIC, false),
    WIFI("wifi", "Wi-Fi", NIC, false),
    IPV4("connection-ipv4", "Asignación IPv4", NIC, false),
    DHCP("connection-dhcp", "Respondedores DHCP", IPV4, false),
    CONFLICTS("connection-conflicts", "Conflictos IP", IPV4, false),
    TRAFFIC("connection-traffic", "Tráfico LAN", IPV4, false),
    GATEWAY("connection-gateway", "Puerta de enlace", IPV4, false),
    ROUTES("routes", "Ruta por defecto", GATEWAY, false),
    ROUTER("router", "Huella del router", GATEWAY, false),
    UPNP("upnp", "UPnP IGD", GATEWAY, false),
    TR064("tr064", "TR-064", GATEWAY, false),
    // INTERNET POR IPV4
    INTERNET("internet", "Internet", GATEWAY, false),
    DNS("dns", "Resolución DNS", INTERNET, false),
    DNS_SECURITY("dns-security", "Seguridad DNS", DNS, false),
    TLS("tls", "Interceptación TLS", DNS, false),
    PING("ping", "Ping", INTERNET, false),
    TRACE("trace", "Traceroute", INTERNET, false),
    PMTU("pmtu", "MTU de ruta", INTERNET, false),
    NAT("nat", "Comportamiento NAT", INTERNET, false),
    SIP_ALG("sip-alg", "SIP ALG", INTERNET, false),
    TCP("tcp", "Salud TCP", INTERNET, false),
    BANDWIDTH("bandwidth", "Ancho de banda", INTERNET, false),
    BUFFERBLOAT("bufferbloat", "Bufferbloat", BANDWIDTH, false),
    // IPV6
    IPV6("ipv6", "IPv6", NIC, false),
    DUAL_STACK("dual-stack", "Doble pila", IPV6, false),
    // HAPPY EYEBALLS COMPARA LAS DOS FAMILIAS: SIN INTERNET POR IPV4 TAMPOCO SE PUEDE MEDIR
    EYEBALLS("eyeballs", "Happy Eyeballs", DUAL_STACK, false, INTERNET),
    // SISTEMA: EL GRUPO SOLO ORDENA, NUNCA BLOQUEA
    SYSTEM("system", "Sistema", null, true),
    EVENTS("events", "Eventos de Windows", SYSTEM, false),
    DEEP("deep", "Diagnóstico profundo", SYSTEM, false),
    SERVICES("services", "Servicios de red", SYSTEM, false),
    ROOTS("roots", "Almacén de raíces", SYSTEM, false);

    private static final Map<String, Check> BY_ID = new HashMap<>();
    private static final Map<Check, List<Check>> CHILDREN = new EnumMap<>(Check.class);

    static {
        for (final Check check: values()) {
            BY_ID.put(check.id, check);
            CHILDREN.put(check, new ArrayList<>());
        }
        for (final Check check: values()) if (check.parent != null) CHILDREN.get(check.parent).add(check);
        CHILDREN.replaceAll((check, list) -> Collections.unmodifiableList(list));
    }

    private final String id;
    private final String label;
    private final Check parent;
    private final boolean group;
    private final List<Check> requires;

    Check(final String id, final String label, final Check parent, final boolean group, final Check... requires) {
        this.id = id;
        this.label = label;
        this.parent = parent;
        this.group = group;
        this.requires = List.of(requires);
    }

    /** Identificador estable, igual al id del aviso que produce la prueba. */
    public String id() {
        return this.id;
    }

    /** Nombre visible en español. */
    public String label() {
        return this.label;
    }

    /** Prerrequisito directo, o null en las raíces. */
    public Check parent() {
        return this.parent;
    }

    /** Prerrequisitos extra que el árbol no dibuja (declarados antes que esta prueba), vacío en casi todas. */
    public List<Check> requires() {
        return this.requires;
    }

    /** Indica si el nodo solo agrupa pruebas y no mide nada por sí mismo. */
    public boolean group() {
        return this.group;
    }

    /** Pruebas que dependen directamente de esta, en orden de declaración. */
    public List<Check> children() {
        return CHILDREN.get(this);
    }

    /** Prueba con ese id, o null si no existe. */
    public static Check of(final String id) {
        return id == null ? null : BY_ID.get(id);
    }

    /** Raíces del árbol en orden de declaración. */
    public static List<Check> roots() {
        final List<Check> roots = new ArrayList<>();
        for (final Check check: values()) if (check.parent == null) roots.add(check);
        return roots;
    }

    /**
     * Aplica las dependencias a los estados medidos. Una prueba cuyo padre o prerrequisito extra falla (BAD) o está
     * deshabilitado queda DISABLED y apunta a la causa original (el padre se mira primero). Las pruebas sin estado
     * medido quedan pendientes (NEUTRAL).
     */
    public static Map<Check, CheckStatus> resolve(final Map<Check, CheckStatus> measured) {
        final Map<Check, CheckStatus> resolved = new EnumMap<>(Check.class);
        // EL ORDEN DE DECLARACION GARANTIZA QUE CADA PRERREQUISITO SE RESUELVE ANTES QUE LA PRUEBA QUE LO NECESITA
        for (final Check check: values()) {
            Check cause = null;
            final List<Check> above = new ArrayList<>(check.requires.size() + 1);
            if (check.parent != null && !check.parent.group) above.add(check.parent);
            above.addAll(check.requires);
            for (final Check prerequisite: above) {
                final CheckStatus status = resolved.get(prerequisite);
                if (status.state() != State.BAD && status.state() != State.DISABLED) continue;
                cause = status.cause() != null ? status.cause() : prerequisite;
                break;
            }
            resolved.put(check, cause == null ? measured.getOrDefault(check, CheckStatus.pending(check))
                    : new CheckStatus(check, State.DISABLED, false, "Requiere " + cause.label, cause));
        }
        return resolved;
    }
}
