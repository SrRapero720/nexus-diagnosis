package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Adaptador de red del equipo tal como lo reporta Windows: identidad, medio, enlace, MTU y métrica por familia,
 * direcciones asignadas, DNS y puertas de enlace. MAC, puertas de enlace y servidor DHCP son null si faltan.
 *
 * @param friendly nombre visible de la conexión
 * @param description descripción NDIS del controlador
 * @param mac dirección física; null en túneles sin MAC de 48 bits
 * @param guid nombre del adaptador con formato {8-4-4-4-12}
 * @param category medio del adaptador
 * @param up verdadero si el estado operativo indica enlace activo
 * @param ifType tipo de interfaz IANA
 * @param ifIndex índice IPv4 de la interfaz
 * @param ipv6IfIndex índice IPv6 de la interfaz; cero si la familia no está enlazada
 * @param txSpeed velocidad de transmisión en bit/s
 * @param rxSpeed velocidad de recepción en bit/s
 * @param mtuV4 MTU de la interfaz IPv4
 * @param mtuV6 MTU de la interfaz IPv6
 * @param ipv4Metric métrica de la interfaz IPv4
 * @param ipv6Metric métrica de la interfaz IPv6
 * @param dhcpV4Enabled verdadero si IPv4 se configura por DHCP
 * @param dhcpV4 servidor DHCP que entregó la concesión IPv4
 * @param dnsSuffix sufijo DNS de la conexión
 * @param unicastV4 direcciones IPv4 asignadas
 * @param unicastV6 direcciones IPv6 asignadas
 * @param dnsV4 servidores DNS IPv4 en orden de prioridad
 * @param dnsV6 servidores DNS IPv6 en orden de prioridad
 * @param gatewayV4 puerta de enlace IPv4
 * @param gatewayV6 puerta de enlace IPv6
 * @param defaultV4Disabled verdadero si Windows ignora las rutas predeterminadas IPv4 de la interfaz
 * @param defaultV6Disabled verdadero si Windows ignora las rutas predeterminadas IPv6 de la interfaz
 */
public record Adapter(String friendly, String description, Mac mac, String guid, Category category, boolean up,
                      int ifType, int ifIndex, int ipv6IfIndex, long txSpeed, long rxSpeed, int mtuV4, int mtuV6,
                      int ipv4Metric, int ipv6Metric, boolean dhcpV4Enabled, Ip dhcpV4, String dnsSuffix,
                      List<AssignedIp> unicastV4, List<AssignedIp> unicastV6, List<Ip> dnsV4, List<Ip> dnsV6,
                      Ip gatewayV4, Ip gatewayV6, boolean defaultV4Disabled, boolean defaultV6Disabled) {
    // IANA ifType: 6 ETHERNET, 71 WIFI, 23 PPP, 24 LOOPBACK Y 131 TUNNEL
    private static final int IF_ETHERNET = 6, IF_WIFI = 71, IF_PPP = 23, IF_LOOPBACK = 24, IF_TUNNEL = 131;

    /** Medio del adaptador; Bluetooth solo se distingue con el medio físico de sus contadores. */
    public enum Category {ETHERNET, WIFI, BLUETOOTH, TUNNEL, LOOPBACK, OTHER}

    /** Copia las listas de direcciones y DNS para que el registro sea inmutable. */
    public Adapter {
        unicastV4 = List.copyOf(unicastV4);
        unicastV6 = List.copyOf(unicastV6);
        dnsV4 = List.copyOf(dnsV4);
        dnsV6 = List.copyOf(dnsV6);
    }

    /** Medio según el tipo IANA; los controladores VPN conocidos son túneles aunque se anuncien como Ethernet. */
    public static Category category(int ifType, String description) {
        String driver = description == null ? "" : description.toLowerCase(Locale.ROOT);
        if (driver.contains("wireguard") || driver.contains("wintun") || driver.contains("tap-windows")
                || driver.contains("openvpn") || driver.contains("anyconnect") || driver.contains("fortinet")
                || driver.contains("globalprotect") || driver.contains("tailscale") || driver.contains("vpn adapter"))
            return Category.TUNNEL;
        return switch (ifType) {
            case IF_ETHERNET -> Category.ETHERNET;
            case IF_WIFI -> Category.WIFI;
            case IF_PPP, IF_TUNNEL -> Category.TUNNEL;
            case IF_LOOPBACK -> Category.LOOPBACK;
            default -> Category.OTHER;
        };
    }

    /** Verdadero si el medio es una conexión física Ethernet o Wi-Fi. */
    public boolean physical() {
        return category == Category.ETHERNET || category == Category.WIFI;
    }

    /** Índice de la interfaz para la familia pedida; sin índice IPv6 propio se usa el IPv4. */
    public int index(boolean v6) {
        return v6 && ipv6IfIndex > 0 ? ipv6IfIndex : ifIndex;
    }

    /** Nombre visible: la conexión, la descripción o, sin ambas, el índice. */
    public String name() {
        if (friendly != null && !friendly.isBlank()) return friendly;
        return description != null && !description.isBlank() ? description : "interfaz " + ifIndex;
    }

    /** Verdadero si tiene una IPv6 global (GUA) asignada. */
    public boolean hasGlobalV6() {
        for (AssignedIp address: unicastV6) if (address.ip().global()) return true;
        return false;
    }

    /**
     * Prefijo delegado (PD): la primera GUA enmascarada a su prefijo on-link, la red que el ISP delega al enlace.
     *
     * @return el prefijo, o null si no hay una GUA con bits de host editables
     */
    public Prefix guaPrefix() {
        for (AssignedIp address: unicastV6) {
            // /128 ES UNA RUTA DE HOST, NO DEJA BITS EDITABLES; EL ISP PUEDE ENTREGAR PREFIJOS MAS LARGOS QUE /64
            if (address.ip().global() && address.prefixLength() > 0 && address.prefixLength() < 128) return address.network();
        }
        return null;
    }

    /** Direcciones asignadas: primero las IPv4 y después las IPv6. */
    public List<AssignedIp> addresses() {
        List<AssignedIp> out = new ArrayList<>(unicastV4);
        out.addAll(unicastV6);
        return out;
    }

    /** Servidores DNS en orden de prioridad, IPv4 antes que IPv6. */
    public List<Ip> dns() {
        List<Ip> out = new ArrayList<>(dnsV4);
        out.addAll(dnsV6);
        return out;
    }

    /**
     * Dirección de origen hacia el destino, con un subconjunto de las reglas de RFC 6724 que aproxima a la pila: de su
     * familia y usable (ni tentativa ni duplicada). Prefiere la red más específica que contiene al destino, después el
     * mismo alcance (una link-local, IPv4 169.254 o IPv6 fe80, solo para destinos de enlace), una IPv6 global hacia un
     * destino global, una dirección preferida antes que una obsoleta y, en IPv6, la temporal de privacidad.
     *
     * @return la dirección elegida, o null si el adaptador no tiene ninguna usable
     */
    public AssignedIp source(Ip destination) {
        AssignedIp best = null;
        int bestScore = -1;
        boolean linkDestination = destination.scope() == Ip.Scope.LINK;
        for (AssignedIp assigned: destination.v6() ? unicastV6 : unicastV4) {
            if (assigned.duplicate() || assigned.tentative() || assigned.ip().scope() == Ip.Scope.UNSPECIFIED) continue;
            // UNA IPV6 LINK-LOCAL SOLO HABLA CON SU ENLACE; EN IPV4 UNA APIPA QUEDA COMO ULTIMO RECURSO
            boolean scoped = (assigned.ip().scope() == Ip.Scope.LINK) == linkDestination;
            if (destination.v6() && !scoped) continue;
            // NIVELES LEXICOGRAFICOS: CONTENCION Y PREFIJO > ALCANCE > GUA HACIA GLOBAL (UNA ULA NO SALE) > PREFERIDA > TEMPORAL
            int score = (assigned.network().contains(destination) ? 1_000_000 + assigned.prefixLength() * 1_000 : 0)
                    + (scoped ? 400 : 0) + (destination.v6() && destination.global() && assigned.ip().global() ? 200 : 0)
                    + (assigned.preferred() ? 100 : 0) + (assigned.origin() == AssignedIp.Origin.TEMPORARY ? 50 : 0);
            if (score > bestScore) {
                best = assigned;
                bestScore = score;
            }
        }
        return best;
    }

    /** IPv4 local de la conexión hacia su propia puerta de enlace; ver {@link #localV4(Ip)}. */
    public Ip localV4() {
        return localV4(gatewayV4);
    }

    /**
     * IPv4 local de la conexión: un adaptador con varias direcciones sigue siendo una sola salida y la puerta de
     * enlace elige su dirección on-link. Prefiere RFC 1918, luego cualquier otra y al final CGNAT; nunca APIPA, una
     * tentativa ni una duplicada.
     *
     * @return la dirección, o null si el adaptador no tiene una IPv4 asignable
     */
    public Ip localV4(Ip gateway) {
        Ip best = null;
        int bestScore = -1;
        for (AssignedIp address: unicastV4) {
            if (!address.ip().assignable() || address.ip().scope() == Ip.Scope.LINK || address.duplicate() || address.tentative()) continue;
            int score = switch (address.ip().scope()) {
                case PRIVATE -> 3;
                case SHARED -> 1;
                default -> 2;
            };
            if (gateway != null && address.prefixLength() > 0 && address.network().contains(gateway)) score += 10;
            if (score > bestScore) {
                best = address.ip();
                bestScore = score;
            }
        }
        return best;
    }

    /**
     * Foto de los adaptadores del equipo con su tabla de rutas.
     *
     * @param nics adaptadores en el orden de GetAdaptersAddresses
     * @param primary adaptador primario: el Ethernet o Wi-Fi con la mejor ruta predeterminada /0 (aunque Windows la ignore
     *                mientras una VPN desvía el tráfico) o, sin ella, el primero activo con IPv4, físico y con puerta antes;
     *                sin IPv4 en ninguno, el físico activo (DHCP fallido); null si no hay
     * @param routes tabla de rutas completa
     */
    public record Snapshot(List<Adapter> nics, Adapter primary, List<Route> routes) {
        /** Copia defensivamente los adaptadores y las rutas. */
        public Snapshot {
            nics = List.copyOf(nics);
            routes = List.copyOf(routes);
        }

        /**
         * Verdadero si Windows no puede elegir una puerta de enlace IPv4: dos o más rutas predeterminadas de adaptadores
         * activos no túnel empatan en la mejor métrica efectiva (ruta + interfaz) con saltos distintos. Una ruta con peor
         * métrica es un respaldo (ZeroTier, Hamachi, una segunda NIC) que nunca compite con la ganadora.
         */
        public boolean defaultRouteConflictV4() {
            List<Ip> hops = new ArrayList<>();
            long best = Long.MAX_VALUE;
            for (Route route: routes) {
                if (!route.isDefault() || route.v6() || route.nextHop() == null) continue;
                Adapter owner = null;
                for (Adapter nic: nics) if (nic.ifIndex() == route.ifIndex()) { owner = nic; break; }
                if (owner == null || !owner.up() || owner.category() == Category.TUNNEL || owner.defaultV4Disabled()) continue;
                // SOLO LAS RUTAS EMPATADAS EN LA MEJOR METRICA COMPITEN; UNA MEJOR NUEVA DESCARTA LAS ANTERIORES
                long metric = Math.max(0, route.metric()) + Math.max(0, owner.ipv4Metric());
                if (metric > best) continue;
                if (metric < best) {
                    best = metric;
                    hops.clear();
                }
                if (!hops.contains(route.nextHop())) hops.add(route.nextHop());
            }
            return hops.size() > 1;
        }
    }

    /**
     * Identidad de un adaptador para una escritura (configuración IP o del controlador): el índice que usan las API de red
     * y el GUID que nombra su instantánea de reversión.
     *
     * @param ifIndex índice de interfaz
     * @param ifGuid GUID del adaptador con llaves ({8-4-4-4-12})
     */
    public record Target(int ifIndex, String ifGuid) {}
}
