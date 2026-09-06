package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.win.Iphlp;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Modelo de diagnostico por adaptador construido sobre {@link Iphlp}: cruza los adaptadores con la tabla
 * de rutas y la tabla de interfaces para exponer, por NIC, velocidades de enlace, categoria de medio,
 * MTU y metrica por familia, servidor DHCP, prefijos, DNS y puertas de enlace. No lanza procesos.
 */
public final class AdapterFacts {
    private static final int AF_INET = 2, AF_INET6 = 23;
    // IANA ifType: 6 ETHERNET, 71 802.11 (WIFI), 24 LOOPBACK, 131 TUNNEL, 144 IEEE1394; EL RESTO OTHER
    private static final int IF_ETHERNET = 6, IF_WIFI = 71, IF_LOOPBACK = 24, IF_TUNNEL = 131;

    private AdapterFacts() {
    }

    /**
     * Categoria del medio fisico del adaptador, derivada del ifType de Windows.
     */
    public enum Category {ETHERNET, WIFI, TUNNEL, LOOPBACK, OTHER}

    /**
     * Datos de diagnostico de un adaptador: enlace, categoria, MTU/metrica por familia, DHCP, prefijos. El guid es el AdapterName {8-4-4-4-12}.
     */
    public record Nic(String friendly, String description, String mac, String guid, Category category, boolean up,
                      int ifType,
                      int ifIndex, int ipv6IfIndex, long txSpeed, long rxSpeed, int mtuV4, int mtuV6, int ipv4Metric,
                      int ipv6Metric,
                      boolean dhcpV4Enabled, String dhcpV4, String dnsSuffix,
                      List<IphlpUnicast> unicastV4, List<IphlpUnicast> unicastV6,
                      List<String> dnsV4, List<String> dnsV6, String gatewayV4, String gatewayV6) {
        public boolean hasGlobalV6() {
            for (IphlpUnicast u: unicastV6) if (IpTools.isGlobalV6(u.ip())) return true;
            return false;
        }

        public boolean hasV6Gateway() {
            return gatewayV6 != null && !gatewayV6.isBlank();
        }

        public boolean hasV6Dns() {
            return !dnsV6.isEmpty();
        }

        /**
         * Prefijo on-link de la primera dirección GUA del adaptador, o vacío cuando no existe.
         */
        public String guaPrefix() {
            return delegatedPrefix(unicastV6);
        }
    }

    /**
     * Foto completa: NICs con su diagnostico, el adaptador activo y la tabla de rutas cruda.
     */
    public record Snapshot(List<Nic> nics, Nic primary, List<IphlpRoute> routes) {
        // PREFIJO IPv6 DELEGADO POR EL ISP (PD) DEL ADAPTADOR ACTIVO, "<red>::/<len>"; "" SI NO HAY GUA
        public String delegatedPrefixV6() {
            return primary == null ? "" : delegatedPrefix(primary.unicastV6());
        }

        // RUTAS POR DEFECTO (prefijo /0) DE AMBAS FAMILIAS: VARIAS CON DISTINTO SALTO = POSIBLE CONFLICTO
        public List<IphlpRoute> defaultRoutes() {
            List<IphlpRoute> out = new ArrayList<>();
            for (IphlpRoute r: routes) if (r.isDefault()) out.add(r);
            return out;
        }

        // CONFLICTO v4: DOS O MAS RUTAS POR DEFECTO IPv4 CON SALTOS DISTINTOS (MULTI-GATEWAY / DOBLE WAN MAL PUESTO)
        public boolean defaultRouteConflictV4() {
            List<String> hops = new ArrayList<>();
            for (IphlpRoute r: routes) {
                boolean active = false;
                for (Nic nic: nics)
                    if (nic.ifIndex() == r.ifIndex() && nic.up()) {
                        active = true;
                        break;
                    }
                if (active && r.isDefault() && r.destPrefix().indexOf(':') < 0
                        && !r.nextHop().isBlank() && !hops.contains(r.nextHop())) {
                    hops.add(r.nextHop());
                }
            }
            return hops.size() > 1;
        }
    }

    // FOTO DEL SISTEMA: ADAPTADORES + RUTAS + MTU/METRICA POR FAMILIA, CORRELACIONADOS POR indice DE INTERFAZ
    public static Snapshot capture() {
        List<IphlpAdapter> adapters = Iphlp.adapters();
        List<IphlpRoute> routes = Iphlp.routes();
        List<Iphlp.IfRow> ifRows = Iphlp.interfaces();

        List<Nic> nics = new ArrayList<>(adapters.size());
        for (IphlpAdapter a: adapters) {
            int mtuV4 = mtuFor(ifRows, AF_INET, a.ifIndex(), a.mtu());
            int mtuV6 = mtuFor(ifRows, AF_INET6, a.ipv6IfIndex(), a.mtu());
            Nic nic = new Nic(a.friendly(), a.description(), a.mac(), a.guid(), category(a.ifType()), a.up(), a.ifType(),
                    a.ifIndex(), a.ipv6IfIndex(), a.txSpeed(), a.rxSpeed(), mtuV4, mtuV6, a.ipv4Metric(), a.ipv6Metric(),
                    a.dhcpV4Enabled(), a.dhcpV4(), a.dnsSuffix(),
                    a.unicastV4(), a.unicastV6(), a.dnsV4(), a.dnsV6(), a.gatewayV4(), a.gatewayV6());
            nics.add(nic);
        }
        int primaryIndex = primaryIfIndex(adapters, routes);
        Nic primary = null;
        for (Nic nic: nics)
            if (nic.ifIndex() == primaryIndex) {
                primary = nic;
                break;
            }
        return new Snapshot(nics, primary, routes);
    }

    /**
     * Índice de la ruta predeterminada efectiva para una familia, sumando las métricas de ruta e interfaz.
     */
    public static int effectiveDefaultIfIndex(Snapshot snapshot, List<Iphlp.IfStats> stats, boolean ipv6) {
        if (snapshot == null || snapshot.nics() == null || snapshot.routes() == null) return -1;
        long bestMetric = Long.MAX_VALUE;
        int bestIndex = -1;
        for (IphlpRoute route: snapshot.routes()) {
            if (route == null || !route.isDefault() || route.loopback()
                    || (route.destPrefix().indexOf(':') >= 0) != ipv6) continue;
            Nic owner = null;
            for (Nic nic: snapshot.nics()) {
                int index = ipv6 && nic.ipv6IfIndex() > 0 ? nic.ipv6IfIndex() : nic.ifIndex();
                if (index == route.ifIndex()) {
                    owner = nic;
                    break;
                }
            }
            if (owner == null || !owner.up() || owner.category() == Category.LOOPBACK) continue;
            if (stats != null) for (Iphlp.IfStats row : stats) {
                if (row != null && row.ifIndex() == owner.ifIndex() && row.disconnected()) {
                    owner = null;
                    break;
                }
            }
            if (owner == null) continue;
            long interfaceMetric = Math.max(0, ipv6 ? owner.ipv6Metric() : owner.ipv4Metric());
            long routeMetric = Math.max(0, route.metric());
            long effective = Long.MAX_VALUE - routeMetric < interfaceMetric
                    ? Long.MAX_VALUE : routeMetric + interfaceMetric;
            if (effective < bestMetric || effective == bestMetric && route.ifIndex() < bestIndex) {
                bestMetric = effective;
                bestIndex = route.ifIndex();
            }
        }
        return bestIndex;
    }

    // EL NIC FISICO ACTIVO LO DECIDE LA RUTA /0 EFECTIVA, NO EL ORDEN DE GetAdaptersAddresses; IGNORA MEDIOS DESCONECTADOS
    static int primaryIfIndex(List<IphlpAdapter> adapters, List<IphlpRoute> routes) {
        if (adapters == null || adapters.isEmpty()) return -1;
        IphlpAdapter best = null;
        long bestMetric = Long.MAX_VALUE;
        if (routes != null) for (IphlpRoute route : routes) {
            if (!route.isDefault() || route.destPrefix().indexOf(':') >= 0 || route.loopback()) continue;
            for (IphlpAdapter adapter: adapters) {
                if (adapter.ifIndex() != route.ifIndex() || !adapter.up()
                        || adapter.ifType() != IF_ETHERNET && adapter.ifType() != IF_WIFI
                        || adapter.unicastV4().isEmpty()) continue;
                long metric = route.metric() + Math.max(0, adapter.ipv4Metric());
                if (metric < bestMetric || metric == bestMetric && (best == null || adapter.ifIndex() < best.ifIndex())) {
                    best = adapter;
                    bestMetric = metric;
                }
            }
        }
        if (best != null) return best.ifIndex();
        // SIN /0 UTIL, CONSERVA UN NIC FISICO CON GATEWAY; LUEGO UNO CON IP PARA REDES AISLADAS SIN INTERNET
        for (IphlpAdapter adapter: adapters)
            if (adapter.up() && (adapter.ifType() == IF_ETHERNET || adapter.ifType() == IF_WIFI)
                    && !adapter.unicastV4().isEmpty() && adapter.gatewayV4() != null && !adapter.gatewayV4().isBlank())
                return adapter.ifIndex();
        for (IphlpAdapter adapter: adapters)
            if (adapter.up() && (adapter.ifType() == IF_ETHERNET || adapter.ifType() == IF_WIFI)
                    && !adapter.unicastV4().isEmpty()) return adapter.ifIndex();
        // EQUIPOS VIRTUALES PUEDEN NO EXPONER UN IF FISICO: SOLO EN ESE CASO ADMITE OTRO MEDIO NO LOOPBACK
        for (IphlpAdapter adapter: adapters)
            if (adapter.up() && adapter.ifType() != IF_LOOPBACK && !adapter.unicastV4().isEmpty()
                    && adapter.gatewayV4() != null && !adapter.gatewayV4().isBlank()) return adapter.ifIndex();
        for (IphlpAdapter adapter: adapters)
            if (adapter.up() && adapter.ifType() != IF_LOOPBACK && !adapter.unicastV4().isEmpty())
                return adapter.ifIndex();
        return -1;
    }

    // MTU DE LA INTERFAZ PARA UNA FAMILIA; SI GetIpInterfaceTable NO LA REPORTA, CAE A LA MTU DE GAA
    private static int mtuFor(List<Iphlp.IfRow> rows, int family, int ifIndex, int gaaMtu) {
        for (Iphlp.IfRow r: rows) {
            // 0xFFFFFFFF ES LA MTU "INFINITA" DEL LOOPBACK; NO SIRVE COMO DATO Y SE DESCARTA
            if (r.family() == family && r.ifIndex() == ifIndex && r.mtu() > 0 && r.mtu() < 0xFFFFFFFFL)
                return (int) r.mtu();
        }
        return gaaMtu;
    }

    private static Category category(int ifType) {
        return switch (ifType) {
            case IF_ETHERNET -> Category.ETHERNET;
            case IF_WIFI -> Category.WIFI;
            case IF_TUNNEL -> Category.TUNNEL;
            case IF_LOOPBACK -> Category.LOOPBACK;
            default -> Category.OTHER;
        };
    }

    // PREFIJO DELEGADO (PD): LA PRIMERA GUA ENMASCARADA A SU OnLinkPrefixLength, COMPRIMIDA A RFC 5952 "<red>::/<len>".
    // ES LA RED QUE EL ISP DELEGA AL ENLACE, NO LA /128 DEL HOST; "" SI NO HAY GUA (SOLO v4 / CGNAT SIN PD)
    static String delegatedPrefix(List<IphlpUnicast> v6) {
        for (IphlpUnicast u: v6) {
            if (!IpTools.isGlobalV6(u.ip())) continue;
            int len = u.prefix();
            // /128 ES UNA RUTA DE HOST, NO DEJA BITS EDITABLES; EL ISP PUEDE ENTREGAR PREFIJOS MAS LARGOS QUE /64
            if (len <= 0 || len >= 128) continue;
            try {
                byte[] a = InetAddress.getByName(IpTools.stripZone(u.ip())).getAddress();
                if (a.length != 16) continue;
                // CEROS DESDE EL BIT len HASTA EL FINAL: DEJA SOLO LA PARTE DE RED
                for (int bit = len; bit < 128; bit++) a[bit >> 3] &= (byte) ~(1 << (7 - (bit & 7)));
                int[] h = new int[8];
                for (int i = 0; i < 8; i++) h[i] = ((a[i << 1] & 0xFF) << 8) | (a[(i << 1) + 1] & 0xFF);
                // CARRERA DE CEROS MAS LARGA (>= 2, LA MAS A LA IZQUIERDA EN EMPATE) -> "::"
                int best = -1, bestLen = 0;
                for (int i = 0; i < 8; ) {
                    if (h[i] != 0) {
                        i++;
                        continue;
                    }
                    int j = i;
                    while (j < 8 && h[j] == 0) j++;
                    if (j - i > bestLen) {
                        bestLen = j - i;
                        best = i;
                    }
                    i = j;
                }
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 8; i++) {
                    if (bestLen >= 2 && i == best) {
                        sb.append(i == 0 ? "::" : ":");
                        i += bestLen - 1;
                        continue;
                    }
                    sb.append(Integer.toHexString(h[i]));
                    if (i != 7) sb.append(':');
                }
                return sb.append('/').append(len).toString();
            } catch (Exception e) {
                return "";
            }
        }
        return "";
    }
}
