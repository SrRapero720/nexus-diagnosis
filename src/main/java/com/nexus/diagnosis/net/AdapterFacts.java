package com.nexus.diagnosis.net;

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

    private AdapterFacts() {}

    /** Categoria del medio fisico del adaptador, derivada del ifType de Windows. */
    public enum Category { ETHERNET, WIFI, TUNNEL, LOOPBACK, OTHER }

    /** Datos de diagnostico de un adaptador: enlace, categoria, MTU/metrica por familia, DHCP, prefijos. */
    public record Nic(String friendly, String description, String mac, Category category, boolean up, int ifType,
                      int ifIndex, long txSpeed, long rxSpeed, int mtuV4, int mtuV6, int ipv4Metric, int ipv6Metric,
                      String dhcpV4, String dnsSuffix, List<Iphlp.Unicast> unicastV4, List<Iphlp.Unicast> unicastV6,
                      List<String> dnsV4, List<String> dnsV6, String gatewayV4, String gatewayV6) {
        public boolean hasGlobalV6() {
            for (Iphlp.Unicast u: unicastV6) if (isGlobalV6(u.ip())) return true;
            return false;
        }

        public boolean hasV6Gateway() {
            return gatewayV6 != null && !gatewayV6.isBlank();
        }

        public boolean hasV6Dns() {
            return !dnsV6.isEmpty();
        }
    }

    /** Foto completa: NICs con su diagnostico, el adaptador activo y la tabla de rutas cruda. */
    public record Snapshot(List<Nic> nics, Nic primary, List<Iphlp.Route> routes) {
        // RUTAS POR DEFECTO (prefijo /0) DE AMBAS FAMILIAS: VARIAS CON DISTINTO SALTO = POSIBLE CONFLICTO
        public List<Iphlp.Route> defaultRoutes() {
            List<Iphlp.Route> out = new ArrayList<>();
            for (Iphlp.Route r: routes) if (r.isDefault()) out.add(r);
            return out;
        }

        // CONFLICTO v4: DOS O MAS RUTAS POR DEFECTO IPv4 CON SALTOS DISTINTOS (MULTI-GATEWAY / DOBLE WAN MAL PUESTO)
        public boolean defaultRouteConflictV4() {
            List<String> hops = new ArrayList<>();
            for (Iphlp.Route r: routes) {
                if (r.isDefault() && r.destPrefix().indexOf(':') < 0 && !r.nextHop().isBlank() && !hops.contains(r.nextHop())) {
                    hops.add(r.nextHop());
                }
            }
            return hops.size() > 1;
        }
    }

    // FOTO DEL SISTEMA: ADAPTADORES + RUTAS + MTU/METRICA POR FAMILIA, CORRELACIONADOS POR indice DE INTERFAZ
    public static Snapshot capture() {
        List<Iphlp.Adapter> adapters = Iphlp.adapters();
        List<Iphlp.Route> routes = Iphlp.routes();
        List<Iphlp.IfRow> ifRows = Iphlp.interfaces();

        List<Nic> nics = new ArrayList<>(adapters.size());
        Nic primary = null, fallback = null;
        for (Iphlp.Adapter a: adapters) {
            int mtuV4 = mtuFor(ifRows, AF_INET, a.ifIndex(), a.mtu());
            int mtuV6 = mtuFor(ifRows, AF_INET6, a.ipv6IfIndex(), a.mtu());
            Nic nic = new Nic(a.friendly(), a.description(), a.mac(), category(a.ifType()), a.up(), a.ifType(),
                    a.ifIndex(), a.txSpeed(), a.rxSpeed(), mtuV4, mtuV6, a.ipv4Metric(), a.ipv6Metric(), a.dhcpV4(), a.dnsSuffix(),
                    a.unicastV4(), a.unicastV6(), a.dnsV4(), a.dnsV6(), a.gatewayV4(), a.gatewayV6());
            nics.add(nic);
            // ADAPTADOR ACTIVO: UP, NO LOOPBACK, CON IP v4 Y PUERTA DE ENLACE v4; SI NINGUNO, EL PRIMERO CON IP v4
            if (primary == null && nic.up() && nic.category() != Category.LOOPBACK) {
                boolean hasIp = !a.unicastV4().isEmpty();
                if (hasIp && a.gatewayV4() != null && !a.gatewayV4().isBlank()) primary = nic;
                else if (fallback == null && hasIp) fallback = nic;
            }
        }
        return new Snapshot(nics, primary != null ? primary : fallback, routes);
    }

    // MTU DE LA INTERFAZ PARA UNA FAMILIA; SI GetIpInterfaceTable NO LA REPORTA, CAE A LA MTU DE GAA
    private static int mtuFor(List<Iphlp.IfRow> rows, int family, int ifIndex, int gaaMtu) {
        for (Iphlp.IfRow r: rows) {
            // 0xFFFFFFFF ES LA MTU "INFINITA" DEL LOOPBACK; NO SIRVE COMO DATO Y SE DESCARTA
            if (r.family() == family && r.ifIndex() == ifIndex && r.mtu() > 0 && r.mtu() < 0xFFFFFFFFL) return (int) r.mtu();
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

    // GLOBAL UNICAST IPv6 = 2000::/3 (LOS 3 BITS ALTOS 001); EXCLUYE LINK-LOCAL, ULA, LOOPBACK Y MULTICAST
    static boolean isGlobalV6(String ip) {
        if (ip == null || ip.indexOf(':') < 0) return false;
        try {
            byte first = InetAddress.getByName(IpTool.stripZone(ip)).getAddress()[0];
            return (first & 0xE0) == 0x20;
        } catch (Exception e) {
            return false;
        }
    }
}
