package com.nexus.diagnosis.net;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Resuelve el destino de una prueba segun la familia elegida (IPv4/IPv6). Un literal IPv6 fuerza IPv6;
 * un literal IPv4 con IPv6 elegido usa la retrocompatibilidad v4-en-v6 ({@code ::ffff:a.b.c.d}); un
 * nombre se resuelve a la primera direccion de la familia pedida. La deteccion de literales vive en {@link IpTool}.
 */
public final class Family {
    private Family() {}

    // FACHADA SOBRE IpTool: LA DETECCION DE LITERALES ES UNICA, AQUI SOLO SE REEXPONE PARA LOS LLAMADORES
    public static boolean isV6Literal(String host) {
        return IpTool.isV6Literal(host);
    }

    public static boolean isV4Literal(String host) {
        return IpTool.isV4Literal(host);
    }

    public static InetAddress resolve(String host, boolean ipv6) throws UnknownHostException {
        if (IpTool.isV6Literal(host)) return InetAddress.getByName(host);
        if (IpTool.isV4Literal(host)) return ipv6 ? v4mapped(host) : InetAddress.getByName(host);

        // NOMBRE: PRIMERA DIRECCION DE LA FAMILIA PEDIDA
        for (InetAddress a: InetAddress.getAllByName(host)) {
            if (ipv6 && a instanceof Inet6Address) return a;
            if (!ipv6 && a instanceof Inet4Address) return a;
        }
        throw new UnknownHostException(host + " has no " + (ipv6 ? "IPv6" : "IPv4") + " address");
    }

    // ::ffff:a.b.c.d COMO Inet6Address (getByAddress NO LO COLAPSA A v4 COMO HARIA InetAddress.getByAddress)
    private static Inet6Address v4mapped(String v4) throws UnknownHostException {
        byte[] a = InetAddress.getByName(v4).getAddress();
        byte[] m = new byte[16];
        m[10] = (byte) 0xff;
        m[11] = (byte) 0xff;
        System.arraycopy(a, 0, m, 12, 4);
        return Inet6Address.getByAddress(v4, m, null);
    }
}
