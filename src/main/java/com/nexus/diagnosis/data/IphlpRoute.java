package com.nexus.diagnosis.data;

/**
 * Una fila de la tabla de rutas: prefijo de destino, mascara, siguiente salto, interfaz y metrica.
 */
public record IphlpRoute(String destPrefix, int prefixLen, String nextHop, int ifIndex, long metric, boolean loopback) {
    public boolean isDefault() {
        return prefixLen == 0 && (destPrefix.equals("0.0.0.0") || destPrefix.equals("::")
                || destPrefix.equals("0:0:0:0:0:0:0:0"));
    }
}
