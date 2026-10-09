package mx.nexus.diagnosis.backend.result;

// UNA FILA DE LA TABLA DE RUTAS: PREFIJO DE DESTINO, MASCARA, SIGUIENTE SALTO, INTERFAZ Y METRICA.
public record IphlpRoute(String destPrefix, int prefixLen, String nextHop, int ifIndex, long metric, boolean loopback) {
    public boolean isDefault() {
        return prefixLen == 0 && (destPrefix.equals("0.0.0.0") || destPrefix.equals("::")
                || destPrefix.equals("0:0:0:0:0:0:0:0"));
    }
}
