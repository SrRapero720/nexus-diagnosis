package mx.nexus.diagnosis.data;

/**
 * Fila de la tabla de rutas con red de destino, siguiente salto, interfaz y métrica. Un salto sin especificar significa
 * destino en el mismo enlace.
 */
public record Route(Prefix destination, Ip nextHop, int ifIndex, long metric, boolean loopback) {
    /** Indica si es la ruta predeterminada (/0). */
    public boolean isDefault() {
        return destination.length() == 0;
    }

    /** Indica si la ruta es IPv6. */
    public boolean v6() {
        return destination.network().v6();
    }

    /** Devuelve el salto real hacia un router, null si la ruta es on-link o Windows no lo reporta. */
    public Ip gateway() {
        return nextHop == null || nextHop.scope() == Ip.Scope.UNSPECIFIED ? null : nextHop;
    }
}
