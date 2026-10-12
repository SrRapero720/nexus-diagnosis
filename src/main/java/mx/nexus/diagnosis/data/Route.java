package mx.nexus.diagnosis.data;

// UNA FILA DE LA TABLA DE RUTAS: RED DE DESTINO, SIGUIENTE SALTO, INTERFAZ Y METRICA.
// UN SIGUIENTE SALTO SIN ESPECIFICAR (0.0.0.0 O ::) SIGNIFICA QUE EL DESTINO ESTA EN EL MISMO ENLACE.
public record Route(Prefix destination, Ip nextHop, int ifIndex, long metric, boolean loopback) {
    // RUTA PREDETERMINADA (/0): CUBRE CUALQUIER DESTINO SIN UNA RUTA MAS ESPECIFICA
    public boolean isDefault() {
        return destination.length() == 0;
    }

    public boolean v6() {
        return destination.network().v6();
    }

    // SALTO REAL HACIA UN ROUTER; null CUANDO LA RUTA ES ON-LINK O WINDOWS NO LO REPORTA
    public Ip gateway() {
        return nextHop == null || nextHop.scope() == Ip.Scope.UNSPECIFIED ? null : nextHop;
    }
}
