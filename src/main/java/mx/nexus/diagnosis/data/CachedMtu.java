package mx.nexus.diagnosis.data;

import java.util.List;

// MTU DE RUTA QUE WINDOWS APRENDIO (CACHE GetIpPathTable) PARA LOS DESTINOS DE INTERNET DE UN ORIGEN: EL PAQUETE
// MAS GRANDE QUE CRUZO SIN FRAGMENTARSE. exactSource INDICA SI LAS RUTAS SALIERON DE ESA MISMA DIRECCION.
public record CachedMtu(int minimum, int maximum, int destinations, boolean exactSource, List<Ip> targets) {
    public CachedMtu { targets = List.copyOf(targets); }
}
