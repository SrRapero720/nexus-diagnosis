package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * MTU de ruta que Windows aprendió para los destinos de Internet de un origen, el paquete más grande que cruzó sin
 * fragmentarse.
 */
public record CachedMtu(int minimum, int maximum, int destinations, boolean exactSource, List<Ip> targets) {
    /** Copia defensivamente los destinos. */
    public CachedMtu { targets = List.copyOf(targets); }
}
