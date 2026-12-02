package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Foto inmutable de la red del equipo en una publicación: cada adaptador con los tramos que alcanza y sus WAN
 * validadas. La interfaz, el reporte y el MCP comparten el mismo grafo.
 *
 * @param revision número de publicación; crece con cada foto
 * @param observedAt instante de la publicación (epoch ms)
 * @param adapters adaptadores en el orden de captura
 */
public record Computer(long revision, long observedAt, List<Link> adapters) {
    /** Copia defensivamente los adaptadores. */
    public Computer {
        adapters = List.copyOf(adapters);
    }

    /**
     * Adaptador con lo que se observó a través de él.
     *
     * @param adapter el adaptador capturado
     * @param networks tramos de red cuya interfaz es este adaptador, con sus equipos y WAN
     * @param wanPaths conexiones del adaptador hacia Internet con sus WAN validadas
     */
    public record Link(Adapter adapter, List<Segment> networks, List<WanPath> wanPaths) {
        /** Copia defensivamente los tramos y las conexiones WAN. */
        public Link {
            networks = List.copyOf(networks);
            wanPaths = List.copyOf(wanPaths);
        }
    }
}
