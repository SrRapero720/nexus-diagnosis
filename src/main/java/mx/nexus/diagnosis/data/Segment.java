package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Tramo operable de la red visto desde una interfaz del equipo: una LAN con su router, un router intermedio, la ONT,
 * una ruta WAN privada, una VPN o el tránsito colapsado hacia ella, con los equipos observados en él. La identidad y el
 * padre conservan la ruta aunque dos tramos compartan red; el ancla solo es la dirección visible.
 *
 * @param id identidad estable en su ruta; empieza con su ámbito y el índice de la interfaz ("lan:12:...")
 * @param parentId tramo anterior de la ruta; vacío en una raíz
 * @param anchor red del tramo o, si su máscara no se conoce, la dirección de su router o salto; null si no tiene
 * @param label nombre visible
 * @param kind rol del tramo
 * @param layout continuidad de la misma ruta (cadena) o ruta alternativa desde el padre (rama)
 * @param order orden estable entre hermanos, independiente del orden en que terminen los sondeos
 * @param devices equipos observados en el tramo
 * @param wans WAN validadas cuya ruta privada es este tramo
 * @param coverage alcance y límites del descubrimiento
 * @param detail dirección de acceso, alias PPP o salto que identifica al tramo
 */
public record Segment(String id, String parentId, Anchor anchor, String label, Kind kind, Layout layout, int order,
                      List<Device> devices, List<Wan> wans, String coverage, String detail) {
    /** Rol del tramo en el diagrama de la ruta. */
    public enum Kind {
        PRIMARY_DHCP, SECONDARY_ROUTER, UPSTREAM_ROUTER, ONT, WAN, LAN, VPN, TRANSIT;

        /** Verdadero en los tramos donde el equipo tiene una dirección propia: su LAN, otra LAN on-link o una VPN. */
        public boolean local() {
            return this == PRIMARY_DHCP || this == SECONDARY_ROUTER || this == LAN || this == VPN;
        }
    }

    /** La ruta hacia la ONT continúa en horizontal; las rutas alternativas son ramas verticales del padre. */
    public enum Layout {CHAIN, BRANCH}

    /** Normaliza los textos nulos y copia las listas para que el registro sea inmutable. */
    public Segment {
        parentId = parentId == null ? "" : parentId;
        devices = List.copyOf(devices);
        wans = List.copyOf(wans);
        coverage = coverage == null ? "" : coverage;
        detail = detail == null ? "" : detail;
    }

    /** Tramo recién descubierto, todavía sin WAN asociadas. */
    public Segment(String id, String parentId, Anchor anchor, String label, Kind kind, Layout layout, int order,
                   List<Device> devices, String coverage, String detail) {
        this(id, parentId, anchor, label, kind, layout, order, devices, List.of(), coverage, detail);
    }

    /** Índice de la interfaz a la que pertenece; -1 si su identidad no lo declara. */
    public int interfaceIndex() {
        return interfaceIndex(id);
    }

    /** Índice de la interfaz que declara una identidad de tramo; -1 si no declara ninguno. */
    public static int interfaceIndex(String id) {
        String[] scope = id.split(":", 3);
        if (scope.length < 3 || !List.of("lan", "path", "vpn", "secondary", "transport").contains(scope[0])) return -1;
        try { return Integer.parseInt(scope[1]); }
        catch (NumberFormatException invalid) { return -1; }
    }

    /** Red del tramo, o null si su ancla es una dirección o no tiene. */
    public Prefix network() {
        return anchor instanceof Prefix network ? network : null;
    }

    /** Dirección del primer router del tramo, o null si no tiene ninguno. */
    public Ip router() {
        for (Device device: devices) if (device.router()) return device.ip();
        return null;
    }

    /** El mismo tramo colocado en otra posición de la ruta. */
    public Segment withRoute(String parent, String name, Layout placement, int position) {
        return new Segment(id, parent, anchor, name, kind, placement, position, devices, wans, coverage, detail);
    }
}
