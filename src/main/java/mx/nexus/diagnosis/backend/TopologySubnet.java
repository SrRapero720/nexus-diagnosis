package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.TopologyHost;

import java.util.List;

// ID IDENTIFICA EL TRAMO EN SU RUTA Y PARENTID SU PADRE; CIDR ES DIRECCIÓN VISIBLE, NO IDENTIDAD.
// LAYOUT Y ORDER CONSERVAN LA JERARQUÍA INDEPENDIENTEMENTE DEL ORDEN DE LOS SONDEOS ASÍNCRONOS.
public record TopologySubnet(String id, String parentId, String cidr, String label, Topology.Kind kind,
                             Topology.Layout layout, int order, List<TopologyHost> hosts, String coverage, String detail) {
    public TopologySubnet {
        hosts = List.copyOf(hosts);
    }

    public int interfaceIndex() {
        return interfaceIndex(id);
    }

    public TopologySubnet withRoute(String parent, String name, Topology.Layout placement, int position) {
        return new TopologySubnet(id, parent, cidr, name, kind, placement, position, hosts, coverage, detail);
    }

    public static int interfaceIndex(String id) {
        String[] scope = id.split(":", 3);
        if (scope.length < 3 || !List.of("lan", "path", "vpn", "secondary", "transport").contains(scope[0])) return -1;
        try { return Integer.parseInt(scope[1]); }
        catch (NumberFormatException invalid) { return -1; }
    }
}
