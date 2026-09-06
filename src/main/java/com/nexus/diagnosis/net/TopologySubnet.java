package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.TopologyHost;

import java.util.List;

// UN TRAMO VISIBLE DE LA TOPOLOGIA LOCAL. LAYOUT SEPARA LAS RAMAS DHCP DE LA RUTA ASCENDENTE Y
// ORDER CONSERVA LA POSICION MEDIDA, NUNCA EL ORDEN EN QUE TERMINARON LOS SONDEOS ASINCRONOS.
public record TopologySubnet(String cidr, String label, Topology.Kind kind, Topology.Layout layout, int order,
                             List<TopologyHost> hosts, String coverage) {}
