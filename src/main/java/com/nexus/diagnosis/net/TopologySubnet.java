package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.TopologyHost;

import java.util.List;

/**
 * Un tramo visible de la topologia local. {@code layout} separa las ramas DHCP de la ruta ascendente y
 * {@code order} conserva la posicion medida, nunca el orden en que terminaron los sondeos asincronos.
 */
public record TopologySubnet(String cidr, String label, Topology.Kind kind, Topology.Layout layout, int order,
                             List<TopologyHost> hosts, String coverage) {
}
