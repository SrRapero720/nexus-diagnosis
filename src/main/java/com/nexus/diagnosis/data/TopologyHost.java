package com.nexus.diagnosis.data;

/**
 * Un host descubierto: IPv4, MAC y sus IPv6 de la tabla NDP correlacionadas por MAC (vacias si no hay).
 */
public record TopologyHost(String ip, String mac, boolean router, String v6, String v6Local) {
}
