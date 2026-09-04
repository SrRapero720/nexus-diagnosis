package com.nexus.diagnosis.data;

/**
 * Un host descubierto: IPv4, MAC, sus IPv6 observadas o verificadas y la evidencia que explica su identidad.
 */
public record TopologyHost(String ip, String mac, boolean router, String v6, String v6Local, HostEvidence evidence) {
    public TopologyHost {
        evidence = evidence == null ? HostEvidence.NONE : evidence;
    }

    public TopologyHost(String ip, String mac, boolean router, String v6, String v6Local) {
        this(ip, mac, router, v6, v6Local, HostEvidence.NONE);
    }
}
