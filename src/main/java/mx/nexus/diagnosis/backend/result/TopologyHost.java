package mx.nexus.diagnosis.backend.result;

// UN HOST DESCUBIERTO: IPV4, MAC, SUS IPV6 OBSERVADAS O VERIFICADAS Y LA EVIDENCIA QUE EXPLICA SU IDENTIDAD.
public record TopologyHost(String ip, String mac, boolean router, String v6, String v6Local, HostEvidence evidence) {
    public TopologyHost {
        evidence = evidence == null ? HostEvidence.NONE : evidence;
    }

    public TopologyHost(String ip, String mac, boolean router, String v6, String v6Local) {
        this(ip, mac, router, v6, v6Local, HostEvidence.NONE);
    }
}
