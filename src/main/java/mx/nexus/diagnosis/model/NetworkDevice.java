package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.PingProbe;
import mx.nexus.diagnosis.backend.result.HostEvidence;
import java.util.List;

public record NetworkDevice(String id, String name, String kind, String hostname, String vendor, String mac, boolean router,
                            List<IpAddress> addresses, HostEvidence evidence, Presence presence, long seenAt, long metadataAt) {
    public enum Presence {OBSERVED, PENDING, UNRESPONSIVE}
    public NetworkDevice {
        addresses = List.copyOf(addresses);
        name = name == null ? "" : name;
        kind = kind == null ? "" : kind;
        hostname = hostname == null ? "" : hostname;
        vendor = vendor == null ? "" : vendor;
        mac = mac == null ? "" : mac;
        evidence = evidence == null ? HostEvidence.NONE : evidence;
    }

    public String primaryIp() { return addresses.isEmpty() ? "" : addresses.getFirst().value(); }

    public PingProbe.Result ping(int timeoutMs) {
        if (addresses.isEmpty()) return new PingProbe.Result("", -1, false, false);
        return addresses.getFirst().ping(timeoutMs);
    }

    public PingProbe.Result ping(int interfaceIndex, IpAddress source, int timeoutMs) {
        if (addresses.isEmpty()) return new PingProbe.Result("", -1, false, false);
        return addresses.getFirst().ping(interfaceIndex, source, timeoutMs);
    }
}
