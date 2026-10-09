package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.DnsCheck;
import mx.nexus.diagnosis.backend.result.DnsAggregate;
import java.util.List;

public record DnsServer(IpAddress address, int priority) {
    public DnsAggregate diagnose(String name, List<String> types, int timeoutMs) {
        return DnsCheck.check(address.value(), name, types, timeoutMs);
    }

    public DnsAggregate diagnose(int interfaceIndex, IpAddress source, String name, List<String> types, int timeoutMs) {
        if (source == null) throw new IllegalArgumentException("A source address is required");
        return DnsCheck.check(interfaceIndex, source.value(), address.value(), name, types, timeoutMs);
    }
}
