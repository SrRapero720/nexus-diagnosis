package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import java.util.List;
import mx.nexus.diagnosis.backend.PingProbe;
import mx.nexus.diagnosis.backend.result.DnsAggregate;

public record NetworkAdapter(String id, int index, int ipv6Index, String name, String description, String mac,
                             AdapterFacts.Category medium, boolean up, long transmitSpeed, long receiveSpeed,
                             List<IpAddress> addresses, List<DnsServer> dns, List<IphlpRoute> routes,
                             List<Network> networks, List<WanPath> wanPaths, AdapterFacts.Nic facts) {
    public NetworkAdapter {
        addresses = List.copyOf(addresses);
        dns = List.copyOf(dns);
        routes = List.copyOf(routes);
        networks = List.copyOf(networks);
        wanPaths = List.copyOf(wanPaths);
    }

    public boolean physical() { return medium == AdapterFacts.Category.ETHERNET || medium == AdapterFacts.Category.WIFI; }
    public String gatewayV4() { return facts.gatewayV4(); }
    public String gatewayV6() { return facts.gatewayV6(); }
    public int mtuV4() { return facts.mtuV4(); }
    public int mtuV6() { return facts.mtuV6(); }
    public long metricV4() { return facts.ipv4Metric(); }
    public long metricV6() { return facts.ipv6Metric(); }
    public boolean dhcpV4() { return facts.dhcpV4Enabled(); }
    public String dhcpServer() { return facts.dhcpV4(); }
    public String dnsSuffix() { return facts.dnsSuffix(); }
    public boolean defaultV4Disabled() { return facts.defaultV4Disabled(); }
    public boolean defaultV6Disabled() { return facts.defaultV6Disabled(); }

    public IpAddress source(IpAddress destination) {
        List<IpAddress> candidates = addresses.stream().filter(address -> address.ipv6() == destination.ipv6()
                && address.assigned() && !address.duplicate() && address.scope() != IpAddress.Scope.LOOPBACK
                && address.scope() != IpAddress.Scope.UNSPECIFIED && address.scope() != IpAddress.Scope.MULTICAST
                && (destination.scope() == IpAddress.Scope.LINK) == (address.scope() == IpAddress.Scope.LINK)).toList();
        return candidates.stream().filter(address -> address.prefix() != null && address.prefix().contains(destination.value()))
                .findFirst().orElse(candidates.isEmpty() ? null : candidates.getFirst());
    }

    public PingProbe.Result ping(IpAddress destination, int timeoutMs) {
        IpAddress source = source(destination);
        if (source == null) throw new IllegalStateException("Adapter has no valid source address for destination");
        return destination.ping(destination.ipv6() ? ipv6Index : index, source, timeoutMs);
    }

    public DnsAggregate diagnose(DnsServer server, String name, List<String> types, int timeoutMs) {
        IpAddress source = source(server.address());
        if (source == null) throw new IllegalStateException("Adapter has no source address for DNS family");
        return server.diagnose(server.address().ipv6() ? ipv6Index : index, source, name, types, timeoutMs);
    }
}
