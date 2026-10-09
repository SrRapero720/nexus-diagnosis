package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.backend.PingProbe;
import mx.nexus.diagnosis.backend.Diagnostics;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public record IpAddress(String value, int prefixLength, Assignment assignment, Scope scope,
                        boolean assigned, boolean duplicate, int interfaceMtu) {
    public enum Assignment {DHCP, FIXED, SLAAC, TEMPORARY, UNKNOWN}
    public enum Scope {LOOPBACK, LINK, PRIVATE, SHARED, GLOBAL, MULTICAST, UNSPECIFIED}

    public IpAddress {
        InetAddress parsed = IpTools.parseIp(value);
        if (parsed == null) throw new IllegalArgumentException("Invalid IP address: " + value);
        if (prefixLength < -1 || prefixLength > parsed.getAddress().length * 8)
            throw new IllegalArgumentException("Invalid prefix length");
        String zone = value.contains("%") ? value.substring(value.indexOf('%')) : "";
        if (!zone.isEmpty() && (parsed.getAddress().length != 16 || !zone.matches("%[1-9][0-9]{0,9}")))
            throw new IllegalArgumentException("An IPv6 scope must be a numeric interface index");
        value = parsed.getHostAddress() + zone;
        assignment = assignment == null ? Assignment.UNKNOWN : assignment;
        scope = parsed.isAnyLocalAddress() ? Scope.UNSPECIFIED : parsed.isLoopbackAddress() ? Scope.LOOPBACK
                : parsed.isMulticastAddress() ? Scope.MULTICAST : parsed.isLinkLocalAddress() ? Scope.LINK
                : IpTools.isCgnat(value) ? Scope.SHARED : parsed.isSiteLocalAddress()
                || ipv6Private(parsed) ? Scope.PRIVATE : Scope.GLOBAL;
        interfaceMtu = Math.max(0, interfaceMtu);
    }

    public static IpAddress observed(String value) {
        return new IpAddress(value, -1, Assignment.UNKNOWN, null, false, false, 0);
    }

    public boolean ipv6() { return value.indexOf(':') >= 0; }
    public IpPrefix prefix() { return prefixLength < 0 ? null : new IpPrefix(value, prefixLength); }
    public PingProbe.Result ping(int timeoutMs) { return PingProbe.measure(value, ipv6(), timeoutMs); }

    public PingProbe.Result ping(int interfaceIndex, IpAddress source, int timeoutMs) {
        if (source != null && source.ipv6() != ipv6()) throw new IllegalArgumentException("Source and destination families differ");
        InetAddress destination = Diagnostics.scoped(IpTools.parseIp(value), interfaceIndex);
        IcmpEcho.Reply reply = Diagnostics.echo(interfaceIndex, source == null ? null : IpTools.parseIp(source.value()), destination, 128, timeoutMs);
        return new PingProbe.Result(value, reply.reached() ? reply.ms() : -1, reply.sent(), IcmpEcho.available());
    }

    // DISTINGUE EL PMTU MEDIDO DEL MTU DEL ADAPTADOR; UNA ASOCIACIÓN POR FAMILIA NO PRUEBA EL ORIGEN NAT.
    public PathMtu pathMtu(int interfaceIndex, Iphlp.PathSnapshot snapshot) {
        if (snapshot == null || !snapshot.ok()) return null;
        List<Iphlp.IpPath> candidates = new ArrayList<>();
        for (Iphlp.IpPath path: snapshot.paths()) {
            if (path == null || path.ifIndex() != interfaceIndex || (path.destination().indexOf(':') >= 0) != ipv6()
                    || path.nextHop().isBlank() || IpTools.sameIp(path.destination(), path.nextHop())) continue;
            InetAddress destination = IpTools.parseIp(path.destination());
            if (destination == null || destination.isAnyLocalAddress() || destination.isLoopbackAddress()
                    || destination.isMulticastAddress() || destination.isLinkLocalAddress()) continue;
            boolean internet = ipv6() ? IpTools.isGlobalV6(path.destination())
                    : !IpTools.isPrivate(path.destination()) && !IpTools.isCgnat(path.destination());
            if (internet && path.pathMtu() >= (ipv6() ? 1280 : 576)) candidates.add(path);
        }
        boolean exact = candidates.stream().anyMatch(path -> IpTools.sameIp(value, path.source()));
        int minimum = Integer.MAX_VALUE, maximum = 0;
        Set<String> targets = new LinkedHashSet<>();
        for (Iphlp.IpPath path: candidates) {
            if (exact && !IpTools.sameIp(value, path.source())) continue;
            minimum = Math.min(minimum, path.pathMtu());
            maximum = Math.max(maximum, path.pathMtu());
            targets.add(path.destination());
        }
        return minimum == Integer.MAX_VALUE ? null : new PathMtu(minimum, maximum, targets.size(), exact, targets.stream().limit(5).toList());
    }

    private static boolean ipv6Private(InetAddress address) {
        byte[] bytes = address.getAddress();
        return bytes.length == 16 && (bytes[0] & 0xFE) == 0xFC;
    }
}
