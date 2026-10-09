package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.IpTools;
import java.net.InetAddress;
import java.net.UnknownHostException;

public record IpPrefix(String address, int length) {
    public IpPrefix {
        InetAddress parsed = IpTools.parseIp(address);
        if (parsed == null || length < 0 || length > parsed.getAddress().length * 8)
            throw new IllegalArgumentException("Invalid IP prefix");
        byte[] bytes = parsed.getAddress();
        for (int bit = length; bit < bytes.length * 8; bit++) bytes[bit / 8] &= (byte) ~(1 << (7 - bit % 8));
        try { address = InetAddress.getByAddress(bytes).getHostAddress(); }
        catch (UnknownHostException impossible) { throw new IllegalArgumentException(impossible); }
    }

    public boolean contains(String candidate) {
        InetAddress parsed = IpTools.parseIp(candidate);
        byte[] network = IpTools.parseIp(address).getAddress();
        if (parsed == null || parsed.getAddress().length != network.length) return false;
        byte[] host = parsed.getAddress();
        for (int bit = 0; bit < length; bit++)
            if (((network[bit / 8] ^ host[bit / 8]) & (1 << (7 - bit % 8))) != 0) return false;
        return true;
    }

    public boolean ipv6() { return address.indexOf(':') >= 0; }
    public String cidr() { return address + "/" + length; }
}
