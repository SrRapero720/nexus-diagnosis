package com.nexus.diagnosis.data;

import java.util.List;

/**
 * Un adaptador de red con sus datos crudos; {@link #up()} indica IfOperStatusUp. El guid es el AdapterName {8-4-4-4-12}.
 */
public record IphlpAdapter(String friendly, String description, String mac, String guid, int ifIndex, int ipv6IfIndex,
                           int mtu, int ifType, int operStatus, long txSpeed, long rxSpeed,
                           int ipv4Metric, int ipv6Metric, List<IphlpUnicast> unicastV4, List<IphlpUnicast> unicastV6,
                           List<String> dnsV4, List<String> dnsV6, String gatewayV4, String gatewayV6,
                           boolean dhcpV4Enabled, String dhcpV4, String dnsSuffix) {
    public boolean up() {
        return operStatus == 1;
    }
}
