package mx.nexus.diagnosis.backend.result;

import java.util.List;

// DATOS CRUDOS DEL ADAPTADOR: EL ESTADO OPERATIVO 1 INDICA ENLACE ACTIVO; EL GUID NATIVO USA EL FORMATO {8-4-4-4-12}.
public record IphlpAdapter(String friendly, String description, String mac, String guid, int ifIndex, int ipv6IfIndex,
                           int mtu, int ifType, int operStatus, long txSpeed, long rxSpeed,
                           int ipv4Metric, int ipv6Metric, List<IphlpUnicast> unicastV4, List<IphlpUnicast> unicastV6,
                           List<String> dnsV4, List<String> dnsV6, String gatewayV4, String gatewayV6,
                           boolean dhcpV4Enabled, String dhcpV4, String dnsSuffix) {
    public boolean up() {
        return operStatus == 1;
    }
}
