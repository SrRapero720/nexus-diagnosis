package com.nexus.diagnosis.data;

import java.util.List;

/**
 * Foto de anomalías de la LAN: servidores DHCP que respondieron, presión broadcast/non-unicast y conflictos
 * de direcciones observados por DAD o por cambios de MAC en la tabla de vecinos.
 */
public record LanAnomalies(long at, List<Access> access, DhcpScan dhcp, List<Traffic> traffic,
                           Level conflictLevel, String conflictReason, List<IpConflict> conflicts) {
    public LanAnomalies {
        access = access == null ? List.of() : List.copyOf(access);
        traffic = traffic == null ? List.of() : List.copyOf(traffic);
        conflictLevel = conflictLevel == null ? Level.UNKNOWN : conflictLevel;
        conflictReason = conflictReason == null ? "" : conflictReason;
        conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
    }

    /**
     * Nivel de evidencia medido; UNKNOWN significa que la sonda no pudo concluir.
     */
    public enum Level {GOOD, WARNING, DANGER, UNKNOWN}

    /**
     * Estado de acceso de la interfaz primaria: asignacion IPv4/DHCP y alcance L2 de la puerta de enlace.
     */
    public record Access(int ifIndex, String adapter, String category, boolean primary, boolean dhcpEnabled,
                         String ipv4, String dhcpServer, String gateway, long gatewayCheckedAt,
                         Level dhcpLevel, String dhcpReason, Level gatewayLevel, String gatewayReason) {
        public Access {
            adapter = adapter == null ? "" : adapter;
            category = category == null ? "" : category;
            ipv4 = ipv4 == null ? "" : ipv4;
            dhcpServer = dhcpServer == null ? "" : dhcpServer;
            gateway = gateway == null ? "" : gateway;
            dhcpLevel = dhcpLevel == null ? Level.UNKNOWN : dhcpLevel;
            dhcpReason = dhcpReason == null ? "" : dhcpReason;
            gatewayLevel = gatewayLevel == null ? Level.UNKNOWN : gatewayLevel;
            gatewayReason = gatewayReason == null ? "" : gatewayReason;
        }
    }

    /**
     * Resultado de la auditoría DHCPINFORM; un error vacío significa que la captura sí pudo ejecutarse.
     */
    public record DhcpScan(long at, boolean attempted, String error, boolean identityConflict,
                           List<DhcpServer> servers) {
        public DhcpScan {
            error = error == null ? "" : error;
            servers = servers == null ? List.of() : List.copyOf(servers);
        }
    }

    /**
     * Una respuesta DHCP identificada por Server Identifier y sus opciones de red principales.
     */
    public record DhcpServer(String serverId, String source, String offeredIp, String subnetMask,
                             String gateway, List<String> dns, String domain, String search, String wpad,
                             List<String> routes, long leaseSeconds) {
        public DhcpServer {
            dns = dns == null ? List.of() : List.copyOf(dns);
            routes = routes == null ? List.of() : List.copyOf(routes);
        }
    }

    /**
     * Tasas observadas en una interfaz durante una ventana corta, separando dirección, broadcast y multicast.
     */
    public record Traffic(int ifIndex, String adapter, long sampleMs,
                          long inBroadcastBps, long outBroadcastBps,
                          long inMulticastBps, long outMulticastBps,
                          long inNonUnicastPps, long outNonUnicastPps,
                          double nonUnicastPct, double broadcastPct, double broadcastPartPct,
                          Level level, String reason) {
    }

    /**
     * Una IP local marcada duplicada por Windows o asociada a más de una MAC en la misma interfaz.
     */
    public record IpConflict(int ifIndex, String adapter, String ip, List<String> macs, Level level,
                             String evidence) {
        public IpConflict {
            macs = macs == null ? List.of() : List.copyOf(macs);
        }
    }
}
