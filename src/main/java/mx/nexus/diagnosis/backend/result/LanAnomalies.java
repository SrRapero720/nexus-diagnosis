package mx.nexus.diagnosis.backend.result;

import java.util.List;

// FOTO DE ANOMALÍAS DE LA LAN: SERVIDORES DHCP QUE RESPONDIERON, PRESIÓN BROADCAST/NON-UNICAST Y CONFLICTOS DE
// DIRECCIONES OBSERVADOS POR DAD O POR CAMBIOS DE MAC EN LA TABLA DE VECINOS.
public record LanAnomalies(long at, List<Access> access, DhcpScan dhcp, List<Traffic> traffic,
                           Level conflictLevel, String conflictReason, List<IpConflict> conflicts) {
    public LanAnomalies {
        access = access == null ? List.of() : List.copyOf(access);
        traffic = traffic == null ? List.of() : List.copyOf(traffic);
        conflictLevel = conflictLevel == null ? Level.UNKNOWN : conflictLevel;
        conflictReason = conflictReason == null ? "" : conflictReason;
        conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
    }

    // NIVEL DE EVIDENCIA MEDIDO; UNKNOWN SIGNIFICA QUE LA SONDA NO PUDO CONCLUIR.
    public enum Level {GOOD, WARNING, DANGER, UNKNOWN}

    // ESTADO DE ACCESO DE LA INTERFAZ PRIMARIA: ASIGNACION IPV4/DHCP Y ALCANCE L2 DE LA PUERTA DE ENLACE.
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

    // RESULTADO DE LA AUDITORÍA DHCPINFORM; UN ERROR VACÍO SIGNIFICA QUE LA CAPTURA SÍ PUDO EJECUTARSE.
    public record DhcpScan(long at, boolean attempted, String error, boolean identityConflict,
                           List<DhcpServer> servers) {
        public DhcpScan {
            error = error == null ? "" : error;
            servers = servers == null ? List.of() : List.copyOf(servers);
        }
    }

    // UNA RESPUESTA DHCP IDENTIFICADA POR SERVER IDENTIFIER Y SUS OPCIONES DE RED PRINCIPALES.
    public record DhcpServer(String serverId, String source, String offeredIp, String subnetMask,
                             String gateway, List<String> dns, String domain, String search, String wpad,
                             List<String> routes, long leaseSeconds) {
        public DhcpServer {
            dns = dns == null ? List.of() : List.copyOf(dns);
            routes = routes == null ? List.of() : List.copyOf(routes);
        }
    }

    // TASAS OBSERVADAS EN UNA INTERFAZ DURANTE UNA VENTANA CORTA: CARGA TOTAL, ERRORES, DESCARTES Y TRAFICO L2.
    public record Traffic(int ifIndex, String adapter, long sampleMs,
                          long inBps, long outBps, long inPps, long outPps,
                          long inErrorPps, long outErrorPps, long inDiscardPps, long outDiscardPps,
                          long inUnknownPps, double inUtilizationPct, double outUtilizationPct,
                          boolean paused, boolean notAuthenticated, boolean lowPower,
                          long inBroadcastBps, long outBroadcastBps,
                          long inMulticastBps, long outMulticastBps,
                          long inNonUnicastPps, long outNonUnicastPps,
                          double nonUnicastPct, double broadcastPct, double broadcastPartPct,
                          Level level, String reason) {}

    // UNA IP LOCAL MARCADA DUPLICADA POR WINDOWS O ASOCIADA A MÁS DE UNA MAC EN LA MISMA INTERFAZ.
    public record IpConflict(int ifIndex, String adapter, String ip, List<String> macs, Level level,
                             String evidence) {
        public IpConflict {
            macs = macs == null ? List.of() : List.copyOf(macs);
        }
    }
}
