package mx.nexus.diagnosis.data;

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
    // LAS DIRECCIONES SON NULL CUANDO LA INTERFAZ NO LAS TIENE O WINDOWS NO LAS INFORMA.
    public record Access(int ifIndex, String adapter, String category, boolean primary, boolean dhcpEnabled,
                         Ip ipv4, Ip dhcpServer, Ip gateway, long gatewayCheckedAt,
                         Level dhcpLevel, String dhcpReason, Level gatewayLevel, String gatewayReason) {
        public Access {
            adapter = adapter == null ? "" : adapter;
            category = category == null ? "" : category;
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

    // UNA RESPUESTA DHCP IDENTIFICADA POR SERVER IDENTIFIER Y SUS OPCIONES DE RED PRINCIPALES; CADA DIRECCION ES
    // NULL SI LA RESPUESTA NO TRAJO ESA OPCION. search Y routes CONSERVAN LAS OPCIONES 119/121 EN HEXADECIMAL.
    public record DhcpServer(Ip serverId, Ip source, Ip offeredIp, Ip subnetMask, Ip gateway, List<Ip> dns,
                             String domain, String search, String wpad, List<String> routes, long leaseSeconds) {
        public DhcpServer {
            dns = dns == null ? List.of() : List.copyOf(dns);
            routes = routes == null ? List.of() : List.copyOf(routes);
        }
    }

    // TASAS OBSERVADAS EN UNA INTERFAZ DURANTE UNA VENTANA CORTA: CARGA TOTAL, ERRORES, DESCARTES Y TRAFICO L2.
    // nonUnicastLevel SOLO JUZGA LA TORMENTA BROADCAST/MULTICAST; level JUZGA TODA LA PRESION DE LA INTERFAZ.
    public record Traffic(int ifIndex, String adapter, long sampleMs,
                          long inBps, long outBps, long inPps, long outPps,
                          long inErrorPps, long outErrorPps, long inDiscardPps, long outDiscardPps,
                          long inUnknownPps, double inUtilizationPct, double outUtilizationPct,
                          boolean paused, boolean notAuthenticated, boolean lowPower,
                          long inBroadcastBps, long outBroadcastBps,
                          long inMulticastBps, long outMulticastBps,
                          long inNonUnicastPps, long outNonUnicastPps,
                          double nonUnicastPct, double broadcastPct, double broadcastPartPct,
                          Level nonUnicastLevel, Level level, String reason) {
        public Traffic {
            adapter = adapter == null ? "" : adapter;
            nonUnicastLevel = nonUnicastLevel == null ? Level.UNKNOWN : nonUnicastLevel;
            level = level == null ? Level.UNKNOWN : level;
            reason = reason == null ? "" : reason;
        }
    }

    // UNA IP LOCAL MARCADA DUPLICADA POR WINDOWS O ASOCIADA A MÁS DE UNA MAC EN LA MISMA INTERFAZ.
    public record IpConflict(int ifIndex, String adapter, Ip ip, List<Mac> macs, Level level,
                             String evidence) {
        public IpConflict {
            macs = macs == null ? List.of() : List.copyOf(macs);
        }
    }
}
