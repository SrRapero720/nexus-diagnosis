package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Foto de anomalías de la LAN con servidores DHCP que respondieron, presión de broadcast y no unicast, y conflictos de
 * direcciones vistos por DAD o por cambios de MAC.
 */
public record LanAnomalies(long at, List<Access> access, DhcpScan dhcp, List<Traffic> traffic,
                           Level conflictLevel, String conflictReason, List<IpConflict> conflicts) {
    /** Normaliza los niveles y textos nulos y copia defensivamente las listas. */
    public LanAnomalies {
        access = access == null ? List.of() : List.copyOf(access);
        traffic = traffic == null ? List.of() : List.copyOf(traffic);
        conflictLevel = conflictLevel == null ? Level.UNKNOWN : conflictLevel;
        conflictReason = conflictReason == null ? "" : conflictReason;
        conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
    }

    /** Nivel de evidencia medido, UNKNOWN significa que la sonda no pudo concluir. */
    public enum Level {GOOD, WARNING, DANGER, UNKNOWN}

    /** Estado de acceso de la interfaz primaria: asignación IPv4 y DHCP, y alcance L2 de la puerta de enlace. Las direcciones son null cuando la interfaz no las tiene o Windows no las informa. */
    public record Access(int ifIndex, String adapter, String category, boolean primary, boolean dhcpEnabled,
                         Ip ipv4, Ip dhcpServer, Ip gateway, long gatewayCheckedAt,
                         Level dhcpLevel, String dhcpReason, Level gatewayLevel, String gatewayReason) {
        /** Normaliza los textos y niveles nulos. */
        public Access {
            adapter = adapter == null ? "" : adapter;
            category = category == null ? "" : category;
            dhcpLevel = dhcpLevel == null ? Level.UNKNOWN : dhcpLevel;
            dhcpReason = dhcpReason == null ? "" : dhcpReason;
            gatewayLevel = gatewayLevel == null ? Level.UNKNOWN : gatewayLevel;
            gatewayReason = gatewayReason == null ? "" : gatewayReason;
        }
    }

    /** Resultado de la auditoría DHCPINFORM, un error vacío significa que la captura sí pudo ejecutarse. */
    public record DhcpScan(long at, boolean attempted, String error, boolean identityConflict,
                           List<DhcpServer> servers) {
        /** Normaliza el error nulo a vacío y copia defensivamente los servidores. */
        public DhcpScan {
            error = error == null ? "" : error;
            servers = servers == null ? List.of() : List.copyOf(servers);
        }
    }

    /** Respuesta DHCP identificada por su server identifier con sus opciones de red principales, las ausentes son null. */
    public record DhcpServer(Ip serverId, Ip source, Ip offeredIp, Ip subnetMask, Ip gateway, List<Ip> dns,
                             String domain, String search, String wpad, List<String> routes, long leaseSeconds) {
        /** Copia defensivamente los DNS y las rutas. */
        public DhcpServer {
            dns = dns == null ? List.of() : List.copyOf(dns);
            routes = routes == null ? List.of() : List.copyOf(routes);
        }
    }

    /** Tasas observadas en una interfaz durante una ventana corta: carga, errores, descartes y tráfico de capa 2. */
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
        /** Normaliza el adaptador, los niveles y el motivo nulos. */
        public Traffic {
            adapter = adapter == null ? "" : adapter;
            nonUnicastLevel = nonUnicastLevel == null ? Level.UNKNOWN : nonUnicastLevel;
            level = level == null ? Level.UNKNOWN : level;
            reason = reason == null ? "" : reason;
        }
    }

    /** IP local marcada duplicada por Windows o asociada a más de una MAC en la misma interfaz. */
    public record IpConflict(int ifIndex, String adapter, Ip ip, List<Mac> macs, Level level,
                             String evidence) {
        /** Copia defensivamente las MAC. */
        public IpConflict {
            macs = macs == null ? List.of() : List.copyOf(macs);
        }
    }
}
