package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.EventLog.Kind;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.util.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.DNS;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/** Traduce mediciones reales a incidentes de conectividad sin inferir fallos desde textos de la UI. */
public final class ConnectionEvents {
    private static final Marker IT = MarkerManager.getMarker(ConnectionEvents.class.getSimpleName());
    private final EventLog log = new EventLog();
    private final Map<String, State> loggedStates = new HashMap<>();
    private final Set<String> lanKeys = new HashSet<>();
    private Adapter primary;
    private String path;
    private String pathDetails = "";
    private String lanSummary = "no disponible";
    private long epoch;
    private int lost, unsent, successful;
    private long pingSince;

    /** Devuelve el historial de eventos. */
    public EventLog log() {
        return log;
    }

    /** Devuelve la época vigente, las mediciones de otra época se descartan. */
    public synchronized long epoch() {
        return epoch;
    }

    /** Ajusta la ventana de correlación al ciclo más largo de las sondas y, con {@code reset}, reinicia el estado. */
    public synchronized void configure(boolean reset) {
        long cycle = Math.max(MONITOR.gatewaySec, MONITOR.adaptersSec) * 1000L;
        cycle = Math.max(cycle, MONITOR.dualStackSec * 1000L + TIMEOUTS.dualStackBudgetMs);
        cycle = Math.max(cycle, MONITOR.dnsSec * 1000L + 2 * (DNS.records.size() + 1L) * TIMEOUTS.dnsMs);
        log.correlation(Math.min(30_000, cycle));
        if (reset) {
            epoch++;
            lost = unsent = successful = 0;
            pingSince = 0;
            log.reset(System.currentTimeMillis(), "cambiaron los ajustes de diagnóstico");
            loggedStates.clear();
            lanKeys.clear();
            lanSummary = "no disponible";
        }
    }

    /** Registra la foto de adaptadores y contadores y publica los incidentes de red que detecta. */
    public synchronized void network(Adapter.Snapshot snapshot, List<Iphlp.IfStats> stats, long at) {
        if (snapshot == null) return;
        // LA CONEXION ACTUAL ES LA SALIDA EFECTIVA IPV4 O, EN UNA RED SOLO IPV6, LA IPV6
        Adapter selected = AdapterFacts.effective(snapshot, stats, false);
        if (selected == null) selected = AdapterFacts.effective(snapshot, stats, true);
        List<Adapter> connected = new ArrayList<>();
        for (Adapter nic: snapshot.nics()) {
            boolean up = nic.up() && nic.category() != Adapter.Category.LOOPBACK;
            if (stats != null && stats.stream().anyMatch(row -> row.ifIndex() == nic.ifIndex() && row.disconnected()))
                up = false;
            if (up) connected.add(nic);
        }
        String current = selected == null ? "" : selected.guid() + "|" + selected.gatewayV4() + "|" + selected.gatewayV6()
                                                 + "|" + selected.unicastV4().stream().map(AssignedIp::ip).sorted().toList();
        String details = connected.stream().map(nic -> nic.friendly() + " · IP "
                        + nic.unicastV4().stream().map(address -> address.ip().text()).reduce((a, b) -> a + ", " + b).orElse("IPv6")
                        + " · Puerta de enlace " + (nic.gatewayV4() != null ? nic.gatewayV4().text() : nic.gatewayV6() != null ? nic.gatewayV6().text() : ""))
                .reduce((a, b) -> a + "\n" + b).orElse("Windows no informa ningún adaptador conectado.");
        if (path == null || !path.equals(current)) {
            if (path != null && !path.isBlank() && !current.isBlank()) {
                log.note("Cambió la conexión activa", "Antes: " + pathDetails + "\nAhora: " + details, at);
                LOGGER.info(IT, "Active network changed: {}", oneLine(details));
            }
            epoch++;
            path = current;
            pathDetails = details;
        }
        primary = selected;
        State state = connected.isEmpty() ? State.BAD : selected == null ? State.BAD : State.GOOD;
        observe("network", Kind.NETWORK, state, connected.isEmpty() ? "Sin conexión a la red local" : "Sin ruta a internet",
                "Conexión local restablecida", details, at);
    }

    /** Registra los resultados ARP de las puertas de enlace de la época indicada. */
    public synchronized void gateways(long token, List<LanMonitor.GatewayCheck> checks) {
        if (token != epoch || primary == null) return;
        for (LanMonitor.GatewayCheck check: checks) {
            boolean ipv6 = check.gateway().v6();
            int expectedIndex = ipv6 && primary.ipv6IfIndex() > 0 ? primary.ipv6IfIndex() : primary.ifIndex();
            Ip expectedGateway = ipv6 ? primary.gatewayV6() : primary.gatewayV4();
            if (check.ifIndex() != expectedIndex || !check.gateway().equals(expectedGateway)) continue;
            Iphlp.NeighborResolution result = check.resolution();
            if (result == null || !result.checked()) continue;
            boolean reachable = result.code() == 0 && result.mac() != null;
            String protocol = ipv6 ? "NDP" : "ARP";
            observe(ipv6 ? "gateway-v6" : "gateway-v4", Kind.GATEWAY, reachable ? State.GOOD : State.BAD,
                    "Puerta de enlace " + (ipv6 ? "IPv6" : "IPv4") + " inaccesible",
                    "Puerta de enlace " + (ipv6 ? "IPv6" : "IPv4") + " restablecida",
                    primary.friendly() + " · " + check.gateway() + (reachable ? " responde por " + protocol + " · MAC " + result.mac()
                            : " no responde por " + protocol + " · Código de Windows " + result.code()) + ".", check.at());
        }
    }

    /** Registra el resultado de la salida a Internet (Eyeballs) de la época indicada. */
    public synchronized void internet(long token, Eyeballs.Report report, long at) {
        if (token != epoch || report == null || report.races().isEmpty()) return;
        boolean connected = report.races().stream().anyMatch(race -> race.v4().connected() || race.v6().connected());
        boolean resolved = report.races().stream().anyMatch(race -> race.v4().resolved() || race.v6().resolved());
        String details = report.races().stream().map(race -> race.host() + " · " + leg("IPv4", race.v4())
                + " · " + leg("IPv6", race.v6())).reduce((a, b) -> a + "\n" + b).orElse("");
        observe("internet", Kind.INTERNET, connected ? State.GOOD : State.BAD,
                resolved ? "Sin acceso a internet en los destinos comprobados" : "Sin resolución DNS para comprobar internet",
                "Acceso a internet recuperado", details, at);
        // LA AUSENCIA DE IPv6 NO IMPLICA UNA CAÍDA GLOBAL SI IPv4 SIGUE CONECTANDO.
        State familyState = connected && report.v4Ok() == 0 || connected && report.v6Resolved() > 0 && report.v6Ok() == 0
                ? State.AMBER : report.v4Ok() > 0 && report.v6Ok() > 0 ? State.GOOD : State.NEUTRAL;
        observe("ip-family", Kind.OTHER, familyState, report.v4Ok() == 0 ? "IPv4 no conecta; IPv6 mantiene internet"
                : "IPv6 no conecta; IPv4 mantiene internet", "Conectividad por familia restablecida", details, at);
    }

    /** Publica anomalías LAN en el historial y conserva una foto compacta para cada incidente técnico posterior. */
    public synchronized void lan(long token, LanAnomalies result) {
        if (token != epoch || result == null) return;
        Set<String> currentKeys = new HashSet<>();
        List<String> summaries = new ArrayList<>();
        for (LanAnomalies.Traffic traffic: result.traffic()) {
            String key = "lan-traffic:" + traffic.ifIndex();
            currentKeys.add(key);
            String detail = traffic.adapter() + " if=" + traffic.ifIndex() + " sample=" + traffic.sampleMs() + "ms"
                    + " total(in/out)=" + traffic.inBps() + "/" + traffic.outBps() + "bps"
                    + " packets=" + traffic.inPps() + "/" + traffic.outPps() + "pps"
                    + " utilization=" + String.format(Locale.ROOT, "%.1f/%.1f%%", traffic.inUtilizationPct(), traffic.outUtilizationPct())
                    + " non-unicast=" + traffic.inNonUnicastPps() + "/" + traffic.outNonUnicastPps() + "pps"
                    + " errors=" + traffic.inErrorPps() + "/" + traffic.outErrorPps() + "pps"
                    + " discards=" + traffic.inDiscardPps() + "/" + traffic.outDiscardPps() + "pps"
                    + " unknown=" + traffic.inUnknownPps() + "pps"
                    + " ndis(paused/not-auth/low-power)=" + traffic.paused() + "/" + traffic.notAuthenticated() + "/" + traffic.lowPower()
                    + " reason=" + traffic.reason();
            summaries.add(detail);
            observe(key, Kind.NETWORK, state(traffic.level()),
                    traffic.level() == LanAnomalies.Level.DANGER ? "Problema grave de capa 2" : "Tráfico de capa 2 anómalo",
                    "Tráfico de capa 2 normalizado", detail, result.at());
        }
        lanSummary = summaries.isEmpty() ? "sin contadores" : String.join("; ", summaries);

        String conflictKey = "lan-conflicts";
        currentKeys.add(conflictKey);
        String conflicts = result.conflicts().stream().map(value -> value.ip() + "=" + String.join("/", value.macs().stream().map(Mac::text).toList()))
                .reduce((first, next) -> first + "; " + next).orElse(result.conflictReason());
        observe(conflictKey, Kind.NETWORK, state(result.conflictLevel()), "Conflicto IP/MAC observado",
                "Conflictos IP/MAC despejados", conflicts, result.at());

        LanAnomalies.DhcpScan dhcp = result.dhcp();
        if (dhcp != null && dhcp.attempted() && dhcp.error().isBlank()) {
            String dhcpKey = "lan-dhcp";
            currentKeys.add(dhcpKey);
            int responders = dhcp.servers().size();
            boolean divergent = DhcpProbe.divergent(dhcp);
            State dhcpState = dhcp.identityConflict() || divergent ? State.BAD
                    : responders > 1 ? State.AMBER : responders == 1 ? State.GOOD : State.NEUTRAL;
            String detail = responders + " respondedores; identidad conflictiva=" + dhcp.identityConflict()
                    + "; configuraciones divergentes=" + divergent;
            observe(dhcpKey, Kind.NETWORK, dhcpState, "Configuración DHCP conflictiva",
                    "Configuración DHCP normalizada", detail, dhcp.at());
        }
        for (String stale: Set.copyOf(lanKeys)) if (!currentKeys.contains(stale)) {
            log.stop(stale, result.at(), "la interfaz dejó de estar bajo observación");
            loggedStates.remove(stale);
        }
        lanKeys.clear();
        lanKeys.addAll(currentKeys);
    }

    private static String leg(String name, Eyeballs.Leg leg) {
        if (!leg.resolved()) return name + " sin dirección resuelta";
        String address = leg.addr() == null ? "sin IP" : leg.addr().text();
        return address + ":443 · " + (leg.connected() ? "TCP " + leg.connectMs() + " ms"
                                                        + (leg.tls() ? ", TLS " + leg.tlsMs() + " ms" : ", TLS no completado") : "TCP sin conexión");
    }

    /** Registra el resultado de la comprobación DNS de un servidor. */
    public synchronized void dns(long token, String name, Ip server, String host, DnsAggregate result,
                                 int timeout, long elapsed, long at) {
        if (token != epoch || result.total() == 0) return;
        State state = result.ok() == 0 ? State.BAD : result.ok() < result.total() ? State.AMBER : State.GOOD;
        observe("dns:" + server, Kind.DNS, state,
                result.ok() == 0 ? "DNS sin respuesta" : "Respuestas DNS incompletas", "DNS vuelve a responder",
                name + " · " + server + " · " + host + ": respondieron " + result.ok() + "/"
                        + result.total() + " consultas en " + elapsed + " ms · Límite por consulta " + timeout + " ms.", at);
    }

    /** Reinicia el estado del ping porque cambió el destino o la ventana. */
    public synchronized void resetPing(long at) {
        lost = unsent = successful = 0;
        pingSince = 0;
        log.stop("ping", at, "se reinició el destino o la ventana del ping");
        log.stop("ping-engine", at, "se reinició el destino o la ventana del ping");
        loggedStates.remove("ping");
        loggedStates.remove("ping-engine");
    }

    /** Registra el resultado de un ping a un destino. */
    public synchronized void ping(long token, String host, PingProbe.Result result, int timeout, long at) {
        if (token != epoch) return;
        Ip address = result.address();
        String destination = address == null || host.equals(address.text()) ? host : host + " (" + address.text() + ")";
        if (address != null && !result.icmp()) {
            observe("ping-engine", Kind.OTHER, State.AMBER, "Ping ICMP no disponible", "",
                    destination + " · No se envió ICMP; no se puede medir latencia ni pérdida de paquetes.", at);
            return;
        }
        boolean failed = result.rtt() < 0;
        if (failed) {
            if (lost + unsent == 0) pingSince = at;
            if (result.sent()) lost++;
            else unsent++;
            successful = 0;
        } else if (lost + unsent > 0) successful++;
        // TRES ECOS CONSECUTIVOS CIERRAN LA RACHA; UNA RESPUESTA AISLADA NO OCULTA UNA PÉRDIDA INTERMITENTE.
        State state = failed || lost + unsent > 0 && successful < 3 ? State.AMBER : State.GOOD;
        String detail = destination + " · " + lost + " paquetes sin respuesta"
                + (unsent > 0 ? " · " + unsent + " intentos sin envío ICMP" : "")
                + " en " + EventLog.duration(lost + unsent > 0 ? at - pingSince : 0)
                + " · Límite DNS + ping " + timeout + " ms."
                + (address == null ? " No se pudo resolver el destino."
                : !result.sent() ? " Se agotó el tiempo antes del envío ICMP." : "")
                + (!failed ? " Última respuesta: " + String.format(Locale.ROOT, "%.1f", result.rtt()) + " ms." : "");
        observe("ping", Kind.PING, state, address == null ? "No se pudo resolver el destino del ping"
                : "Pérdida de paquetes en el ping", "Ping restablecido", detail, at);
        if (state == State.GOOD) lost = unsent = successful = 0;
    }

    private void observe(String key, Kind kind, State state, String title, String recovery, String detail, long at) {
        log.observe(key, kind, state, title, recovery, detail, at);
        if (state == State.NEUTRAL) return;
        State previous = loggedStates.put(key, state);
        if (state == previous || state == State.GOOD && previous == null) return;
        if (state == State.GOOD) {
            LOGGER.info(IT, "Recovered {}: {}", key, oneLine(recovery));
            return;
        }
        String context = key.startsWith("lan-") ? "" : " | LAN " + lanSummary;
        LOGGER.warn(IT, "Incident {} [{}]: {} | {}{}", key, state, title, oneLine(detail), context);
    }

    private static State state(LanAnomalies.Level level) {
        return switch (level == null ? LanAnomalies.Level.UNKNOWN : level) {
            case GOOD -> State.GOOD;
            case WARNING -> State.AMBER;
            case DANGER -> State.BAD;
            case UNKNOWN -> State.NEUTRAL;
        };
    }

    private static String oneLine(String value) {
        return value == null ? "" : value.replace('\r', ' ').replace("\n", " | ").trim();
    }
}
