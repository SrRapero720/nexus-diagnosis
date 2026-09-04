package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.DnsAggregate;
import com.nexus.diagnosis.data.EventLog;
import com.nexus.diagnosis.data.EventLog.Kind;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.Iphlp;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static com.nexus.diagnosis.config.Timing.ADAPTER_INTERVAL;
import static com.nexus.diagnosis.config.Timing.DNS_INTERVAL;
import static com.nexus.diagnosis.config.Timing.DNS_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.EYE_BUDGET;
import static com.nexus.diagnosis.config.Timing.EYE_INTERVAL;
import static com.nexus.diagnosis.config.Timing.GATEWAY_INTERVAL;

/** Traduce mediciones reales a incidentes de conectividad sin inferir fallos desde textos de la UI. */
public final class ConnectionEvents {
    private final EventLog log = new EventLog();
    private AdapterFacts.Nic primary;
    private String path;
    private String pathDetails = "";
    private long epoch;
    private int lost, unsent, successful;
    private long pingSince;

    public EventLog log() { return log; }
    public synchronized long epoch() { return epoch; }

    public synchronized void configure(Settings config, boolean reset) {
        long cycle = Math.max(config.millis(GATEWAY_INTERVAL), config.millis(ADAPTER_INTERVAL));
        cycle = Math.max(cycle, config.millis(EYE_INTERVAL) + config.millis(EYE_BUDGET));
        cycle = Math.max(cycle, config.millis(DNS_INTERVAL) + (config.dnsRecords.size() + 1L) * config.millis(DNS_TIMEOUT));
        log.correlation(Math.min(30_000, cycle));
        if (reset) {
            epoch++;
            lost = unsent = successful = 0;
            pingSince = 0;
            log.reset(System.currentTimeMillis(), "cambiaron los ajustes de diagnóstico");
        }
    }

    public synchronized void network(AdapterFacts.Snapshot snapshot, List<Iphlp.IfStats> stats, long at) {
        if (snapshot == null) return;
        int index = AdapterFacts.effectiveDefaultIfIndex(snapshot, stats, false);
        boolean ipv6 = index < 0;
        if (ipv6) index = AdapterFacts.effectiveDefaultIfIndex(snapshot, stats, true);
        AdapterFacts.Nic selected = null;
        List<AdapterFacts.Nic> connected = new ArrayList<>();
        for (AdapterFacts.Nic nic: snapshot.nics()) {
            boolean up = nic.up() && nic.category() != AdapterFacts.Category.LOOPBACK;
            if (stats != null && stats.stream().anyMatch(row -> row.ifIndex() == nic.ifIndex() && row.disconnected())) up = false;
            if (up) connected.add(nic);
            if (up && (ipv6 && nic.ipv6IfIndex() > 0 ? nic.ipv6IfIndex() : nic.ifIndex()) == index) selected = nic;
        }
        String current = selected == null ? "" : selected.guid() + "|" + selected.gatewayV4() + "|" + selected.gatewayV6()
                + "|" + selected.unicastV4().stream().map(IphlpUnicast::ip).sorted().toList();
        String details = connected.stream().map(nic -> nic.friendly() + " · IP "
                + nic.unicastV4().stream().map(IphlpUnicast::ip).reduce((a, b) -> a + ", " + b).orElse("IPv6")
                + " · Puerta de enlace " + (nic.gatewayV4().isBlank() ? nic.gatewayV6() : nic.gatewayV4()))
                .reduce((a, b) -> a + "\n" + b).orElse("Windows no informa ningún adaptador conectado.");
        if (path == null || !path.equals(current)) {
            if (path != null && !path.isBlank() && !current.isBlank())
                log.note("Cambió la conexión activa", "Antes: " + pathDetails + "\nAhora: " + details, at);
            epoch++;
            path = current;
            pathDetails = details;
        }
        primary = selected;
        State state = connected.isEmpty() ? State.BAD : selected == null ? State.BAD : State.GOOD;
        log.observe("network", Kind.NETWORK, state, connected.isEmpty() ? "Sin conexión a la red local" : "Sin ruta a internet",
                "Conexión local restablecida", details, at);
    }

    public synchronized void gateways(long token, List<LanMonitor.GatewayCheck> checks) {
        if (token != epoch || primary == null) return;
        for (LanMonitor.GatewayCheck check: checks) {
            if (check.ifIndex() != primary.ifIndex() || !check.gateway().equals(primary.gatewayV4())) continue;
            Iphlp.NeighborResolution result = check.resolution();
            if (result == null || !result.checked()) continue;
            boolean reachable = result.code() == 0 && result.mac() != null && !result.mac().isBlank();
            log.observe("gateway", Kind.GATEWAY, reachable ? State.GOOD : State.BAD,
                    "Puerta de enlace inaccesible", "Puerta de enlace restablecida",
                    primary.friendly() + " · " + check.gateway() + (reachable ? " responde por ARP · MAC " + result.mac()
                            : " no responde por ARP · Código de Windows " + result.code()) + ".", check.at());
        }
    }

    public synchronized void internet(long token, Eyeballs.Report report, long at) {
        if (token != epoch || report == null || report.races().isEmpty()) return;
        boolean connected = report.races().stream().anyMatch(race -> race.v4().connected() || race.v6().connected());
        boolean resolved = report.races().stream().anyMatch(race -> race.v4().resolved() || race.v6().resolved());
        String details = report.races().stream().map(race -> race.host() + " · " + leg("IPv4", race.v4())
                + " · " + leg("IPv6", race.v6())).reduce((a, b) -> a + "\n" + b).orElse("");
        log.observe("internet", Kind.INTERNET, connected ? State.GOOD : State.BAD,
                resolved ? "Sin acceso a internet en los destinos comprobados" : "Sin resolución DNS para comprobar internet",
                "Acceso a internet recuperado", details, at);
        // LA AUSENCIA DE IPv6 NO IMPLICA UNA CAÍDA GLOBAL SI IPv4 SIGUE CONECTANDO.
        State familyState = connected && report.v4Ok() == 0 || connected && report.v6Resolved() > 0 && report.v6Ok() == 0
                ? State.AMBER : report.v4Ok() > 0 && report.v6Ok() > 0 ? State.GOOD : State.NEUTRAL;
        log.observe("ip-family", Kind.OTHER, familyState, report.v4Ok() == 0 ? "IPv4 no conecta; IPv6 mantiene internet"
                        : "IPv6 no conecta; IPv4 mantiene internet", "Conectividad por familia restablecida", details, at);
    }

    private static String leg(String name, Eyeballs.Leg leg) {
        if (!leg.resolved()) return name + " sin dirección resuelta";
        String address = leg.addr() == null ? "sin IP" : leg.addr();
        return address + ":443 · " + (leg.connected() ? "TCP " + leg.connectMs() + " ms"
                + (leg.tls() ? ", TLS " + leg.tlsMs() + " ms" : ", TLS no completado") : "TCP sin conexión");
    }

    public synchronized void dns(long token, Settings.Resolver resolver, String host, DnsAggregate result,
                                 int timeout, long elapsed, long at) {
        if (token != epoch || result.total() == 0) return;
        State state = result.ok() == 0 ? State.BAD : result.ok() < result.total() ? State.AMBER : State.GOOD;
        log.observe("dns:" + resolver.ip(), Kind.DNS, state,
                result.ok() == 0 ? "DNS sin respuesta" : "Respuestas DNS incompletas", "DNS vuelve a responder",
                resolver.name() + " · " + resolver.ip() + " · " + host + ": respondieron " + result.ok() + "/"
                        + result.total() + " consultas en " + elapsed + " ms · Límite por consulta " + timeout + " ms.", at);
    }

    public synchronized void resetPing(long at) {
        lost = unsent = successful = 0;
        pingSince = 0;
        log.stop("ping", at, "se reinició el destino o la ventana del ping");
        log.stop("ping-engine", at, "se reinició el destino o la ventana del ping");
    }

    public synchronized void ping(long token, String host, PingProbe.Result result, int timeout, long at) {
        if (token != epoch) return;
        String destination = result.address().isBlank() ? host : host.equals(result.address()) ? host : host + " (" + result.address() + ")";
        if (result.sent() && !result.icmp()) {
            log.observe("ping-engine", Kind.OTHER, State.AMBER, "Ping ICMP no disponible", "",
                    destination + ":443 · Se comprobó TCP porque el motor ICMP no está disponible; no se mide pérdida de paquetes."
                            + (result.rtt() >= 0 ? " TCP " + String.format(Locale.ROOT, "%.1f", result.rtt()) + " ms." : " TCP sin conexión."), at);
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
                + (result.address().isBlank() ? " No se pudo resolver el destino."
                : !result.sent() ? " Se agotó el tiempo antes del envío ICMP." : "")
                + (!failed ? " Última respuesta: " + String.format(Locale.ROOT, "%.1f", result.rtt()) + " ms." : "");
        log.observe("ping", Kind.PING, state, result.address().isBlank() ? "No se pudo resolver el destino del ping"
                        : "Pérdida de paquetes en el ping", "Ping restablecido", detail, at);
        if (state == State.GOOD) lost = unsent = successful = 0;
    }
}
