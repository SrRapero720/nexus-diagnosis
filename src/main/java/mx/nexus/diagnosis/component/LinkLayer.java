package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.LinkNegotiation;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Wifi;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Revisión L1/L2 de los adaptadores físicos: combina los contadores de GetIfTable2, el controlador de SetupAPI, el enlace
 * negociado de MSFT_NetAdapter con su ajuste *SpeedDuplex y el estado Wi-Fi para detectar desajustes de dúplex, velocidad
 * forzada, enlaces degradados y tasas de error.
 */
public final class LinkLayer {
    /** Separación predeterminada entre las dos lecturas de contadores, en milisegundos. */
    public static final int DEFAULT_SAMPLE_MS = 2_000;
    private static final int MIN_SAMPLE_MS = 200, MAX_SAMPLE_MS = 60_000;
    // NDIS_PHYSICAL_MEDIUM: 1 WirelessLan, 9 Native802_11, 14 802_3. BITS DE MIB_IF_ROW2: HardwareInterface Y ConnectorPresent
    private static final int MEDIUM_WLAN = 1, MEDIUM_WIFI = 9, MEDIUM_ETHERNET = 14, FLAG_HARDWARE = 0x01, FLAG_CONNECTOR = 0x04;
    // UMBRALES: PAQUETES MINIMOS PARA OPINAR POR PROPORCION, ERRORES AMBAR Y MALOS, DESCARTES AMBAR Y GIGABIT
    private static final long MIN_PACKETS = 500, GIGABIT = 1_000_000_000L;
    private static final double AMBER_ERRORS = 0.001, BAD_ERRORS = 0.01, AMBER_DISCARDS = 0.01;

    private LinkLayer() {}

    /**
     * Lee los adaptadores, toma dos lecturas de contadores separadas por {@code sampleMs} (WMI, SetupAPI y Wi-Fi se leen
     * dentro de esa espera) y evalúa cada puerto físico. Bloquea el hilo durante la muestra.
     */
    public static LinkReport capture(final int sampleMs) {
        if (sampleMs < MIN_SAMPLE_MS || sampleMs > MAX_SAMPLE_MS) throw new IllegalArgumentException("Muestra de enlace fuera de rango.");
        final List<Iphlp.IfStats> before = Iphlp.ifStats();
        final long started = System.nanoTime();
        final Adapter.Snapshot adapters = AdapterFacts.capture();
        final List<LinkNegotiation.Link> links = LinkNegotiation.read();
        final List<NicHardware.NicDevice> devices = NicHardware.devices();
        final WifiState wifi = Wifi.capture();
        final long remaining = sampleMs - (System.nanoTime() - started) / 1_000_000L;
        try {
            if (remaining > 0) Thread.sleep(remaining);
        } catch (InterruptedException e) {
            // UNA CANCELACION ACORTA LA MUESTRA: EL INFORME SE ARMA CON EL TIEMPO REALMENTE MEDIDO
            Thread.currentThread().interrupt();
        }
        final List<Iphlp.IfStats> after = Iphlp.ifStats();
        return assess(System.currentTimeMillis(), adapters.nics(), links, devices, before, after,
                (System.nanoTime() - started) / 1_000_000L, wifi);
    }

    /**
     * Evalúa los puertos físicos (contadores con HardwareInterface, conector y medio Ethernet o Wi-Fi) a partir de lecturas
     * ya tomadas. {@code elapsedMs} separa {@code before} de {@code after}. Sirve también a un muestreo periódico externo.
     */
    public static LinkReport assess(final long at, final List<Adapter> adapters, final List<LinkNegotiation.Link> links,
                                    final List<NicHardware.NicDevice> devices, final List<Iphlp.IfStats> before,
                                    final List<Iphlp.IfStats> after, final long elapsedMs, final WifiState wifi) {
        final Map<Integer, Iphlp.IfStats> start = new HashMap<>();
        for (final Iphlp.IfStats stats: before) start.put(stats.ifIndex(), stats);
        final Map<Integer, Adapter> nics = new HashMap<>();
        for (final Adapter adapter: adapters) nics.put(adapter.ifIndex(), adapter);
        final Map<Integer, LinkNegotiation.Link> negotiated = new HashMap<>();
        for (final LinkNegotiation.Link link: links) negotiated.put(link.ifIndex(), link);
        // EL ESTADO WI-FI NO TRAE EL GUID DE SU INTERFAZ: SOLO SE ASOCIA SI HAY UN UNICO PUERTO WI-FI CONECTADO
        int connectedWifi = 0;
        for (final Iphlp.IfStats stats: after)
            if (physical(stats) && wireless(stats) && stats.connected()) connectedWifi++;
        final WifiLink radio = connectedWifi == 1 && wifi != null && wifi.connected() ? wifi.link() : null;
        final List<LinkReport.Port> ports = new ArrayList<>();
        for (final Iphlp.IfStats stats: after) {
            if (!physical(stats)) continue;
            final Adapter adapter = nics.get(stats.ifIndex());
            final LinkNegotiation.Link link = negotiated.get(stats.ifIndex());
            // UN INDICE REUTILIZADO POR OTRA INTERFAZ NO CUENTA: EL GUID DEBE COINCIDIR CUANDO AMBOS LO PUBLICAN
            final boolean sameLink = link != null && (adapter == null || adapter.guid() == null || link.guid().isBlank()
                    || link.guid().replace("{", "").replace("}", "").equalsIgnoreCase(adapter.guid().replace("{", "").replace("}", "")));
            ports.add(port(stats, start.get(stats.ifIndex()), adapter, sameLink ? link : null,
                    NicHardware.forName(stats.description(), devices), wireless(stats) && stats.connected() ? radio : null));
        }
        // UN PUERTO SIN ENLACE NO PESA EN EL VEREDICTO SALVO QUE SU DISPOSITIVO REPORTE UN PROBLEMA
        LinkReport.Port worst = null;
        for (final LinkReport.Port port: ports)
            if ((port.connected() || port.problemCode() != 0)
                    && (worst == null || port.state().severity(false) > worst.state().severity(false))) worst = port;
        if (worst == null) return new LinkReport(at, elapsedMs, ports, State.NEUTRAL, "Sin adaptadores físicos con enlace");
        return new LinkReport(at, elapsedMs, ports, worst.state(), worst.name() + ": " + worst.findings().getFirst());
    }

    // UN PUERTO: DELTAS DE CONTADORES Y REGLAS DE DUPLEX, VELOCIDAD FORZADA, ENLACE DEGRADADO, ERRORES Y DESCARTES
    static LinkReport.Port port(final Iphlp.IfStats stats, final Iphlp.IfStats before, final Adapter adapter,
                                final LinkNegotiation.Link link, final NicHardware.NicDevice device, final WifiLink radio) {
        final boolean wifi = wireless(stats);
        final String name = adapter != null ? adapter.name() : stats.alias().isBlank() ? stats.description() : stats.alias();
        final long packets = before == null ? 0 : delta(before.inUcastPkts() + before.inNUcastPkts() + before.outUcastPkts()
                + before.outNUcastPkts(), stats.inUcastPkts() + stats.inNUcastPkts() + stats.outUcastPkts() + stats.outNUcastPkts());
        final long inErrors = before == null ? 0 : delta(before.inErrors(), stats.inErrors());
        final long outErrors = before == null ? 0 : delta(before.outErrors(), stats.outErrors());
        final long inDiscards = before == null ? 0 : delta(before.inDiscards(), stats.inDiscards());
        final long outDiscards = before == null ? 0 : delta(before.outDiscards(), stats.outDiscards());
        final long errors = inErrors + outErrors, discards = inDiscards + outDiscards;
        final double errorRatio = packets == 0 ? 0 : (double) errors / packets, discardRatio = packets == 0 ? 0 : (double) discards / packets;
        final LinkNegotiation.SpeedDuplex setting = link == null ? null : link.speedDuplex();
        final String code = setting == null ? "" : setting.value().trim();
        final boolean forced = !code.isEmpty() && !"0".equals(code);
        long maxBps = -1;
        if (setting != null) for (final String value: setting.values()) maxBps = Math.max(maxBps, speed(value));
        final LinkReport.Duplex duplex = wifi || link == null ? LinkReport.Duplex.UNKNOWN : switch (link.duplex()) {
            case LinkNegotiation.DUPLEX_FULL -> LinkReport.Duplex.FULL;
            case LinkNegotiation.DUPLEX_HALF -> LinkReport.Duplex.HALF;
            default -> LinkReport.Duplex.UNKNOWN;
        };
        final long txBps = speedOrUnknown(stats.txSpeed()), rxBps = speedOrUnknown(stats.rxSpeed());
        final boolean connected = stats.connected();
        final List<String> findings = new ArrayList<>();
        final List<State> states = new ArrayList<>();
        if (!connected) {
            states.add(State.NEUTRAL);
            findings.add(wifi ? "Sin conexión Wi-Fi" : "Sin enlace (cable desconectado)");
        }
        if (device != null && !device.healthy()) {
            states.add(State.BAD);
            findings.add("El dispositivo reporta un problema: " + device.problemText());
        }
        if (connected && duplex == LinkReport.Duplex.HALF) {
            states.add(State.BAD);
            findings.add("Enlace en half duplex: probable desajuste de dúplex con el switch o router");
        }
        if (connected && forced && !wifi) {
            final String label = setting.display().isBlank() ? "código " + code : setting.display();
            states.add(errors > 0 ? State.BAD : State.AMBER);
            findings.add(errors > 0 ? "Velocidad y dúplex forzados (" + label + ") con errores: el otro extremo puede negociar distinto"
                    : "Velocidad y dúplex forzados (" + label + "): conviene la negociación automática");
        }
        if (connected && !wifi && maxBps >= GIGABIT && txBps > 0 && txBps < GIGABIT) {
            states.add(State.AMBER);
            findings.add("Enlazado a " + rate(txBps) + " en una tarjeta de " + rate(maxBps) + ": revisa el cable o el puerto");
        }
        if (connected && errors > 0) {
            final String percent = String.format(Locale.ROOT, "%.2f %%", errorRatio * 100);
            if (packets < MIN_PACKETS) {
                states.add(State.AMBER);
                findings.add("Errores de enlace con poco tráfico: " + errors + " en " + packets + " paquetes");
            } else if (errorRatio > BAD_ERRORS) {
                states.add(State.BAD);
                findings.add("Tasa de errores alta: " + percent + " de los paquetes");
            } else if (errorRatio > AMBER_ERRORS) {
                states.add(State.AMBER);
                findings.add("Tasa de errores moderada: " + percent + " de los paquetes");
            }
        }
        if (connected && packets >= MIN_PACKETS && discardRatio > AMBER_DISCARDS) {
            states.add(State.AMBER);
            findings.add(String.format(Locale.ROOT, "Descartes altos: %.2f %% de los paquetes (búfer, filtro o CPU, no el cable)",
                    discardRatio * 100));
        }
        if (states.isEmpty()) {
            states.add(State.GOOD);
            findings.add(wifi ? "Wi-Fi conectado sin errores" + (radio == null ? "" : " a " + radio.txKbps() / 1000 + " Mbps")
                    : "Enlace correcto a " + rate(txBps) + (duplex == LinkReport.Duplex.FULL ? " full duplex" : ""));
        }
        // EL HALLAZGO MAS GRAVE VA PRIMERO: ES EL QUE RESUME EL PUERTO
        final State state = State.worst(false, states.toArray(State[]::new));
        final List<String> ordered = new ArrayList<>();
        for (int i = 0; i < findings.size(); i++) if (states.get(i) == state) ordered.add(findings.get(i));
        for (int i = 0; i < findings.size(); i++) if (states.get(i) != state) ordered.add(findings.get(i));
        final String driver = device == null ? "" : (device.driverProvider() + " " + device.driverVersion()).trim();
        return new LinkReport.Port(stats.ifIndex(), name, stats.description(), wifi ? LinkReport.Medium.WIFI : LinkReport.Medium.ETHERNET,
                connected, txBps, rxBps, maxBps, duplex, setting == null ? "" : setting.display(), forced && !wifi, packets, inErrors,
                outErrors, inDiscards, outDiscards, errorRatio, discardRatio, driver, device == null ? 0 : device.problemCode(),
                radio == null ? -1 : radio.signalPct(), radio == null ? -1 : radio.rxKbps(), radio == null ? -1 : radio.txKbps(),
                radio == null ? "" : radio.phy(), state, ordered);
    }

    /**
     * Velocidad en bps de un código *SpeedDuplex: 1 a 10 son los valores estándar (10 Mbps a 100 Gbps) y desde 1000 el
     * código es la velocidad en Mbps. Devuelve 0 para negociación automática y -1 para un código desconocido.
     */
    public static long speed(final String code) {
        final long value;
        try {
            value = Long.parseLong(code.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
        if (value >= 1_000) return value * 1_000_000L;
        return switch ((int) value) {
            case 0 -> 0;
            case 1, 2 -> 10_000_000L;
            case 3, 4 -> 100_000_000L;
            case 5, 6 -> GIGABIT;
            case 7 -> 10 * GIGABIT;
            case 8 -> 20 * GIGABIT;
            case 9 -> 40 * GIGABIT;
            case 10 -> 100 * GIGABIT;
            default -> -1;
        };
    }

    // PUERTO FISICO: INTERFAZ DE HARDWARE CON CONECTOR Y MEDIO ETHERNET O WI-FI (EXCLUYE FILTROS, VIRTUALES Y BLUETOOTH)
    private static boolean physical(final Iphlp.IfStats stats) {
        final int flags = stats.statusFlags();
        return (flags & FLAG_HARDWARE) != 0 && (flags & FLAG_CONNECTOR) != 0
                && (stats.physicalMediumType() == MEDIUM_ETHERNET || wireless(stats));
    }

    private static boolean wireless(final Iphlp.IfStats stats) {
        return stats.physicalMediumType() == MEDIUM_WIFI || stats.physicalMediumType() == MEDIUM_WLAN;
    }

    // MIB_IF_ROW2 USA 0 Y ~0 (-1 CON SIGNO) PARA UNA VELOCIDAD DESCONOCIDA
    private static long speedOrUnknown(final long bps) {
        return bps <= 0 ? -1 : bps;
    }

    private static String rate(final long bps) {
        if (bps <= 0) return "velocidad desconocida";
        if (bps >= GIGABIT) {
            final double gbps = bps / (double) GIGABIT;
            return (gbps == Math.rint(gbps) ? Long.toString((long) gbps) : String.format(Locale.ROOT, "%.1f", gbps)) + " Gbps";
        }
        return bps / 1_000_000L + " Mbps";
    }

    // LOS CONTADORES SON MONOTONOS: UN DELTA NEGATIVO SOLO PUEDE VENIR DE UN REINICIO DEL ADAPTADOR Y SE TOMA COMO CERO
    private static long delta(final long before, final long after) {
        return Math.max(0, after - before);
    }
}
