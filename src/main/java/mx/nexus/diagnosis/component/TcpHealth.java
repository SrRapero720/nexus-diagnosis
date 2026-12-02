package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.TcpEstats;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Salud TCP del sistema con ESTATS: habilita la recolección en las conexiones establecidas que no son de bucle local,
 * mide una ventana y evalúa retransmisiones, expiraciones de RTO, RTT y limitación por ventana del receptor.
 */
public final class TcpHealth {
    private static final Marker IT = MarkerManager.getMarker(TcpHealth.class.getSimpleName());

    // VENTANA Y CONEXIONES DETALLADAS PREDETERMINADAS, Y SUS LIMITES
    /** Ventana de muestreo predeterminada en milisegundos. */
    public static final int DEFAULT_WINDOW_MS = 3_000;
    /** Conexiones detalladas predeterminadas en el informe (las de más bytes). */
    public static final int DEFAULT_FLOWS = 32;
    private static final int MIN_WINDOW_MS = 500, MAX_WINDOW_MS = 60_000;
    // CONEXIONES QUE SE HABILITAN COMO MAXIMO: LOS BYTES SOLO SE CONOCEN DESPUES DE MEDIR
    private static final int MAX_CANDIDATES = 256;
    // UMBRALES: SEGMENTOS MINIMOS PARA OPINAR, RETRANSMISION AMBAR Y MALA, RTO REPETIDOS Y VENTANA DEL RECEPTOR
    private static final long MIN_SEGMENTS = 100, RECURRING_TIMEOUTS = 2, MIN_RWIN_MS = 200;
    private static final double AMBER_RETRANS = 0.02, BAD_RETRANS = 0.05, RWIN_SHARE = 0.5;

    private TcpHealth() {}

    /**
     * Mide las conexiones TCP establecidas durante {@code windowMs} y evalúa su salud. Bloquea el hilo durante la ventana.
     * Sin elevación devuelve {@link TcpReport.Outcome#NOT_ELEVATED}. La recolección se apaga siempre al terminar.
     */
    public static TcpReport sample(final int windowMs, final int maxFlows) {
        if (windowMs < MIN_WINDOW_MS || windowMs > MAX_WINDOW_MS) throw new IllegalArgumentException("Ventana TCP fuera de rango.");
        if (maxFlows < 1 || maxFlows > TcpReport.MAX_FLOWS) throw new IllegalArgumentException("Conexiones TCP fuera de rango.");
        final long at = System.currentTimeMillis();
        if (!TcpEstats.available()) return outcome(TcpReport.Outcome.UNAVAILABLE, at, windowMs, 0);
        if (!Privilege.elevated()) return outcome(TcpReport.Outcome.NOT_ELEVATED, at, windowMs, 0);
        final List<TcpEstats.Connection> candidates = new ArrayList<>();
        for (final TcpEstats.Connection connection: TcpEstats.established())
            if (!connection.loopback() && candidates.size() < MAX_CANDIDATES) candidates.add(connection);
        if (candidates.isEmpty()) return outcome(TcpReport.Outcome.NO_CONNECTIONS, at, windowMs, 0);
        final List<TcpReport.Flow> flows = new ArrayList<>();
        try (TcpEstats.Session session = TcpEstats.enable(candidates)) {
            if (session.denied()) return outcome(TcpReport.Outcome.NOT_ELEVATED, at, windowMs, candidates.size());
            final Map<TcpEstats.Connection, TcpEstats.Counters> before = session.read();
            try {
                Thread.sleep(windowMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return outcome(TcpReport.Outcome.CANCELLED, at, windowMs, candidates.size());
            }
            final Map<TcpEstats.Connection, TcpEstats.Counters> after = session.read();
            final Map<Integer, String> names = new HashMap<>();
            for (final Map.Entry<TcpEstats.Connection, TcpEstats.Counters> item: after.entrySet()) {
                final TcpEstats.Counters start = before.get(item.getKey());
                if (start == null) continue;
                final String process = names.computeIfAbsent(item.getKey().pid(), TcpHealth::process);
                final TcpReport.Flow flow = flow(item.getKey(), start, item.getValue(), process);
                if (flow != null) flows.add(flow);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "TCP ESTATS sample failed", e);
            return outcome(TcpReport.Outcome.FAILED, at, windowMs, candidates.size());
        }
        return assess(at, windowMs, candidates.size(), flows, maxFlows);
    }

    // DELTA DE UNA CONEXION ENTRE DOS LECTURAS. Null SI FALTAN LOS BLOQUES Data O Path EN ALGUNA. LOS RTT SON EL ESTADO
    // FINAL Y VALEN -1 SI LA VENTANA NO TUVO MUESTRAS DE RTT
    static TcpReport.Flow flow(final TcpEstats.Connection connection, final TcpEstats.Counters before, final TcpEstats.Counters after,
                               final String process) {
        if (!before.data() || !after.data() || !before.path() || !after.path()) return null;
        final long segsOut = delta(before.dataSegsOut(), after.dataSegsOut()), retrans = delta(before.pktsRetrans(), after.pktsRetrans());
        final boolean rtt = delta(before.countRtt(), after.countRtt()) > 0;
        final boolean cong = before.cong() && after.cong();
        return new TcpReport.Flow(connection.pid(), process, connection.local(), connection.localPort(), connection.remote(),
                connection.remotePort(), delta(before.dataBytesOut(), after.dataBytesOut()), delta(before.dataBytesIn(), after.dataBytesIn()),
                segsOut, retrans, segsOut == 0 ? 0 : (double) retrans / segsOut,
                delta(before.timeouts() + before.subsequentTimeouts(), after.timeouts() + after.subsequentTimeouts()),
                delta(before.fastRetran(), after.fastRetran()), rtt ? after.smoothedRtt() : -1, rtt ? after.minRtt() : -1,
                rtt ? after.maxRtt() : -1, rtt ? after.rttVar() : -1, cong ? delta(before.timeRwin(), after.timeRwin()) : 0,
                cong ? delta(before.timeCwnd(), after.timeCwnd()) : 0, cong ? delta(before.timeSnd(), after.timeSnd()) : 0);
    }

    /** Totales y veredicto de las conexiones medidas. El informe detalla las {@code maxFlows} con más bytes. */
    public static TcpReport assess(final long at, final int windowMs, final int established, final List<TcpReport.Flow> flows,
                                   final int maxFlows) {
        long segsOut = 0, retrans = 0, timeouts = 0, fast = 0, rwin = 0, cwnd = 0, snd = 0, rttWeight = 0, smoothed = 0, variance = 0;
        long minRtt = Long.MAX_VALUE, maxRtt = -1;
        int rwinFlows = 0;
        for (final TcpReport.Flow flow: flows) {
            segsOut += flow.segsOut();
            retrans += flow.retransSegs();
            timeouts += flow.timeouts();
            fast += flow.fastRetrans();
            rwin += flow.rwinLimitedMs();
            cwnd += flow.cwndLimitedMs();
            snd += flow.sndLimitedMs();
            if (flow.smoothedRttMs() >= 0) {
                // EL RTT DEL CONJUNTO PONDERA CADA CONEXION POR SUS SEGMENTOS: LAS MAS ACTIVAS PESAN MAS
                final long weight = Math.max(1, flow.segsOut());
                rttWeight += weight;
                smoothed += flow.smoothedRttMs() * weight;
                variance += flow.rttVarMs() * weight;
                minRtt = Math.min(minRtt, flow.minRttMs());
                maxRtt = Math.max(maxRtt, flow.maxRttMs());
            }
            final long limited = flow.rwinLimitedMs() + flow.cwndLimitedMs() + flow.sndLimitedMs();
            if (flow.rwinLimitedMs() >= MIN_RWIN_MS && flow.rwinLimitedMs() > limited * RWIN_SHARE) rwinFlows++;
        }
        final double ratio = segsOut == 0 ? 0 : (double) retrans / segsOut;
        final List<String> notes = new ArrayList<>();
        final State retransState = segsOut < MIN_SEGMENTS ? State.NEUTRAL
                : ratio > BAD_RETRANS ? State.BAD : ratio > AMBER_RETRANS ? State.AMBER : State.GOOD;
        final State timeoutState = timeouts >= RECURRING_TIMEOUTS ? State.AMBER : State.GOOD;
        final String percent = String.format(Locale.ROOT, "%.1f %%", ratio * 100);
        final String retransText = switch (retransState) {
            case BAD -> "Retransmisiones TCP altas: " + percent + " de los segmentos";
            case AMBER -> "Retransmisiones TCP moderadas: " + percent + " de los segmentos";
            case GOOD -> "TCP sano: " + percent + " de retransmisiones";
            default -> "Tráfico TCP insuficiente para evaluar retransmisiones";
        };
        final String timeoutText = "Expiraciones de RTO repetidas: " + timeouts + " en " + windowMs / 1000.0 + " s";
        // ESTRICTO: SIN TRAFICO SUFICIENTE EL CONJUNTO NO PUEDE DARSE POR BUENO
        final State state = State.worst(true, retransState, timeoutState);
        final String verdict = retransState == State.BAD || timeoutState != State.AMBER ? retransText : timeoutText;
        if (timeoutState == State.AMBER && !verdict.equals(timeoutText)) notes.add(timeoutText);
        if (timeoutState == State.AMBER && !verdict.equals(retransText)) notes.add(retransText);
        if (rwinFlows > 0) notes.add(rwinFlows + (rwinFlows == 1 ? " conexión limitada" : " conexiones limitadas")
                + " por la ventana del receptor: el otro extremo o la aplicación no lee a tiempo");
        final List<TcpReport.Flow> top = new ArrayList<>(flows);
        top.sort(Comparator.comparingLong(TcpReport.Flow::bytes).reversed());
        return new TcpReport(TcpReport.Outcome.OK, at, windowMs, established, flows.size(), segsOut, retrans, ratio, timeouts, fast,
                rttWeight == 0 ? -1 : smoothed / rttWeight, maxRtt < 0 ? -1 : minRtt, maxRtt, rttWeight == 0 ? -1 : variance / rttWeight,
                rwin, cwnd, snd, rwinFlows, top.subList(0, Math.min(maxFlows, top.size())), state, verdict, notes);
    }

    // INFORME SIN MEDICION: ESTADO Y TEXTO SEGUN EL MOTIVO
    private static TcpReport outcome(final TcpReport.Outcome outcome, final long at, final int windowMs, final int established) {
        final State state = switch (outcome) {
            case NOT_ELEVATED, UNAVAILABLE -> State.DISABLED;
            case FAILED -> State.AMBER;
            default -> State.NEUTRAL;
        };
        final String verdict = switch (outcome) {
            case NOT_ELEVATED -> "Requiere permisos de administrador";
            case UNAVAILABLE -> "Las estadísticas TCP de Windows no están disponibles";
            case NO_CONNECTIONS -> "Sin conexiones TCP activas hacia la red";
            case CANCELLED -> "Medición TCP cancelada";
            case FAILED -> "No se pudo medir la salud TCP";
            case OK -> "";
        };
        return new TcpReport(outcome, at, windowMs, established, 0, 0, 0, 0, 0, 0, -1, -1, -1, -1, 0, 0, 0, 0,
                List.of(), state, verdict, List.of());
    }

    // NOMBRE DEL EJECUTABLE DUEÑO. EL PID 4 ES EL NUCLEO Y UN PROCESO PROTEGIDO QUEDA SIN NOMBRE
    private static String process(final int pid) {
        if (pid == 4) return "System";
        return ProcessHandle.of(pid).flatMap(handle -> handle.info().command())
                .map(command -> {
                    final Path name = Path.of(command).getFileName();
                    return name == null ? command : name.toString();
                }).orElse("");
    }

    // LOS CONTADORES SON MONOTONOS: UN DELTA NEGATIVO SOLO PUEDE VENIR DE UN REINICIO Y SE TOMA COMO CERO
    private static long delta(final long before, final long after) {
        return Math.max(0, after - before);
    }
}
