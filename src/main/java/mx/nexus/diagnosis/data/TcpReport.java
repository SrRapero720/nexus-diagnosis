package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Salud TCP del sistema medida con ESTATS durante una ventana: totales de segmentos y retransmisiones, expiraciones de
 * RTO, RTT y tiempo limitado por ventana del receptor, congestión o emisor, con las conexiones más activas y su veredicto.
 * Los RTT van en milisegundos y valen -1 sin muestras.
 */
public record TcpReport(Outcome outcome, long at, int windowMs, int established, int sampled,
                        long segsOut, long retransSegs, double retransRatio, long timeouts, long fastRetrans,
                        long smoothedRttMs, long minRttMs, long maxRttMs, long rttVarMs,
                        long rwinLimitedMs, long cwndLimitedMs, long sndLimitedMs, int rwinLimitedFlows,
                        List<Flow> flows, State state, String verdict, List<String> notes) {
    /** Tope de conexiones detalladas que conserva un informe. */
    public static final int MAX_FLOWS = 64;

    /** Copia defensivamente las conexiones y las notas, y limita las conexiones al tope. */
    public TcpReport {
        flows = List.copyOf(flows.size() > MAX_FLOWS ? flows.subList(0, MAX_FLOWS) : flows);
        notes = List.copyOf(notes);
    }

    /** Resultado de la medición: completa, sin elevación, API ausente, sin conexiones, cancelada o fallida. */
    public enum Outcome {OK, NOT_ELEVATED, UNAVAILABLE, NO_CONNECTIONS, CANCELLED, FAILED}

    /**
     * Una conexión medida: proceso dueño, extremos y los deltas de la ventana. {@code retransRatio} es la fracción de
     * segmentos de datos retransmitidos y los tiempos limitados se miden en milisegundos.
     */
    public record Flow(int pid, String process, Ip local, int localPort, Ip remote, int remotePort,
                       long bytesOut, long bytesIn, long segsOut, long retransSegs, double retransRatio,
                       long timeouts, long fastRetrans, long smoothedRttMs, long minRttMs, long maxRttMs, long rttVarMs,
                       long rwinLimitedMs, long cwndLimitedMs, long sndLimitedMs) {
        /** Bytes transferidos en ambos sentidos durante la ventana. */
        public long bytes() {
            return this.bytesOut + this.bytesIn;
        }
    }
}
