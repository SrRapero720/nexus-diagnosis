package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Salto de una traza por TTL, compartido por la traza, Hot Visor, la topología, el reporte y MCP. Las sondas se
 * acumulan mientras el salto se mide: una entrada por sonda enviada, con su tiempo en ms o -1 si no respondió.
 *
 * @param n TTL del salto, desde 1
 * @param ip dirección que respondió; null si ninguna sonda contestó
 * @param host nombre inverso (PTR); vacío si no se pidió o no resolvió
 * @param rtts tiempo en ms de cada sonda enviada en orden; negativo en las que no respondieron
 * @param known último salto conocido en este TTL cuando hoy no respondió y el resto de la ruta coincide, o null
 * @param knownAt instante en ms desde epoch en que {@code known} respondió por última vez, o cero
 */
public record Hop(int n, Ip ip, String host, List<Double> rtts, Ip known, long knownAt) {
    /** Sondas que recibe cada salto. */
    public static final int PROBES = 3;

    /** Normaliza host y mediciones nulos, y descarta la fecha de la dirección recordada si no hay dirección. */
    public Hop {
        host = host == null ? "" : host;
        rtts = rtts == null ? List.of() : List.copyOf(rtts);
        if (known == null) knownAt = 0;
    }

    /** Salto medido sin memoria de una traza anterior. */
    public Hop(int n, Ip ip, String host, List<Double> rtts) {
        this(n, ip, host, rtts, null, 0);
    }

    /** Salto todavía sin sondear. */
    public Hop(int n) {
        this(n, null, "", List.of());
    }

    /** Verdadero si alguna sonda del salto respondió. */
    public boolean ok() {
        return ip != null;
    }

    /**
     * Verdadero si el salto no respondió y muestra el último router conocido en su TTL. Nunca cuenta como respuesta:
     * Hot Visor, la topología y el veredicto lo tratan como mudo.
     */
    public boolean remembered() {
        return ip == null && known != null;
    }

    /** Verdadero cuando ya se enviaron todas sus sondas. */
    public boolean complete() {
        return rtts.size() >= PROBES;
    }

    /** Sondas enviadas que no obtuvieron respuesta. */
    public int lost() {
        int lost = 0;
        for (double rtt: rtts) if (rtt < 0) lost++;
        return lost;
    }

    /** Media en ms de las sondas que respondieron; NaN si ninguna lo hizo. */
    public double mean() {
        double sum = 0;
        int replies = 0;
        for (double rtt: rtts) if (rtt >= 0) {
            sum += rtt;
            replies++;
        }
        return replies == 0 ? Double.NaN : sum / replies;
    }

    /** Tiempos de las sondas ("1.20 ms · * · …"): asterisco sin respuesta y puntos suspensivos mientras falta enviar. */
    public String ms() {
        List<String> times = new ArrayList<>(PROBES);
        for (double rtt: rtts)
            times.add(rtt < 0 ? "*" : rtt < 10 ? String.format(Locale.US, "%.2f ms", rtt)
                    : rtt < 100 ? String.format(Locale.US, "%.1f ms", rtt) : Math.round(rtt) + " ms");
        for (int pending = rtts.size(); pending < PROBES; pending++) times.add("…");
        return String.join(" · ", times);
    }

    /** El mismo salto con una sonda más; la primera respuesta fija la IP salvo que {@code prefer} imponga esta. */
    public Hop probed(Ip from, double rtt, boolean prefer) {
        List<Double> next = new ArrayList<>(rtts);
        next.add(rtt);
        return new Hop(n, from != null && (ip == null || prefer) ? from : ip, host, next, known, knownAt);
    }

    /** El mismo salto con su nombre inverso. */
    public Hop named(String name) {
        return new Hop(n, ip, name, rtts, known, knownAt);
    }

    /** El mismo salto mudo con el último router que respondió en su TTL y cuándo lo hizo. */
    public Hop recalled(Ip last, long at) {
        return new Hop(n, ip, host, rtts, last, at);
    }

    /** El mismo salto con sus sondas pendientes dadas por perdidas: la traza terminó sin enviarlas. */
    public Hop closed() {
        if (complete()) return this;
        List<Double> next = new ArrayList<>(rtts);
        while (next.size() < PROBES) next.add(-1.0);
        return new Hop(n, ip, host, next, known, knownAt);
    }
}
