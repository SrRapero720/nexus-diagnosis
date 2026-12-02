package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;

/**
 * Impacto de latencia por salto: repite por su misma salida una traza controlada a cada TTL de la última traza, espera la
 * misma IP en el mismo salto y mide con esa respuesta; a la vez lanza ecos directos al salto para saber si admite ICMP.
 */
public final class HotVisor {
    public static final int PROBES = Hop.PROBES;
    public static final long INTERVAL_MS = 1000;
    /** Tope por sonda: la cadencia de un segundo no admite la espera larga de la traza. */
    public static final int TIMEOUT_MS = 1000;
    // VISIBILIDAD MEDIDA CON ECOS DIRECTOS DE TTL DE HOST, NO DE TRAZA
    private static final int ECHO_TTL = 128;

    private HotVisor() {}

    /** Salto a sondear con el destino, la interfaz y el origen del tramo en que se midió. */
    public record Target(int leg, Hop hop, Ip destination, int interfaceIndex, Ip source) {}

    /**
     * Ronda de un salto: media de las sondas TTL que respondieron desde su misma IP (NaN si ninguna), si contestó algún
     * eco directo y si alguna sonda TTL respondió desde otra dirección (la ruta cambió).
     */
    public record Sample(Target target, double mean, boolean visible, boolean changed) {
        /** Indica si ningún eco respondió desde la IP del salto. */
        public boolean silent() { return Double.isNaN(mean); }
    }

    /** Latencia añadida respecto al salto anterior que respondió y su proporción sobre el máximo de la ronda. */
    public record Row(Target target, double mean, double added, double ratio, boolean peak, boolean visible, boolean changed) {
        /** Indica si ningún eco respondió desde la IP del salto. */
        public boolean silent() { return Double.isNaN(mean); }
    }

    @FunctionalInterface
    interface Probe {
        // RESPUESTA A UNA SONDA CON TTL LIMITADO HACIA EL DESTINO DEL TRAMO
        IcmpEcho.Reply probe(Target target, int ttl, int timeoutMs);
    }

    @FunctionalInterface
    interface Echo {
        // RTT EN ms DE UN ECO DIRECTO AL SALTO, O UN VALOR NEGATIVO SI NO HUBO RESPUESTA
        double rtt(Target target, int timeoutMs);
    }

    /** Saltos con respuesta de cada tramo, en el orden del trayecto real de salida. */
    public static List<Target> targets(List<Traceroute.Leg> legs) {
        List<Target> targets = new ArrayList<>();
        for (int leg = 0; leg < legs.size(); leg++) {
            Traceroute.Leg item = legs.get(leg);
            for (Hop hop: item.hops())
                if (hop.ok()) targets.add(new Target(leg, hop, item.target(), item.interfaceIndex(), item.source()));
        }
        return List.copyOf(targets);
    }

    /** Una ronda: tres sondas TTL y tres ecos directos por salto, saltos en paralelo sobre {@code pool}. */
    public static List<Sample> measure(List<Target> targets, int timeoutMs, ExecutorService pool, BooleanSupplier current)
            throws InterruptedException {
        return measure(targets, timeoutMs, pool, current, HotVisor::probe, HotVisor::echo);
    }

    static List<Sample> measure(List<Target> targets, int timeoutMs, ExecutorService pool, BooleanSupplier current,
                                Probe probe, Echo echo) throws InterruptedException {
        List<Future<Sample>> measuring = new ArrayList<>(targets.size());
        List<Future<Boolean>> seeing = new ArrayList<>(targets.size());
        try {
            for (Target target: targets) {
                measuring.add(pool.submit(() -> {
                    double sum = 0;
                    int replies = 0;
                    boolean changed = false;
                    for (int sample = 0; sample < PROBES && current.getAsBoolean(); sample++) {
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        IcmpEcho.Reply reply = probe.probe(target, target.hop().n(), timeoutMs);
                        if (!reply.answered()) continue;
                        // SOLO LA MISMA IP EN EL MISMO TTL MIDE ESTE SALTO; OTRA DIRECCION DELATA UN CAMBIO DE RUTA
                        if (!Ip.of(reply.from()).same(target.hop().ip())) {
                            changed = true;
                            continue;
                        }
                        sum += reply.ms();
                        replies++;
                    }
                    return new Sample(target, replies == 0 ? Double.NaN : sum / replies, false, changed);
                }));
                seeing.add(pool.submit(() -> {
                    for (int sample = 0; sample < PROBES && current.getAsBoolean(); sample++) {
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        if (echo.rtt(target, timeoutMs) >= 0) return true;
                    }
                    return false;
                }));
            }
            // TOPE DE SEGURIDAD AUNQUE TODOS LOS SALTOS CORRIERAN EN SERIE: UN ECO NATIVO QUE NO VUELVE NO RETIENE LA RONDA
            long budgetMs = 2L * PROBES * timeoutMs * Math.max(1, targets.size());
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs);
            List<Sample> samples = new ArrayList<>(targets.size());
            for (int index = 0; index < targets.size(); index++) {
                Sample measured;
                try { measured = measuring.get(index).get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS); }
                catch (ExecutionException | TimeoutException failure) { measured = new Sample(targets.get(index), Double.NaN, false, false); }
                boolean visible;
                try { visible = seeing.get(index).get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS); }
                catch (ExecutionException | TimeoutException failure) { visible = false; }
                samples.add(new Sample(measured.target(), measured.mean(), visible, measured.changed()));
            }
            return samples;
        } finally {
            for (Future<Sample> future: measuring) future.cancel(true);
            for (Future<Boolean> future: seeing) future.cancel(true);
        }
    }

    // SONDA TTL POR LA MISMA INTERFAZ Y ORIGEN DEL TRAMO HACIA SU DESTINO; SIN REUTILIZAR PARA NO FUSIONAR LAS TRES
    private static IcmpEcho.Reply probe(Target target, int ttl, int timeoutMs) {
        try {
            InetAddress source = target.source() == null ? null : target.source().zoned(target.interfaceIndex()).inet();
            InetAddress destination = target.destination().zoned(target.interfaceIndex()).inet();
            return Diagnostics.echo(target.interfaceIndex(), source, destination, ttl, timeoutMs, false);
        } catch (IllegalArgumentException | IllegalStateException unavailable) {
            return new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, -1);
        }
    }

    private static double echo(Target target, int timeoutMs) {
        try {
            InetAddress source = target.source() == null ? null : target.source().zoned(target.interfaceIndex()).inet();
            InetAddress destination = target.hop().ip().zoned(target.interfaceIndex()).inet();
            IcmpEcho.Reply reply = Diagnostics.echo(target.interfaceIndex(), source, destination, ECHO_TTL, timeoutMs, false);
            return reply.reached() ? reply.ms() : -1;
        } catch (IllegalArgumentException | IllegalStateException unavailable) {
            return -1;
        }
    }

    /** Impacto por salto sobre el trayecto completo; el máximo es de toda la ronda. */
    public static List<Row> rows(List<Sample> samples) {
        double[] added = new double[samples.size()];
        double previous = Double.NaN, max = 0;
        int peak = -1;
        for (int index = 0; index < samples.size(); index++) {
            Sample sample = samples.get(index);
            if (sample.silent()) {
                added[index] = Double.NaN;
                continue;
            }
            added[index] = Double.isNaN(previous) ? sample.mean() : Math.max(0, sample.mean() - previous);
            previous = sample.mean();
            if (added[index] > max) {
                max = added[index];
                peak = index;
            }
        }
        List<Row> rows = new ArrayList<>(samples.size());
        for (int index = 0; index < samples.size(); index++) {
            Sample sample = samples.get(index);
            rows.add(new Row(sample.target(), sample.mean(), added[index],
                    sample.silent() || max <= 0 ? 0 : added[index] / max, index == peak, sample.visible(), sample.changed()));
        }
        return List.copyOf(rows);
    }
}
