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

/** Impacto de latencia por salto: sondea cada IP de la última traza por su misma salida y reparte la latencia añadida. */
public final class HotVisor {
    public static final int PROBES = 3;
    public static final long INTERVAL_MS = 1000;
    // SALIDA MEDIDA: RESPUESTAS ICMP DIRECTAS CON TTL DE HOST, NO TTL DE TRAZA
    private static final int ECHO_TTL = 128;

    private HotVisor() {}

    /** Salto a sondear con la interfaz y el origen del tramo en que se midió; {@code label} vacío en trazas de un solo tramo. */
    public record Target(int leg, String label, Hop hop, int interfaceIndex, Ip source) {}

    /** Media de las respuestas de una ronda, NaN si ninguna de las sondas contestó. */
    public record Sample(Target target, double mean) {
        public boolean silent() { return Double.isNaN(mean); }
    }

    /** Latencia añadida respecto al salto anterior que respondió y su proporción sobre el máximo de la ronda. */
    public record Row(Target target, double mean, double added, double ratio, boolean peak) {
        public boolean silent() { return Double.isNaN(mean); }
    }

    @FunctionalInterface
    interface Echo {
        // RTT EN ms DE UN ECO AL SALTO, O UN VALOR NEGATIVO SI NO HUBO RESPUESTA
        double rtt(Target target, int timeoutMs);
    }

    /** Saltos con respuesta de cada tramo; el tramo y su etiqueta se conservan para los túneles VPN. */
    public static List<Target> targets(List<Traceroute.Leg> legs) {
        List<Target> targets = new ArrayList<>();
        for (int leg = 0; leg < legs.size(); leg++) {
            Traceroute.Leg item = legs.get(leg);
            for (Hop hop: item.hops())
                if (hop.ok()) targets.add(new Target(leg, legs.size() > 1 ? item.label() : "", hop, item.interfaceIndex(), item.source()));
        }
        return List.copyOf(targets);
    }

    /** Una ronda: tres ecos por salto, saltos en paralelo sobre {@code pool} (su tamaño acota la concurrencia). */
    public static List<Sample> measure(List<Target> targets, int timeoutMs, ExecutorService pool, BooleanSupplier current)
            throws InterruptedException {
        return measure(targets, timeoutMs, pool, current, HotVisor::echo);
    }

    static List<Sample> measure(List<Target> targets, int timeoutMs, ExecutorService pool, BooleanSupplier current,
                                Echo echo) throws InterruptedException {
        List<Future<Sample>> pending = new ArrayList<>(targets.size());
        try {
            for (Target target: targets) pending.add(pool.submit(() -> {
                double sum = 0;
                int replies = 0;
                for (int probe = 0; probe < PROBES && current.getAsBoolean(); probe++) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    double rtt = echo.rtt(target, timeoutMs);
                    if (rtt < 0) continue;
                    sum += rtt;
                    replies++;
                }
                return new Sample(target, replies == 0 ? Double.NaN : sum / replies);
            }));
            // TOPE DE SEGURIDAD AUNQUE TODOS LOS SALTOS CORRIERAN EN SERIE: UN ECO NATIVO QUE NO VUELVE NO RETIENE LA RONDA
            long budgetMs = (long) PROBES * timeoutMs * Math.max(1, targets.size());
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs);
            List<Sample> samples = new ArrayList<>(targets.size());
            for (Future<Sample> future: pending) {
                try { samples.add(future.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)); }
                catch (ExecutionException | TimeoutException failure) { samples.add(new Sample(targets.get(samples.size()), Double.NaN)); }
            }
            return samples;
        } finally {
            for (Future<Sample> future: pending) future.cancel(true);
        }
    }

    // ECO DIRECTO POR LA MISMA INTERFAZ Y ORIGEN DEL TRAMO; SIN REUTILIZAR PARA NO FUSIONAR LAS TRES SONDAS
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

    /** Impacto por salto; el anterior que respondió se busca dentro del mismo tramo y el máximo es de toda la ronda. */
    public static List<Row> rows(List<Sample> samples) {
        double[] added = new double[samples.size()];
        double previous = Double.NaN, max = 0;
        int leg = -1, peak = -1;
        for (int index = 0; index < samples.size(); index++) {
            Sample sample = samples.get(index);
            if (sample.target().leg() != leg) {
                leg = sample.target().leg();
                previous = Double.NaN;
            }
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
                    sample.silent() || max <= 0 ? 0 : added[index] / max, index == peak));
        }
        return List.copyOf(rows);
    }
}
