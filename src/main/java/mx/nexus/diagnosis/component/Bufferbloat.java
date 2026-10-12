package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;

import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;

// MEDICION DE LATENCIA BAJO CARGA DENTRO DE LA VENTANA EXCLUSIVA DEL ANCHO DE BANDA.
// SONDEA ICMP AL DNS PRIMARIO DE CLOUDFLARE O AL GATEWAY, CLASIFICA FASES Y CALIFICA LA HINCHAZON EN ESCALA WAVEFORM.
public final class Bufferbloat {
    private static final Ip ANCHOR = Dns.CLOUDFLARE.primary(false);

    // FASE DE LA PRUEBA QUE ETIQUETA CADA MUESTRA DE LATENCIA.
    public enum Phase {IDLE, DOWNLOAD, TRANSITION, UPLOAD, DONE}

    private final InetAddress anchor;
    private final boolean disabled;
    private final int timeoutMs;
    private final int intervalMs;
    private final List<Double> idle = new ArrayList<>();
    private final List<Double> down = new ArrayList<>();
    private final List<Double> up = new ArrayList<>();
    private volatile Phase phase = Phase.IDLE;
    private volatile boolean running;
    // ULTIMA MUESTRA RTT EN ms (CUALQUIER FASE): ALIMENTA LA LINEA DE PING EN VIVO DEL VELOCIMETRO
    private volatile int lastMs = -1;
    private Thread sampler;
    private long generation;

    private Bufferbloat(InetAddress anchor, int timeoutMs, int intervalMs) {
        this.anchor = anchor;
        this.disabled = anchor == null || !IcmpEcho.available();
        this.timeoutMs = timeoutMs;
        this.intervalMs = intervalMs;
    }

    // CREA EL MEDIDOR ELIGIENDO EL ANCLA: CLOUDFLARE SI RESPONDE AL ECO, SI NO LA PUERTA DE ENLACE V4 DADA.
    public static Bufferbloat forAnchor(Ip gatewayV4) {
        int timeoutMs = BANDWIDTH_TIMING.bloatTimeoutMs;
        int intervalMs = BANDWIDTH_TIMING.bloatIntervalMs;
        if (!Diagnostics.selectedGuid().isBlank()) gatewayV4 = Diagnostics.selected(AdapterFacts.capture()).gatewayV4();
        InetAddress a = null;
        if (IcmpEcho.available()) {
            InetAddress cf = ANCHOR.inet();
            // EL ECO ES UNA LLAMADA NATIVA BLOQUEANTE Y QUIEN ELIGE EL ANCLA ES EL HILO VIRTUAL DE LA PRUEBA: ESPERA EN EL ABANICO
            Future<Double> echo = Threads.fanout().submit(() -> Diagnostics.rtt(cf, timeoutMs, false));
            double rtt;
            try {
                rtt = echo.get();
            } catch (InterruptedException interrupted) {
                echo.cancel(true);
                Thread.currentThread().interrupt();
                rtt = -1;
            } catch (ExecutionException failed) {
                if (failed.getCause() instanceof RuntimeException runtime) throw runtime;
                rtt = -1;
            }
            a = rtt >= 0 ? cf : gatewayV4 == null ? null : gatewayV4.inet();
        }
        return new Bufferbloat(a, timeoutMs, intervalMs);
    }

    // HILO DEDICADO DE PLATAFORMA: SUS ECOS MIDEN LATENCIA BAJO CARGA Y NO PUEDEN ESPERAR TURNO EN UN POOL COMPARTIDO.
    // NO-OP SI NO HAY ICMP NI ANCLA
    public void start() {
        if (disabled) return;
        running = true;
        sampler = Threads.start("nexus-bloat", this::loop);
    }

    // CAMBIA LA FASE VIGENTE; LAS MUESTRAS SIGUIENTES SE ATRIBUYEN A ELLA (LO LLAMA EL LISTENER DEL ANCHO DE BANDA)
    public synchronized void phase(Phase p) {
        if (phase != p) generation++;
        phase = p;
    }

    public synchronized void retry(boolean upload) {
        generation++;
        phase = Phase.TRANSITION;
        (upload ? up : down).clear();
        lastMs = -1;
    }

    // ULTIMA MUESTRA DE LATENCIA EN MS, O -1 SI AUN NO HAY MUESTRA (O NO HAY ICMP/ANCLA).
    public int lastMs() {
        return lastMs;
    }

    // DETIENE EL MUESTREADOR, ESPERA SU CIERRE Y CALCULA EL RESULTADO; GRADE "N/A" SI NO HUBO LINEA BASE.
    public BufferbloatResult finish() {
        phase = Phase.DONE;
        running = false;
        if (sampler != null) {
            sampler.interrupt();
            try {
                sampler.join(2L * timeoutMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        // SNAPSHOT BAJO CANDADO: EL MUESTREADOR YA PARO, PERO ASI EL CALCULO NUNCA CHOCA CON UN append TARDIO
        List<Double> idleC, downC, upC;
        synchronized (this) {
            idleC = new ArrayList<>(idle);
            downC = new ArrayList<>(down);
            upC = new ArrayList<>(up);
        }
        // SIN LINEA BASE NO HAY NADA QUE CALIFICAR (ICMP CAIDO U OFFLINE)
        if (idleC.isEmpty()) return new BufferbloatResult(-1, -1, -1, "N/A", -1, -1, false);

        int baseline = (int) Math.round(median(idleC));
        boolean upPresent = !upC.isEmpty();
        int downBloat = downC.isEmpty() ? 0 : Math.max(0, (int) Math.round(median(downC) - baseline));
        int upBloat = upPresent ? Math.max(0, (int) Math.round(median(upC) - baseline)) : 0;
        int p95Down = downC.isEmpty() ? -1 : (int) Math.round(percentile(downC, 95));
        int p95Up = upPresent ? (int) Math.round(percentile(upC, 95)) : -1;
        // NOTA SOBRE LA MEDIA DE LA HINCHAZON DE LAS FASES QUE TUVIERON CARGA REAL
        double sum = 0;
        int n = 0;
        if (!downC.isEmpty()) { sum += downBloat; n++; }
        if (upPresent) { sum += upBloat; n++; }
        String grade = grade(n > 0 ? sum / n : 0);
        return new BufferbloatResult(baseline, downBloat, upBloat, grade, p95Down, p95Up, upPresent);
    }

    // CADA VUELTA DESCUENTA EL RTT DEL INTERVALO Y ATRIBUYE LA MUESTRA A SU FASE.
    private void loop() {
        while (running) {
            long t0 = System.nanoTime();
            Phase p;
            long sampleGeneration;
            synchronized (this) {
                p = phase;
                sampleGeneration = generation;
            }
            double ms;
            try { ms = Diagnostics.rtt(anchor, timeoutMs, false); }
            catch (IllegalArgumentException unavailable) { return; }
            if (ms >= 0) lastMs = (int) Math.round(ms);
            if (running && ms >= 0 && p != Phase.DONE) {
                synchronized (this) {
                    if (sampleGeneration != generation) continue;
                    switch (p) {
                        case IDLE -> idle.add(ms);
                        case DOWNLOAD -> down.add(ms);
                        case UPLOAD -> up.add(ms);
                        default -> { /* DONE NO DEBERIA LLEGAR AQUI */ }
                    }
                }
            }
            long spent = (System.nanoTime() - t0) / 1_000_000;
            long nap = intervalMs - spent;
            if (nap > 0) {
                try {
                    Thread.sleep(nap);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    // MEDIANA DE UNA MUESTRA (COPIA ORDENADA; PROMEDIO DE LOS DOS CENTRALES SI EL TAMANO ES PAR)
    static double median(List<Double> values) {
        double[] s = sorted(values);
        int n = s.length;
        if (n == 0) return 0;
        return n % 2 == 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2.0;
    }

    // PERCENTIL POR RANGO MAS CERCANO (nearest-rank): rank = ceil(p/100 * n), ACOTADO A [1, n]
    static double percentile(List<Double> values, double p) {
        double[] s = sorted(values);
        int n = s.length;
        if (n == 0) return 0;
        int rank = (int) Math.ceil(p / 100.0 * n);
        if (rank < 1) rank = 1;
        if (rank > n) rank = n;
        return s[rank - 1];
    }

    // ESCALA WAVEFORM SOBRE LA HINCHAZON MEDIA EN ms: A+ <5, A <30, B <65, C <200, D <400, F >=400
    static String grade(double bloatMs) {
        if (bloatMs < 5) return "A+";
        if (bloatMs < 30) return "A";
        if (bloatMs < 65) return "B";
        if (bloatMs < 200) return "C";
        if (bloatMs < 400) return "D";
        return "F";
    }

    private static double[] sorted(List<Double> values) {
        double[] s = new double[values.size()];
        for (int i = 0; i < s.length; i++) s[i] = values.get(i);
        Arrays.sort(s);
        return s;
    }
}
