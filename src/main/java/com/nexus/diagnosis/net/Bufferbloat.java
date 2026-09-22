package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.BufferbloatResult;
import com.nexus.diagnosis.win.IcmpEcho;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static com.nexus.diagnosis.config.Timing.BLOAT_INTERVAL;
import static com.nexus.diagnosis.config.Timing.BLOAT_TIMEOUT;

// MEDICION DE LATENCIA BAJO CARGA DENTRO DE LA VENTANA EXCLUSIVA DEL ANCHO DE BANDA.
// SONDEA ICMP A 1.1.1.1 O AL GATEWAY, CLASIFICA FASES Y CALIFICA LA HINCHAZON EN ESCALA WAVEFORM.
public final class Bufferbloat {
    private static final Marker IT = MarkerManager.getMarker(Bufferbloat.class.getSimpleName());
    private static final String ANCHOR = "1.1.1.1";
    private static final int TTL = 128;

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

    // CREA EL MEDIDOR ELIGIENDO EL ANCLA: 1.1.1.1 SI RESPONDE AL ECO, SI NO LA PUERTA DE ENLACE V4 DADA.
    public static Bufferbloat forAnchor(String gatewayV4, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        int timeoutMs = settings.timing(BLOAT_TIMEOUT);
        int intervalMs = settings.timing(BLOAT_INTERVAL);
        InetAddress a = null;
        if (IcmpEcho.available()) {
            try {
                InetAddress cf = InetAddress.getByName(ANCHOR);
                a = IcmpEcho.probe(cf, TTL, timeoutMs).reached() ? cf : gateway(gatewayV4);
            } catch (UnknownHostException e) {
                a = gateway(gatewayV4);
            }
        }
        return new Bufferbloat(a, timeoutMs, intervalMs);
    }

    // ARRANCA EL HILO MUESTREADOR (DAEMON, FABRICA DE ThreadTool); NO-OP SI NO HAY ICMP NI ANCLA
    public void start() {
        if (disabled) return;
        running = true;
        sampler = ThreadTool.daemon("nexus-bloat").newThread(this::loop);
        sampler.start();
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
            IcmpEcho.Reply r = IcmpEcho.probe(anchor, TTL, timeoutMs);
            if (r.reached()) lastMs = (int) Math.round(r.ms());
            if (running && r.reached() && p != Phase.DONE) {
                double ms = r.ms();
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

    private static InetAddress gateway(String gatewayV4) {
        if (gatewayV4 == null || gatewayV4.isBlank()) return null;
        try {
            return InetAddress.getByName(gatewayV4);
        } catch (UnknownHostException e) {
            return null;
        }
    }
}
