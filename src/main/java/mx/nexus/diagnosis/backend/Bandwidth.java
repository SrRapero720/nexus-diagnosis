package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.EOFException;
import java.io.InputStream;
import java.net.URI;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.*;
import java.util.function.DoubleSupplier;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.BLOAT_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.BW_CONNECT_TIMEOUT;

// PRUEBA DE ANCHO DE BANDA CON DOS RUTAS SEGUN EL OBJETIVO ELEGIDO: IPERF3 REAL
// (DESCARGA + SUBIDA CONTRA UN SERVIDOR PROPIO) O DESCARGA HTTP GENERICA CONTRA UNA URL.
public final class Bandwidth {
    private static final Marker IT = MarkerManager.getMarker(Bandwidth.class.getSimpleName());
    private static final long TICK_NS = 250_000_000L;
    private static final long MIN_REQUEST_MS = 50;

    // RECIBE EL PROGRESO INSTANTANEO Y EL RESULTADO; EL CONTROLADOR LO LLEVA AL HILO FX.
    public interface Listener {
        void starting(boolean upload, int attempt, int attempts) throws InterruptedException;

        void retrying(boolean upload, int retry, int retries, String reason);

        void completed(boolean upload, double mbps);

        void phase(boolean upload);

        void progress(boolean upload, double mbps);

        void settle(boolean upload, boolean nextPhase);

        void finished(double dlMbps, double ulMbps, double jitterMs);

        void failed(String reason);
    }

    // RUTA DE MEDICION: SERVIDOR IPERF3 PROPIO O DESCARGA HTTP GENERICA.
    public enum Mode {IPERF, HTTP}

    // OBJETIVO DE LA PRUEBA; EL PUERTO SOLO APLICA A MODE#IPERF.
    public record Target(Mode mode, String host, int port) {}

    private Bandwidth() {}

    public static void run(Listener l, Target target, int durationSec, boolean ipv6, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        long selectionEpoch = Diagnostics.selectionEpoch();
        run(l, settings.bwRetries, target.mode() == Mode.IPERF,
                upload -> {
                    if (selectionEpoch != Diagnostics.selectionEpoch())
                        throw new IOException("La interfaz de pruebas cambió durante la medición.");
                    return measure(l, target, durationSec, ipv6, upload, settings);
                },
                () -> jitter(target.mode() == Mode.IPERF ? target.host() : URI.create(url(target.host())).getHost(),
                        ipv6, settings.timing(BLOAT_TIMEOUT)));
    }

    @FunctionalInterface
    interface Attempt {
        double measure(boolean upload) throws IOException, InterruptedException;
    }

    // CADA FASE CONSERVA SU RESULTADO Y SU PRESUPUESTO DE REINTENTOS INDEPENDIENTE.
    static void run(Listener l, int retries, boolean withUpload, Attempt measurement, DoubleSupplier jitter) {
        if (retries < Settings.BANDWIDTH_RETRIES_MIN || retries > Settings.BANDWIDTH_RETRIES_MAX) {
            l.failed("Cantidad de reintentos fuera de rango");
            return;
        }
        try {
            double[] rates = new double[2];
            for (int phase = 0; phase < (withUpload ? 2 : 1); phase++) {
                boolean upload = phase == 1;
                for (int attempt = 0; ; attempt++) {
                    try {
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        l.starting(upload, attempt + 1, retries + 1);
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        rates[phase] = measurement.measure(upload);
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        l.completed(upload, rates[phase]);
                        break;
                    } catch (IOException e) {
                        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                        LOGGER.warn(IT, "bandwidth {} attempt {}/{} failed", upload ? "upload" : "download", attempt + 1, retries + 1, e);
                        boolean transientFailure = false;
                        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
                            if (cause instanceof SocketException || cause instanceof SocketTimeoutException
                                    || cause instanceof EOFException || cause instanceof HttpTimeoutException || cause instanceof TimeoutException) {
                                transientFailure = true;
                                break;
                            }
                        }
                        if (!transientFailure || attempt == retries) throw e;
                        l.retrying(upload, attempt + 1, retries, e.getMessage());
                        Thread.sleep(1000);
                    }
                }
            }
            double measuredJitter = jitter.getAsDouble();
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            l.finished(rates[0], rates[1], measuredJitter);
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(IT, "bandwidth test failed", e);
            l.failed(Thread.currentThread().isInterrupted() ? "interrumpido" : e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            l.failed("interrumpido");
        }
    }

    private static double measure(Listener l, Target target, int durationSec, boolean ipv6, boolean upload, Settings settings)
            throws IOException, InterruptedException {

        if (target.mode() == Mode.IPERF) {
            return Iperf3.measure(target.host(), target.port(), durationSec, ipv6, upload, new Iperf3.Listener() {
                @Override
                public void phase(boolean upload) {
                    l.phase(upload);
                }

                @Override
                public void progress(boolean upload, double mbps) {
                    l.progress(upload, mbps);
                }

                @Override
                public void settle(boolean upload, boolean nextPhase) {
                    l.settle(upload, nextPhase);
                }
            }, settings);
        }
        // HTTP SOLO MIDE DESCARGA: TODA LA DURACION CONFIGURADA ES VENTANA DE TRANSFERENCIA.
        long dlMs = Math.max(1, durationSec * 1000L);
        String url = url(target.host());
        l.phase(false);
        double dl = download(l, url, dlMs, ipv6, settings.timing(BW_CONNECT_TIMEOUT));
        l.settle(false, false);
        return dl;
    }

    static double download(Listener listener, String url, long budgetMs) throws IOException, InterruptedException {
        return download(listener, url, budgetMs, false, Settings.get().timing(BW_CONNECT_TIMEOUT));
    }

    // EL TRANSPORTE COMPARTIDO CIERRA EL SOCKET AL VENCER EL PRESUPUESTO O INTERRUMPIR EL HILO.
    static double download(Listener listener, String url, long budgetMs, boolean ipv6, int connectTimeout) throws IOException, InterruptedException {
        long selectionEpoch = Diagnostics.selectionEpoch();
        long start = System.nanoTime();
        long deadline = start + TimeUnit.MILLISECONDS.toNanos(budgetMs);
        long bytes = 0, lastTick = start, lastBytes = 0;
        byte[] buffer = new byte[65536];
        while (System.nanoTime() < deadline) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            if (selectionEpoch != Diagnostics.selectionEpoch())
                throw new IOException("La interfaz de pruebas cambió durante la medición.");
            long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remaining < MIN_REQUEST_MS) break;
            try (Http.Exchange response = Http.open(Http.request(url).timeout(Duration.ofMillis(remaining + 1)).GET().build(), ipv6, connectTimeout)) {
                if (response.statusCode() < 200 || response.statusCode() >= 300)
                    throw new IOException("HTTP download returned status " + response.statusCode());
                InputStream body = response.body();
                int count;
                while (System.nanoTime() < deadline && (count = body.read(buffer)) >= 0) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    bytes += count;
                    long now = System.nanoTime();
                    if (now - lastTick >= TICK_NS) {
                        listener.progress(false, Text.mbps(bytes - lastBytes, now - lastTick));
                        lastTick = now;
                        lastBytes = bytes;
                    }
                }
            } catch (IOException failure) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                boolean expired = failure instanceof HttpTimeoutException || failure instanceof SocketTimeoutException
                        || failure instanceof SocketException;
                if (selectionEpoch != Diagnostics.selectionEpoch() || !expired || bytes == 0 || System.nanoTime() < deadline) throw failure;
                break;
            }
        }
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        if (bytes == 0) throw new IOException("HTTP download returned no data");
        return Text.mbps(bytes, System.nanoTime() - start);
    }

    // ANTEPONE http:// SI EL OBJETIVO NO TRAE ESQUEMA
    private static String url(String host) {
        return host.startsWith("http://") || host.startsWith("https://") ? host : "http://" + host;
    }

    // JITTER REAL: RESUELVE EL HOST A LA FAMILIA PEDIDA Y MIDE LA DISPERSION DE OCHO RTT ICMP.
    private static double jitter(String host, boolean ipv6, int timeoutMs) {
        if (host == null) return 0;
        double min = Double.MAX_VALUE, max = 0;
        int ok = 0;
        for (int i = 0; i < 8; i++) {
            if (Thread.currentThread().isInterrupted()) break;
            double rtt = PingProbe.measure(host, ipv6, timeoutMs, false).rtt();
            if (rtt >= 0) {
                min = Math.min(min, rtt);
                max = Math.max(max, rtt);
                ok++;
            }
        }
        return ok >= 2 ? (max - min) / 2 : 0;
    }
}
