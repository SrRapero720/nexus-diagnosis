package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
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
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;

/**
 * Prueba de ancho de banda con dos rutas según el objetivo elegido: iperf3 real (descarga y subida contra un
 * servidor propio) o descarga HTTP genérica contra una URL.
 */
public final class Bandwidth {
    private static final Marker IT = MarkerManager.getMarker(Bandwidth.class.getSimpleName());
    private static final long TICK_NS = 250_000_000L;
    private static final long MIN_REQUEST_MS = 50;

    /**
     * Recibe intentos, progreso instantáneo y resultado de la prueba; el controlador lo lleva al hilo FX.
     */
    public interface Listener extends Iperf3.Listener {
        /** Avisa que va a comenzar un intento de la fase, puede bloquear para esperar turno. */
        void starting(boolean upload, int attempt, int attempts) throws InterruptedException;

        /** Avisa que se reintenta la fase con el motivo del reintento. */
        void retrying(boolean upload, int retry, int retries, String reason);

        /** Avisa que terminó la fase con su rendimiento en Mbps. */
        void completed(boolean upload, double mbps);

        /** Avisa el resultado final de descarga, subida y jitter. */
        void finished(double dlMbps, double ulMbps, double jitterMs);

        /** Avisa que la prueba falló con el motivo. */
        void failed(String reason);
    }

    private Bandwidth() {}

    /**
     * Mide la descarga (y la subida con iperf3) contra el servidor, protocolo, duración, familia y reintentos de
     * {@code config} y publica el resultado en el listener.
     */
    public static void run(Listener l, NexusConfig.Bandwidth config) {
        long selectionEpoch = Diagnostics.selectionEpoch();
        boolean iperf = config.protocol == Protocol.IPERF, ipv6 = config.family == NexusConfig.Family.IPv6;
        run(l, config.retries, iperf,
                upload -> {
                    if (selectionEpoch != Diagnostics.selectionEpoch())
                        throw new IOException("La interfaz de pruebas cambió durante la medición.");
                    return measure(l, config, ipv6, upload);
                },
                () -> jitter(iperf ? config.host : URI.create(url(config.host)).getHost(), ipv6, BANDWIDTH_TIMING.bloatTimeoutMs));
    }

    @FunctionalInterface
    interface Attempt {
        double measure(boolean upload) throws IOException, InterruptedException;
    }

    // CADA FASE CONSERVA SU RESULTADO Y SU PRESUPUESTO DE REINTENTOS INDEPENDIENTE.
    static void run(Listener l, int retries, boolean withUpload, Attempt measurement, DoubleSupplier jitter) {
        if (retries < NexusConfig.Bandwidth.RETRIES_MIN || retries > NexusConfig.Bandwidth.RETRIES_MAX) {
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

    private static double measure(Listener l, NexusConfig.Bandwidth config, boolean ipv6, boolean upload)
            throws IOException, InterruptedException {

        if (config.protocol == Protocol.IPERF) return Iperf3.measure(config.host, config.port, config.durationSec, ipv6, upload, l);
        // HTTP SOLO MIDE DESCARGA: TODA LA DURACION CONFIGURADA ES VENTANA DE TRANSFERENCIA.
        long dlMs = Math.max(1, config.durationSec * 1000L);
        String url = url(config.host);
        l.phase(false);
        double dl = download(l, url, dlMs, ipv6, BANDWIDTH_TIMING.connectMs);
        l.settle(false, false);
        return dl;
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

    // JITTER REAL: RESUELVE EL HOST A LA FAMILIA PEDIDA Y MIDE LA DISPERSION DE OCHO RTT ICMP. CADA ECO ES UNA LLAMADA
    // NATIVA BLOQUEANTE: CORRE EN EL ABANICO PARA NO FIJAR EL PORTADOR DEL HILO VIRTUAL DE LA PRUEBA
    private static double jitter(String host, boolean ipv6, int timeoutMs) {
        if (host == null) return 0;
        double min = Double.MAX_VALUE, max = 0;
        int ok = 0;
        for (int i = 0; i < 8; i++) {
            if (Thread.currentThread().isInterrupted()) break;
            Future<PingProbe.Result> echo = Threads.fanout().submit(() -> PingProbe.measure(host, ipv6, timeoutMs, false));
            double rtt;
            try {
                rtt = echo.get().rtt();
            } catch (InterruptedException interrupted) {
                echo.cancel(true);
                Thread.currentThread().interrupt();
                break;
            } catch (ExecutionException failed) {
                rtt = -1;
            }
            if (rtt >= 0) {
                min = Math.min(min, rtt);
                max = Math.max(max, rtt);
                ok++;
            }
        }
        return ok >= 2 ? (max - min) / 2 : 0;
    }
}
