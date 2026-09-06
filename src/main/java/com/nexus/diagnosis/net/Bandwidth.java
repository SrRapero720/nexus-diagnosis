package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.BandwidthResult;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.EOFException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.BLOAT_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.BW_CONNECT_TIMEOUT;

// PRUEBA DE ANCHO DE BANDA CON DOS RUTAS SEGUN EL OBJETIVO ELEGIDO: IPERF3 REAL
// (DESCARGA + SUBIDA CONTRA UN SERVIDOR PROPIO) O DESCARGA HTTP GENERICA CONTRA UNA URL.
public final class Bandwidth {
    private static final Marker IT = MarkerManager.getMarker(Bandwidth.class.getSimpleName());
    private static final long TICK_NS = 250_000_000L;
    private static final long MIN_REQUEST_MS = 50;

    // RECIBE EL PROGRESO INSTANTANEO Y EL RESULTADO; EL CONTROLADOR LO LLEVA AL HILO FX.
    public interface Listener {
        void starting(int attempt, int attempts) throws InterruptedException;

        void retrying(int retry, int retries, String reason);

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
        run(l, settings.bwRetries, () -> measure(l, target, durationSec, ipv6, settings));
    }

    @FunctionalInterface
    interface Attempt {
        BandwidthResult measure() throws IOException, InterruptedException;
    }

    // CADA INTENTO ABARCA DESCARGA Y SUBIDA; SOLO PUBLICA LA PAREJA COMPLETA DE UN MISMO INTENTO.
    static void run(Listener l, int retries, Attempt measurement) {
        if (retries < Settings.BANDWIDTH_RETRIES_MIN || retries > Settings.BANDWIDTH_RETRIES_MAX) {
            l.failed("Cantidad de reintentos fuera de rango");
            return;
        }
        for (int attempt = 0; attempt <= retries; attempt++) {
            BandwidthResult result;
            try {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                l.starting(attempt + 1, retries + 1);
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                result = measurement.measure();
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            } catch (IOException e) {
                if (Thread.currentThread().isInterrupted()) {
                    l.failed("interrumpido");
                    return;
                }
                LOGGER.warn(IT, "bandwidth attempt {}/{} failed", attempt + 1, retries + 1, e);
                boolean transientFailure = false;
                for (Throwable cause = e; cause != null; cause = cause.getCause()) {
                    if (cause instanceof SocketException || cause instanceof SocketTimeoutException
                            || cause instanceof EOFException || cause instanceof HttpTimeoutException || cause instanceof TimeoutException) {
                        transientFailure = true;
                        break;
                    }
                }
                if (!transientFailure || attempt == retries) {
                    l.failed(e.getMessage());
                    return;
                }
                l.retrying(attempt + 1, retries, e.getMessage());
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    l.failed("interrumpido");
                    return;
                }
                continue;
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "bandwidth test failed (invalid target)", e);
                l.failed(e.getMessage());
                return;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                l.failed("interrumpido");
                return;
            }
            l.finished(result.dlMbps(), result.ulMbps(), result.jitterMs());
            return;
        }
    }

    private static BandwidthResult measure(Listener l, Target target, int durationSec, boolean ipv6, Settings settings)
            throws IOException, InterruptedException {
        int connectTimeout = settings.timing(BW_CONNECT_TIMEOUT);
        if (target.mode() == Mode.IPERF) {
            return Iperf3.run(target.host(), target.port(), durationSec, ipv6, new Iperf3.Listener() {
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
        // CLIENTE PROPIO: localAddress FUERZA LA FAMILIA SIN ROMPER SNI/TLS.
        // EL CIERRE LIBERA SU SELECTOR Y EXECUTOR ANTES DE UN POSIBLE REINTENTO.
        try (HttpClient c = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(connectTimeout)).version(HttpClient.Version.HTTP_2)
                .localAddress(InetAddress.getByName(ipv6 ? "::" : "0.0.0.0")).build()) {
            l.phase(false);
            double dl = download(c, l, url, dlMs);
            l.settle(false, false);
            return new BandwidthResult(dl, 0, jitter(URI.create(url).getHost(), ipv6, settings.timing(BLOAT_TIMEOUT)), true, "");
        }
    }

    static double download(HttpClient c, Listener l, String url, long budgetMs) throws IOException, InterruptedException {
        long start = System.nanoTime();
        long deadline = start + TimeUnit.MILLISECONDS.toNanos(budgetMs);
        AtomicLong bytes = new AtomicLong();
        AtomicReference<InputStream> body = new AtomicReference<>();
        InputStream closed = InputStream.nullInputStream();
        ExecutorService reader = Executors.newSingleThreadExecutor(ThreadTool.daemon("nexus-bandwidth-http"));
        try {
            Future<Long> transfer = reader.submit(() -> {
                long lastTick = start, lastBytes = 0;
                byte[] buf = new byte[65536];
                while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline) {
                    long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                    if (remaining < MIN_REQUEST_MS) break;
                    HttpResponse<InputStream> resp = c.send(Http.request(url).timeout(Duration.ofMillis(remaining)).GET().build(),
                            HttpResponse.BodyHandlers.ofInputStream());
                    InputStream in = resp.body();
                    try (in) {
                        // EL CENTINELA DE CIERRE IMPIDE REGISTRAR UN CUERPO QUE LLEGA DESPUES DE CANCELAR.
                        if (!body.compareAndSet(null, in)) return bytes.get();
                        if (resp.statusCode() < 200 || resp.statusCode() >= 300)
                            throw new IOException("HTTP download returned status " + resp.statusCode());
                        int n;
                        while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline && (n = in.read(buf)) >= 0) {
                            long total = bytes.addAndGet(n);
                            long t = System.nanoTime();
                            if (t - lastTick >= TICK_NS) {
                                l.progress(false, Text.mbps(total - lastBytes, t - lastTick));
                                lastTick = t;
                                lastBytes = total;
                            }
                        }
                    } finally {
                        body.compareAndSet(in, null);
                    }
                }
                return bytes.get();
            });
            try {
                transfer.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                transfer.cancel(true);
                if (bytes.get() == 0) throw new IOException("HTTP download timed out without response data", e);
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                if (cause instanceof IOException io) throw io;
                throw new IOException("HTTP download failed", cause);
            }
            if (bytes.get() == 0) throw new IOException("HTTP download returned no data");
            return Text.mbps(bytes.get(), System.nanoTime() - start);
        } finally {
            InputStream in = body.getAndSet(closed);
            if (in != null && in != closed) try {
                in.close();
            } catch (IOException ignored) {}
            reader.shutdownNow();
        }
    }

    // ANTEPONE http:// SI EL OBJETIVO NO TRAE ESQUEMA
    private static String url(String host) {
        return host.startsWith("http://") || host.startsWith("https://") ? host : "http://" + host;
    }

    // JITTER REAL: RESUELVE EL HOST A LA FAMILIA PEDIDA Y REUSA LA DISPERSION DE RTT DE Iperf3
    private static double jitter(String host, boolean ipv6, int timeoutMs) {
        if (host == null) return 0;
        double min = Double.MAX_VALUE, max = 0;
        int ok = 0;
        for (int i = 0; i < 8; i++) {
            double rtt = PingProbe.rtt(host, ipv6, timeoutMs);
            if (rtt >= 0) {
                min = Math.min(min, rtt);
                max = Math.max(max, rtt);
                ok++;
            }
        }
        return ok >= 2 ? (max - min) / 2 : 0;
    }
}
