package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.BandwidthResult;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.BLOAT_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.BW_CONNECT_TIMEOUT;

/**
 * Prueba de ancho de banda con dos rutas segun el objetivo elegido: iperf3 real (descarga + subida contra
 * un servidor propio) o descarga HTTP generica contra una URL. En ambos casos el rendimiento se mide en el
 * cliente y el jitter se estima por dispersion de RTT al destino.
 */
public final class Bandwidth {
    private static final Marker IT = MarkerManager.getMarker(Bandwidth.class.getSimpleName());
    private static final long TICK_NS = 250_000_000L;
    private static final long MIN_REQUEST_MS = 50;

    /**
     * Recibe el progreso instantaneo y el resultado; el controlador lo lleva al hilo FX.
     */
    public interface Listener {
        void phase(boolean upload);

        void progress(boolean upload, double mbps);

        void settle(boolean upload, boolean nextPhase);

        void finished(double dlMbps, double ulMbps, double jitterMs);

        void failed(String reason);
    }

    /**
     * Ruta de medicion: servidor iperf3 propio o descarga HTTP generica.
     */
    public enum Mode {IPERF, HTTP}

    /**
     * Objetivo de la prueba; el puerto solo aplica a {@link Mode#IPERF}.
     */
    public record Target(Mode mode, String host, int port) {
    }

    private Bandwidth() {
    }

    public static void run(Listener l, Target target, int durationSec, boolean ipv6, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        int connectTimeout = settings.timing(BW_CONNECT_TIMEOUT);
        try {
            if (target.mode() == Mode.IPERF) {
                BandwidthResult r = Iperf3.run(target.host(), target.port(), durationSec, ipv6, new Iperf3.Listener() {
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
                l.finished(r.dlMbps(), r.ulMbps(), r.jitterMs());
                return;
            }
            // HTTP SOLO MIDE DESCARGA: TODA LA DURACION CONFIGURADA ES VENTANA DE TRANSFERENCIA.
            long dlMs = Math.max(1, durationSec * 1000L);
            String url = url(target.host());
            // CLIENTE PROPIO (NO EL COMPARTIDO): localAddress FUERZA LA FAMILIA v4/v6 SIN ROMPER SNI/TLS;
            // SE CIERRA AL TERMINAR PARA NO FILTRAR SU SELECTOR/EXECUTOR EN CADA MEDICION
            try (HttpClient c = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofMillis(connectTimeout)).version(HttpClient.Version.HTTP_2)
                    .localAddress(InetAddress.getByName(ipv6 ? "::" : "0.0.0.0")).build()) {
                l.phase(false);
                double dl = download(c, l, url, dlMs);
                l.settle(false, false);
                l.finished(dl, 0, jitter(URI.create(url).getHost(), ipv6, settings.timing(BLOAT_TIMEOUT)));
            }
        } catch (IOException e) {
            LOGGER.warn(IT, "bandwidth test failed", e);
            l.failed(e.getMessage());
        } catch (RuntimeException e) {
            // HOST/URL PERSONALIZADO VACIO O MALFORMADO: URI/HttpClient LANZAN UNCHECKED; NO DEJAR LA UI COLGADA
            LOGGER.warn(IT, "bandwidth test failed (invalid target)", e);
            l.failed(e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            l.failed("interrumpido");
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
            } catch (IOException ignored) {
            }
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
