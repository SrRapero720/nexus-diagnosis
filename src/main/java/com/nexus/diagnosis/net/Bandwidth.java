package com.nexus.diagnosis.net;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;

import com.nexus.diagnosis.data.BandwidthResult;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Prueba de ancho de banda con dos rutas segun el objetivo elegido: iperf3 real (descarga + subida contra
 * un servidor propio) o descarga HTTP generica contra una URL. En ambos casos el rendimiento se mide en el
 * cliente y el jitter se estima por dispersion de RTT al destino.
 */
public final class Bandwidth {
    private static final Marker IT = MarkerManager.getMarker(Bandwidth.class.getSimpleName());
    private static final long TICK_NS = 250_000_000L;

    /** Recibe el progreso instantaneo y el resultado; el controlador lo lleva al hilo FX. */
    public interface Listener {
        void phase(boolean upload);
        void progress(boolean upload, double mbps);
        void settle(boolean upload, boolean nextPhase);
        void finished(double dlMbps, double ulMbps, double jitterMs);
        void failed(String reason);
    }

    /** Ruta de medicion: servidor iperf3 propio o descarga HTTP generica. */
    public enum Mode { IPERF, HTTP }

    /** Objetivo de la prueba; el puerto solo aplica a {@link Mode#IPERF}. */
    public record Target(Mode mode, String host, int port) {}

    private Bandwidth() {}

    public static void run(Listener l, Target target, int durationSec, boolean ipv6) {
        try {
            if (target.mode() == Mode.IPERF) {
                BandwidthResult r = Iperf3.run(target.host(), target.port(), durationSec, ipv6, new Iperf3.Listener() {
                    @Override public void phase(boolean upload) { l.phase(upload); }
                    @Override public void progress(boolean upload, double mbps) { l.progress(upload, mbps); }
                    @Override public void settle(boolean upload, boolean nextPhase) { l.settle(upload, nextPhase); }
                });
                l.finished(r.dlMbps(), r.ulMbps(), r.jitterMs());
                return;
            }
            // HTTP: 60% DEL PRESUPUESTO A DESCARGA; LA SUBIDA ARBITRARIA NO ES VIABLE -> ul=0
            long dlMs = Math.max(2000, Math.round(durationSec * 1000 * 0.6));
            String url = url(target.host());
            // CLIENTE PROPIO (NO EL COMPARTIDO): localAddress FUERZA LA FAMILIA v4/v6 SIN ROMPER SNI/TLS;
            // SE CIERRA AL TERMINAR PARA NO FILTRAR SU SELECTOR/EXECUTOR EN CADA MEDICION
            try (HttpClient c = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(6)).version(HttpClient.Version.HTTP_2)
                    .localAddress(InetAddress.getByName(ipv6 ? "::" : "0.0.0.0")).build()) {
                l.phase(false);
                double dl = download(c, l, url, dlMs);
                l.settle(false, false);
                l.finished(dl, 0, jitter(URI.create(url).getHost(), ipv6));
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

    private static double download(HttpClient c, Listener l, String url, long budgetMs) throws IOException, InterruptedException {
        long start = System.nanoTime(), lastTick = start, lastBytes = 0, bytes = 0;
        long deadline = System.currentTimeMillis() + budgetMs;
        while (System.currentTimeMillis() < deadline) {
            HttpResponse<InputStream> resp = c.send(Http.request(url).GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = resp.body()) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    bytes += n;
                    long t = System.nanoTime();
                    if (t - lastTick >= TICK_NS) {
                        l.progress(false, Text.mbps(bytes - lastBytes, t - lastTick));
                        lastTick = t;
                        lastBytes = bytes;
                    }
                    if (System.currentTimeMillis() >= deadline) break;
                }
            }
        }
        return Text.mbps(bytes, System.nanoTime() - start);
    }

    // ANTEPONE http:// SI EL OBJETIVO NO TRAE ESQUEMA
    private static String url(String host) {
        return host.startsWith("http://") || host.startsWith("https://") ? host : "http://" + host;
    }

    // JITTER REAL: RESUELVE EL HOST A LA FAMILIA PEDIDA Y REUSA LA DISPERSION DE RTT DE Iperf3
    private static double jitter(String host, boolean ipv6) {
        if (host == null) return 0;
        try {
            InetAddress addr = IpTools.isV4Literal(host) ? InetAddress.getByName(host) : IpTools.resolve(host, ipv6);
            return Iperf3.jitter(addr);
        } catch (IOException e) {
            return 0;
        }
    }
}
