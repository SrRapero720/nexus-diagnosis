package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.*;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Settings.IPV6_HOSTS_MAX;
import static mx.nexus.diagnosis.config.Timing.*;

// HAPPY EYEBALLS REAL (RFC 8305): RESUELVE A/AAAA Y CORRE CONNECT TCP:443 POR FAMILIA CON TEMPORIZADORES INDEPENDIENTES.
// AL CONECTAR, HACE HANDSHAKE TLS PARA DETECTAR AGUJEROS NEGROS DE PMTU Y CLASIFICAR LA SALIDA V6.
public final class Eyeballs {
    private static final Marker IT = MarkerManager.getMarker(Eyeballs.class.getSimpleName());
    private static final SSLSocketFactory TLS = (SSLSocketFactory) SSLSocketFactory.getDefault();
    private static final int PORT = 443;
    // v6 SE MARCA LENTA SI SU CONNECT MEDIO DUPLICA AL DE v4 O LO SUPERA POR ESTE MARGEN FIJO
    private static final int SLOW_MS = 100;

    private Eyeballs() {}

    // VEREDICTO DE DOBLE PILA OBSERVADO POR CONEXIONES REALES; NO_V6 = NO HABIA RUTA AAAA QUE INTENTAR.
    public enum Verdict {V6_OK, V6_SLOW, V6_CONNECT_FAIL, V6_TLS_STALL, V4_FAIL, NO_V6}

    // MEDIDA DE UNA FAMILIA HACIA UN ANCLA: SI RESOLVIO, EL CONNECT TCP:443 Y SI CERRO EL HANDSHAKE TLS.
    public record Leg(boolean resolved, String addr, boolean connected, int connectMs, boolean tls, int tlsMs,
                      boolean tlsStall) {}

    // CARRERA DE UN ANCLA CON SU PIERNA IPV4 Y SU PIERNA IPV6.
    public record Race(String host, Leg v4, Leg v6) {}

    // AGREGADO DE TODAS LAS CARRERAS: VEREDICTO, MEDIAS DE CONNECT POR FAMILIA Y EL EGRESO V6 (>=1 CONNECT V6 OK).
    public record Report(List<Race> races, Verdict verdict, int v4AvgMs, int v6AvgMs, int v4Ok, int v6Ok,
                         int v6Resolved, boolean v6Egress) {}

    // CORRE LA CARRERA COMPLETA; hasGlobalV6 EVITA INTENTAR AAAA CUANDO NO HAY IPv6 GLOBAL. BLOQUEANTE, FUERA DEL HILO FX
    public static Report run(boolean hasGlobalV6) {
        return run(hasGlobalV6, Settings.get());
    }

    public static Report run(boolean hasGlobalV6, Settings settings) {
        return run(hasGlobalV6, settings, (host, ipv6) -> new InetAddress[]{IpTools.resolve(host, ipv6)});
    }

    interface Resolver {
        InetAddress[] resolve(String host, boolean ipv6) throws UnknownHostException;
    }

    static Report run(boolean hasGlobalV6, Resolver resolver) {
        return run(hasGlobalV6, Settings.get(), resolver);
    }

    static Report run(boolean hasGlobalV6, Settings settings, Resolver resolver) {
        List<String> anchors = settings.ipv6Targets();
        long selectionEpoch = Diagnostics.selectionEpoch();
        long deadline = System.nanoTime() + settings.millis(EYE_BUDGET) * 1_000_000L;
        int connectTimeout = settings.timing(EYE_CONNECT_TIMEOUT);
        int tlsTimeout = settings.timing(EYE_TLS_TIMEOUT);
        // CADA RONDA TIENE SU PROPIO POOL: UN DNS DEL SISTEMA QUE IGNORA interrupt NO PUEDE ENCOLAR LA SIGUIENTE.
        ExecutorService probes = Executors.newFixedThreadPool(Math.min(IPV6_HOSTS_MAX * 2, anchors.size() * 2),
                ThreadTool.daemon("nexus-eyeballs"));
        List<Future<Leg>> v4futs = new ArrayList<>(anchors.size()), v6futs = new ArrayList<>(anchors.size());
        List<CloseableProbe> v4probes = new ArrayList<>(anchors.size()), v6probes = new ArrayList<>(anchors.size());
        for (String host: anchors) {
            // DNS FORMA PARTE DEL PRESUPUESTO; UNA RESOLUCION BLOQUEADA NO RETIENE EL MONITOR.
            CloseableProbe v4 = new CloseableProbe(host, false, deadline, connectTimeout, tlsTimeout, resolver, selectionEpoch);
            v4probes.add(v4);
            v4futs.add(probes.submit(v4));
            CloseableProbe v6 = hasGlobalV6 ? new CloseableProbe(host, true, deadline, connectTimeout, tlsTimeout, resolver, selectionEpoch) : null;
            v6probes.add(v6);
            v6futs.add(v6 != null ? probes.submit(v6)
                    : CompletableFuture.completedFuture(new Leg(false, null, false, -1, false, -1, false)));
        }

        List<Race> races = new ArrayList<>(anchors.size());
        int v4Ok = 0, v6Ok = 0, v6Resolved = 0;
        long v4Sum = 0, v6Sum = 0;
        boolean anyStall = false;
        for (int i = 0; i < anchors.size(); i++) {
            Leg v4 = await(v4futs.get(i), v4probes.get(i), deadline), v6 = await(v6futs.get(i), v6probes.get(i), deadline);
            races.add(new Race(anchors.get(i), v4, v6));
            if (v4.connected()) {
                v4Ok++;
                v4Sum += v4.connectMs();
            }
            if (v6.resolved()) {
                v6Resolved++;
                if (v6.connected()) {
                    v6Ok++;
                    v6Sum += v6.connectMs();
                }
                if (v6.connected() && !v6.tls() && v6.tlsStall()) anyStall = true;
            }
        }
        for (CloseableProbe probe: v4probes) probe.close();
        for (CloseableProbe probe: v6probes) if (probe != null) probe.close();
        probes.shutdownNow();
        int v4Avg = v4Ok > 0 ? (int) (v4Sum / v4Ok) : -1;
        int v6Avg = v6Ok > 0 ? (int) (v6Sum / v6Ok) : -1;
        Verdict verdict = verdict(hasGlobalV6, v4Ok, v6Resolved, v6Ok, anyStall, v4Avg, v6Avg);
        LOGGER.debug(IT, "Happy Eyeballs {}: v4Ok={} v6Ok={}/{} v4Avg={}ms v6Avg={}ms v6Egress={}",
                verdict, v4Ok, v6Ok, v6Resolved, v4Avg, v6Avg, v6Ok > 0);
        return new Report(races, verdict, v4Avg, v6Avg, v4Ok, v6Ok, v6Resolved, v6Ok > 0);
    }

    // DECISION PURA DEL VEREDICTO A PARTIR DE LOS AGREGADOS; AISLADA PARA PROBARLA SIN RED
    static Verdict verdict(boolean hasGlobalV6, int v4Ok, int v6Resolved, int v6Ok, boolean anyStall, int v4Avg, int v6Avg) {
        if (!hasGlobalV6 || v6Resolved == 0) return Verdict.NO_V6;
        if (v4Ok == 0) return Verdict.V4_FAIL;
        if (v6Ok == 0) return Verdict.V6_CONNECT_FAIL;
        if (anyStall) return Verdict.V6_TLS_STALL;
        if (v6Avg >= 2 * v4Avg || v6Avg - v4Avg >= SLOW_MS) return Verdict.V6_SLOW;
        return Verdict.V6_OK;
    }

    // UNA PIERNA: connect TCP:443 CRONOMETRADO Y, SI ABRE, HANDSHAKE TLS CON VALIDACION POR DEFECTO Y SNI
    private static Leg probe(String host, boolean ipv6, long deadline, int connectTimeout, int tlsTimeout, Resolver resolver,
                             CloseableProbe owner) {
        InetAddress addr = null;
        try {
            for (InetAddress candidate: resolver.resolve(host, ipv6)) {
                if (ipv6 ? candidate instanceof Inet6Address : candidate instanceof Inet4Address) {
                    addr = candidate;
                    break;
                }
            }
        } catch (UnknownHostException e) {
            LOGGER.debug(IT, "anchor {} did not resolve", host, e);
        }
        if (addr == null) return new Leg(false, null, false, -1, false, -1, false);
        if (Thread.currentThread().isInterrupted() || owner.selectionEpoch != Diagnostics.selectionEpoch() || System.nanoTime() >= deadline)
            return new Leg(true, addr.getHostAddress(), false, -1, false, -1, false);
        boolean connected = false, tls = false, stall = false;
        int connectMs = -1, tlsMs = -1;
        Socket sock = new Socket();
        owner.socket = sock;
        try {
            if (!Diagnostics.selectedGuid().isBlank()) {
                Diagnostics.Source origin = Diagnostics.requireRoute(addr);
                sock.bind(new InetSocketAddress(origin.address(), 0));
            }
            long t0 = System.nanoTime();
            if (owner.selectionEpoch != Diagnostics.selectionEpoch())
                throw new IOException("La interfaz de pruebas cambió durante la medición.");
            sock.connect(new InetSocketAddress(addr, PORT), remainingTimeout(connectTimeout, deadline));
            connectMs = (int) ((System.nanoTime() - t0) / 1_000_000);
            connected = true;
            SSLSocket ssl = null;
            try {
                sock.setSoTimeout(remainingTimeout(tlsTimeout, deadline));
                ssl = (SSLSocket) TLS.createSocket(sock, host, PORT, true);
                SSLParameters p = ssl.getSSLParameters();
                p.setServerNames(List.of(new SNIHostName(host)));
                p.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(p);
                long t1 = System.nanoTime();
                ssl.startHandshake();
                tlsMs = (int) ((System.nanoTime() - t1) / 1_000_000);
                tls = true;
            } catch (SocketTimeoutException te) {
                // TCP ABRIO PERO EL HANDSHAKE NO CIERRA: FIRMA DEL AGUJERO NEGRO PMTU (EL ServerHello NO CABE)
                stall = true;
            } catch (IOException tlsErr) {
                // FALLO RAPIDO DE TLS (CERT/PROTOCOLO): NO ES UN ATASCO, EL DATO ES "CONECTA PERO TLS FALLA"
                LOGGER.debug(IT, "{} {} TLS failed: {}", host, addr.getHostAddress(), tlsErr.toString());
            } finally {
                closeQuiet(ssl);
            }
        } catch (IOException | IllegalArgumentException e) {
            // connect FALLA: LA FAMILIA NO EGRESA A ESTE ANCLA
            LOGGER.debug(IT, "{} {} connect failed: {}", host, addr.getHostAddress(), e.toString());
        } finally {
            closeQuiet(sock);
        }
        return new Leg(true, addr.getHostAddress(), connected, connectMs, tls, tlsMs, stall);
    }

    // ESPERA UNA PIERNA HASTA EL PRESUPUESTO GLOBAL; SI SE AGOTA, LA DA POR PERDIDA (RED DEMASIADO LENTA)
    private static Leg await(Future<Leg> f, CloseableProbe probe, long deadline) {
        try {
            long ms = Math.max(0, (deadline - System.nanoTime()) / 1_000_000);
            return f.get(ms, TimeUnit.MILLISECONDS);
        } catch (TimeoutException | ExecutionException e) {
            f.cancel(true);
            if (probe != null) probe.close();
            return new Leg(true, null, false, -1, false, -1, false);
        } catch (InterruptedException e) {
            f.cancel(true);
            if (probe != null) probe.close();
            Thread.currentThread().interrupt();
            return new Leg(true, null, false, -1, false, -1, false);
        }
    }

    private static int remainingTimeout(int timeout, long deadline) throws SocketTimeoutException {
        long remaining = (deadline - System.nanoTime()) / 1_000_000L;
        if (remaining <= 0) throw new SocketTimeoutException("round budget exhausted");
        return (int) Math.min(timeout, remaining);
    }

    private static void closeQuiet(Socket s) {
        try {
            if (s != null) s.close();
        } catch (IOException ignored) {}
    }

    private static final class CloseableProbe implements java.util.concurrent.Callable<Leg> {
        private final String host;
        private final boolean ipv6;
        private final long deadline, selectionEpoch;
        private final int connectTimeout, tlsTimeout;
        private final Resolver resolver;
        private volatile Socket socket;

        private CloseableProbe(String host, boolean ipv6, long deadline, int connectTimeout, int tlsTimeout, Resolver resolver, long selectionEpoch) {
            this.host = host;
            this.ipv6 = ipv6;
            this.deadline = deadline;
            this.selectionEpoch = selectionEpoch;
            this.connectTimeout = connectTimeout;
            this.tlsTimeout = tlsTimeout;
            this.resolver = resolver;
        }

        @Override
        public Leg call() {
            return probe(host, ipv6, deadline, connectTimeout, tlsTimeout, resolver, this);
        }

        private void close() {
            closeQuiet(socket);
        }
    }
}
