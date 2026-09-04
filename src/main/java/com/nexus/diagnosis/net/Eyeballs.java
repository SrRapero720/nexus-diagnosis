package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import static com.nexus.diagnosis.config.Timing.EYE_BUDGET;
import static com.nexus.diagnosis.config.Timing.EYE_CONNECT_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.EYE_TLS_TIMEOUT;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Happy Eyeballs real (RFC 8305) contra un conjunto de anclas de doble pila: por cada ancla resuelve A y AAAA
 * por separado, corre un connect TCP:443 por familia con temporizadores independientes y, cuando conecta,
 * intenta el handshake TLS para cazar el agujero negro de PMTU (TCP abre pero el handshake se atasca). El
 * veredicto distingue v6 sana, v6 lenta, v6 que conecta mal ("algunas paginas cuelgan") y v6 que atasca el TLS.
 */
public final class Eyeballs {
    private static final Marker IT = MarkerManager.getMarker(Eyeballs.class.getSimpleName());
    private static final SSLSocketFactory TLS = (SSLSocketFactory) SSLSocketFactory.getDefault();
    // ANCLAS ESTABLES DE DOBLE PILA: LAS TRES PUBLICAN A Y AAAA Y RARA VEZ ESTAN CAIDAS A LA VEZ
    static final String[] ANCHORS = {"google.com", "cloudflare.com", "wikipedia.org"};
    private static final int PORT = 443;
    // v6 SE MARCA LENTA SI SU CONNECT MEDIO DUPLICA AL DE v4 O LO SUPERA POR ESTE MARGEN FIJO
    private static final int SLOW_MS = 100;

    private Eyeballs() {}

    /** Veredicto de doble pila observado por conexiones reales; NO_V6 = no habia ruta AAAA que intentar. */
    public enum Verdict { V6_OK, V6_SLOW, V6_CONNECT_FAIL, V6_TLS_STALL, V4_FAIL, NO_V6 }

    /** Medida de una familia hacia un ancla: si resolvio, el connect TCP:443 y si cerro el handshake TLS. */
    public record Leg(boolean resolved, String addr, boolean connected, int connectMs, boolean tls, int tlsMs, boolean tlsStall) {}

    /** Carrera de un ancla con su pierna IPv4 y su pierna IPv6. */
    public record Race(String host, Leg v4, Leg v6) {}

    /** Agregado de todas las carreras: veredicto, medias de connect por familia y el egreso v6 (>=1 connect v6 OK). */
    public record Report(List<Race> races, Verdict verdict, int v4AvgMs, int v6AvgMs, int v4Ok, int v6Ok, int v6Resolved, boolean v6Egress) {}

    // CORRE LA CARRERA COMPLETA; hasGlobalV6 EVITA INTENTAR AAAA CUANDO NO HAY IPv6 GLOBAL. BLOQUEANTE, FUERA DEL HILO FX
    public static Report run(boolean hasGlobalV6) {
        return run(hasGlobalV6, InetAddress::getAllByName);
    }

    interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    static Report run(boolean hasGlobalV6, Resolver resolver) {
        Settings settings = Settings.get();
        long deadline = System.nanoTime() + settings.millis(EYE_BUDGET) * 1_000_000L;
        int connectTimeout = settings.timing(EYE_CONNECT_TIMEOUT);
        int tlsTimeout = settings.timing(EYE_TLS_TIMEOUT);
        // CADA RONDA TIENE SU PROPIO POOL: UN DNS DEL SISTEMA QUE IGNORA interrupt NO PUEDE ENCOLAR LA SIGUIENTE.
        ExecutorService probes = Executors.newFixedThreadPool(6, ThreadTool.daemon("nexus-eyeballs"));
        List<Future<Leg>> v4futs = new ArrayList<>(ANCHORS.length), v6futs = new ArrayList<>(ANCHORS.length);
        List<CloseableProbe> v4probes = new ArrayList<>(ANCHORS.length), v6probes = new ArrayList<>(ANCHORS.length);
        for (String host: ANCHORS) {
            // DNS FORMA PARTE DEL PRESUPUESTO; UNA RESOLUCION BLOQUEADA NO RETIENE EL MONITOR.
            CloseableProbe v4 = new CloseableProbe(host, false, deadline, connectTimeout, tlsTimeout, resolver);
            v4probes.add(v4);
            v4futs.add(probes.submit(v4));
            CloseableProbe v6 = hasGlobalV6 ? new CloseableProbe(host, true, deadline, connectTimeout, tlsTimeout, resolver) : null;
            v6probes.add(v6);
            v6futs.add(v6 != null ? probes.submit(v6)
                    : CompletableFuture.completedFuture(new Leg(false, null, false, -1, false, -1, false)));
        }

        List<Race> races = new ArrayList<>(ANCHORS.length);
        int v4Ok = 0, v6Ok = 0, v6Resolved = 0;
        long v4Sum = 0, v6Sum = 0;
        boolean anyStall = false;
        for (int i = 0; i < ANCHORS.length; i++) {
            Leg v4 = await(v4futs.get(i), v4probes.get(i), deadline), v6 = await(v6futs.get(i), v6probes.get(i), deadline);
            races.add(new Race(ANCHORS[i], v4, v6));
            if (v4.connected()) { v4Ok++; v4Sum += v4.connectMs(); }
            if (v6.resolved()) {
                v6Resolved++;
                if (v6.connected()) { v6Ok++; v6Sum += v6.connectMs(); }
                if (v6.connected() && !v6.tls() && v6.tlsStall()) anyStall = true;
            }
        }
        for (CloseableProbe probe: v4probes) probe.close();
        for (CloseableProbe probe: v6probes) if (probe != null) probe.close();
        probes.shutdownNow();
        int v4Avg = v4Ok > 0 ? (int) (v4Sum / v4Ok) : -1;
        int v6Avg = v6Ok > 0 ? (int) (v6Sum / v6Ok) : -1;
        Verdict verdict = verdict(hasGlobalV6, v4Ok, v6Resolved, v6Ok, anyStall, v4Avg, v6Avg);
        LOGGER.info(IT, "Happy Eyeballs {}: v4Ok={} v6Ok={}/{} v4Avg={}ms v6Avg={}ms v6Egress={}",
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
            for (InetAddress candidate: resolver.resolve(host)) {
                if (ipv6 ? candidate instanceof Inet6Address : candidate instanceof Inet4Address) {
                    addr = candidate;
                    break;
                }
            }
        } catch (UnknownHostException e) {
            LOGGER.debug(IT, "anchor {} did not resolve", host, e);
        }
        if (addr == null) return new Leg(false, null, false, -1, false, -1, false);
        if (Thread.currentThread().isInterrupted() || System.nanoTime() >= deadline)
            return new Leg(true, addr.getHostAddress(), false, -1, false, -1, false);
        boolean connected = false, tls = false, stall = false;
        int connectMs = -1, tlsMs = -1;
        Socket sock = new Socket();
        owner.socket = sock;
        try {
            long t0 = System.nanoTime();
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
        } catch (IOException e) {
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
        private final long deadline;
        private final int connectTimeout, tlsTimeout;
        private final Resolver resolver;
        private volatile Socket socket;

        private CloseableProbe(String host, boolean ipv6, long deadline, int connectTimeout, int tlsTimeout, Resolver resolver) {
            this.host = host;
            this.ipv6 = ipv6;
            this.deadline = deadline;
            this.connectTimeout = connectTimeout;
            this.tlsTimeout = tlsTimeout;
            this.resolver = resolver;
        }

        @Override public Leg call() {
            return probe(host, ipv6, deadline, connectTimeout, tlsTimeout, resolver, this);
        }

        private void close() { closeQuiet(socket); }
    }
}
