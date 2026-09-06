package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.BandwidthResult;
import com.nexus.diagnosis.win.IcmpEcho;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.EOFException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.*;

// CLIENTE IPERF3 EN JAVA PURO SOBRE EL PROTOCOLO DE CONTROL ESTANDAR (JSON CON PREFIJO DE LONGITUD SOBRE TCP).
public final class Iperf3 {
    private static final Marker IT = MarkerManager.getMarker(Iperf3.class.getSimpleName());
    private static final int PARALLEL = 4;
    private static final int BLOCK = 131072;   // len DE iperf3: BLOQUE DE 128 KiB POR TRANSFERENCIA
    private static final int COOKIE = 37;      // 36 CHARS ASCII + '\0'
    private static final int SOCK_BUF = 4 * 1024 * 1024;   // VENTANA GRANDE PARA EL ENLACE DE 10 Gbit (BDP ALTO)
    private static final int MAX_BLOB = 8 * 1024 * 1024;   // TOPE DEFENSIVO AL JSON DEL SERVIDOR
    private static final long TICK_NS = 250_000_000L;
    private static final String COOKIE_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    // ESTADOS DEL PROTOCOLO DE CONTROL (BYTE QUE ENVIA EL SERVIDOR)
    private static final byte TEST_START = 1, TEST_RUNNING = 2, TEST_END = 4, PARAM_EXCHANGE = 9,
            CREATE_STREAMS = 10, SERVER_TERMINATE = 11, EXCHANGE_RESULTS = 13, DISPLAY_RESULTS = 14,
            IPERF_DONE = 16, ACCESS_DENIED = -1, SERVER_ERROR = -2;

    // RECIBE EL RENDIMIENTO INSTANTANEO DE LA FASE EN CURSO (UPLOAD INDICA DESCARGA/SUBIDA).
    public interface Listener {
        void phase(boolean upload);

        void progress(boolean upload, double mbps);

        void settle(boolean upload, boolean nextPhase);
    }

    private Iperf3() {}

    // CORRE DESCARGA Y LUEGO SUBIDA CONTRA HOST:PORT CON VENTANAS IGUALES Y MIDE EL RENDIMIENTO
    // EN LOS SOCKETS DE DATOS DEL CLIENTE. LANZA IOEXCEPTION SI EL HANDSHAKE O LA CONEXION FALLAN.
    public static BandwidthResult run(String host, int port, int durationSec, boolean ipv6, Listener l, Settings settings) throws IOException {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        Limits limits = new Limits(settings.timing(BW_CONNECT_TIMEOUT), settings.timing(BW_CONTROL_TIMEOUT),
                settings.timing(BW_DATA_TIMEOUT), settings.timing(BLOAT_TIMEOUT));
        // LITERAL IPv4 SIEMPRE POR v4; NOMBRE O v6 RESUELVEN A LA FAMILIA PEDIDA
        InetAddress server = resolve(host, ipv6, limits.connectTimeoutMs);
        int dlSec = Math.max(2, (int) Math.round(durationSec / 2.0));
        int ulSec = dlSec;
        LOGGER.debug(IT, "iperf3 {}:{} dl={}s ul={}s v6={}", host, port, dlSec, ulSec, ipv6);
        double dl = phase(server, port, dlSec, true, true, l, limits);
        double ul = phase(server, port, ulSec, false, false, l, limits);
        return new BandwidthResult(dl, ul, jitter(server, limits.bloatTimeoutMs), true, null);
    }

    // JITTER = DISPERSION (max-min)/2 DE ~8 RTT AL DESTINO; COMPARTIDO CON LA RUTA HTTP DE Bandwidth
    static double jitter(InetAddress target) {
        return jitter(target, Settings.get().timing(BLOAT_TIMEOUT));
    }

    private static double jitter(InetAddress target, int timeoutMs) {
        if (target == null) return 0;
        double min = Double.MAX_VALUE, max = 0;
        int ok = 0;
        for (int i = 0; i < 8; i++) {
            double r = IcmpEcho.rtt(target, timeoutMs);
            if (r >= 0) {
                ok++;
                min = Math.min(min, r);
                max = Math.max(max, r);
            }
        }
        return ok >= 2 ? (max - min) / 2 : 0;
    }

    private static InetAddress resolve(String host, boolean ipv6, int timeoutMs) throws IOException {
        if (IpTools.isV4Literal(host)) return InetAddress.getByName(host);
        ExecutorService resolver = Executors.newSingleThreadExecutor(ThreadTool.daemon("nexus-iperf-dns"));
        try {
            Future<InetAddress> task = resolver.submit(() -> IpTools.resolve(host, ipv6));
            try {
                return task.get(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (TimeoutException e) {
                task.cancel(true);
                throw new SocketTimeoutException("iperf3 DNS timed out");
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                if (cause instanceof IOException io) throw io;
                throw new IOException("iperf3 DNS failed", cause);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("iperf3 DNS interrupted", e);
        } finally {
            resolver.shutdownNow();
        }
    }

    // UNA SESION iperf3 COMPLETA: HANDSHAKE, TRANSFERENCIA MEDIDA Y CIERRE ORDENADO. reverse=true DESCARGA
    private static double phase(InetAddress server, int port, int phaseSec, boolean reverse, boolean nextPhase,
                                Listener l, Limits limits) throws IOException {
        byte[] cookie = cookie();
        Socket ctrl = connect(server, port, cookie, reverse, limits.controlTimeoutMs, limits.connectTimeoutMs);
        Socket[] data = new Socket[PARALLEL];
        double mbps;
        try {
            InputStream cin = ctrl.getInputStream();
            OutputStream cout = ctrl.getOutputStream();
            String params = parameters(phaseSec, reverse);

            // HANDSHAKE: NEGOCIA PARAMS, ABRE LOS STREAMS DE DATOS Y ESPERA A TEST_RUNNING
            boolean running = false;
            while (!running) {
                int raw = cin.read();
                if (raw < 0) throw new EOFException("iperf3 control closed during handshake");
                byte st = (byte) raw;
                switch (st) {
                    case PARAM_EXCHANGE -> sendBlob(cout, params);
                    case CREATE_STREAMS -> {
                        // CADA SOCKET DE DATOS ENVIA LA MISMA COOKIE PARA QUE EL SERVIDOR LO ASOCIE AL TEST
                        for (int i = 0; i < PARALLEL; i++)
                            data[i] = connect(server, port, cookie, reverse,
                                    limits.dataTimeoutMs, limits.connectTimeoutMs);
                    }
                    case TEST_START -> { /* PREPARACION EN EL SERVIDOR: NADA QUE HACER EN EL CLIENTE */ }
                    case TEST_RUNNING -> running = true;
                    case ACCESS_DENIED -> throw new IOException("iperf3 server busy (access denied)");
                    case SERVER_ERROR -> throw new IOException("iperf3 server error");
                    case SERVER_TERMINATE -> throw new IOException("iperf3 server terminated during handshake");
                    default -> throw new IOException("unexpected iperf3 state " + st + " during handshake");
                }
            }

            // TRANSFERENCIA PARALELA MEDIDA EN LOS SOCKETS DE DATOS DEL CLIENTE
            boolean upload = !reverse;
            // PUBLICA LA FASE SOLO DESPUES DEL HANDSHAKE: EL TIEMPO VISIBLE COINCIDE CON LA CARGA REAL
            l.phase(upload);
            Transfer xfer = new Transfer(data, reverse);
            mbps = xfer.run(phaseSec, l);
            long total = xfer.total();
            LOGGER.debug(IT, "iperf3 phase reverse={} {} Mbps ({} bytes)", reverse, mbps, total);
            // LA DESCARGA ESPERA EL RETORNO VISUAL A CERO; AL FINAL SOLO LO INICIA MIENTRAS SE CALCULA EL JITTER
            l.settle(upload, nextPhase);

            // CIERRE ORDENADO: TEST_END Y DRENAJE DE RESULTADOS (NO CONFIABLES) SIN BLOQUEAR
            cout.write(TEST_END);
            cout.flush();
            boolean done = false;
            while (!done) {
                int raw;
                try {
                    raw = cin.read();
                } catch (IOException e) {
                    break;   // soTimeout O RESET TRAS LA MEDIDA: FIN DE FASE
                }
                if (raw < 0) break;
                byte st = (byte) raw;
                switch (st) {
                    case EXCHANGE_RESULTS -> {
                        // ROL CLIENTE: ENVIA PRIMERO, LUEGO DESCARTA LO DEL SERVIDOR
                        sendBlob(cout, "{\"cpu_util_total\":0,\"cpu_util_user\":0,\"cpu_util_system\":0,"
                                + "\"sender_has_retransmits\":-1,\"streams\":[{\"id\":1,\"bytes\":" + total
                                + ",\"retransmits\":-1,\"jitter\":0,\"errors\":0,\"packets\":0,\"start_time\":0,\"end_time\":"
                                + phaseSec + "}]}");
                        drainBlob(cin);
                    }
                    // EL SERVIDOR ESPERA IPERF_DONE DEL CLIENTE PARA CERRAR: SIN ESTO SE CUELGA HASTA EL soTimeout
                    case DISPLAY_RESULTS -> {
                        cout.write(IPERF_DONE);
                        cout.flush();
                        done = true;
                    }
                    case IPERF_DONE, SERVER_TERMINATE -> done = true;
                    default -> { /* ESTADOS RESIDUALES: IGNORAR, YA HAY MEDIDA */ }
                }
            }
        } finally {
            for (Socket s: data) closeQuiet(s);
            closeQuiet(ctrl);
        }
        return mbps;
    }

    // ABRE UN SOCKET DE LA FAMILIA YA RESUELTA, DIMENSIONA LA VENTANA Y ENVIA LA COOKIE DE 37 BYTES
    private static Socket connect(InetAddress server, int port, byte[] cookie, boolean recv, int soTimeout,
                                  int connectTimeout) throws IOException {
        Socket s = new Socket();
        try {
            // EL BUFFER DEBE FIJARSE ANTES DE connect PARA QUE ESCALE LA VENTANA TCP
            if (recv) s.setReceiveBufferSize(SOCK_BUF);
            else s.setSendBufferSize(SOCK_BUF);
            s.connect(new InetSocketAddress(server, port), connectTimeout);
            s.setSoTimeout(soTimeout);
            s.getOutputStream().write(cookie);
            s.getOutputStream().flush();
            return s;
        } catch (IOException e) {
            // SERVIDOR CAIDO O RECHAZO: NO DEJAR EL SOCKET A MEDIO ABRIR
            closeQuiet(s);
            throw e;
        }
    }

    // COOKIE ALEATORIA VARIANDO POR nanoTime E INDICE (LCG): SIN Math.random NI Date (ROMPEN native-image)
    private static byte[] cookie() {
        byte[] c = new byte[COOKIE];
        long seed = System.nanoTime();
        for (int i = 0; i < COOKIE - 1; i++) {
            seed = seed * 6364136223846793005L + 1442695040888963407L + i;
            c[i] = (byte) COOKIE_CHARS.charAt((int) ((seed >>> 40) % COOKIE_CHARS.length()));
        }
        c[COOKIE - 1] = 0;
        return c;
    }

    // IPERF3 3.16 TRATA LA PRESENCIA DE reverse COMO ACTIVACION: EN SUBIDA LA CLAVE DEBE AUSENTARSE
    static String parameters(int phaseSec, boolean reverse) {
        return "{\"tcp\":true,\"omit\":0,\"time\":" + phaseSec
                + ",\"num\":0,\"blockcount\":0,\"parallel\":" + PARALLEL + ",\"len\":" + BLOCK
                + ",\"pacing_timer\":1000,\"client_version\":\"3.16\""
                + (reverse ? ",\"reverse\":true" : "") + "}";
    }

    private static void sendBlob(OutputStream out, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        // LONGITUD EN 4 BYTES BIG-ENDIAN, LUEGO EL JSON
        out.write((b.length >>> 24) & 0xFF);
        out.write((b.length >>> 16) & 0xFF);
        out.write((b.length >>> 8) & 0xFF);
        out.write(b.length & 0xFF);
        out.write(b);
        out.flush();
    }

    // LEE UN BLOB CON PREFIJO DE LONGITUD Y LO DESCARTA, ACOTADO PARA NO ASIGNAR TAMANOS NO CONFIABLES
    private static void drainBlob(InputStream in) throws IOException {
        int a = in.read(), b = in.read(), c = in.read(), d = in.read();
        if ((a | b | c | d) < 0) return;
        long len = ((long) a << 24) | (b << 16) | (c << 8) | d;
        if (len <= 0 || len > MAX_BLOB) return;
        byte[] buf = new byte[8192];
        long left = len;
        while (left > 0) {
            int n = in.read(buf, 0, (int) Math.min(buf.length, left));
            if (n < 0) break;
            left -= n;
        }
    }

    private static void closeQuiet(Socket s) {
        if (s != null) try {
            s.close();
        } catch (IOException ignored) {}
    }

    private record Limits(int connectTimeoutMs, int controlTimeoutMs, int dataTimeoutMs, int bloatTimeoutMs) {}

    // TRANSFERENCIA PARALELA: N HILOS DE PLATAFORMA LEEN O ESCRIBEN BLOQUES Y EL HILO DE FASE MUESTREA
    static final class Transfer {
        private final Socket[] data;
        private final boolean reverse;
        private final AtomicLong bytes = new AtomicLong();
        private volatile boolean stop;
        private long finalBytes;

        Transfer(Socket[] data, boolean reverse) {
            this.data = data;
            this.reverse = reverse;
        }

        long total() {
            return finalBytes;
        }

        // CORRE phaseSec SEGUNDOS Y DEVUELVE EL MBPS MEDIO MEDIDO EN EL CLIENTE
        double run(int phaseSec, Listener l) throws IOException {
            boolean upload = !reverse;
            Thread[] w = new Thread[data.length];
            long start = System.nanoTime();
            long deadline = start + phaseSec * 1_000_000_000L;
            this.deadline = deadline;
            try {
                for (int i = 0; i < data.length; i++) {
                    Socket s = data[i];
                    // HILOS DE PLATAFORMA (DAEMON): EL SCHEDULER DE VIRTUALES CONTAMINA LAS MUESTRAS DE LATENCIA
                    w[i] = ThreadTool.daemon("iperf3-stream-" + i).newThread(() -> pump(s));
                    w[i].start();
                }
                long lastTick = start, lastBytes = 0;
                try {
                    while (failure == null && System.nanoTime() < deadline) {
                        Thread.sleep(50);
                        long t = System.nanoTime();
                        if (t - lastTick >= TICK_NS) {
                            long b = bytes.get();
                            l.progress(upload, Text.mbps(b - lastBytes, t - lastTick));
                            lastTick = t;
                            lastBytes = b;
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    failure = new IOException("iperf3 transfer interrupted", e);
                }
                // MEDIDA CONSISTENTE: PAREJA (bytes, TIEMPO) TOMADA JUNTA.
                long elapsed = System.nanoTime() - start;
                finalBytes = bytes.get();
                if (failure != null) throw failure;
                if (finalBytes == 0) throw new SocketTimeoutException("iperf3 transfer ended without response data");
                return Text.mbps(finalBytes, elapsed);
            } finally {
                stop = true;
                // CERRAR DESBLOQUEA UNA ESCRITURA TCP CUANDO EL SERVIDOR DEJA DE LEER.
                for (Socket s: data) closeQuiet(s);
                for (Thread worker: w) {
                    if (worker == null) continue;
                    try {
                        worker.join(100);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }

        // LEE (reverse) O ESCRIBE (forward) BLOQUES DE 128 KiB HASTA stop, EOF O CIERRE DEL SOCKET
        private void pump(Socket s) {
            byte[] buf = new byte[BLOCK];
            try {
                if (reverse) {
                    InputStream in = s.getInputStream();
                    int n;
                    while (!stop && (n = in.read(buf)) >= 0) bytes.addAndGet(n);
                    // IPERF3 CIERRA LOS STREAMS TRAS TEST_END; CUALQUIER EOF ANTES DEL DEADLINE ES PREMATURO.
                    if (!stop && System.nanoTime() < deadline)
                        failure = new EOFException("iperf3 data stream closed before phase deadline");
                } else {
                    // PATRON NO NULO PARA EVITAR DEDUP EN LA RUTA
                    for (int i = 0; i < buf.length; i++) buf[i] = (byte) i;
                    OutputStream out = s.getOutputStream();
                    while (!stop) {
                        out.write(buf);
                        bytes.addAndGet(buf.length);
                    }
                }
            } catch (IOException e) {
                if (!stop && System.nanoTime() < deadline) failure = e;
            }
        }

        private volatile long deadline;
        private volatile IOException failure;
    }
}
