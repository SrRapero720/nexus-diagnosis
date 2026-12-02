package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Text;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLongArray;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;

/**
 * Cliente iperf3 en Java puro sobre el protocolo de control estándar (JSON con prefijo de longitud sobre TCP).
 */
public final class Iperf3 {
    private static final Marker IT = MarkerManager.getMarker(Iperf3.class.getSimpleName());
    private static final int PARALLEL = 4;
    private static final int BLOCK = 131072;   // len DE iperf3: BLOQUE DE 128 KiB POR TRANSFERENCIA
    private static final int COOKIE = 37;      // 36 CHARS ASCII + '\0'
    private static final int SOCK_BUF = 4 * 1024 * 1024;   // VENTANA GRANDE PARA EL ENLACE DE 10 Gbit (BDP ALTO)
    private static final int MAX_BLOB = 8 * 1024 * 1024;   // TOPE DEFENSIVO AL JSON DEL SERVIDOR
    private static final long TICK_NS = 250_000_000L;
    // EL SERVIDOR CIERRA Y REABRE SU PUERTO ENTRE PRUEBAS: VENTANA Y ESPERA CRECIENTE PARA VOLVER A CONECTAR
    static final long READY_WAIT_NS = 3_000_000_000L;
    private static final int READY_BACKOFF_MS = 50, READY_BACKOFF_MAX_MS = 500;
    private static final String COOKIE_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    // ESTADOS DEL PROTOCOLO DE CONTROL (BYTE QUE ENVIA EL SERVIDOR)
    private static final byte TEST_START = 1, TEST_RUNNING = 2, TEST_END = 4, PARAM_EXCHANGE = 9,
            CREATE_STREAMS = 10, SERVER_TERMINATE = 11, EXCHANGE_RESULTS = 13, DISPLAY_RESULTS = 14,
            IPERF_DONE = 16, ACCESS_DENIED = -1, SERVER_ERROR = -2;

    /**
     * Recibe el rendimiento instantáneo de la fase en curso; {@code upload} distingue subida de descarga.
     */
    public interface Listener {
        /** Avisa el inicio de la fase de subida o de descarga. */
        void phase(boolean upload);

        /** Avisa el rendimiento instantáneo en Mbps de la fase en curso. */
        void progress(boolean upload, double mbps);

        /** Avisa que la fase terminó y si sigue otra fase. */
        void settle(boolean upload, boolean nextPhase);
    }

    private Iperf3() {}

    // CADA FASE ABRE SU SESION DE CONTROL Y MANTIENE LA MISMA VENTANA DE TRANSFERENCIA.
    static double measure(String host, int port, int durationSec, boolean ipv6, boolean upload, Listener l) throws IOException {
        Limits limits = new Limits(BANDWIDTH_TIMING.connectMs, BANDWIDTH_TIMING.controlMs, BANDWIDTH_TIMING.dataMs,
                Diagnostics.selectionEpoch());
        // LITERAL IPv4 SIEMPRE POR v4; NOMBRE O v6 RESUELVEN A LA FAMILIA PEDIDA DENTRO DEL PLAZO DE CONEXION
        Ip literal = Ip.parse(host);
        InetAddress server = literal != null && !literal.v6() ? literal.inet()
                : DnsCheck.resolve(host, ipv6, -1, limits.connectTimeoutMs);
        int phaseSec = Math.max(2, (int) Math.round(durationSec / 2.0));
        LOGGER.debug(IT, "iperf3 {}:{} upload={} duration={}s v6={}", host, port, upload, phaseSec, ipv6);
        return phase(server, port, phaseSec, !upload, !upload, l, limits);
    }

    // UNA SESION iperf3 COMPLETA: HANDSHAKE, TRANSFERENCIA MEDIDA Y CIERRE ORDENADO. reverse=true DESCARGA
    static double phase(InetAddress server, int port, int phaseSec, boolean reverse, boolean nextPhase,
                        Listener l, Limits limits) throws IOException {
        Socket[] data = new Socket[PARALLEL];
        Socket ctrl = open(server, port, phaseSec, reverse, data, limits);
        boolean upload = !reverse;
        double mbps;
        try (Transfer xfer = new Transfer(data, reverse)) {
            // PUBLICA LA FASE SOLO DESPUES DEL HANDSHAKE: EL TIEMPO VISIBLE COINCIDE CON LA CARGA REAL
            l.phase(upload);
            mbps = xfer.run(phaseSec, l);
            LOGGER.debug(IT, "iperf3 phase reverse={} {} Mbps ({} bytes)", reverse, mbps, xfer.total());

            // CIERRE PACTADO: TEST_END, INFORMES, IPERF_DONE Y ESPERA A QUE EL SERVIDOR CIERRE EL CONTROL. CORTAR
            // ANTES DEJA AL SERVIDOR EN ERROR Y SIN ESCUCHAR JUSTO CUANDO LA SIGUIENTE FASE QUIERE CONECTAR
            DataInputStream cin = new DataInputStream(ctrl.getInputStream());
            OutputStream cout = ctrl.getOutputStream();
            long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limits.controlTimeoutMs);
            try {
                cout.write(TEST_END);
                cout.flush();
                for (long left; (left = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime())) > 0; ) {
                    ctrl.setSoTimeout((int) left);
                    int raw = cin.read();
                    if (raw < 0) break;   // EL SERVIDOR CERRO SU LADO: LA SESION TERMINO LIMPIA
                    switch ((byte) raw) {
                        case EXCHANGE_RESULTS -> {
                            // ROL CLIENTE: ENVIA SU INFORME PRIMERO Y DESCARTA EL DEL SERVIDOR (LA MEDIDA ES LOCAL)
                            sendBlob(cout, xfer.results());
                            int len = cin.readInt();
                            if (len < 0 || len > MAX_BLOB) throw new IOException("iperf3 results blob of " + len + " bytes");
                            cin.skipNBytes(len);
                        }
                        case DISPLAY_RESULTS -> {
                            // COMO iperf3: CIERRA STREAMS, CONFIRMA CON IPERF_DONE Y MEDIO CIERRA EL CONTROL; EL
                            // SERVIDOR ESPERA ESE FIN PARA CERRAR SU LADO Y VOLVER A ESCUCHAR
                            xfer.close();
                            cout.write(IPERF_DONE);
                            cout.flush();
                            ctrl.shutdownOutput();
                        }
                        case SERVER_ERROR -> LOGGER.debug(IT, "iperf3 server reported error {} (errno {}) after the test",
                                cin.readInt(), cin.readInt());
                        default -> { /* ESTADOS RESIDUALES: LA MEDIDA YA ESTA HECHA */ }
                    }
                }
            } catch (IOException e) {
                // LA MEDIDA YA ES VALIDA: UN CIERRE INCOMPLETO SOLO SE REGISTRA
                LOGGER.debug(IT, "iperf3 teardown ended early", e);
            }
        } finally {
            closeQuiet(ctrl);
        }
        // LA DESCARGA ESPERA EL RETORNO VISUAL A CERO; AL FINAL SOLO LO INICIA MIENTRAS SE CALCULA EL JITTER
        l.settle(upload, nextPhase);
        return mbps;
    }

    // CONECTA CONTROL Y STREAMS HASTA TEST_RUNNING. ENTRE DOS PRUEBAS EL SERVIDOR CIERRA Y REABRE SU PUERTO, ASI QUE
    // RECHAZO, RESET, CIERRE SIN ESTADO U "OCUPADO" ANTES DE EMPEZAR SIGNIFICAN "AUN NO LISTO" Y SE REINTENTA
    private static Socket open(InetAddress server, int port, int phaseSec, boolean reverse, Socket[] data,
                               Limits limits) throws IOException {
        String params = parameters(phaseSec, reverse);
        long start = System.nanoTime();
        for (int attempt = 1, backoffMs = READY_BACKOFF_MS; ; attempt++, backoffMs = Math.min(backoffMs * 2, READY_BACKOFF_MAX_MS)) {
            byte[] cookie = cookie();
            Socket ctrl = null;
            IOException notReady;
            try {
                ctrl = connect(server, port, cookie, reverse, limits.controlTimeoutMs, limits.connectTimeoutMs, limits.selectionEpoch);
                DataInputStream cin = new DataInputStream(ctrl.getInputStream());
                OutputStream cout = ctrl.getOutputStream();
                int raw = cin.read();
                if (raw < 0) notReady = new EOFException("iperf3 control closed before the first state");
                else if ((byte) raw == ACCESS_DENIED) notReady = new IOException("iperf3 server busy (access denied)");
                else {
                    for (byte st = (byte) raw; st != TEST_RUNNING; st = (byte) raw) {
                        switch (st) {
                            case PARAM_EXCHANGE -> sendBlob(cout, params);
                            case CREATE_STREAMS -> {
                                // CADA SOCKET DE DATOS ENVIA LA MISMA COOKIE PARA QUE EL SERVIDOR LO ASOCIE AL TEST
                                for (int i = 0; i < PARALLEL; i++)
                                    data[i] = connect(server, port, cookie, reverse,
                                            limits.dataTimeoutMs, limits.connectTimeoutMs, limits.selectionEpoch);
                            }
                            case TEST_START -> { /* PREPARACION EN EL SERVIDOR: NADA QUE HACER EN EL CLIENTE */ }
                            case ACCESS_DENIED -> throw new IOException("iperf3 server denied the test (access denied)");
                            case SERVER_ERROR -> throw new IOException("iperf3 server error " + cin.readInt());
                            case SERVER_TERMINATE -> throw new IOException("iperf3 server terminated during handshake");
                            default -> throw new IOException("unexpected iperf3 state " + st + " during handshake");
                        }
                        if ((raw = cin.read()) < 0) throw new EOFException("iperf3 control closed during handshake");
                    }
                    if (data[0] == null) throw new IOException("iperf3 server started the test without data streams");
                    if (attempt > 1)
                        LOGGER.info(IT, "iperf3 server ready after {} attempts ({} ms)", attempt, (System.nanoTime() - start) / 1_000_000);
                    Socket ready = ctrl;
                    ctrl = null;
                    return ready;
                }
            } catch (BindException | NoRouteToHostException e) {
                throw e;   // ORIGEN LOCAL O RUTA INVALIDOS: NO ES UN SERVIDOR ENTRE DOS PRUEBAS
            } catch (SocketException e) {
                // RECHAZO, RESET O CONEXION ABORTADA POR EL PAR; WINDOWS TRADUCE EL TEXTO, POR ESO SE DECIDE POR TIPO
                notReady = e;
            } finally {
                // UN INTENTO FALLIDO NO DEJA SOCKETS A MEDIO ABRIR; EL EXITO ENTREGA ctrl EN null
                if (ctrl != null) {
                    closeQuiet(ctrl);
                    for (int i = 0; i < PARALLEL; i++) {
                        closeQuiet(data[i]);
                        data[i] = null;
                    }
                }
            }
            if (Thread.currentThread().isInterrupted() || System.nanoTime() - start + backoffMs * 1_000_000L > READY_WAIT_NS)
                throw notReady;
            LOGGER.debug(IT, "iperf3 server not ready, attempt {} retries in {} ms", attempt, backoffMs, notReady);
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("iperf3 interrupted while waiting for the server", e);
            }
        }
    }

    // ABRE UN SOCKET DE LA FAMILIA YA RESUELTA, DIMENSIONA LA VENTANA Y ENVIA LA COOKIE DE 37 BYTES
    private static Socket connect(InetAddress server, int port, byte[] cookie, boolean recv, int soTimeout,
                                  int connectTimeout, long selectionEpoch) throws IOException {
        Socket s = new Socket();
        try {
            // EL BUFFER DEBE FIJARSE ANTES DE connect PARA QUE ESCALE LA VENTANA TCP
            if (recv) s.setReceiveBufferSize(SOCK_BUF);
            else s.setSendBufferSize(SOCK_BUF);
            if (Thread.currentThread().isInterrupted() || selectionEpoch != Diagnostics.selectionEpoch())
                throw new IOException("La interfaz de pruebas cambió durante la medición.");
            if (!Diagnostics.selectedGuid().isBlank()) {
                Diagnostics.Source origin = Diagnostics.requireRoute(server);
                s.bind(new InetSocketAddress(origin.address(), 0));
            }
            if (selectionEpoch != Diagnostics.selectionEpoch())
                throw new IOException("La interfaz de pruebas cambió durante la medición.");
            s.connect(new InetSocketAddress(server, port), connectTimeout);
            s.setSoTimeout(soTimeout);
            s.getOutputStream().write(cookie);
            s.getOutputStream().flush();
            return s;
        } catch (IOException | RuntimeException e) {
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

    private static void closeQuiet(Socket s) {
        if (s != null) try {
            s.close();
        } catch (IOException ignored) {}
    }

    record Limits(int connectTimeoutMs, int controlTimeoutMs, int dataTimeoutMs, long selectionEpoch) {}

    // TRANSFERENCIA PARALELA: N HILOS DE PLATAFORMA LEEN O ESCRIBEN BLOQUES Y EL HILO DE FASE MUESTREA.
    // TERMINAR LA VENTANA NO CIERRA LOS SOCKETS: ESO LO HACE close CUANDO EL PROTOCOLO YA CERRO LA PRUEBA
    static final class Transfer implements AutoCloseable {
        private final Socket[] data;
        private final boolean reverse;
        private final AtomicLongArray bytes;
        private final long[] counted;
        private final Thread[] pumps;
        private double seconds;
        private volatile boolean ended;
        private volatile IOException failure;

        Transfer(Socket[] data, boolean reverse) {
            this.data = data;
            this.reverse = reverse;
            this.bytes = new AtomicLongArray(data.length);
            this.counted = new long[data.length];
            this.pumps = new Thread[data.length];
        }

        long total() {
            long sum = 0;
            for (long c: counted) sum += c;
            return sum;
        }

        // CORRE phaseSec SEGUNDOS Y DEVUELVE EL MBPS MEDIO MEDIDO EN EL CLIENTE
        double run(int phaseSec, Listener l) throws IOException {
            boolean upload = !reverse;
            long start = System.nanoTime();
            long deadline = start + phaseSec * 1_000_000_000L;
            // HILOS DEDICADOS DE PLATAFORMA, UNO POR FLUJO: EL SCHEDULER DE VIRTUALES CONTAMINA LAS MUESTRAS DE LATENCIA Y
            // UN POOL COMPARTIDO HARIA ESPERAR TURNO A UN FLUJO QUE DEBE BOMBEAR SIN PAUSA
            ThreadFactory factory = Threads.factory("nexus-iperf3-stream");
            for (int i = 0; i < data.length; i++) {
                int stream = i;
                pumps[i] = factory.newThread(() -> pump(stream));
                pumps[i].start();
            }
            long lastTick = start, lastBytes = 0;
            try {
                while (failure == null && System.nanoTime() < deadline) {
                    Thread.sleep(50);
                    long t = System.nanoTime();
                    if (t - lastTick >= TICK_NS) {
                        long b = 0;
                        for (int i = 0; i < data.length; i++) b += bytes.get(i);
                        l.progress(upload, Text.mbps(b - lastBytes, t - lastTick));
                        lastTick = t;
                        lastBytes = b;
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                failure = new IOException("iperf3 transfer interrupted", e);
            }
            // MEDIDA CONSISTENTE: BYTES Y TIEMPO SE TOMAN JUNTOS; DESDE AQUI NINGUN STREAM SUMA
            long elapsed = System.nanoTime() - start;
            for (int i = 0; i < data.length; i++) counted[i] = bytes.get(i);
            ended = true;
            seconds = elapsed / 1e9;
            if (failure != null) throw failure;
            long total = total();
            if (total == 0) throw new SocketTimeoutException("iperf3 transfer ended without response data");
            return Text.mbps(total, elapsed);
        }

        // INFORME DEL CLIENTE PARA EXCHANGE_RESULTS. IPERF3 NUMERA LOS STREAMS 1, 3, 4, 5... (NUNCA USA EL 2)
        // Y RECHAZA EL INFORME COMPLETO SI UN ID NO EXISTE EN SU LADO
        String results() {
            StringBuilder b = new StringBuilder(160 + 192 * counted.length)
                    .append("{\"cpu_util_total\":0,\"cpu_util_user\":0,\"cpu_util_system\":0,\"sender_has_retransmits\":-1,\"streams\":[");
            for (int i = 0; i < counted.length; i++) {
                b.append(i == 0 ? "{\"id\":1" : ",{\"id\":" + (i + 2)).append(",\"bytes\":").append(counted[i])
                        .append(",\"retransmits\":-1,\"jitter\":0,\"errors\":0,\"omitted_errors\":0,\"packets\":0")
                        .append(",\"omitted_packets\":0,\"start_time\":0,\"end_time\":").append(seconds).append('}');
            }
            return b.append("]}").toString();
        }

        // LEE (reverse) O ESCRIBE (forward) BLOQUES DE 128 KiB; UN FALLO SOLO CUENTA DENTRO DE LA VENTANA
        private void pump(int stream) {
            Socket s = data[stream];
            byte[] buf = new byte[BLOCK];
            try {
                if (reverse) {
                    // SIGUE LEYENDO TRAS LA VENTANA SIN CONTAR: SI EL CLIENTE DEJA DE LEER, EL SERVIDOR SE BLOQUEA AL
                    // ENVIAR Y NO PROCESA TEST_END. EL STREAM ACABA CUANDO EL SERVIDOR LO CIERRA TRAS TEST_END
                    InputStream in = s.getInputStream();
                    for (int n; (n = in.read(buf)) >= 0; )
                        if (!ended) bytes.addAndGet(stream, n);
                    if (!ended) failure = new EOFException("iperf3 data stream closed before phase deadline");
                } else {
                    // PATRON NO NULO PARA EVITAR DEDUP EN LA RUTA
                    for (int i = 0; i < buf.length; i++) buf[i] = (byte) i;
                    OutputStream out = s.getOutputStream();
                    // AL CERRAR LA VENTANA SOLO DEJA DE ESCRIBIR: CERRAR EL SOCKET ANTES DE TEST_END ES UN ERROR DE
                    // STREAM PARA EL SERVIDOR, QUE CIERRA SUS EXTREMOS AL RECIBIR TEST_END
                    while (!ended) {
                        out.write(buf);
                        bytes.addAndGet(stream, buf.length);
                    }
                }
            } catch (IOException e) {
                if (!ended) failure = e;
            }
        }

        // DETIENE LOS HILOS: CERRAR LOS SOCKETS DESBLOQUEA LECTURAS Y ESCRITURAS PENDIENTES
        @Override
        public void close() {
            ended = true;
            for (Socket s: data) closeQuiet(s);
            for (Thread pump: pumps) {
                if (pump == null) continue;
                try {
                    pump.join(100);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }
}
