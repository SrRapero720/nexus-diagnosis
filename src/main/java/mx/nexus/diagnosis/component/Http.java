package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Threads;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.BufferedInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.TreeMap;
import java.util.Objects;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/** Cliente HTTP que comparte DNS, origen y cancelación con el resto de las pruebas, TLS conserva hostname y SNI. */
public final class Http {
    private static final String USER_AGENT = "NexusDiagnosis (ReplicatedStudios network diagnostics)";
    private static final int HEADER_LIMIT = 65536, BODY_LIMIT = 2 * 1024 * 1024;

    private Http() {}

    /** Respuesta HTTP con código, encabezados y cuerpo. */
    public record Response<T>(int statusCode, HttpHeaders headers, T body) {}

    /** Crea el constructor de una petición para la URI con el timeout y el User-Agent del proyecto. */
    public static HttpRequest.Builder request(URI uri) {
        return HttpRequest.newBuilder(uri).timeout(Duration.ofMillis(TIMEOUTS.httpMs))
                .header("User-Agent", USER_AGENT);
    }

    /** Crea el constructor de una petición para la URL dada. */
    public static HttpRequest.Builder request(String url) { return request(URI.create(url)); }

    /** Envía la petición y devuelve el cuerpo en bytes, acotado a {@code BODY_LIMIT}. */
    public static Response<byte[]> bytes(HttpRequest request) throws IOException, InterruptedException {
        return bytes(request, null, null, null, BODY_LIMIT);
    }

    /** Como {@link #bytes(HttpRequest)}; con {@code target} va a ese equipo desde {@code local}, y un cuerpo mayor que {@code limit} falla. */
    public static Response<byte[]> bytes(HttpRequest request, InetAddress local, InetAddress target, byte[] payload, int limit)
            throws IOException, InterruptedException {
        try (Exchange exchange = target == null ? open(request) : open(request, local, target, payload)) {
            byte[] body = exchange.body().readNBytes(limit + 1);
            if (body.length > limit) throw new IOException("HTTP response exceeds " + limit + " bytes");
            return new Response<>(exchange.statusCode(), exchange.headers(), body);
        } catch (InterruptedIOException interrupted) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException("HTTP request interrupted");
            throw interrupted;
        }
    }

    /** Envía la petición y devuelve el cuerpo como texto UTF-8. */
    public static Response<String> text(HttpRequest request) throws IOException, InterruptedException {
        Response<byte[]> response = bytes(request);
        return new Response<>(response.statusCode(), response.headers(), new String(response.body(), StandardCharsets.UTF_8));
    }

    /** Abre un intercambio con el timeout HTTP configurado y cuerpo sin leer. */
    public static Exchange open(HttpRequest request) throws IOException { return new Exchange(request, null, TIMEOUTS.httpMs, null, null, null); }

    /** Abre un intercambio forzando la familia IP indicada y el timeout de conexión dado. */
    public static Exchange open(HttpRequest request, boolean ipv6, int connectTimeout) throws IOException {
        return new Exchange(request, ipv6, connectTimeout, null, null, null);
    }

    /**
     * Abre la petición hacia un equipo concreto desde un origen ya elegido por la sonda (red local), sin pasar por la
     * interfaz de pruebas; con {@code payload} la envía como POST.
     */
    public static Exchange open(HttpRequest request, InetAddress local, InetAddress target, byte[] payload) throws IOException {
        return new Exchange(request, null, Integer.MAX_VALUE, local, Objects.requireNonNull(target), payload);
    }

    /** Intercambio HTTP abierto sobre un socket propio con plazo total, ligado a la época de selección de interfaz. */
    public static final class Exchange implements AutoCloseable {
        private final Socket socket = new Socket();
        private final long deadline, epoch = Diagnostics.selectionEpoch();
        private final Thread owner = Thread.currentThread();
        private final ScheduledFuture<?> expiry;
        private final HttpHeaders headers;
        private final int status;
        private final InputStream body;

        private Exchange(HttpRequest request, Boolean ipv6, int connectTimeout, InetAddress local, InetAddress fixed,
                         byte[] payload) throws IOException {
            long timeout = request.timeout().orElse(Duration.ofMillis(TIMEOUTS.httpMs)).toMillis();
            deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
            // EL PLAZO TOTAL LO VIGILA EL HILO LIGERO: UN SOCKET BLOQUEADO NO OBEDECE LA INTERRUPCION, ASI QUE SE CIERRA
            expiry = Threads.light().scheduleWithFixedDelay(() -> {
                if (System.nanoTime() >= deadline || owner.isInterrupted() || epoch != Diagnostics.selectionEpoch()) close();
            }, 25, 25, TimeUnit.MILLISECONDS);
            try {
                URI uri = request.uri();
                String host = uri.getHost();
                boolean tls = "https".equalsIgnoreCase(uri.getScheme());
                String method = payload == null ? "GET" : "POST";
                if (!request.method().equals(method) || host == null || uri.getUserInfo() != null
                        || (!tls && !"http".equalsIgnoreCase(uri.getScheme()))) throw new IOException("Unsupported diagnostic HTTP request");
                if (host.startsWith("[")) host = host.substring(1, host.length() - 1);
                InetAddress destination = fixed != null ? fixed : resolve(host, ipv6);
                Diagnostics.Source source = fixed != null ? new Diagnostics.Source(-1, local) : Diagnostics.requireRoute(destination);
                check();
                int port = uri.getPort() < 0 ? tls ? 443 : 80 : uri.getPort();
                if (source.address() != null) socket.bind(new InetSocketAddress(source.address(), 0));
                socket.connect(new InetSocketAddress(destination, port), Math.min(connectTimeout, remaining()));
                socket.setSoTimeout(remaining());
                Socket transport = socket;
                if (tls) {
                    SSLSocket secure = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(socket, host, port, true);
                    SSLParameters parameters = secure.getSSLParameters();
                    parameters.setEndpointIdentificationAlgorithm("HTTPS");
                    // SNI SOLO ADMITE NOMBRES; CON UNA IP LITERAL EL CERTIFICADO SE VALIDA CONTRA SU SAN DE IP
                    if (Ip.parse(host) == null) parameters.setServerNames(List.of(new SNIHostName(host)));
                    secure.setSSLParameters(parameters);
                    secure.setSoTimeout(remaining());
                    secure.startHandshake();
                    transport = secure;
                }
                String authority = host.indexOf(':') >= 0 ? "[" + host + "]" : host;
                if (port != (tls ? 443 : 80)) authority += ":" + port;
                String target = uri.getRawPath();
                if (target == null || target.isEmpty()) target = "/";
                if (uri.getRawQuery() != null) target += "?" + uri.getRawQuery();
                StringBuilder wire = new StringBuilder(method).append(' ').append(target).append(" HTTP/1.1\r\nHost: ").append(authority)
                        .append("\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
                request.headers().map().forEach((name, values) -> {
                    if (!List.of("host", "connection", "accept-encoding", "content-length").contains(name.toLowerCase(Locale.ROOT)))
                        for (String value: values) wire.append(name).append(": ").append(value).append("\r\n");
                });
                if (payload != null) wire.append("Content-Length: ").append(payload.length).append("\r\n");
                transport.getOutputStream().write(wire.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1));
                if (payload != null) transport.getOutputStream().write(payload);
                InputStream input = new FilterInputStream(new BufferedInputStream(transport.getInputStream(), 8192)) {
                    @Override public int read() throws IOException {
                        check();
                        try { return super.read(); } catch (IOException failure) { check(); throw failure; }
                    }
                    @Override public int read(byte[] bytes, int offset, int length) throws IOException {
                        check();
                        try { return in.read(bytes, offset, length); } catch (IOException failure) { check(); throw failure; }
                    }
                    @Override public void close() { Exchange.this.close(); }
                };
                Map<String, List<String>> fields = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                int responseStatus, headerBytes = 0;
                do {
                    fields.clear();
                    String statusLine = line(input, HEADER_LIMIT - headerBytes);
                    headerBytes += statusLine.length() + 2;
                    String[] parts = statusLine.split(" ", 3);
                    if (parts.length < 2 || !(parts[0].equals("HTTP/1.0") || parts[0].equals("HTTP/1.1"))
                            || !parts[1].matches("[1-5][0-9]{2}")) throw new IOException("Malformed HTTP response");
                    responseStatus = Integer.parseInt(parts[1]);
                    if (responseStatus == 101) throw new IOException("HTTP protocol switching is unsupported");
                    while (true) {
                        String line = line(input, HEADER_LIMIT - headerBytes);
                        headerBytes += line.length() + 2;
                        if (line.isEmpty()) break;
                        int separator = line.indexOf(':');
                        if (separator <= 0) throw new IOException("Malformed HTTP header");
                        fields.computeIfAbsent(line.substring(0, separator), ignored -> new ArrayList<>()).add(line.substring(separator + 1).trim());
                    }
                } while (responseStatus < 200);
                status = responseStatus;
                headers = HttpHeaders.of(fields, (name, value) -> true);
                String encoding = headers.firstValue("Content-Encoding").orElse("identity");
                if (!encoding.equalsIgnoreCase("identity")) throw new IOException("Unexpected HTTP content encoding: " + encoding);
                String transfer = String.join(",", headers.allValues("Transfer-Encoding"));
                if (!transfer.isEmpty() && !transfer.equalsIgnoreCase("chunked")) throw new IOException("Unsupported HTTP transfer encoding");
                List<String> lengths = headers.allValues("Content-Length");
                if (lengths.size() > 1 || !lengths.isEmpty() && (!lengths.getFirst().matches("[0-9]+") || !transfer.isEmpty()))
                    throw new IOException("Ambiguous or invalid HTTP content length");
                long length = lengths.isEmpty() ? -1 : Long.parseLong(lengths.getFirst());
                // SOLO EL CUERPO SE ENTREGA AL CONSUMIDOR; EL FRAMING NO CUENTA COMO TRAFICO UTIL DE ANCHO DE BANDA.
                body = status == 204 || status == 304 ? new Body(input, false, 0)
                        : new Body(input, transfer.equalsIgnoreCase("chunked"), length);
            } catch (IOException | RuntimeException failure) {
                close();
                check();
                if (failure instanceof IOException io) throw io;
                throw new IOException(failure.getMessage(), failure);
            }
        }

        /** Devuelve el código de estado. */
        public int statusCode() { return status; }
        /** Devuelve los encabezados de la respuesta. */
        public HttpHeaders headers() { return headers; }
        /** Devuelve el flujo del cuerpo. */
        public InputStream body() { return body; }

        // EL DNS CORRE EN LA VISTA ACOTADA DE DnsCheck: LA PETICION SOLO ESPERA SU PROPIO PLAZO Y NUNCA RECAE EN OTRO
        // RESOLVER AL TENER UNA NIC FIJADA
        private InetAddress resolve(String host, Boolean ipv6) throws IOException {
            try {
                return DnsCheck.resolve(host, ipv6, -1, remaining());
            } catch (SocketTimeoutException late) {
                check();
                throw new HttpTimeoutException("HTTP DNS lookup timed out");
            } catch (IOException | IllegalArgumentException failure) {
                check();
                if (failure instanceof IOException io) throw io;
                throw new IOException("HTTP DNS lookup failed", failure);
            }
        }

        private int remaining() throws IOException {
            check();
            // REDONDEO HACIA ARRIBA: UN soTimeout MENOR QUE EL PLAZO DISPARARIA SocketTimeoutException ANTES DE QUE
            // check() VEA VENCIDA LA PETICION Y LA CONVIERTA EN HttpTimeoutException
            return (int) Math.clamp(Math.ceilDiv(deadline - System.nanoTime(), 1_000_000L), 1, Integer.MAX_VALUE);
        }

        private void check() throws IOException {
            if (owner.isInterrupted()) throw new InterruptedIOException("HTTP request interrupted");
            if (epoch != Diagnostics.selectionEpoch()) throw new IOException("La interfaz de pruebas cambió durante la petición HTTP.");
            if (System.nanoTime() >= deadline) throw new HttpTimeoutException("HTTP request timed out");
        }

        @Override public void close() {
            if (expiry != null) expiry.cancel(false);
            try { socket.close(); } catch (IOException ignored) {}
        }
    }

    private static String line(InputStream input, int limit) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        while (line.size() < limit) {
            int value = input.read();
            if (value < 0) throw new IOException("Truncated HTTP headers");
            if (value == '\n') {
                byte[] bytes = line.toByteArray();
                if (bytes.length == 0 || bytes[bytes.length - 1] != '\r') throw new IOException("Invalid HTTP line ending");
                return new String(bytes, 0, bytes.length - 1, StandardCharsets.ISO_8859_1);
            }
            line.write(value);
        }
        throw new IOException("HTTP headers exceed limit");
    }

    private static final class Body extends InputStream {
        private final InputStream input;
        private final boolean chunked;
        private long remaining;
        private boolean nextChunk, finished;

        private Body(InputStream input, boolean chunked, long length) {
            this.input = input;
            this.chunked = chunked;
            remaining = chunked ? 0 : length;
        }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 255;
        }

        @Override public int read(byte[] bytes, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, bytes.length);
            if (length == 0) return 0;
            if (finished) return -1;
            // CADA CHUNK CONSUME SU CRLF ANTES DE LEER EL SIGUIENTE TAMAÑO; LOS TRAILERS NO SON PAYLOAD.
            if (chunked && remaining == 0) {
                if (nextChunk && !line(input, 2).isEmpty()) throw new IOException("Invalid HTTP chunk boundary");
                String size = line(input, 128).split(";", 2)[0].trim();
                if (!size.matches("[0-9a-fA-F]+")) throw new IOException("Invalid HTTP chunk size");
                try { remaining = Long.parseLong(size, 16); }
                catch (NumberFormatException invalid) { throw new IOException("Invalid HTTP chunk size", invalid); }
                if (remaining < 0) throw new IOException("Invalid HTTP chunk size");
                nextChunk = true;
                if (remaining == 0) {
                    int total = 0;
                    String trailer;
                    do { trailer = line(input, HEADER_LIMIT - total); total += trailer.length() + 2; } while (!trailer.isEmpty());
                }
            }
            if (remaining == 0) { finished = true; return -1; }
            int read = input.read(bytes, offset, remaining < 0 ? length : (int) Math.min(length, remaining));
            if (read < 0 && remaining > 0) throw new IOException("Truncated HTTP body");
            if (read > 0 && remaining > 0) remaining -= read;
            return read;
        }

        @Override public void close() throws IOException { input.close(); }
    }
}
