package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.SipAlgResult.Probe;
import mx.nexus.diagnosis.data.SipAlgResult.Verdict;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/**
 * Detección de SIP ALG: envía OPTIONS por UDP y TCP 5060 a servidores SIP públicos desde el origen de la interfaz de
 * pruebas y compara las cabeceras que vuelven con las enviadas. Nunca llama ni registra un teléfono.
 */
public final class SipAlg {
    private static final Marker IT = MarkerManager.getMarker(SipAlg.class.getSimpleName());
    // SERVIDORES CONSULTADOS, PUERTO VIGILADO POR LOS ALG Y COTAS DE CADA RESPUESTA
    private static final int SIP_PORT = 5_060, SERVERS = 4, MESSAGE_LIMIT_BYTES = 16_384, MAX_HEADERS = 64, TEXT_LIMIT = 256;
    // RFC 3261: T1 DE 500 MS QUE SE DUPLICA EN CADA REENVIO UDP
    private static final long T1_NS = 500_000_000L;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String ADVICE = "Desactiva SIP ALG en el router (también llamado SIP Helper, SIP Passthrough o SIP Fixup), "
            + "reinícialo y vuelve a medir.";
    // FORMAS COMPACTAS DE RFC 3261 7.3.3
    private static final Map<String, String> COMPACT = Map.of("v", "via", "f", "from", "t", "to", "i", "call-id",
            "l", "content-length", "m", "contact", "c", "content-type");

    private SipAlg() {}

    // PETICION ENVIADA CON LOS VALORES QUE LA RESPUESTA DEBE DEVOLVER IGUALES
    record Sent(NatBehavior.Target target, String transport, String sentBy, String branch, String from, String callId, byte[] bytes) {}

    // RESPUESTA SIP: CODIGO, CABECERAS EN MINUSCULAS CON LAS FORMAS COMPACTAS EXPANDIDAS Y LARGO DECLARADO Y REAL DEL CUERPO
    record Message(int status, Map<String, String> headers, int declared, int body) {}

    /**
     * Busca un SIP ALG con hasta cuatro servidores de {@link Endpoint#SIP} y, si Callcentric participa, con su control en
     * UDP 5080. {@code timeoutMs} acota cada transporte. Bloquea: llamar desde un hilo de fondo.
     */
    public static SipAlgResult measure(int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 30_000) throw new IllegalArgumentException("SIP timeout must be 100..30000 ms");
        final long epoch = Diagnostics.selectionEpoch();
        final List<Endpoint> endpoints = new ArrayList<>(Endpoint.SIP.subList(0, Math.min(SERVERS, Endpoint.SIP.size())));
        if (endpoints.contains(Endpoint.SIP_CALLCENTRIC)) endpoints.add(Endpoint.SIP_CALLCENTRIC_5080);
        final List<NatBehavior.Target> resolved = NatBehavior.resolve(endpoints, Math.max(timeoutMs, TIMEOUTS.dnsMs));
        final List<NatBehavior.Target> servers = resolved.stream().filter(target -> target.address().getPort() == SIP_PORT).toList();
        if (servers.isEmpty()) return inconclusive("No se pudieron resolver los servidores SIP. Revisa el DNS.", 0, List.of());
        final Diagnostics.Source source;
        try {
            source = Diagnostics.requireRoute(servers.getFirst().address().getAddress());
        } catch (IllegalArgumentException unavailable) {
            return inconclusive(unavailable.getMessage(), 0, List.of());
        }
        final SipAlgResult result = measure(Ip.of(source.address()), servers,
                resolved.stream().filter(target -> target.address().getPort() != SIP_PORT).toList(), timeoutMs);
        if (epoch != Diagnostics.selectionEpoch()) return inconclusive("La interfaz de pruebas cambió durante la medición.", 0, List.of());
        LOGGER.debug(IT, "SIP ALG {} with {} probes", result.verdict(), result.probes().size());
        return result;
    }

    // OPTIONS POR UDP (UN SOCKET PARA TODOS, 5060 SI ESTA LIBRE) Y POR TCP EN PARALELO, LAS PRUEBAS USAN SERVIDORES LOCALES
    static SipAlgResult measure(Ip source, List<NatBehavior.Target> servers, List<NatBehavior.Target> controls, int timeoutMs) {
        final List<Future<Probe>> tcp = new ArrayList<>();
        final List<Probe> probes = new ArrayList<>();
        int localPort = 0;
        Ip received = null;
        try {
            for (final NatBehavior.Target server: servers) tcp.add(Threads.fanout().submit(() -> tcp(source, server, timeoutMs)));
            NatBehavior.Flow udp;
            try {
                // UN ALG SUELE ACTUAR POR EL PUERTO 5060 DE ORIGEN O DESTINO, SI UN SOFTPHONE LO OCUPA SE USA OTRO
                udp = new NatBehavior.Flow(source, SIP_PORT);
            } catch (IOException busy) {
                udp = new NatBehavior.Flow(source, 0);
            }
            try (NatBehavior.Flow flow = udp) {
                final InetSocketAddress local = flow.local();
                localPort = local.getPort();
                final Ip localIp = source != null ? source : Ip.of(local.getAddress());
                final Map<Sent, Message> answers = new LinkedHashMap<>();
                final List<Sent> pending = new ArrayList<>();
                for (final NatBehavior.Target target: servers) pending.add(request(target, "UDP", localIp, localPort));
                for (final NatBehavior.Target target: controls) pending.add(request(target, "UDP", localIp, localPort));
                final List<Sent> sent = List.copyOf(pending);
                final long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
                long resend = 0, interval = T1_NS;
                while (!pending.isEmpty()) {
                    final long now = System.nanoTime();
                    if (now >= deadline) break;
                    if (now >= resend) {
                        for (final Sent request: pending) flow.send(request.bytes(), request.target().address());
                        resend = now + interval;
                        interval *= 2;
                    }
                    final NatBehavior.Datagram datagram = flow.receive(Math.min(resend, deadline));
                    if (datagram == null) continue;
                    final Message message = parse(datagram.data(), datagram.data().length);
                    if (message == null || message.status() < 200) continue;
                    for (final Sent request: pending) {
                        if (!request.target().address().equals(datagram.from()) || !mine(request, message)) continue;
                        answers.put(request, message);
                        pending.remove(request);
                        break;
                    }
                }
                for (final Sent request: sent) {
                    final Message message = answers.get(request);
                    probes.add(probe(request, message, localIp));
                    if (received == null && message != null) received = received(message);
                }
            }
            for (final Future<Probe> future: tcp) {
                try {
                    probes.add(future.get(2L * timeoutMs + 500, TimeUnit.MILLISECONDS));
                } catch (ExecutionException | TimeoutException failed) {
                    future.cancel(true);
                }
            }
        } catch (InterruptedException | InterruptedIOException interrupted) {
            Thread.currentThread().interrupt();
            return inconclusive("La prueba de SIP ALG se canceló.", localPort, probes);
        } catch (IOException failure) {
            LOGGER.debug(IT, "SIP ALG probe failed", failure);
            return inconclusive("No se pudo abrir el socket SIP: " + failure.getMessage(), localPort, probes);
        } finally {
            for (final Future<Probe> future: tcp) future.cancel(true);
        }
        final Set<String> names = new LinkedHashSet<>();
        for (final NatBehavior.Target control: controls) names.add(control.name());
        return verdict(probes, names, localPort, received);
    }

    // OPTIONS POR TCP DESDE UN PUERTO EFIMERO: UN ALG TAMBIEN PUEDE REESCRIBIR SIP SOBRE TCP
    private static Probe tcp(Ip source, NatBehavior.Target target, int timeoutMs) {
        try (Socket socket = new Socket()) {
            if (source != null) socket.bind(new InetSocketAddress(source.inet(), 0));
            socket.connect(target.address(), timeoutMs);
            socket.setSoTimeout(timeoutMs);
            final Ip localIp = source != null ? source : Ip.of(socket.getLocalAddress());
            final Sent request = request(target, "TCP", localIp, socket.getLocalPort());
            socket.getOutputStream().write(request.bytes());
            final InputStream input = socket.getInputStream();
            final long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
            // LAS RESPUESTAS PROVISIONALES (100 Trying) PRECEDEN A LA FINAL EN EL MISMO FLUJO
            for (int messages = 0; messages < 4 && System.nanoTime() < deadline; messages++) {
                final byte[] raw = read(input);
                final Message message = parse(raw, raw.length);
                if (message == null) break;
                if (message.status() >= 200) return probe(request, mine(request, message) ? message : null, localIp);
            }
            return probe(request, null, localIp);
        } catch (IOException | RuntimeException unavailable) {
            return new Probe(target.name(), "TCP", target.address().getPort(), false, 0, List.of());
        }
    }

    // UN MENSAJE SIP DEL FLUJO TCP: CABECERAS HASTA LA LINEA VACIA Y EL CUERPO QUE DECLARA Content-Length
    private static byte[] read(InputStream input) throws IOException {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        int match = 0;
        while (match < 4) {
            final int value = input.read();
            if (value < 0) throw new IOException("SIP stream closed");
            if (out.size() >= MESSAGE_LIMIT_BYTES) throw new IOException("SIP headers exceed limit");
            out.write(value);
            match = value == (match % 2 == 0 ? '\r' : '\n') ? match + 1 : value == '\r' ? 1 : 0;
        }
        final Message head = parse(out.toByteArray(), out.size());
        final int length = head == null ? 0 : Math.max(0, head.declared());
        if (length > MESSAGE_LIMIT_BYTES) throw new IOException("SIP body exceeds limit");
        out.write(input.readNBytes(length));
        return out.toByteArray();
    }

    // OPTIONS MINIMO DE RFC 3261 CON rport (RFC 3581). LA IP PRIVADA EN Via, From, Contact Y Call-ID ES LO QUE UN ALG REESCRIBE
    static Sent request(NatBehavior.Target target, String transport, Ip localIp, int localPort) {
        final byte[] random = new byte[16];
        RANDOM.nextBytes(random);
        final String hex = HexFormat.of().formatHex(random), address = localIp.text() + ':' + localPort;
        final String branch = "z9hG4bK" + hex.substring(0, 16), from = "sip:nexus@" + address, callId = hex.substring(16) + '@' + localIp.text();
        final String uri = "sip:" + target.host() + (target.address().getPort() == SIP_PORT ? "" : ":" + target.address().getPort());
        final String text = "OPTIONS " + uri + " SIP/2.0\r\n"
                + "Via: SIP/2.0/" + transport + ' ' + address + ";branch=" + branch + ";rport\r\n"
                + "Max-Forwards: 70\r\n"
                + "From: <" + from + ">;tag=" + hex.substring(0, 8) + "\r\n"
                + "To: <sip:" + target.host() + ">\r\n"
                + "Call-ID: " + callId + "\r\n"
                + "CSeq: 1 OPTIONS\r\n"
                + "Contact: <" + from + ">\r\n"
                + "Accept: application/sdp\r\n"
                + "User-Agent: NexusDiagnosis\r\n"
                + "Content-Length: 0\r\n\r\n";
        return new Sent(target, transport, address, branch, from, callId, text.getBytes(StandardCharsets.UTF_8));
    }

    // LINEA DE ESTADO "SIP/2.0 NNN", CABECERAS CON CONTINUACION DE LINEA Y FORMAS COMPACTAS, VARIAS Via SE UNEN CON COMA
    static Message parse(byte[] data, int length) {
        int split = -1;
        for (int i = 0; i + 3 < length; i++)
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') { split = i; break; }
        if (split < 0) return null;
        final String[] lines = new String(data, 0, split, StandardCharsets.UTF_8).split("\r\n");
        if (!lines[0].matches("SIP/2\\.0 [1-6][0-9]{2}( .*)?")) return null;
        final Map<String, String> headers = new LinkedHashMap<>();
        String last = null;
        for (int i = 1; i < lines.length && headers.size() < MAX_HEADERS; i++) {
            final String line = lines[i];
            if (!line.isEmpty() && (line.charAt(0) == ' ' || line.charAt(0) == '\t') && last != null) {
                headers.put(last, headers.get(last) + ' ' + line.strip());
                continue;
            }
            final int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
            name = COMPACT.getOrDefault(name, name);
            final String value = line.substring(colon + 1).strip();
            if (name.equals("via") && headers.containsKey(name)) headers.put(name, headers.get(name) + ',' + value);
            else headers.putIfAbsent(name, value);
            last = name;
        }
        int declared = -1;
        try { declared = Integer.parseInt(headers.getOrDefault("content-length", "-1").strip()); }
        catch (NumberFormatException invalid) { /* UN LARGO ILEGIBLE CUENTA COMO ALTERADO AL COMPARAR. */ }
        return new Message(Integer.parseInt(lines[0].substring(8, 11)), headers, declared, length - split - 4);
    }

    // LA RESPUESTA ES DE ESTA PETICION SI CONSERVA EL branch O EL Call-ID: UN ALG RARA VEZ REESCRIBE AMBOS
    private static boolean mine(Sent request, Message message) {
        return request.branch().equals(parameters(topVia(message)).get("branch")) || request.callId().equals(message.headers().get("call-id"));
    }

    // RFC 3261 Y 3581: LA Via SUPERIOR VUELVE IGUAL MAS received Y rport, From Y Call-ID VUELVEN IDENTICOS. CUALQUIER
    // OTRO CAMBIO, O received CON LA IP PRIVADA DEL EQUIPO, LO HIZO UN INTERMEDIARIO QUE ENTIENDE SIP
    static List<String> differences(Sent request, Message message, Ip localIp) {
        final List<String> out = new ArrayList<>();
        final String via = topVia(message);
        if (via.isEmpty()) out.add("La respuesta no trae la cabecera Via");
        else {
            final int space = via.indexOf(' ');
            final String protocol = space < 0 ? via : via.substring(0, space);
            final String sentBy = space < 0 ? "" : via.substring(space + 1).split(";", 2)[0].strip();
            if (!protocol.equalsIgnoreCase("SIP/2.0/" + request.transport())) out.add("Via cambió el transporte a " + clean(protocol));
            if (!sentBy.equalsIgnoreCase(request.sentBy()))
                out.add("Via reescrita: se envió " + request.sentBy() + " y volvió " + clean(sentBy));
            final Map<String, String> parameters = parameters(via);
            if (!request.branch().equals(parameters.get("branch"))) out.add("El branch de Via cambió");
            final Ip received = Ip.parse(parameters.getOrDefault("received", ""));
            if (received != null && localIp != null && localIp.scope().internal() && received.same(localIp))
                out.add("received trae la IP privada del equipo: el router reescribió la respuesta");
        }
        final String from = message.headers().getOrDefault("from", "");
        final int open = from.indexOf('<'), close = from.indexOf('>');
        final String uri = open >= 0 && close > open ? from.substring(open + 1, close) : from.split(";", 2)[0].strip();
        if (!uri.equalsIgnoreCase(request.from())) out.add("From reescrito: se envió " + request.from() + " y volvió " + clean(uri));
        if (!request.callId().equals(message.headers().getOrDefault("call-id", "")))
            out.add("Call-ID reescrito: volvió " + clean(message.headers().getOrDefault("call-id", "")));
        // EN UDP EL DATAGRAMA COMPLETO ES EL MENSAJE: UN ALG QUE REESCRIBE EL CUERPO SIN AJUSTAR EL LARGO LO DELATA
        if (request.transport().equals("UDP") && message.declared() != message.body())
            out.add("Content-Length (" + message.declared() + ") no coincide con el cuerpo (" + message.body() + " bytes)");
        return out;
    }

    private static Probe probe(Sent request, Message message, Ip localIp) {
        return new Probe(request.target().name(), request.transport(), request.target().address().getPort(), message != null,
                message == null ? 0 : message.status(), message == null ? List.of() : differences(request, message, localIp));
    }

    // VEREDICTO: REESCRITURA EN DOS SERVIDORES (O EN EL UNICO QUE RESPONDIO) ES UN ALG, EN UNO SOLO, O SILENCIO EN UDP 5060
    // CUANDO TCP O EL CONTROL EN OTRO PUERTO SI RESPONDEN, ES POSIBLE, SIN NINGUNA RESPUESTA NO SE CONCLUYE
    static SipAlgResult verdict(List<Probe> probes, Set<String> controls, int localPort, Ip received) {
        final Set<String> answered = new LinkedHashSet<>(), rewritten = new LinkedHashSet<>(), udp = new LinkedHashSet<>();
        boolean tcp = false, control = false;
        String example = "";
        for (final Probe probe: probes) {
            if (!probe.answered()) continue;
            if (controls.contains(probe.server())) {
                control = true;
                continue;
            }
            answered.add(probe.server());
            if (probe.transport().equals("UDP")) udp.add(probe.server());
            else tcp = true;
            if (!probe.differences().isEmpty()) {
                rewritten.add(probe.server());
                if (example.isEmpty()) example = probe.differences().getFirst();
            }
        }
        if (answered.isEmpty() && !control)
            return inconclusive("Ningún servidor SIP respondió. No se pudo comprobar si el router tiene SIP ALG.", localPort, probes);
        if (rewritten.size() >= 2 || rewritten.size() == 1 && answered.size() == 1)
            return new SipAlgResult(Verdict.DETECTED, State.BAD, "El router modifica los mensajes de voz por IP (SIP): " + example
                    + ". Esto suele cortar llamadas, dejar audio en un solo sentido o impedir que el teléfono se registre.",
                    ADVICE, localPort, received, probes, System.currentTimeMillis());
        if (rewritten.size() == 1)
            return new SipAlgResult(Verdict.POSSIBLE, State.AMBER, "Un servidor SIP recibió mensajes alterados (" + example
                    + ") y los demás no. Puede ser un SIP ALG o un problema de ese servidor.", ADVICE, localPort, received, probes, System.currentTimeMillis());
        // EL CONTROL FUERA DE 5060 RESPONDE PERO NINGUN SERVIDOR LO HACE EN UDP 5060: EL ALG DESCARTA ESE PUERTO
        if (udp.isEmpty() && (tcp || control))
            return new SipAlgResult(Verdict.POSSIBLE, State.AMBER, "Los servidores SIP responden por TCP o fuera del puerto 5060, "
                    + "pero no por UDP 5060. El router podría tener un SIP ALG que descarta el tráfico de voz.", ADVICE, localPort,
                    received, probes, System.currentTimeMillis());
        return new SipAlgResult(Verdict.CLEAN, State.GOOD, "Las cabeceras SIP volvieron intactas: no se detectó SIP ALG.", "",
                localPort, received, probes, System.currentTimeMillis());
    }

    private static SipAlgResult inconclusive(String reason, int localPort, List<Probe> probes) {
        return new SipAlgResult(Verdict.INCONCLUSIVE, State.NEUTRAL, reason, "", localPort, null, probes, System.currentTimeMillis());
    }

    // IP PUBLICA QUE EL SERVIDOR DICE HABER VISTO EN received, SOLO UNA GLOBAL ES INFORMATIVA
    private static Ip received(Message message) {
        final Ip ip = Ip.parse(parameters(topVia(message)).getOrDefault("received", ""));
        return ip != null && ip.global() ? ip : null;
    }

    // PRIMER VALOR DE Via: LA DE NUESTRO SALTO, LA UNICA QUE ENVIAMOS
    private static String topVia(Message message) {
        return message.headers().getOrDefault("via", "").split(",", 2)[0].strip();
    }

    private static Map<String, String> parameters(String via) {
        final Map<String, String> out = new LinkedHashMap<>();
        final String[] parts = via.split(";");
        for (int i = 1; i < parts.length && i <= MAX_HEADERS; i++) {
            final int equals = parts[i].indexOf('=');
            out.putIfAbsent((equals < 0 ? parts[i] : parts[i].substring(0, equals)).strip().toLowerCase(Locale.ROOT),
                    equals < 0 ? "" : parts[i].substring(equals + 1).strip());
        }
        return out;
    }

    private static String clean(String value) {
        return Text.clean(value, TEXT_LIMIT);
    }
}
