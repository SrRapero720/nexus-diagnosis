package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;

import com.nexus.diagnosis.config.Settings;

/**
 * Deteccion de manipulacion DNS por resolver (DIAGNOSIS §4 y §4.4). Reune, sin lanzar procesos, las señales de
 * secuestro de NXDOMAIN, divergencia frente a baselines publicas, validacion DNSSEC (AD y enforcing), soporte de
 * DoT/DoH y sombreado por el fichero hosts. Produce datos (record {@link Health}); el pintado de pildoras es de X+1.
 */
public final class DnsGuard {
    private DnsGuard() {}

    // ANCLA ESTABLE PARA DIVERGENCIA + DOMINIOS DE PRUEBA DNSSEC (FIRMADO Y ROTO) + BASELINES PUBLICAS
    private static final String ANCHOR = "example.com";
    private static final String SIGNED = "cloudflare.com";
    private static final String BOGUS = "dnssec-failed.org";
    static final String BASE_1 = "1.1.1.1";
    static final String BASE_8 = "8.8.8.8";
    private static final int DOT_PORT = 853;

    /** Resultado de una sonda best-effort de transporte cifrado (DoT/DoH). */
    public enum Probe { SUPPORTED, REFUSED, TIMEOUT, UNSUPPORTED, UNKNOWN }

    /**
     * Salud de un resolver: secuestro de NXDOMAIN, divergencia de respuesta frente a baselines, si valida DNSSEC
     * (bandera AD) y si lo exige (SERVFAIL ante un dominio roto), soporte de DoT/DoH y si el hostname consultado
     * esta sombreado por el fichero hosts. {@code stamp} es el instante de la medicion en epoch-millis.
     */
    public record Health(String name, String ip, boolean hijack, boolean divergent,
                         boolean dnssecValidates, boolean dnssecEnforces,
                         Probe dot, Probe doh, boolean hostsShadowed, long stamp) {}

    /**
     * Inspecciona una lista de resolvers en una ronda: resuelve las baselines del ancla y genera un unico nombre
     * aleatorio (comparabilidad), luego llama a {@link #inspect} por cada uno. Bloqueante; correr en un pool de fondo.
     */
    public static List<Health> sweep(List<Settings.Resolver> resolvers, String hostname, boolean expensive, int timeoutMs) {
        List<String> base1 = baseline(BASE_1, timeoutMs);
        List<String> base8 = baseline(BASE_8, timeoutMs);
        String rand = randomName("com");
        List<Health> out = new ArrayList<>(resolvers.size());
        for (Settings.Resolver r: resolvers) out.add(inspect(r, hostname, rand, base1, base8, expensive, timeoutMs));
        return out;
    }

    // RESPUESTAS A DEL ANCLA POR UNA BASELINE PUBLICA; ENCAPSULA EL ANCLA PARA QUE COINCIDA CON inspect
    private static List<String> baseline(String baseIp, int timeoutMs) {
        return DnsCheck.query(baseIp, ANCHOR, "A", timeoutMs).answers();
    }

    /** Genera un nombre inexistente: etiqueta aleatoria de 12 letras bajo el TLD dado. Uno por ronda, comun a todos. */
    public static String randomName(String tld) {
        StringBuilder b = new StringBuilder(12);
        for (int i = 0; i < 12; i++) b.append((char) ('a' + ThreadLocalRandom.current().nextInt(26)));
        return b.append('.').append(tld).toString();
    }

    /**
     * Inspecciona un resolver. Las partes baratas (NXDOMAIN, divergencia, hosts) corren siempre; las caras
     * (DNSSEC, DoT, DoH) solo cuando {@code expensive}. Las baselines del ancla se pasan ya resueltas para no
     * repetirlas por resolver. Bloqueante: llamar en un pool de fondo, nunca en el hilo de JavaFX.
     */
    public static Health inspect(Settings.Resolver r, String hostname, String randomName,
                                 List<String> base1, List<String> base8, boolean expensive, int timeoutMs) {
        long stamp = System.currentTimeMillis();
        SimpleResolver res;
        try {
            res = DnsCheck.resolver(r.ip(), timeoutMs);
        } catch (UnknownHostException e) {
            return new Health(r.name(), r.ip(), false, false, false, false, Probe.UNKNOWN, Probe.UNKNOWN, false, stamp);
        }

        // SECUESTRO NXDOMAIN: UN NOMBRE INEXISTENTE QUE RESUELVE A DATOS = REDIRECCION (BUSQUEDA/ANUNCIOS DEL ISP)
        DnsCheck.Result nx = DnsCheck.ask(res, randomName, Type.A, false);
        boolean hijack = nx.status() == DnsCheck.Status.OK && !nx.answers().isEmpty();

        // DIVERGENCIA §4.4: EL SET DEL ANCLA DISJUNTO DE AMBAS BASELINES (NI IP NI /24 EN COMUN)
        DnsCheck.Result anchor = DnsCheck.ask(res, ANCHOR, Type.A, false);
        boolean divergent = divergent(anchor.answers(), base1, base8);

        boolean shadowed = hostsShadowed(hostname);

        boolean validates = false, enforces = false;
        Probe dot = Probe.UNKNOWN, doh = Probe.UNKNOWN;
        if (expensive) {
            // VALIDA: AD EN UN DOMINIO FIRMADO (BIT DO). EXIGE: CONSULTA PLANA A UN DOMINIO ROTO ->
            // SERVFAIL = EXIGE; UNA RESPUESTA = NO VALIDA DE PUNTA A PUNTA (O UN MIDDLEBOX LA INYECTA)
            validates = DnsCheck.ask(res, SIGNED, Type.A, true).ad();
            enforces = DnsCheck.ask(res, BOGUS, Type.A, false).status() == DnsCheck.Status.SERVFAIL;
            dot = probeDot(r.ip(), timeoutMs);
            doh = probeDoh(r.ip(), timeoutMs);
        }
        return new Health(r.name(), r.ip(), hijack, divergent, validates, enforces, dot, doh, shadowed, stamp);
    }

    // DIVERGENTE SOLO SI HUBO BASELINE CON DATOS Y EL SET NO SOLAPA NINGUNA (CONSERVADOR: CDN VARIA, SE COMPARA /24)
    static boolean divergent(List<String> answers, List<String> base1, List<String> base8) {
        if (answers.isEmpty()) return false;
        boolean any = false, overlap = false;
        if (!base1.isEmpty()) { any = true; overlap |= overlapOr24(answers, base1); }
        if (!base8.isEmpty()) { any = true; overlap |= overlapOr24(answers, base8); }
        return any && !overlap;
    }

    // SOLAPE POR IP EXACTA O POR /24 (v4); v6 SOLO IGUALDAD EXACTA
    private static boolean overlapOr24(List<String> a, List<String> b) {
        for (String x: a) {
            String x24 = slash24(x);
            for (String y: b) {
                if (x.equals(y)) return true;
                if (x24 != null && x24.equals(slash24(y))) return true;
            }
        }
        return false;
    }

    private static String slash24(String ip) {
        if (ip.indexOf(':') >= 0) return null;
        int p = ip.lastIndexOf('.');
        return p > 0 ? ip.substring(0, p) : null;
    }

    // HANDSHAKE TLS CONTRA :853; EXITO = DoT SOPORTADO. NO DESACTIVA LA VALIDACION DEL CERTIFICADO
    static Probe probeDot(String ip, int timeoutMs) {
        String host = unbracket(ip);
        SSLSocket sock = null;
        try {
            sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
            sock.connect(new InetSocketAddress(host, DOT_PORT), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            sock.startHandshake();
            return Probe.SUPPORTED;
        } catch (SocketTimeoutException e) {
            return Probe.TIMEOUT;
        } catch (ConnectException e) {
            return Probe.REFUSED;
        } catch (IOException e) {
            // TCP CONECTO PERO EL TLS NO CUAJO: NO ES UN DoT UTILIZABLE
            return Probe.UNSUPPORTED;
        } finally {
            if (sock != null) try { sock.close(); } catch (IOException ignored) {}
        }
    }

    // GET HTTPS A /dns-query CON LA CONSULTA EN base64url (RFC 8484); RESPUESTA DNS VALIDA = DoH SOPORTADO
    static Probe probeDoh(String ip, int timeoutMs) {
        try {
            String host = unbracket(ip);
            Message m = Message.newQuery(Record.newRecord(Name.fromString(ANCHOR, Name.root), Type.A, DClass.IN));
            m.getHeader().setID(0);
            String dns = Base64.getUrlEncoder().withoutPadding().encodeToString(m.toWire());
            String authority = host.indexOf(':') >= 0 ? "[" + host + "]" : host;
            URI uri = URI.create("https://" + authority + "/dns-query?dns=" + dns);
            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofMillis(timeoutMs))
                    .header("accept", "application/dns-message")
                    .GET().build();
            HttpResponse<byte[]> resp = NetTool.http().send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() != 200) return Probe.UNSUPPORTED;
            Message ans = new Message(resp.body());
            return ans.getRcode() == Rcode.NOERROR && !ans.getSection(Section.ANSWER).isEmpty()
                    ? Probe.SUPPORTED : Probe.UNSUPPORTED;
        } catch (HttpTimeoutException e) {
            return Probe.TIMEOUT;
        } catch (IOException e) {
            return Probe.UNSUPPORTED;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Probe.UNKNOWN;
        }
    }

    // ¿EL HOSTNAME CONSULTADO ESTA FIJADO EN EL FICHERO hosts? (LECTURA PLANA, NUNCA UN PROCESO)
    static boolean hostsShadowed(String hostname) {
        if (hostname == null || hostname.isBlank()) return false;
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) root = "C:\\Windows";
        Path p = Path.of(root, "System32", "drivers", "etc", "hosts");
        try {
            return parseHosts(Files.readAllLines(p)).containsKey(hostname.trim().toLowerCase(Locale.ROOT));
        } catch (IOException e) {
            return false;
        }
    }

    // MAPEA hostname->ip DEL FICHERO hosts: IGNORA COMENTARIOS (# INLINE O DE LINEA), PARTE POR ESPACIOS/TABS, VARIOS NOMBRES POR IP
    static Map<String, String> parseHosts(List<String> lines) {
        Map<String, String> map = new HashMap<>();
        for (String raw: lines) {
            String line = raw;
            int h = line.indexOf('#');
            if (h >= 0) line = line.substring(0, h);
            line = line.strip();
            if (line.isEmpty()) continue;
            String[] tok = line.split("\\s+");
            if (tok.length < 2) continue;
            for (int i = 1; i < tok.length; i++) map.put(tok[i].toLowerCase(Locale.ROOT), tok[0]);
        }
        return map;
    }

    private static String unbracket(String ip) {
        String s = ip.trim();
        return s.startsWith("[") && s.endsWith("]") ? s.substring(1, s.length() - 1) : s;
    }
}
