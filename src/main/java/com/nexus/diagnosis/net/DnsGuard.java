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

import com.nexus.diagnosis.data.DnsHealth;
import org.xbill.DNS.DClass;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;

import com.nexus.diagnosis.config.Settings;

/**
 * Deteccion de manipulacion DNS por resolver. Reune, sin lanzar procesos, las señales de secuestro de NXDOMAIN,
 * divergencia frente a baselines publicas, validacion DNSSEC (AD y enforcing), soporte de DoT/DoH y sombreado
 * por el fichero hosts. Produce datos ({@link DnsHealth}); el pintado vive en la capa de reporte/UI.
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
    private static final Map<String, String> DOH_ENDPOINTS = Map.ofEntries(
            Map.entry("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
            Map.entry("1.0.0.1", "https://cloudflare-dns.com/dns-query"),
            Map.entry("8.8.8.8", "https://dns.google/dns-query"),
            Map.entry("8.8.4.4", "https://dns.google/dns-query"),
            Map.entry("94.140.14.14", "https://dns.adguard-dns.com/dns-query"),
            Map.entry("94.140.15.15", "https://dns.adguard-dns.com/dns-query"),
            Map.entry("9.9.9.9", "https://dns.quad9.net/dns-query"));

    private record Dnssec(boolean probed, boolean validates, boolean enforces) {}

    /**
     * Inspecciona una lista de resolvers en una ronda: resuelve las baselines del ancla y genera un unico nombre
     * aleatorio (comparabilidad), luego llama a {@link #inspect} por cada uno. Bloqueante; correr en un pool de fondo.
     */
    public static List<DnsHealth> sweep(List<Settings.Resolver> resolvers, String hostname, boolean expensive, int timeoutMs) {
        List<String> base1 = baseline(BASE_1, timeoutMs);
        List<String> base8 = baseline(BASE_8, timeoutMs);
        String rand = randomName("com");
        boolean dns53Risk = expensive && dns53Intercepted(timeoutMs);
        List<DnsHealth> out = new ArrayList<>(resolvers.size());
        for (Settings.Resolver r: resolvers) out.add(inspect(r, hostname, rand, base1, base8, expensive, dns53Risk, timeoutMs));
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
    public static DnsHealth inspect(Settings.Resolver r, String hostname, String randomName,
                                    List<String> base1, List<String> base8, boolean expensive, int timeoutMs) {
        return inspect(r, hostname, randomName, base1, base8, expensive,
                expensive && dns53Intercepted(timeoutMs), timeoutMs);
    }

    // EL RIESGO GLOBAL IMPIDE ATRIBUIR UN RESOLVER SIN DoH; LOS PUBLICOS CONOCIDOS SE COMPARAN INDIVIDUALMENTE
    private static DnsHealth inspect(Settings.Resolver r, String hostname, String randomName,
                                     List<String> base1, List<String> base8, boolean expensive, boolean dns53Risk, int timeoutMs) {
        long stamp = System.currentTimeMillis();
        SimpleResolver res;
        try {
            res = DnsCheck.resolver(r.ip(), timeoutMs);
        } catch (UnknownHostException e) {
            return new DnsHealth(r.name(), r.ip(), false, false, false, false, false, false, false,
                    DnsHealth.Probe.UNKNOWN, DnsHealth.Probe.UNKNOWN, false, stamp);
        }

        // SECUESTRO NXDOMAIN: UN NOMBRE INEXISTENTE QUE RESUELVE A DATOS = REDIRECCION (BUSQUEDA/ANUNCIOS DEL ISP)
        DnsCheck.Result nx = DnsCheck.ask(res, randomName, Type.A, false);
        boolean hijack = nx.status() == DnsCheck.Status.OK && !nx.answers().isEmpty();

        // DIVERGENCIA DEL ANCLA: EL SET DEL ANCLA DISJUNTO DE AMBAS BASELINES (NI IP NI /24 EN COMUN)
        DnsCheck.Result anchor = DnsCheck.ask(res, ANCHOR, Type.A, false);
        boolean divergent = divergent(anchor.answers(), base1, base8);

        boolean shadowed = hostsShadowed(hostname);
        boolean dns53Intercepted = false, dns53Untrusted = dns53Risk;

        boolean validates = false, enforces = false, dnssecProbed = false;
        DnsHealth.Probe dot = DnsHealth.Probe.UNKNOWN, doh = DnsHealth.Probe.UNKNOWN;
        if (expensive) {
            DnsCheck.Result signed = DnsCheck.ask(res, SIGNED, Type.A, true);
            DnsCheck.Result bogus = DnsCheck.ask(res, BOGUS, Type.A, false);
            Dnssec encrypted = dnssecOverDoh(r.ip(), timeoutMs);
            if (encrypted.probed()) {
                // EL TLS AUTENTICADO CONFIRMA EL RESOLVER PUBLICO; DNS/53 DISTINTO ES REDIRECCION EN LA RUTA
                validates = encrypted.validates();
                enforces = encrypted.enforces();
                dnssecProbed = true;
                dns53Intercepted = signed.ad() != validates || signed.rrsig() != validates
                        || (bogus.status() == DnsCheck.Status.SERVFAIL) != enforces;
                // LA COMPARACION PROPIA POR TLS SUPERA A LA SEÑAL GLOBAL: ESTE RESOLVER QUEDA LIMPIO O INTERCEPTADO
                dns53Untrusted = dns53Intercepted;
            } else if (!dns53Risk && signed.ok() && bogus.ok()) {
                validates = signed.ad() && signed.rrsig();
                enforces = bogus.status() == DnsCheck.Status.SERVFAIL;
                dnssecProbed = true;
            }
            dot = probeDot(r.ip(), timeoutMs);
            doh = probeDoh(r.ip(), timeoutMs);
        }
        return new DnsHealth(r.name(), r.ip(), hijack, divergent, dns53Intercepted, dns53Untrusted,
                validates, enforces, dnssecProbed, dot, doh, shadowed, stamp);
    }

    // CONTRASTA DNS/53 CON DOH DE CLOUDFLARE: UN TLS VALIDO FUERA DEL PUERTO 53 HACE LA COMPARACION ATRIBUIBLE
    private static boolean dns53Intercepted(int timeoutMs) {
        Dnssec encrypted = dnssecOverDoh(BASE_1, timeoutMs);
        if (!encrypted.probed()) return false;
        DnsCheck.Result signed = DnsCheck.queryDnssec(BASE_1, SIGNED, "A", timeoutMs);
        DnsCheck.Result bogus = DnsCheck.query(BASE_1, BOGUS, "A", timeoutMs);
        return signed.ad() != encrypted.validates() || signed.rrsig() != encrypted.validates()
                || (bogus.status() == DnsCheck.Status.SERVFAIL) != encrypted.enforces();
    }

    // SONDA DOS PROPIEDADES DISTINTAS: AD+RRSIG EN ZONA FIRMADA Y SERVFAIL EN LA ZONA DNSSEC ROTA
    private static Dnssec dnssecOverDoh(String ip, int timeoutMs) {
        String endpoint = dohEndpoint(ip);
        if (endpoint == null) return new Dnssec(false, false, false);
        DnsCheck.Result signed = queryDoh(endpoint, SIGNED, Type.A, true, timeoutMs);
        DnsCheck.Result bogus = queryDoh(endpoint, BOGUS, Type.A, false, timeoutMs);
        if (!signed.ok() || !bogus.ok()) return new Dnssec(false, false, false);
        return new Dnssec(true, signed.ad() && signed.rrsig(), bogus.status() == DnsCheck.Status.SERVFAIL);
    }

    // RFC 8484: EL CERTIFICADO HTTPS DEL NOMBRE DEL PROVEEDOR EVITA CONFIAR EN LA MISMA RUTA DNS/53
    static DnsCheck.Result queryDoh(String endpoint, String name, int type, boolean doBit, int timeoutMs) {
        try {
            Message query = Message.newQuery(Record.newRecord(Name.fromString(name, Name.root), type, DClass.IN));
            if (doBit) query.addRecord(new OPTRecord(4096, 0, 0, ExtendedFlags.DO), Section.ADDITIONAL);
            String dns = Base64.getUrlEncoder().withoutPadding().encodeToString(query.toWire());
            HttpRequest req = Http.request(URI.create(endpoint + "?dns=" + dns))
                    .timeout(Duration.ofMillis(timeoutMs)).header("accept", "application/dns-message").GET().build();
            HttpResponse<byte[]> response = Http.http().send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) return new DnsCheck.Result(DnsCheck.Status.ERROR, -1, false, false, List.of());
            Message answer = new Message(response.body());
            List<String> answers = new ArrayList<>();
            boolean rrsig = false;
            for (Record record: answer.getSection(Section.ANSWER)) {
                if (record.getType() == Type.RRSIG) rrsig = true;
                else answers.add(record.rdataToString());
            }
            DnsCheck.Status status = switch (answer.getRcode()) {
                case Rcode.NOERROR -> DnsCheck.Status.OK;
                case Rcode.NXDOMAIN -> DnsCheck.Status.NXDOMAIN;
                case Rcode.SERVFAIL -> DnsCheck.Status.SERVFAIL;
                case Rcode.REFUSED -> DnsCheck.Status.REFUSED;
                default -> DnsCheck.Status.ERROR;
            };
            return new DnsCheck.Result(status, -1, answer.getHeader().getFlag(Flags.AD), rrsig, answers);
        } catch (HttpTimeoutException e) {
            return new DnsCheck.Result(DnsCheck.Status.TIMEOUT, -1, false, false, List.of());
        } catch (IOException e) {
            return new DnsCheck.Result(DnsCheck.Status.ERROR, -1, false, false, List.of());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new DnsCheck.Result(DnsCheck.Status.ERROR, -1, false, false, List.of());
        }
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
    static DnsHealth.Probe probeDot(String ip, int timeoutMs) {
        String host = unbracket(ip);
        SSLSocket sock = null;
        try {
            sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
            sock.connect(new InetSocketAddress(host, DOT_PORT), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            sock.startHandshake();
            return DnsHealth.Probe.SUPPORTED;
        } catch (SocketTimeoutException e) {
            return DnsHealth.Probe.TIMEOUT;
        } catch (ConnectException e) {
            return DnsHealth.Probe.REFUSED;
        } catch (IOException e) {
            // TCP CONECTO PERO EL TLS NO CUAJO: NO ES UN DoT UTILIZABLE
            return DnsHealth.Probe.UNSUPPORTED;
        } finally {
            if (sock != null) try { sock.close(); } catch (IOException ignored) {}
        }
    }

    // GET HTTPS A /dns-query CON LA CONSULTA EN base64url (RFC 8484); RESPUESTA DNS VALIDA = DoH SOPORTADO
    static DnsHealth.Probe probeDoh(String ip, int timeoutMs) {
        try {
            String endpoint = dohEndpoint(ip);
            String host = unbracket(ip);
            Message m = Message.newQuery(Record.newRecord(Name.fromString(ANCHOR, Name.root), Type.A, DClass.IN));
            m.getHeader().setID(0);
            String dns = Base64.getUrlEncoder().withoutPadding().encodeToString(m.toWire());
            String authority = host.indexOf(':') >= 0 ? "[" + host + "]" : host;
            URI uri = URI.create((endpoint != null ? endpoint : "https://" + authority + "/dns-query") + "?dns=" + dns);
            HttpRequest req = Http.request(uri)
                    .timeout(Duration.ofMillis(timeoutMs))
                    .header("accept", "application/dns-message")
                    .GET().build();
            HttpResponse<byte[]> resp = Http.http().send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() != 200) return DnsHealth.Probe.UNSUPPORTED;
            Message ans = new Message(resp.body());
            return ans.getRcode() == Rcode.NOERROR && !ans.getSection(Section.ANSWER).isEmpty()
                    ? DnsHealth.Probe.SUPPORTED : DnsHealth.Probe.UNSUPPORTED;
        } catch (HttpTimeoutException e) {
            return DnsHealth.Probe.TIMEOUT;
        } catch (IOException e) {
            return DnsHealth.Probe.UNSUPPORTED;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return DnsHealth.Probe.UNKNOWN;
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

    static String dohEndpoint(String ip) {
        return DOH_ENDPOINTS.get(unbracket(ip));
    }
}
