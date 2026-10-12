package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.File;
import java.io.IOException;
import java.net.*;
import java.net.http.HttpRequest;
import java.net.http.HttpTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

// DETECCION DE MANIPULACION DNS POR RESOLVER. PRODUCE DATOS (DNSHEALTH); EL PINTADO VIVE EN LA CAPA DE REPORTE/UI.
public final class DnsGuard {
    private DnsGuard() {}

    // ANCLA ESTABLE PARA DIVERGENCIA + DOMINIOS DE PRUEBA DNSSEC (FIRMADO Y ROTO) + BASELINES PUBLICAS
    private static final String ANCHOR = Endpoint.DNS_ANCHOR.host();
    private static final String SIGNED = Endpoint.DNSSEC_SIGNED.host();
    private static final String BOGUS = Endpoint.DNSSEC_BOGUS.host();
    private static final Ip BASE_1 = Dns.CLOUDFLARE.primary(false);
    private static final Ip BASE_8 = Dns.GOOGLE.primary(false);
    private static final int DOT_PORT = 853;

    private record Dnssec(boolean probed, boolean validates, boolean enforces) {}

    // INSPECCIONA UNA LISTA DE RESOLVERS EN UNA RONDA: RESUELVE LAS BASELINES DEL ANCLA Y GENERA UN UNICO
    // NOMBRE ALEATORIO (COMPARABILIDAD), LUEGO LLAMA A #INSPECT POR CADA UNO. BLOQUEANTE; CORRER EN UN POOL DE FONDO.
    public static List<DnsHealth> sweep(List<Dns> resolvers, String hostname, boolean expensive, int timeoutMs) {
        List<String> base1 = baseline(BASE_1, timeoutMs);
        List<String> base8 = baseline(BASE_8, timeoutMs);
        String rand = randomName("com");
        boolean dns53Risk = expensive && dns53Intercepted(timeoutMs);
        List<DnsHealth> out = new ArrayList<>(resolvers.size());
        for (Dns r: resolvers) for (Ip server: r.servers())
            out.add(inspect(r, server, hostname, rand, base1, base8, expensive, dns53Risk, timeoutMs));
        return out;
    }

    // RESPUESTAS A DEL ANCLA POR UNA BASELINE PUBLICA; ENCAPSULA EL ANCLA PARA QUE COINCIDA CON inspect
    private static List<String> baseline(Ip baseIp, int timeoutMs) {
        return DnsCheck.query(baseIp, ANCHOR, "A", timeoutMs).answers();
    }

    // GENERA UN NOMBRE INEXISTENTE: ETIQUETA ALEATORIA DE 12 LETRAS BAJO EL TLD DADO. UNO POR RONDA, COMUN A TODOS.
    public static String randomName(String tld) {
        StringBuilder b = new StringBuilder(12);
        for (int i = 0; i < 12; i++) b.append((char) ('a' + ThreadLocalRandom.current().nextInt(26)));
        return b.append('.').append(tld).toString();
    }

    // EL RIESGO GLOBAL IMPIDE ATRIBUIR UN RESOLVER SIN DoH; LOS PUBLICOS CONOCIDOS SE COMPARAN INDIVIDUALMENTE
    private static DnsHealth inspect(Dns resolver, Ip server, String hostname, String randomName,
                                     List<String> base1, List<String> base8, boolean expensive, boolean dns53Risk, int timeoutMs) {
        long stamp = System.currentTimeMillis();
        // SECUESTRO NXDOMAIN: UN NOMBRE INEXISTENTE QUE RESUELVE A DATOS = REDIRECCION (BUSQUEDA/ANUNCIOS DEL ISP)
        DnsCheck.Result nx = DnsCheck.query(server, randomName, "A", timeoutMs);
        boolean hijack = nx.status() == DnsCheck.Status.OK && !nx.answers().isEmpty();

        // DIVERGENCIA DEL ANCLA: EL SET DEL ANCLA DISJUNTO DE AMBAS BASELINES (NI IP NI /24 EN COMUN)
        DnsCheck.Result anchor = DnsCheck.query(server, ANCHOR, "A", timeoutMs);
        boolean divergent = divergent(anchor.answers(), base1, base8);

        boolean shadowed = hostsShadowed(hostname);
        boolean dns53Intercepted = false, dns53Untrusted = dns53Risk;

        boolean validates = false, enforces = false, dnssecProbed = false;
        DnsHealth.Probe dot = DnsHealth.Probe.UNKNOWN, doh = DnsHealth.Probe.UNKNOWN;
        if (expensive) {
            String endpoint = dohEndpoint(resolver);
            DnsCheck.Result signed = DnsCheck.queryDnssec(server, SIGNED, "A", timeoutMs);
            DnsCheck.Result bogus = DnsCheck.query(server, BOGUS, "A", timeoutMs);
            Dnssec encrypted = dnssecOverDoh(endpoint, timeoutMs);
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
            dot = probeDot(server, timeoutMs);
            doh = probeDoh(server, endpoint, timeoutMs);
        }
        return new DnsHealth(resolver.name(), server, hijack, divergent, dns53Intercepted, dns53Untrusted,
                validates, enforces, dnssecProbed, dot, doh, shadowed, stamp);
    }

    // CONTRASTA DNS/53 CON DOH DE CLOUDFLARE: UN TLS VALIDO FUERA DEL PUERTO 53 HACE LA COMPARACION ATRIBUIBLE
    private static boolean dns53Intercepted(int timeoutMs) {
        Dnssec encrypted = dnssecOverDoh(dohEndpoint(Dns.CLOUDFLARE), timeoutMs);
        if (!encrypted.probed()) return false;
        DnsCheck.Result signed = DnsCheck.queryDnssec(BASE_1, SIGNED, "A", timeoutMs);
        DnsCheck.Result bogus = DnsCheck.query(BASE_1, BOGUS, "A", timeoutMs);
        return signed.ad() != encrypted.validates() || signed.rrsig() != encrypted.validates()
                || (bogus.status() == DnsCheck.Status.SERVFAIL) != encrypted.enforces();
    }

    // SONDA DOS PROPIEDADES DISTINTAS: AD+RRSIG EN ZONA FIRMADA Y SERVFAIL EN LA ZONA DNSSEC ROTA
    private static Dnssec dnssecOverDoh(String endpoint, int timeoutMs) {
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
            Http.Response<byte[]> response = Http.bytes(req);
            if (response.statusCode() != 200)
                return new DnsCheck.Result(DnsCheck.Status.ERROR, -1, false, false, List.of());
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
        if (!base1.isEmpty()) {
            any = true;
            overlap |= overlapOr24(answers, base1);
        }
        if (!base8.isEmpty()) {
            any = true;
            overlap |= overlapOr24(answers, base8);
        }
        return any && !overlap;
    }

    // SOLAPE POR IP EXACTA O POR /24 (v4); v6 SOLO IGUALDAD EXACTA
    private static boolean overlapOr24(List<String> a, List<String> b) {
        for (String x: a) {
            Ip address = Ip.parse(x);
            // UNA CDN REPARTE CLIENTES ENTRE DIRECCIONES VECINAS: EL MISMO /24 CUENTA COMO LA MISMA RESPUESTA
            Prefix block = address == null || address.v6() ? null : new Prefix(address, 24);
            for (String y: b) {
                if (x.equals(y)) return true;
                Ip other = Ip.parse(y);
                if (address != null && address.same(other) || block != null && block.contains(other)) return true;
            }
        }
        return false;
    }

    // HANDSHAKE TLS CONTRA :853; EXITO = DoT SOPORTADO. NO DESACTIVA LA VALIDACION DEL CERTIFICADO
    static DnsHealth.Probe probeDot(Ip ip, int timeoutMs) {
        SSLSocket sock = null;
        try {
            InetAddress destination = ip.inet();
            Diagnostics.Source source = Diagnostics.requireRoute(destination);
            sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
            if (source.address() != null) sock.bind(new InetSocketAddress(source.address(), 0));
            sock.connect(new InetSocketAddress(destination, DOT_PORT), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            sock.startHandshake();
            return DnsHealth.Probe.SUPPORTED;
        } catch (SocketTimeoutException e) {
            return DnsHealth.Probe.TIMEOUT;
        } catch (ConnectException e) {
            return DnsHealth.Probe.REFUSED;
        } catch (IOException | IllegalArgumentException e) {
            // TCP CONECTO PERO EL TLS NO CUAJO: NO ES UN DoT UTILIZABLE
            return DnsHealth.Probe.UNSUPPORTED;
        } finally {
            if (sock != null) try {
                sock.close();
            } catch (IOException ignored) {}
        }
    }

    // GET HTTPS A /dns-query CON LA CONSULTA EN base64url (RFC 8484); RESPUESTA DNS VALIDA = DoH SOPORTADO.
    // SIN NOMBRE TLS DEL RESOLUTOR SE PRUEBA LA IP DIRECTA, QUE SOLO PASA SI SU CERTIFICADO LA INCLUYE
    static DnsHealth.Probe probeDoh(Ip ip, String endpoint, int timeoutMs) {
        try {
            Message m = Message.newQuery(Record.newRecord(Name.fromString(ANCHOR, Name.root), Type.A, DClass.IN));
            m.getHeader().setID(0);
            String dns = Base64.getUrlEncoder().withoutPadding().encodeToString(m.toWire());
            String authority = ip.v6() ? "[" + ip.unzoned().text() + "]" : ip.text();
            URI uri = URI.create((endpoint != null ? endpoint : "https://" + authority + "/dns-query") + "?dns=" + dns);
            HttpRequest req = Http.request(uri)
                    .timeout(Duration.ofMillis(timeoutMs))
                    .header("accept", "application/dns-message")
                    .GET().build();
            Http.Response<byte[]> resp = Http.bytes(req);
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
        File system = UserFolders.system();
        Path p = Path.of(system == null ? "C:\\Windows\\System32" : system.getPath(), "drivers", "etc", "hosts");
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

    // URL DoH (RFC 8484) DEL NOMBRE TLS DEL RESOLUTOR; null SI NO TIENE SERVICIO CIFRADO CONOCIDO
    static String dohEndpoint(Dns resolver) {
        return resolver.tls().isEmpty() ? null : "https://" + resolver.tls() + "/dns-query";
    }
}
