package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.*;
import java.util.stream.IntStream;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/**
 * Consultas de identidad sin autenticación: IPP Get-Printer-Attributes, SNMP Get, título web y certificado TLS.
 * Nunca envía impresiones ni datos por un TLS sin validar.
 */
public final class ServiceProbe {
    private static final int BODY_LIMIT = 65_536;
    private static final int[] PORTS = {443, 80, 8006, 5001, 5000, 8080, 8081, 8001, 8000, 8181, 631};
    private static final Set<Integer> TLS_PORTS = Set.of(443, 8006, 5001, 8081, 8001);
    // PUERTOS DE SERVICIO QUE NO SON PORTALES: SOLO SE CONECTAN Y CIERRAN, NUNCA SE ENVIAN DATOS (UN RAW 9100 IMPRIMIRIA)
    // 62078 ES lockdownd DE iOS (IPHONE E IPAD), 8060 ES ROKU ECP Y 8008/8009 SON GOOGLE CAST
    private static final Map<Integer, HostEvidence.Signal> SERVICE_PORTS = Map.ofEntries(Map.entry(631, HostEvidence.Signal.IPP),
            Map.entry(9100, HostEvidence.Signal.RAW), Map.entry(515, HostEvidence.Signal.LPD), Map.entry(445, HostEvidence.Signal.SMB),
            Map.entry(3389, HostEvidence.Signal.RDP), Map.entry(548, HostEvidence.Signal.AFP), Map.entry(8008, HostEvidence.Signal.CAST),
            Map.entry(8009, HostEvidence.Signal.CAST), Map.entry(8060, HostEvidence.Signal.ROKU), Map.entry(7000, HostEvidence.Signal.AIRPLAY),
            Map.entry(62078, HostEvidence.Signal.IOS));
    // SERVICIOS mDNS DE IMPRESION Y ESCANEO QUE SE PREGUNTAN AL EQUIPO Y LA SEÑAL DE CADA UNO
    private static final Map<String, HostEvidence.Signal> MDNS_SERVICES = Map.of("_ipp._tcp.local.", HostEvidence.Signal.IPP,
            "_ipps._tcp.local.", HostEvidence.Signal.IPP, "_printer._tcp.local.", HostEvidence.Signal.LPD,
            "_pdl-datastream._tcp.local.", HostEvidence.Signal.RAW, "_uscan._tcp.local.", HostEvidence.Signal.ESCL,
            "_uscans._tcp.local.", HostEvidence.Signal.ESCL, "_scanner._tcp.local.", HostEvidence.Signal.SCANNER);
    // CODIFICACION IPP (RFC 8010): RESPUESTA ACOTADA EN VALORES Y TEXTO DE CADA VALOR
    private static final int IPP_VALUES = 1_024, IPP_TEXT = 256;
    // SUJETOS DE RELLENO DE OPENSSL Y CA PUBLICAS: NUNCA NOMBRAN AL EQUIPO NI A SU FABRICANTE
    private static final Set<String> CERTIFICATE_NOISE = Set.of("internet widgits pty ltd", "default company ltd", "some-state",
            "localhost", "localhost.localdomain", "example.com", "example", "unknown", "none", "n/a", "self-signed", "selfsigned",
            "let's encrypt", "digicert inc", "sectigo limited", "globalsign nv-sa", "zerossl", "cloudflare, inc.");
    // SOLO LEE LA CADENA QUE PRESENTA EL EQUIPO: NO CONFIA EN ELLA NI ENVIA NADA TRAS EL SALUDO
    private static final SSLSocketFactory CAPTURE_TLS = captureFactory();
    // OID SNMP: sysDescr, sysName, TIPO Y DESCRIPCION DEL PRIMER DISPOSITIVO (HOST-RESOURCES) Y NOMBRE DE IMPRESORA
    private static final List<String> OIDS = List.of("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0",
            "1.3.6.1.2.1.25.3.2.1.2.1", "1.3.6.1.2.1.25.3.2.1.3.1", "1.3.6.1.2.1.43.5.1.1.16.1");
    private ServiceProbe() {}

    /** Identidad de interfaz anunciada por el agente SNMP: MAC y direcciones. */
    public record InterfaceIdentity(Mac mac, List<Ip> addresses) {
        public static final InterfaceIdentity NONE = new InterfaceIdentity(null, List.of());
        /** Copia la lista de direcciones para que el registro sea inmutable. */
        public InterfaceIdentity { addresses = List.copyOf(addresses); }
    }
    record SnmpValue(int tag, byte[] bytes) {}
    @FunctionalInterface
    interface SnmpQuery { byte[] query(byte[] request) throws IOException, InterruptedException; }
    // RESPUESTA IPP DECODIFICADA: VERSION, ESTADO Y VALORES POR ATRIBUTO (TEXTO, Integer O Boolean). LAS COLECCIONES SE OMITEN
    record Ipp(int version, int status, Map<String, List<Object>> attributes) {
        String text(String name) {
            List<Object> values = attributes.getOrDefault(name, List.of());
            return values.isEmpty() || !(values.getFirst() instanceof String text) ? "" : text;
        }
    }
    // SALUDO TLS LEIDO SIN VALIDAR: PROTOCOLO NEGOCIADO Y CERTIFICADO DE HOJA
    record Tls(String protocol, X509Certificate leaf) {}

    /** Devuelve la identidad de interfaz que el equipo anuncia para la IP según la IP-MIB. */
    public static InterfaceIdentity interfaceIdentity(Ip ip, Ip source, int ifIndex, int timeout) {
        if (ip == null || source == null || ip.v6() != source.v6()) return InterfaceIdentity.NONE;
        InetAddress target = ip.zoned(ifIndex).inet(), origin = source.zoned(ifIndex).inet();
        String column = "1.3.6.1.2.1.4.34.1.3";
        // IP-MIB INDEXA ipAddressIfIndex POR FAMILIA (1 = IPV4, 2 = IPV6), LONGITUD Y CADA OCTETO DE LA DIRECCION
        StringBuilder instance = new StringBuilder(column).append(ip.v6() ? ".2.16" : ".1.4");
        for (byte octet: ip.bytes()) instance.append('.').append(octet & 255);
        List<String> indices = new ArrayList<>(List.of(instance.toString()));
        if (!ip.v6()) indices.add("1.3.6.1.2.1.4.20.1.2." + ip.text());
        long deadline = System.nanoTime() + Math.max(1, timeout) * 1_000_000L;
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, origin, new InetSocketAddress(target, 161))) {
            return interfaceIdentity(indices, column, snmpSocket(socket, deadline), deadline);
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (IOException | IllegalArgumentException unavailable) { /* EL EQUIPO PUEDE NO PUBLICAR IP-MIB O IF-MIB. */ }
        return InterfaceIdentity.NONE;
    }

    static InterfaceIdentity interfaceIdentity(List<String> indices, String column, SnmpQuery query, long deadline)
            throws IOException, InterruptedException {
        Map<String, SnmpValue> mapping = snmpExchange(query, indices, 0xA0);
        int remoteIndex = 0;
        for (String index: indices) {
            SnmpValue value = mapping.get(index);
            if (value != null && value.tag() == 2) remoteIndex = integer(ByteBuffer.wrap(value.bytes()));
            if (remoteIndex > 0) break;
        }
        if (remoteIndex <= 0) return InterfaceIdentity.NONE;
        // ifPhysAddress DE ESA INTERFAZ (IF-MIB) ES SU MAC; DESPUES GETNEXT RECORRE LAS IPV6 DE LA TABLA EN ORDEN
        String physical = "1.3.6.1.2.1.2.2.1.6." + remoteIndex;
        SnmpValue value = snmpExchange(query, List.of(physical), 0xA0).get(physical);
        Mac mac = value != null && value.tag() == 4 && value.bytes().length == 6 ? Mac.of(value.bytes()) : null;
        List<Ip> addresses = new ArrayList<>();
        String cursor = column + ".2";
        // SOLO SE ASOCIAN DIRECCIONES DEL MISMO ifIndex REMOTO; SE ACOTAN EL TIEMPO Y LAS FILAS.
        for (int row = 0; row < 32 && System.nanoTime() < deadline; row++) {
            Map<String, SnmpValue> next = snmpExchange(query, List.of(cursor), 0xA1);
            if (next.size() != 1) break;
            var entry = next.entrySet().iterator().next();
            if (!entry.getKey().startsWith(column + ".2.16.") || entry.getKey().equals(cursor)) break;
            cursor = entry.getKey();
            if (entry.getValue().tag() != 2 || integer(ByteBuffer.wrap(entry.getValue().bytes())) != remoteIndex) continue;
            String[] bytes = cursor.substring((column + ".2.16.").length()).split("\\.");
            if (bytes.length != 16) continue;
            byte[] raw = new byte[16];
            boolean valid = true;
            for (int i = 0; i < raw.length; i++) { int octet = Integer.parseInt(bytes[i]); if (octet < 0 || octet > 255) valid = false; raw[i] = (byte) octet; }
            Ip address = Ip.of(raw);
            Ip.Scope scope = address.scope();
            if (valid && scope != Ip.Scope.UNSPECIFIED && scope != Ip.Scope.MULTICAST && scope != Ip.Scope.LOOPBACK
                    && scope != Ip.Scope.LINK) addresses.add(address);
        }
        return new InterfaceIdentity(mac != null && mac.unicast() ? mac : null, addresses);
    }

    // UNA PETICION SNMP (0xA0 GET, 0xA1 GETNEXT) CON ID ALEATORIO. LA RESPUESTA DEBE TRAER ESE ID Y ERROR 0
    static Map<String, SnmpValue> snmpExchange(SnmpQuery query, List<String> oids, int operation)
            throws IOException, InterruptedException {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        int id = ThreadLocalRandom.current().nextInt(1, Integer.MAX_VALUE);
        return snmpValues(query.query(snmpRequest(id, oids, operation)), id);
    }

    // CADA CONSULTA ENVIA UN DATAGRAMA Y ESPERA SU RESPUESTA DENTRO DEL PLAZO COMUN. null SI NO LLEGA
    static SnmpQuery snmpSocket(InterfaceDatagram socket, long deadline) {
        return request -> {
            if (Thread.currentThread().isInterrupted() || System.nanoTime() >= deadline) return null;
            socket.send(request);
            while (System.nanoTime() < deadline && !Thread.currentThread().isInterrupted()) {
                byte[] bytes = socket.receive();
                if (bytes != null) return bytes;
                Thread.sleep(5);
            }
            return null;
        };
    }

    /** Consulta los servicios del equipo y devuelve lo que anuncia, o {@code ServiceInfo.NONE} si el destino no es consultable. */
    public static ServiceInfo inspect(Ip ip, Ip source, int ifIndex) {
        if (ip == null || source == null || ip.v6() != source.v6() || ip.scope() == Ip.Scope.MULTICAST
                || ip.scope() == Ip.Scope.UNSPECIFIED) return ServiceInfo.NONE;
        InetAddress target = ip.zoned(ifIndex).inet(), local = source.zoned(ifIndex).inet();
        int timeout = LAN.serviceMs;
        // SNMP, mDNS, IPP Y TITULO WEB CORREN EN EL ABANICO COMPARTIDO; LOS PUERTOS SE PRUEBAN AQUI CON UN SOLO SELECTOR.
        // SALIR DE AQUI CANCELA LAS SONDAS QUE SIGAN EN CURSO
        ExecutorService workers = Threads.fanout();
        List<Future<?>> launched = new ArrayList<>();
        try {
            Future<ServiceInfo> snmp = workers.submit(() -> snmp(target, local, ifIndex, timeout));
            Future<ServiceInfo> mdns = workers.submit(() -> mdns(target, local, ifIndex, timeout));
            launched.add(snmp);
            launched.add(mdns);
            // NETBIOS SOLO EXISTE EN IPV4 INTERNA. LA CONSULTA SE COMPARTE CON LA DEL NOMBRE (MISMA CLAVE Y PLAZO)
            Future<LanName.Identity> netbios = ip.v6() || !ip.scope().internal() ? null
                    : workers.submit(() -> LanName.nodeStatus(ip, source, ifIndex, LAN.nameMs));
            if (netbios != null) launched.add(netbios);
            int[] probed = IntStream.concat(Arrays.stream(PORTS), SERVICE_PORTS.keySet().stream().mapToInt(Integer::intValue)).distinct().toArray();
            List<Integer> answered = Topology.openPorts(local, target, probed, timeout, false), open = new ArrayList<>();
            for (int port: PORTS) if (answered.contains(port)) open.add(port);
            Set<HostEvidence.Signal> signals = EnumSet.noneOf(HostEvidence.Signal.class);
            for (int port: answered) if (SERVICE_PORTS.containsKey(port)) signals.add(SERVICE_PORTS.get(port));
            List<String> portals = new ArrayList<>();
            for (int port: open) if (port != 631) portals.add(portal(ip, port));
            // EL CERTIFICADO DE UN PORTAL HTTPS NOMBRA AL EQUIPO Y A SU FABRICANTE (PROXMOX, iDRAC, NAS, CAMARAS) AUNQUE
            // NO HAYA MAC NI SNMP: UNICA IDENTIDAD DE MUCHOS EQUIPOS DETRAS DE UNA VPN
            List<Future<ServiceInfo>> certificates = new ArrayList<>();
            for (int port: open) if (TLS_PORTS.contains(port)) {
                Future<ServiceInfo> certificate = workers.submit(() -> certificate(local, target, port, timeout));
                certificates.add(certificate);
                launched.add(certificate);
            }
            Future<ServiceInfo> ipp = open.contains(631) ? workers.submit(() -> {
                for (String path: List.of("/ipp/print", "/")) {
                    try {
                        URI uri = URI.create("http://" + host(ip) + ":631" + path);
                        byte[] response = Http.bytes(Http.request(uri).timeout(Duration.ofMillis(timeout))
                                .header("Content-Type", "application/ipp").POST(HttpRequest.BodyPublishers.noBody()).build(),
                                local, target, ippRequest(ip, path), BODY_LIMIT).body();
                        ServiceInfo found = ippInfo(response);
                        if (found.printer()) return found;
                    } catch (IOException failure) { /* OTRO RECURSO IPP PUEDE ESTAR PUBLICADO EN EL MISMO SERVIDOR. */ }
                }
                return ServiceInfo.NONE;
            }) : null;
            if (ipp != null) launched.add(ipp);
            Future<String> title = workers.submit(() -> landing(ip, local, target, portals, timeout));
            launched.add(title);
            ServiceInfo found = service(snmp, timeout + 500L).merge(service(mdns, timeout + 500L));
            // EL CERTIFICADO VA DEBAJO DE SNMP Y mDNS: UN NOMBRE ANUNCIADO POR EL PROPIO SISTEMA PESA MAS QUE UN CN
            for (Future<ServiceInfo> certificate: certificates) found = service(certificate, timeout + 500L).merge(found);
            if (ipp != null) found = found.merge(service(ipp, 2L * timeout + 500));
            String landing = "";
            try { landing = title.get(2L * timeout + 500, TimeUnit.MILLISECONDS); }
            catch (ExecutionException | TimeoutException failed) { title.cancel(true); }
            if (!landing.isBlank()) {
                boolean printer = DeviceKind.classify(null, landing, false) == DeviceKind.PRINTER;
                found = found.merge(new ServiceInfo(found.name().isBlank() ? landing : "", "",
                        printer && found.model().isBlank() ? landing : "", vendor(landing), printer, List.of(), "HTTP"));
            }
            List<String> origins = new ArrayList<>();
            if (!found.source().isEmpty()) origins.add(found.source());
            if (!signals.isEmpty()) origins.add("TCP");
            LanName.Identity node = LanName.Identity.NONE;
            if (netbios != null) {
                try { node = netbios.get(LAN.nameMs + 500L, TimeUnit.MILLISECONDS); }
                catch (ExecutionException | TimeoutException silent) { netbios.cancel(true); }
            }
            // UNA RESPUESTA NBSTAT ES UNA PILA NETBIOS (WINDOWS, SAMBA O IMPRESORA). EL SUFIJO 0x20 COMPARTE POR SMB
            if (!node.equals(LanName.Identity.NONE)) {
                signals.add(HostEvidence.Signal.NETBIOS);
                if (node.server()) signals.add(HostEvidence.Signal.SMB);
                origins.add("NBNS");
            }
            signals.addAll(found.signals());
            return new ServiceInfo(found.name(), found.hostname(), found.model(), found.vendor(), found.printer(), portals,
                    String.join("+", origins), signals);
        } catch (InterruptedException | CancellationException failure) {
            Thread.currentThread().interrupt();
            return ServiceInfo.NONE;
        } finally {
            for (Future<?> pending: launched) pending.cancel(true);
        }
    }

    // CADA PROTOCOLO APORTA EVIDENCIA INDEPENDIENTE; UN SERVICIO SILENCIOSO NO DESCARTA LOS QUE RESPONDIERON.
    private static ServiceInfo service(Future<ServiceInfo> pending, long timeout) throws InterruptedException {
        try { return pending.get(timeout, TimeUnit.MILLISECONDS); }
        catch (ExecutionException | TimeoutException failed) { pending.cancel(true); return ServiceInfo.NONE; }
    }

    /** Devuelve la URL del portal del equipo para el puerto, o vacío si el puerto no es de portal. */
    public static String portal(Ip ip, int port) {
        if (ip == null || Arrays.stream(PORTS).noneMatch(value -> value == port)) return "";
        boolean secure = port == 443 || port == 8006 || port == 5001 || port == 8081 || port == 8001;
        return (secure ? "https://" : "http://") + host(ip) + (port == 80 || port == 443 ? "" : ":" + port) + '/';
    }

    // SOLO SIGUE REDIRECCIONES DEL MISMO EQUIPO HACIA PUERTOS YA OBSERVADOS; RESPETA CERTIFICADOS HTTPS.
    private static String landing(Ip ip, InetAddress local, InetAddress target, List<String> portals, int timeout)
            throws InterruptedException {
        long deadline = System.nanoTime() + 2L * timeout * 1_000_000L;
        for (String portal: portals) {
            URI uri = URI.create(portal);
            for (int redirects = 0; redirects < 3; redirects++) {
                long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                if (remaining < 1) return "";
                try {
                    Http.Response<byte[]> response = Http.bytes(Http.request(uri).timeout(Duration.ofMillis(Math.min(timeout, remaining))).GET().build(),
                            local, target, null, BODY_LIMIT);
                    if (response.statusCode() >= 300 && response.statusCode() < 400) {
                        String location = response.headers().firstValue("Location").orElse("");
                        if (location.isBlank()) break;
                        URI next = uri.resolve(location);
                        int port = next.getPort() > 0 ? next.getPort() : "https".equals(next.getScheme()) ? 443 : 80;
                        String host = next.getHost() == null ? "" : next.getHost().replaceAll("^\\[|]$", "");
                        if (next.getUserInfo() != null || !ip.same(Ip.parse(host))
                                || !portals.contains(portal(ip, port))) break;
                        uri = next;
                        continue;
                    }
                    String title = Topology.titleFromLanding(new String(response.body(), StandardCharsets.UTF_8));
                    if (!title.isBlank()) return title;
                    break;
                } catch (IOException | IllegalArgumentException failed) { break; }
            }
        }
        return "";
    }

    private static String host(Ip ip) {
        return ip.v6() ? "[" + ip.unzoned().text() + "]" : ip.text();
    }

    static byte[] ippRequest(Ip ip, String path) throws IOException {
        return ippRequest("ipp://" + host(ip) + path, 0x0101,
                List.of("printer-name", "printer-make-and-model", "printer-info", "printer-uri-supported", "printer-more-info"));
    }

    // GET-PRINTER-ATTRIBUTES (0x000B, RFC 8011 4.2.5): CHARSET Y IDIOMA PRIMERO, LUEGO printer-uri Y LOS ATRIBUTOS PEDIDOS.
    // LOS VALORES ADICIONALES DE UN ATRIBUTO LLEVAN NOMBRE VACIO (RFC 8010 3.1.5)
    static byte[] ippRequest(String printerUri, int version, List<String> attributes) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeShort(version);
        out.writeShort(0x000B);
        out.writeInt(1);
        out.writeByte(1);
        for (var item: List.of(Map.entry("attributes-charset", "utf-8"), Map.entry("attributes-natural-language", "en"),
                Map.entry("printer-uri", printerUri))) {
            out.writeByte(item.getKey().equals("attributes-charset") ? 0x47 : item.getKey().equals("printer-uri") ? 0x45 : 0x48);
            byte[] name = item.getKey().getBytes(StandardCharsets.UTF_8), value = item.getValue().getBytes(StandardCharsets.UTF_8);
            out.writeShort(name.length); out.write(name); out.writeShort(value.length); out.write(value);
        }
        String key = "requested-attributes";
        for (String attribute: attributes) {
            byte[] name = key.getBytes(StandardCharsets.UTF_8), value = attribute.getBytes(StandardCharsets.UTF_8);
            out.writeByte(0x44); out.writeShort(name.length); out.write(name); out.writeShort(value.length); out.write(value);
            key = "";
        }
        out.writeByte(3);
        return bytes.toByteArray();
    }

    // RESPUESTA IPP: VERSION(2) ESTADO(2) ID(4) Y GRUPOS. UN TAG < 0x10 DELIMITA GRUPO Y 0x03 CIERRA. CADA VALOR ES
    // TAG, NOMBRE(LARGO+BYTES) Y VALOR(LARGO+BYTES). LAS COLECCIONES (0x34..0x37) SE SALTAN CONTANDO SU PROFUNDIDAD
    static Ipp ipp(byte[] bytes) {
        if (bytes == null || bytes.length < 9 || bytes.length > BODY_LIMIT) return null;
        ByteBuffer input = ByteBuffer.wrap(bytes);
        int version = input.getShort() & 0xFFFF;
        if ((version >>> 8) < 1 || (version >>> 8) > 2 || (version & 255) > 2) return null;
        int status = input.getShort() & 0xFFFF;
        if (input.getInt() != 1) return null;
        Map<String, List<Object>> attributes = new LinkedHashMap<>();
        String name = "";
        int depth = 0, values = 0;
        try {
            while (input.hasRemaining()) {
                int tag = input.get() & 255;
                if (tag == 3) return new Ipp(version, status, attributes);
                if (tag < 0x10) { name = ""; continue; }
                if (tag == 0x7F) return null;
                byte[] label = new byte[input.getShort() & 0xFFFF]; input.get(label);
                byte[] value = new byte[input.getShort() & 0xFFFF]; input.get(value);
                if (tag == 0x34) {
                    if (depth++ == 0 && label.length > 0) name = new String(label, StandardCharsets.UTF_8);
                    continue;
                }
                if (tag == 0x37) { depth = Math.max(0, depth - 1); continue; }
                if (depth > 0) continue;
                if (label.length > 0) name = new String(label, StandardCharsets.UTF_8);
                if (name.isEmpty() || ++values > IPP_VALUES) continue;
                // ENTERO Y ENUM DE 4 BYTES CON SIGNO, BOOLEANO DE 1 BYTE, TEXTO CON IDIOMA (LARGO+IDIOMA, LARGO+TEXTO) Y TEXTOS
                Object decoded = switch (tag) {
                    case 0x21, 0x23 -> value.length == 4 ? ByteBuffer.wrap(value).getInt() : null;
                    case 0x22 -> value.length == 1 ? value[0] != 0 : null;
                    case 0x35, 0x36 -> {
                        ByteBuffer pair = ByteBuffer.wrap(value);
                        pair.position(2 + (pair.getShort() & 0xFFFF));
                        byte[] text = new byte[pair.getShort() & 0xFFFF]; pair.get(text);
                        yield ippText(text);
                    }
                    case 0x30, 0x41, 0x42, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49 -> ippText(value);
                    default -> null;
                };
                if (decoded != null) attributes.computeIfAbsent(name, ignored -> new ArrayList<>()).add(decoded);
            }
        } catch (RuntimeException malformed) { return null; }
        return null;
    }

    // TEXTO ANUNCIADO POR LA IMPRESORA: SIN CONTROLES NI FORMATO Y ACOTADO
    private static String ippText(byte[] value) {
        return Text.clean(new String(value, StandardCharsets.UTF_8), IPP_TEXT);
    }

    static ServiceInfo ippInfo(byte[] bytes) {
        Ipp reply = ipp(bytes);
        if (reply == null || reply.status() > 0x00FF) return ServiceInfo.NONE;
        String model = reply.text("printer-make-and-model"), label = reply.text("printer-name");
        if (model.isBlank() && label.isBlank()) return ServiceInfo.NONE;
        String hostname = "";
        for (String key: List.of("printer-uri-supported", "printer-more-info")) {
            try {
                String host = URI.create(reply.text(key)).getHost();
                // UN HOST ENTRE CORCHETES ES UNA IPV6 LITERAL EN LA URI, NO UN NOMBRE
                if (host != null && !host.startsWith("[") && Ip.parse(host) == null && !"localhost".equalsIgnoreCase(host)) { hostname = host; break; }
            } catch (IllegalArgumentException invalid) { /* UNA URI ANUNCIADA INVALIDA NO BORRA EL MODELO DE IMPRESORA. */ }
        }
        return new ServiceInfo(label, hostname, model, vendor(model), true, List.of(), "IPP");
    }

    private static ServiceInfo snmp(InetAddress target, InetAddress source, int ifIndex, int timeout) {
        int id = ThreadLocalRandom.current().nextInt(1, Integer.MAX_VALUE);
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, source, new InetSocketAddress(target, 161))) {
            socket.send(snmpRequest(id));
            long deadline = System.nanoTime() + timeout * 1_000_000L;
            while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline) {
                byte[] reply = socket.receive();
                if (reply != null) return snmpInfo(reply, id);
                Thread.sleep(10);
            }
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (IOException failure) { /* SNMP DESHABILITADO NO INVALIDA LAS OTRAS FUENTES DE IDENTIDAD. */ }
        return ServiceInfo.NONE;
    }

    // CONSULTA mDNS UNICAST (RFC 6762): EL EQUIPO RESPONDE DIRECTO DESDE EL MISMO PUERTO DEL GRUPO MULTICAST
    private static ServiceInfo mdns(InetAddress target, InetAddress source, int ifIndex, int timeout) {
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, source, new InetSocketAddress(target, Endpoint.MDNS_V4.port()))) {
            Message query = new Message(0);
            for (String service: MDNS_SERVICES.keySet())
                query.addRecord(Record.newRecord(Name.fromString(service), Type.PTR, DClass.IN | 0x8000), Section.QUESTION);
            socket.send(query.toWire());
            long deadline = System.nanoTime() + timeout * 1_000_000L;
            ServiceInfo found = ServiceInfo.NONE;
            while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline) {
                byte[] bytes = socket.receive();
                if (bytes == null) { Thread.sleep(10); continue; }
                found = found.merge(mdnsInfo(new Message(bytes)));
                if (found.printer() && !found.model().isBlank()) return found;
            }
            return found;
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (IOException failure) { /* EL MULTICAST PUEDE ESTAR FILTRADO POR EL TUNEL. */ }
        return ServiceInfo.NONE;
    }

    // UN SERVICIO DE IMPRESION ANUNCIADO MARCA IMPRESORA. UNO DE ESCANEO SOLO APORTA SU SEÑAL Y SU MODELO
    static ServiceInfo mdnsInfo(Message response) {
        String model = "", name = "", hostname = "", vendor = "";
        boolean printer = false;
        Set<HostEvidence.Signal> signals = EnumSet.noneOf(HostEvidence.Signal.class);
        for (int section = Section.ANSWER; section <= Section.ADDITIONAL; section++) {
            for (Record record: response.getSection(section)) {
                String owner = record.getName().toString().toLowerCase(Locale.ROOT);
                HostEvidence.Signal signal = null;
                for (var service: MDNS_SERVICES.entrySet()) if (owner.endsWith(service.getKey())) signal = service.getValue();
                if (signal == null) continue;
                signals.add(signal);
                printer |= signal == HostEvidence.Signal.IPP || signal == HostEvidence.Signal.LPD || signal == HostEvidence.Signal.RAW;
                if (record instanceof SRVRecord service) hostname = service.getTarget().toString(true);
                if (record instanceof TXTRecord text) for (String field: text.getStrings()) {
                    int equal = field.indexOf('=');
                    if (equal < 1) continue;
                    String key = field.substring(0, equal).toLowerCase(Locale.ROOT), value = field.substring(equal + 1).strip();
                    if (key.equals("ty") || model.isBlank() && (key.equals("usb_mdl") || key.equals("product"))) model = value;
                    else if (key.equals("usb_mfg")) vendor = value;
                    else if (key.equals("note")) name = value;
                }
            }
        }
        if (signals.isEmpty()) return ServiceInfo.NONE;
        return new ServiceInfo(name, hostname, model, vendor.isBlank() ? vendor(model) : vendor, printer, List.of(), "mDNS", signals);
    }

    static byte[] snmpRequest(int id) throws IOException {
        return snmpRequest(id, OIDS, 0xA0);
    }

    // MENSAJE SNMP EN BER: SECUENCIA(0x30){VERSION 1 = SNMPv2c, COMUNIDAD "public", PDU}. LA PDU 0xA0 ES GET Y 0xA1
    // GETNEXT; LLEVA ID, ERROR 0, INDICE 0 Y LAS VARIABLES, CADA UNA SECUENCIA{OID(0x06), NULL(0x05) PORQUE SE PIDE}
    private static byte[] snmpRequest(int id, List<String> oids, int operation) throws IOException {
        ByteArrayOutputStream bindings = new ByteArrayOutputStream();
        for (String oid: oids) bindings.write(tlv(0x30, join(tlv(6, oid(oid)), tlv(5, new byte[0]))));
        return tlv(0x30, join(tlv(2, new byte[]{1}), tlv(4, "public".getBytes(StandardCharsets.US_ASCII)),
                tlv(operation, join(tlv(2, ByteBuffer.allocate(4).putInt(id).array()), tlv(2, new byte[]{0}),
                        tlv(2, new byte[]{0}), tlv(0x30, bindings.toByteArray())))));
    }

    static ServiceInfo snmpInfo(byte[] bytes, int id) {
        Map<String, String> values = new LinkedHashMap<>();
        for (var entry: snmpValues(bytes, id).entrySet()) {
            SnmpValue value = entry.getValue();
            if (value.tag() == 4) values.put(entry.getKey(), new String(value.bytes(), StandardCharsets.UTF_8));
            else if (value.tag() == 6) {
                try { values.put(entry.getKey(), oidText(value.bytes())); }
                catch (IllegalArgumentException invalid) { return ServiceInfo.NONE; }
            }
        }
        if (values.isEmpty()) return ServiceInfo.NONE;
        String description = values.getOrDefault(OIDS.get(0), ""), model = values.getOrDefault(OIDS.get(3), description);
        String hostname = values.getOrDefault(OIDS.get(1), ""), name = values.getOrDefault(OIDS.get(4), "");
        boolean printer = "1.3.6.1.2.1.25.3.1.5".equals(values.get(OIDS.get(2))) || !name.isBlank()
                || DeviceKind.classify(null, model, false) == DeviceKind.PRINTER;
        return new ServiceInfo(name, hostname, model, vendor(model + ' ' + description), printer, List.of(), "SNMP");
    }

    private static Map<String, SnmpValue> snmpValues(byte[] bytes, int id) {
        if (bytes == null || bytes.length > BODY_LIMIT) return Map.of();
        try {
            // LA RESPUESTA REPITE LA FORMA DE LA PETICION CON PDU 0xA2 (GET-RESPONSE): VERSION Y COMUNIDAD SE SALTAN, EL ID
            // DEBE SER EL NUESTRO Y EL ERROR 0; CADA VARIABLE TRAE SU OID Y EL VALOR CON SU PROPIO TIPO (TAG)
            ByteBuffer message = read(ByteBuffer.wrap(bytes), 0x30);
            integer(read(message, 2)); read(message, 4);
            ByteBuffer response = read(message, 0xA2);
            if (integer(read(response, 2)) != id || integer(read(response, 2)) != 0) return Map.of();
            integer(read(response, 2));
            ByteBuffer bindings = read(response, 0x30);
            Map<String, SnmpValue> values = new LinkedHashMap<>();
            while (bindings.hasRemaining() && values.size() < 64) {
                ByteBuffer binding = read(bindings, 0x30), key = read(binding, 6);
                byte[] oid = new byte[key.remaining()]; key.get(oid);
                String name = oidText(oid);
                int tag = binding.get(binding.position()) & 255;
                ByteBuffer value = read(binding, tag);
                byte[] data = new byte[value.remaining()]; value.get(data);
                values.put(name, new SnmpValue(tag, data));
            }
            return values;
        } catch (RuntimeException malformed) { return Map.of(); }
    }

    // OID EN BER: LOS DOS PRIMEROS NUMEROS VAN JUNTOS EN UN BYTE (40*X+Y) Y CADA OTRO EN BASE 128, 7 BITS POR BYTE
    // DEL MAS ALTO AL MAS BAJO; EL BIT 0x80 MARCA "SIGUE OTRO BYTE" Y SOLO EL ULTIMO BYTE DEL NUMERO LO LLEVA EN 0
    private static byte[] oid(String value) {
        String[] parts = value.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]));
        for (int index = 2; index < parts.length; index++) {
            int number = Integer.parseInt(parts[index]);
            int shift = 0;
            while ((number >>> (shift + 7)) != 0) shift += 7;
            for (; shift > 0; shift -= 7) out.write(((number >>> shift) & 127) | 128);
            out.write(number & 127);
        }
        return out.toByteArray();
    }

    // INVERSO DE oid(): ACUMULA 7 BITS POR BYTE HASTA UNO SIN EL BIT 0x80, QUE CIERRA CADA NUMERO DEL OID
    private static String oidText(byte[] bytes) {
        if (bytes.length == 0) throw new IllegalArgumentException("Empty OID");
        StringBuilder value = new StringBuilder((bytes[0] & 255) / 40 + "." + (bytes[0] & 255) % 40);
        long part = 0;
        for (int index = 1; index < bytes.length; index++) {
            part = part * 128 + (bytes[index] & 127);
            if (part > Integer.MAX_VALUE) throw new IllegalArgumentException("OID overflow");
            if ((bytes[index] & 128) == 0) { value.append('.').append(part); part = 0; }
        }
        if ((bytes[bytes.length - 1] & 128) != 0) throw new IllegalArgumentException("Incomplete OID");
        return value.toString();
    }

    private static byte[] join(byte[]... values) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] value: values) out.write(value);
        return out.toByteArray();
    }

    // BER ES TIPO-LONGITUD-VALOR: UN BYTE DE TIPO, LA LONGITUD EN UN BYTE SI ES < 128 O 0x82 SEGUIDO DE DOS BYTES, Y EL
    // VALOR. TIPOS USADOS: 0x02 ENTERO, 0x04 TEXTO, 0x05 NULL, 0x06 OID, 0x30 SECUENCIA
    private static byte[] tlv(int tag, byte[] value) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (value.length < 128) out.write(value.length);
        else { out.write(0x82); out.write(value.length >>> 8); out.write(value.length & 255); }
        out.write(value);
        return out.toByteArray();
    }

    // LEE UN TLV DEL TIPO ESPERADO Y DEVUELVE SOLO SU VALOR; UNA LONGITUD >= 0x80 INDICA CUANTOS BYTES LA CODIFICAN
    private static ByteBuffer read(ByteBuffer input, int tag) {
        if ((input.get() & 255) != tag) throw new IllegalArgumentException("BER tag");
        int length = input.get() & 255;
        if (length >= 128) {
            int count = length & 127;
            if (count < 1 || count > 2) throw new IllegalArgumentException("BER length");
            length = 0;
            for (int index = 0; index < count; index++) length = length * 256 + (input.get() & 255);
        }
        if (length > input.remaining()) throw new IllegalArgumentException("Truncated BER");
        ByteBuffer value = input.slice(input.position(), length);
        input.position(input.position() + length);
        return value;
    }

    private static int integer(ByteBuffer value) {
        if (value.remaining() < 1 || value.remaining() > 4) throw new IllegalArgumentException("BER integer");
        int number = 0;
        while (value.hasRemaining()) number = number * 256 + (value.get() & 255);
        return number;
    }

    // SALUDO TLS SIN VALIDAR NI SNI (IP LITERAL) PARA LEER EL CERTIFICADO DE HOJA; SE CIERRA SIN ENVIAR DATOS
    private static ServiceInfo certificate(InetAddress source, InetAddress target, int port, int timeout) {
        try {
            Tls tls = handshake(source, target, port, timeout);
            return tls.leaf() == null ? ServiceInfo.NONE : certificateInfo(tls.leaf());
        } catch (IOException | RuntimeException unavailable) { /* UN PORTAL SIN TLS LEGIBLE NO INVALIDA LAS OTRAS FUENTES. */ }
        return ServiceInfo.NONE;
    }

    // SALUDO DE CAPTURA: SOLO LEE PROTOCOLO Y CERTIFICADO, NO CONFIA EN ELLOS Y CIERRA SIN ENVIAR DATOS DE APLICACION
    static Tls handshake(InetAddress source, InetAddress target, int port, int timeout) throws IOException {
        if (CAPTURE_TLS == null) throw new IOException("TLS capture context unavailable");
        try (Socket plain = new Socket()) {
            if (source != null) plain.bind(new InetSocketAddress(source, 0));
            plain.connect(new InetSocketAddress(target, port), timeout);
            plain.setSoTimeout(timeout);
            try (SSLSocket secure = (SSLSocket) CAPTURE_TLS.createSocket(plain, target.getHostAddress(), port, true)) {
                secure.setSoTimeout(timeout);
                secure.startHandshake();
                Certificate[] chain = secure.getSession().getPeerCertificates();
                return new Tls(secure.getSession().getProtocol(), chain.length > 0 && chain[0] instanceof X509Certificate leaf ? leaf : null);
            }
        }
    }

    // SUJETO: O NOMBRA AL FABRICANTE Y CN AL EQUIPO; EN UN AUTOFIRMADO SIN O VALE EL DEL EMISOR, NUNCA EL DE UNA CA PUBLICA
    static ServiceInfo certificateInfo(X509Certificate leaf) {
        Map<String, String> subject = rdns(leaf.getSubjectX500Principal()), issuer = rdns(leaf.getIssuerX500Principal());
        boolean selfSigned = leaf.getSubjectX500Principal().equals(leaf.getIssuerX500Principal());
        String vendor = useful(subject.get("O")) ? subject.get("O") : selfSigned && useful(issuer.get("O")) ? issuer.get("O") : "";
        String cn = subject.getOrDefault("CN", "");
        // UN CN QUE REPITE AL FABRICANTE O ES UNA IP NO NOMBRA AL EQUIPO; UNO CON FORMA DE HOST SIRVE TAMBIEN COMO HOST
        boolean named = useful(cn) && Ip.parse(cn) == null && !cn.equalsIgnoreCase(vendor) && cn.length() <= 64;
        if (vendor.isEmpty() && !named) return ServiceInfo.NONE;
        String hostname = named && cn.matches("[A-Za-z0-9._-]+") ? cn : "";
        return new ServiceInfo(named ? cn : "", hostname, "", vendor, false, List.of(), "TLS");
    }

    private static boolean useful(String value) {
        return value != null && !value.isBlank() && !CERTIFICATE_NOISE.contains(value.trim().toLowerCase(Locale.ROOT));
    }

    private static Map<String, String> rdns(X500Principal principal) {
        Map<String, String> out = new LinkedHashMap<>();
        try {
            for (Rdn rdn: new LdapName(principal.getName(X500Principal.RFC2253)).getRdns())
                out.putIfAbsent(rdn.getType().toUpperCase(Locale.ROOT), String.valueOf(rdn.getValue()).strip());
        } catch (RuntimeException | InvalidNameException malformed) { /* UN SUJETO ILEGIBLE NO APORTA IDENTIDAD. */ }
        return out;
    }

    private static SSLSocketFactory captureFactory() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            return context.getSocketFactory();
        } catch (GeneralSecurityException unavailable) {
            return null;
        }
    }

    static String vendor(String model) {
        String value = model.toLowerCase(Locale.ROOT);
        if (value.contains("hewlett") || value.startsWith("hp ") || value.contains("laserjet")) return "HP";
        for (String vendor: List.of("Brother", "Lexmark", "Epson", "Canon", "Kyocera", "Xerox", "Ricoh", "Samsung"))
            if (value.contains(vendor.toLowerCase(Locale.ROOT))) return vendor;
        return "";
    }
}
