package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Xml;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Descubrimiento SSDP (UPnP) en la red local: M-SEARCH multicast desde un origen IPv4 elegido y lectura acotada de la
 * descripción del equipo que responde. Solo consulta equipos privados de la misma red que el origen.
 */
public final class Ssdp {
    // M-SEARCH: DOS ENVIOS SEPARADOS, TTL CORTO Y COTAS DE RESPUESTAS, DATAGRAMAS Y CABECERAS
    private static final int MAX_REPLIES = 64, MAX_DATAGRAMS = 512, MAX_HEADERS = 32, DATAGRAM_BYTES = 8_192, MULTICAST_TTL = 2;
    // UN SOLO EQUIPO NUNCA AGOTA EL CUPO COMPARTIDO: TOPE DE DATAGRAMAS Y RESPUESTAS POR REMITENTE, DE REMITENTES Y DE
    // DATAGRAMAS RECIBIDOS EN TOTAL (CPU)
    private static final int MAX_SENDER_DATAGRAMS = 32, MAX_SENDER_REPLIES = 16, MAX_SENDERS = 256, MAX_RECEIVED = 16_384;
    private static final long RESEND_NS = 300_000_000L;
    // DESCRIPCION: TAMAÑO, SUBEQUIPOS, SERVICIOS Y LARGO DE CADA TEXTO
    private static final int DESCRIPTION_LIMIT_BYTES = 256 * 1024, MAX_DEVICES = 32, MAX_SERVICES = 64, TEXT_LIMIT = 256;
    private static final String USER_AGENT = "Windows/10 UPnP/1.1 NexusDiagnosis/1.0";
    private static final Pattern LINES = Pattern.compile("\r?\n"), STATUS = Pattern.compile("HTTP/1\\.[01] 200( .*)?"),
            BRACKETS = Pattern.compile("^\\[|]$");

    private Ssdp() {}

    /**
     * Respuesta unicast a un M-SEARCH: quién respondió y sus cabeceras con nombre en minúsculas, saneadas y acotadas.
     *
     * @param from dirección que envió la respuesta
     * @param headers cabeceras por nombre en minúsculas
     */
    public record Reply(Ip from, Map<String, String> headers) {
        /** Copia los encabezados para que la respuesta sea inmutable. */
        public Reply {
            headers = Map.copyOf(headers);
        }

        /** Devuelve la URL de la descripción (LOCATION), vacía si falta. */
        public String location() { return this.headers.getOrDefault("location", ""); }
        /** Devuelve el sistema y la pila UPnP anunciados (SERVER), vacío si falta. */
        public String server() { return this.headers.getOrDefault("server", ""); }
        /** Devuelve el tipo buscado que responde (ST), vacío si falta. */
        public String st() { return this.headers.getOrDefault("st", ""); }
        /** Devuelve el nombre único del servicio (USN), vacío si falta. */
        public String usn() { return this.headers.getOrDefault("usn", ""); }
    }

    /**
     * Servicio UPnP de un equipo con sus URL ya resueltas contra la descripción. Una URL hacia otro host, con consulta o
     * con fragmento queda vacía.
     *
     * @param serviceType tipo, por ejemplo {@code urn:schemas-upnp-org:service:WANIPConnection:1}
     * @param serviceId identificador del servicio en el equipo
     * @param controlUrl URL de control SOAP
     * @param scpdUrl URL de la descripción de acciones
     */
    public record Service(String serviceType, String serviceId, String controlUrl, String scpdUrl) {}

    /**
     * Descripción UPnP de un equipo y sus subequipos, con textos saneados y URL resueltas contra LOCATION o URLBase.
     *
     * @param deviceType tipo de equipo
     * @param friendlyName nombre visible
     * @param manufacturer fabricante
     * @param modelName modelo
     * @param modelNumber número de modelo
     * @param serialNumber número de serie
     * @param presentationUrl portal de administración, vacío si falta o apunta a otro host
     * @param services servicios propios
     * @param devices subequipos
     */
    public record Description(String deviceType, String friendlyName, String manufacturer, String modelName,
                              String modelNumber, String serialNumber, String presentationUrl, List<Service> services,
                              List<Description> devices) {
        /** Copia las listas para que el registro sea inmutable. */
        public Description {
            services = List.copyOf(services);
            devices = List.copyOf(devices);
        }

        /** Devuelve los servicios propios y de los subequipos cuyo tipo contiene {@code type}, sin distinguir mayúsculas. */
        public List<Service> services(String type) {
            final String wanted = type.toLowerCase(Locale.ROOT);
            final List<Service> out = new ArrayList<>();
            for (final Service service: this.services)
                if (service.serviceType().toLowerCase(Locale.ROOT).contains(wanted)) out.add(service);
            for (final Description device: this.devices) out.addAll(device.services(type));
            return out;
        }
    }

    /**
     * Envía un M-SEARCH al grupo SSDP desde {@code source} con la interfaz multicast fijada a ese origen y devuelve las
     * respuestas únicas por USN que lleguen antes de {@code timeoutMs}. Bloquea: llamar desde un hilo de fondo.
     *
     * @throws IllegalArgumentException si el origen no es una IPv4 local o el tipo buscado no es válido
     * @throws IOException si el socket no se puede abrir o la búsqueda se interrumpe
     */
    public static List<Reply> search(Ip source, String st, int timeoutMs) throws IOException {
        return search(source, new InetSocketAddress(Endpoint.SSDP_V4.ip().inet(), Endpoint.SSDP_V4.port()), st, timeoutMs);
    }

    // EL DESTINO SE INYECTA EN LAS PRUEBAS: UN RESPONDEDOR EN 127.0.0.1 EN LUGAR DEL GRUPO MULTICAST
    static List<Reply> search(Ip source, InetSocketAddress group, String st, int timeoutMs) throws IOException {
        if (source == null || source.v6() || !source.assignable() && source.scope() != Ip.Scope.LOOPBACK)
            throw new IllegalArgumentException("SSDP needs a local IPv4 source");
        if (st == null || st.isEmpty() || st.length() > 256 || st.chars().anyMatch(c -> c < 0x21 || c > 0x7E))
            throw new IllegalArgumentException("Invalid SSDP search target");
        if (timeoutMs < 100 || timeoutMs > 30_000) throw new IllegalArgumentException("SSDP timeout must be 100..30000 ms");
        // MX ACOTA LA ESPERA ALEATORIA DEL EQUIPO ANTES DE RESPONDER, DEBE CABER EN EL PLAZO
        final int mx = timeoutMs >= 2_500 ? 2 : 1;
        final byte[] request = ("M-SEARCH * HTTP/1.1\r\nHOST: " + Endpoint.SSDP_V4.host() + ':' + Endpoint.SSDP_V4.port()
                + "\r\nMAN: \"ssdp:discover\"\r\nMX: " + mx + "\r\nST: " + st + "\r\nUSER-AGENT: " + USER_AGENT + "\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        final Map<String, Reply> replies = new LinkedHashMap<>();
        // POR REMITENTE: [0] DATAGRAMAS Y [1] RESPUESTAS ACEPTADAS
        final Map<Ip, int[]> senders = new HashMap<>();
        final long start = System.nanoTime(), deadline = start + timeoutMs * 1_000_000L;
        try (DatagramChannel channel = DatagramChannel.open(StandardProtocolFamily.INET); Selector selector = Selector.open()) {
            channel.bind(new InetSocketAddress(source.inet(), 0));
            final NetworkInterface nic = NetworkInterface.getByInetAddress(source.inet());
            if (nic != null && group.getAddress().isMulticastAddress()) channel.setOption(StandardSocketOptions.IP_MULTICAST_IF, nic);
            channel.setOption(StandardSocketOptions.IP_MULTICAST_TTL, MULTICAST_TTL);
            channel.configureBlocking(false);
            channel.register(selector, SelectionKey.OP_READ);
            final ByteBuffer buffer = ByteBuffer.allocate(DATAGRAM_BYTES);
            int sent = 0, datagrams = 0, received = 0;
            while (replies.size() < MAX_REPLIES && datagrams < MAX_DATAGRAMS && received < MAX_RECEIVED) {
                final long now = System.nanoTime();
                if (now >= deadline) break;
                if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("SSDP search interrupted");
                // UN SEGUNDO ENVIO CUBRE LA PERDIDA DEL PRIMERO SIN INUNDAR LA RED
                if (sent < 2 && now >= start + sent * RESEND_NS) {
                    channel.send(ByteBuffer.wrap(request), group);
                    sent++;
                }
                final long wake = sent < 2 ? Math.min(deadline, start + sent * RESEND_NS) : deadline;
                selector.select(Math.max(1, TimeUnit.NANOSECONDS.toMillis(wake - now)));
                selector.selectedKeys().clear();
                // UNA INUNDACION CONSTANTE NUNCA DEJA VACIO EL SOCKET: EL PLAZO TAMBIEN CORTA ESTE CICLO
                while (datagrams < MAX_DATAGRAMS && replies.size() < MAX_REPLIES && received < MAX_RECEIVED
                        && System.nanoTime() < deadline) {
                    buffer.clear();
                    if (!(channel.receive(buffer) instanceof InetSocketAddress from)) break;
                    received++;
                    final Ip sender = Ip.of(from.getAddress());
                    final Ip.Scope scope = sender.scope();
                    // SOLO RESPONDEN EQUIPOS DE LA RED LOCAL, LOOPBACK SOLO EXISTE EN LAS PRUEBAS CON ORIGEN LOOPBACK
                    if (sender.v6() || !(scope == Ip.Scope.PRIVATE || scope == Ip.Scope.LINK || scope == Ip.Scope.SHARED
                            || scope == Ip.Scope.LOOPBACK && source.scope() == Ip.Scope.LOOPBACK)) continue;
                    int[] counts = senders.get(sender);
                    if (counts == null) {
                        if (senders.size() >= MAX_SENDERS) continue;
                        counts = new int[2];
                        senders.put(sender, counts);
                    }
                    if (++counts[0] > MAX_SENDER_DATAGRAMS || counts[1] >= MAX_SENDER_REPLIES) continue;
                    datagrams++;
                    final Reply reply = reply(sender, new String(buffer.array(), 0, buffer.position(), StandardCharsets.ISO_8859_1));
                    if (reply == null) continue;
                    final String key = reply.usn().isEmpty() ? sender.text() + '|' + reply.location() + '|' + reply.st() : reply.usn();
                    if (replies.putIfAbsent(key, reply) == null) counts[1]++;
                }
            }
        }
        return List.copyOf(replies.values());
    }

    // RESPUESTA HTTP/1.x 200 SOBRE UDP: LINEA DE ESTADO Y CABECERAS "NOMBRE: VALOR", CUALQUIER OTRA COSA SE DESCARTA
    static Reply reply(Ip from, String datagram) {
        final String[] lines = LINES.split(datagram, MAX_HEADERS + 2);
        if (lines.length < 2 || !STATUS.matcher(lines[0].toUpperCase(Locale.ROOT)).matches()) return null;
        final Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length && i <= MAX_HEADERS; i++) {
            if (lines[i].isEmpty()) break;
            final int colon = lines[i].indexOf(':');
            if (colon <= 0) continue;
            headers.putIfAbsent(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT), Text.clean(lines[i].substring(colon + 1), 512));
        }
        return new Reply(from, headers);
    }

    /**
     * Descarga y lee la descripción UPnP de {@code location} desde {@code source}. La URL debe ser HTTP sin consulta
     * hacia la IP literal {@code host} (el remitente SSDP o la puerta de enlace), dentro de la red del origen y ajena a
     * este equipo. Plazo y tamaño acotados. Bloquea: llamar desde un hilo de fondo.
     *
     * @throws IOException si la URL no cumple, el equipo no responde 200 o el documento no es una descripción válida
     */
    public static Description describe(Ip source, Ip host, String location, int timeoutMs) throws IOException {
        if (host == null) throw new IOException("Missing UPnP device address");
        final URI uri = local(source, host, location);
        final Http.Response<byte[]> response;
        try {
            response = Http.bytes(Http.request(uri).timeout(Duration.ofMillis(Math.max(1, timeoutMs))).GET().build(),
                    source.inet(), host.inet(), null, DESCRIPTION_LIMIT_BYTES);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("UPnP description interrupted");
        }
        if (response.statusCode() != 200) throw new IOException("UPnP description returned HTTP " + response.statusCode());
        final Xml.Node root = Xml.parse(response.body(), DESCRIPTION_LIMIT_BYTES);
        final Xml.Node device = root.child("device");
        if (device == null) throw new IOException("UPnP description without a device");
        // URLBase SOLO VALE SI APUNTA AL MISMO EQUIPO, SI NO, LAS URL RELATIVAS SE RESUELVEN CONTRA LOCATION
        URI base = uri;
        final String declared = resolve(uri, host, root.childText("URLBase"), true);
        if (!declared.isEmpty()) base = URI.create(declared);
        return device(device, base, host, new int[]{MAX_DEVICES, MAX_SERVICES});
    }

    // EQUIPO Y SUBEQUIPOS CON PRESUPUESTO COMPARTIDO: budget[0] SUBEQUIPOS Y budget[1] SERVICIOS RESTANTES
    private static Description device(Xml.Node node, URI base, Ip host, int[] budget) {
        final List<Service> services = new ArrayList<>();
        final Xml.Node serviceList = node.child("serviceList");
        if (serviceList != null) for (final Xml.Node service: serviceList.children("service")) {
            if (budget[1]-- <= 0) break;
            services.add(new Service(Text.clean(service.childText("serviceType"), TEXT_LIMIT), Text.clean(service.childText("serviceId"), TEXT_LIMIT),
                    resolve(base, host, service.childText("controlURL"), true), resolve(base, host, service.childText("SCPDURL"), true)));
        }
        final List<Description> devices = new ArrayList<>();
        final Xml.Node deviceList = node.child("deviceList");
        if (deviceList != null) for (final Xml.Node child: deviceList.children("device")) {
            if (budget[0]-- <= 0) break;
            devices.add(device(child, base, host, budget));
        }
        return new Description(Text.clean(node.childText("deviceType"), TEXT_LIMIT), Text.clean(node.childText("friendlyName"), TEXT_LIMIT),
                Text.clean(node.childText("manufacturer"), TEXT_LIMIT), Text.clean(node.childText("modelName"), TEXT_LIMIT),
                Text.clean(node.childText("modelNumber"), TEXT_LIMIT), Text.clean(node.childText("serialNumber"), TEXT_LIMIT),
                resolve(base, host, node.childText("presentationURL"), false), services, devices);
    }

    // URL RELATIVA O ABSOLUTA RESUELTA CONTRA LA BASE, SOLO HTTP(S) HACIA EL MISMO EQUIPO Y SIN CREDENCIALES. strict (BASE,
    // CONTROL Y SCPD, LAS QUE RECIBEN PETICIONES) TAMBIEN RECHAZA CONSULTA Y FRAGMENTO
    private static String resolve(URI base, Ip host, String reference, boolean strict) {
        if (reference == null || reference.isBlank() || reference.length() > 1024) return "";
        try {
            final URI resolved = base.resolve(new URI(reference.strip()));
            final String scheme = resolved.getScheme() == null ? "" : resolved.getScheme().toLowerCase(Locale.ROOT);
            final String name = resolved.getHost() == null ? "" : BRACKETS.matcher(resolved.getHost()).replaceAll("");
            if (!(scheme.equals("http") || scheme.equals("https")) || resolved.getUserInfo() != null || !host.same(Ip.parse(name))) return "";
            if (strict && (resolved.getRawQuery() != null || resolved.getRawFragment() != null)) return "";
            return resolved.toString();
        } catch (URISyntaxException | IllegalArgumentException invalid) {
            return "";
        }
    }

    // URL A LA QUE SE HABLA (LOCATION O CONTROL): HTTP A UNA IP LITERAL IGUAL A expected (null ACEPTA LA PROPIA), EN LA RED
    // DEL ORIGEN, AJENA A ESTE EQUIPO Y SIN CONSULTA NI FRAGMENTO. ASI UNA RESPUESTA FALSA NO ELIGE HOST, PUERTO NI ACCION
    static URI local(Ip source, Ip expected, String location) throws IOException {
        if (source == null || location == null) throw new IOException("Missing UPnP location or source");
        final URI uri;
        try {
            uri = new URI(location.strip());
        } catch (URISyntaxException invalid) {
            throw new IOException("Invalid UPnP location", invalid);
        }
        final Ip host = Ip.parse(uri.getHost() == null ? "" : BRACKETS.matcher(uri.getHost()).replaceAll(""));
        if (!"http".equalsIgnoreCase(uri.getScheme()) || uri.getUserInfo() != null || host == null || host.v6() != source.v6())
            throw new IOException("UPnP location must be HTTP to an address literal");
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) throw new IOException("UPnP location must not carry a query");
        if (expected != null && !expected.same(host)) throw new IOException("UPnP location points to another host than the one that answered");
        if (!onLink(source, host)) throw new IOException("UPnP location is outside the local network");
        // LAS DIRECCIONES DE ESTE EQUIPO NUNCA SON UN EQUIPO UPnP REMOTO (LOOPBACK SOLO EXISTE EN LAS PRUEBAS)
        if (host.scope() != Ip.Scope.LOOPBACK) for (final Adapter nic: AdapterFacts.capture().nics())
            for (final AssignedIp assigned: host.v6() ? nic.unicastV6() : nic.unicastV4())
                if (assigned.ip().same(host)) throw new IOException("UPnP location points to this computer");
        return uri;
    }

    // EL HOST DEBE CAER EN UN PREFIJO ASIGNADO AL ADAPTADOR DUEÑO DEL ORIGEN, LOOPBACK SOLO CON ORIGEN LOOPBACK (PRUEBAS)
    static boolean onLink(Ip source, Ip host) {
        if (source.scope() == Ip.Scope.LOOPBACK || host.scope() == Ip.Scope.LOOPBACK)
            return source.scope() == Ip.Scope.LOOPBACK && host.scope() == Ip.Scope.LOOPBACK;
        final Ip.Scope scope = host.scope();
        if (scope != Ip.Scope.PRIVATE && scope != Ip.Scope.LINK && scope != Ip.Scope.SHARED) return false;
        for (final Adapter nic: AdapterFacts.capture().nics())
            for (final AssignedIp assigned: source.v6() ? nic.unicastV6() : nic.unicastV4())
                if (assigned.ip().same(source) && assigned.prefixLength() > 0 && assigned.network().contains(host)) return true;
        return false;
    }

    // NOMBRE VISIBLE: FABRICANTE Y MODELO SIN REPETIR EL FABRICANTE CUANDO EL MODELO YA EMPIEZA CON EL ("Huawei EchoLife")
    static String label(String maker, String model) {
        final String first = maker == null ? "" : maker.strip(), second = model == null ? "" : model.strip();
        if (first.isEmpty() || second.toLowerCase(Locale.ROOT).startsWith(first.toLowerCase(Locale.ROOT))) return second;
        return second.isEmpty() ? first : first + ' ' + second;
    }
}
