package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.UpnpResult;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Xml;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Router como puerta de enlace UPnP (IGD v1 y v2): lo busca por SSDP desde el origen de la interfaz, lee su descripción
 * y consulta solo acciones de lectura por SOAP. Nunca agrega, cambia ni borra redirecciones de puertos.
 */
public final class Upnp {
    private static final Marker IT = MarkerManager.getMarker(Upnp.class.getSimpleName());
    private static final List<String> IGD = List.of("urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:2");
    // COTAS: CUERPO SOAP, REDIRECCIONES LEIDAS, CONEXIONES WAN, EQUIPOS CANDIDATOS Y VALORES POR RESPUESTA
    private static final int SOAP_LIMIT_BYTES = 64 * 1024, MAX_MAPPINGS = 64, MAX_CONNECTIONS = 4, MAX_CANDIDATES = 3,
            MAX_VALUES = 64, TEXT_LIMIT = 256;
    // UPnP ERROR 713: INDICE FUERA DE LA TABLA, EL FIN NORMAL DE LA ENUMERACION
    private static final int END_OF_TABLE = 713;
    // TODAS LAS ACCIONES SOAP DE UNA INSPECCION COMPARTEN ESTE MULTIPLO DEL PLAZO: UN IGD LENTO A PROPOSITO NO RETIENE LA
    // TAREA DEL ROUTER POR MINUTOS. UNA ACCION CON MENOS DE MIN_CALL_MS RESTANTES NI SE INTENTA
    private static final int SOAP_BUDGET = 8, MIN_CALL_MS = 50;
    private static final Pattern ACTION = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,63}"), TYPE = Pattern.compile("[A-Za-z0-9:._/-]{1,200}");
    // ADMINISTRACION, ARCHIVOS, ESCRITORIO REMOTO Y BASES DE DATOS: NUNCA DEBERIAN QUEDAR ABIERTOS A INTERNET
    private static final Set<Integer> SENSITIVE = Set.of(21, 22, 23, 135, 137, 138, 139, 445, 1433, 3306, 3389, 5432, 5555,
            5900, 6379, 9200, 27017);

    private Upnp() {}

    // RESPUESTA SOAP: ESTADO HTTP, ARGUMENTOS DE SALIDA, CODIGO UPnPError (-1 SI NO HUBO UNO LEGIBLE) Y WWW-Authenticate
    record Soap(int status, Map<String, String> values, int error, String authenticate) {
        boolean ok() { return this.status == 200 && this.error == 0; }
    }

    /**
     * Busca el IGD de la red de {@code source} (IPv4 de la interfaz de pruebas) que responde desde {@code gateway} y lee
     * su IP WAN, estado, tipo de conexión, NAT, enlace y redirecciones de puertos. Otro equipo que se anuncie como IGD se
     * ignora. Bloquea.
     */
    public static UpnpResult inspect(Ip source, Ip gateway, int timeoutMs) {
        return inspect(source, gateway, new InetSocketAddress(Endpoint.SSDP_V4.ip().inet(), Endpoint.SSDP_V4.port()), timeoutMs);
    }

    // EL GRUPO SSDP SE INYECTA EN LAS PRUEBAS CON UN RESPONDEDOR LOCAL
    static UpnpResult inspect(Ip source, Ip gateway, InetSocketAddress group, int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 30_000) throw new IllegalArgumentException("UPnP timeout must be 100..30000 ms");
        if (source == null || source.v6()) return absent("La interfaz no tiene una IPv4 desde la cual buscar el IGD.");
        if (gateway == null || gateway.v6()) return absent("La interfaz no tiene una puerta de enlace IPv4.");
        final List<Future<List<Ssdp.Reply>>> searches = new ArrayList<>();
        final List<Ssdp.Reply> replies = new ArrayList<>();
        try {
            // :1 Y :2 A LA VEZ: ALGUNOS ROUTERS SOLO RESPONDEN A UNA DE LAS DOS VERSIONES
            for (final String st: IGD) searches.add(Threads.fanout().submit(() -> Ssdp.search(source, group, st, timeoutMs)));
            for (final Future<List<Ssdp.Reply>> search: searches) {
                try {
                    replies.addAll(search.get(timeoutMs + 1_000L, TimeUnit.MILLISECONDS));
                } catch (ExecutionException | TimeoutException failed) {
                    LOGGER.debug(IT, "SSDP search failed", failed);
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return absent("La búsqueda UPnP se canceló.");
        } finally {
            for (final Future<List<Ssdp.Reply>> search: searches) search.cancel(true);
        }
        // SOLO LA PUERTA DE ENLACE: UN NAS, UN SEGUNDO ROUTER O UNA RESPUESTA CON REMITENTE FALSO NUNCA ELIGE A QUIEN SE HABLA,
        // Y Ssdp.describe EXIGE QUE LOCATION APUNTE A ESE MISMO EQUIPO
        final List<Ssdp.Reply> candidates = new ArrayList<>();
        for (final Ssdp.Reply reply: replies)
            if (reply.from().same(gateway) && !reply.location().isEmpty()
                    && candidates.stream().noneMatch(known -> known.location().equals(reply.location())))
                candidates.add(reply);
        Ssdp.Reply chosen = null;
        Ssdp.Description description = null;
        for (final Ssdp.Reply candidate: candidates.subList(0, Math.min(MAX_CANDIDATES, candidates.size()))) {
            try {
                final Ssdp.Description read = Ssdp.describe(source, gateway, candidate.location(), timeoutMs);
                if (read.services("WANIPConnection").isEmpty() && read.services("WANPPPConnection").isEmpty()) continue;
                chosen = candidate;
                description = read;
                break;
            } catch (IOException unreadable) {
                LOGGER.debug(IT, "UPnP description {} unreadable", candidate.location(), unreadable);
            }
        }
        if (description == null) return absent(!candidates.isEmpty() ? "La puerta de enlace respondió como IGD pero su descripción no se pudo leer."
                : replies.isEmpty() ? "No se encontró un router con UPnP IGD: UPnP está desactivado o el router no lo ofrece."
                : "Solo respondieron como IGD equipos que no son la puerta de enlace y se ignoraron.");
        final List<Ssdp.Service> connections = new ArrayList<>(description.services("WANIPConnection"));
        connections.addAll(description.services("WANPPPConnection"));
        final long deadline = System.nanoTime() + SOAP_BUDGET * timeoutMs * 1_000_000L;
        // VARIAS CONEXIONES WAN (VOZ, TV, GESTION): VALE LA CONECTADA O, SI NINGUNA, LA QUE TENGA IP EXTERNA
        Ssdp.Service wan = connections.getFirst();
        String external = "", status = "", uptime = "";
        int rank = -1;
        for (final Ssdp.Service connection: connections.subList(0, Math.min(MAX_CONNECTIONS, connections.size()))) {
            final Soap ip = call(source, connection, "GetExternalIPAddress", Map.of(), timeoutMs, deadline);
            final Soap state = call(source, connection, "GetStatusInfo", Map.of(), timeoutMs, deadline);
            final String address = ip.values().getOrDefault("NewExternalIPAddress", "");
            final String connected = state.values().getOrDefault("NewConnectionStatus", "");
            final int score = (connected.equalsIgnoreCase("Connected") ? 2 : 0) + (usable(Ip.parse(address)) ? 1 : 0);
            if (score <= rank) continue;
            rank = score;
            wan = connection;
            external = address;
            status = connected;
            uptime = state.values().getOrDefault("NewUptime", "");
        }
        final String type = call(source, wan, "GetConnectionTypeInfo", Map.of(), timeoutMs, deadline).values().getOrDefault("NewConnectionType", "");
        final String nat = call(source, wan, "GetNATRSIPStatus", Map.of(), timeoutMs, deadline).values().getOrDefault("NewNATEnabled", "");
        Map<String, String> link = Map.of();
        final List<Ssdp.Service> common = description.services("WANCommonInterfaceConfig");
        if (!common.isEmpty()) link = call(source, common.getFirst(), "GetCommonLinkProperties", Map.of(), timeoutMs, deadline).values();
        final List<UpnpResult.Mapping> mappings = new ArrayList<>();
        final boolean cut = mappings(source, wan, timeoutMs, deadline, mappings);
        final Ip externalIp = usable(Ip.parse(external)) ? Ip.parse(external) : null;
        final int version = description.deviceType().endsWith(":2") ? 2 : 1;
        return assess(source, gateway, description, chosen.server(), version, externalIp, status, type, truthy(nat), number(uptime),
                link.getOrDefault("NewWANAccessType", ""), number(link.getOrDefault("NewLayer1UpstreamMaxBitRate", "")),
                number(link.getOrDefault("NewLayer1DownstreamMaxBitRate", "")), mappings, cut);
    }

    // REDIRECCIONES POR INDICE HASTA EL ERROR 713 O EL TOPE, EN IGD:2 QUE RECHAZA EL INDICE SE PIDE LA LISTA POR PROTOCOLO.
    // DEVUELVE VERDADERO SI EL PLAZO COMPARTIDO CORTO LA LECTURA
    private static boolean mappings(Ip source, Ssdp.Service wan, int timeoutMs, long deadline, List<UpnpResult.Mapping> out) {
        for (int index = 0; index <= MAX_MAPPINGS; index++) {
            final long left = deadline - System.nanoTime();
            if (left <= 0) return true;
            final Soap entry = call(source, wan, "GetGenericPortMappingEntry", Map.of("NewPortMappingIndex", Integer.toString(index)),
                    timeoutMs, deadline);
            // UNA ACCION SIN RESPUESTA QUE NO TUVO SU PLAZO COMPLETO LA CORTO EL PLAZO COMPARTIDO, NO EL FIN DE LA TABLA
            if (entry.status() == 0 && left < timeoutMs * 1_000_000L) return true;
            if (!entry.ok()) {
                if (index == 0 && entry.error() != END_OF_TABLE && wan.serviceType().endsWith(":2")) {
                    for (final String protocol: List.of("TCP", "UDP")) {
                        final Map<String, String> arguments = new LinkedHashMap<>();
                        arguments.put("NewStartPort", "1");
                        arguments.put("NewEndPort", "65535");
                        arguments.put("NewProtocol", protocol);
                        arguments.put("NewManage", "1");
                        arguments.put("NewNumberOfPorts", Integer.toString(MAX_MAPPINGS));
                        final Soap list = call(source, wan, "GetListOfPortMappings", arguments, timeoutMs, deadline);
                        if (!list.ok()) continue;
                        try {
                            // NewPortListing ES UN DOCUMENTO XML ESCAPADO DENTRO DEL ARGUMENTO: SE LEE CON LAS MISMAS COTAS
                            final Xml.Node listing = Xml.parse(list.values().getOrDefault("NewPortListing", "")
                                    .getBytes(StandardCharsets.UTF_8), SOAP_LIMIT_BYTES);
                            for (final Xml.Node item: listing.children("PortMappingEntry")) {
                                if (out.size() > MAX_MAPPINGS) break;
                                final Map<String, String> values = new LinkedHashMap<>();
                                for (final Xml.Node value: item.children()) values.putIfAbsent(value.name(), value.text());
                                out.add(mapping(values));
                            }
                        } catch (IOException unreadable) {
                            LOGGER.debug(IT, "UPnP port listing unreadable", unreadable);
                        }
                    }
                }
                break;
            }
            out.add(mapping(entry.values()));
        }
        return false;
    }

    // IGD:1 USA NewPortMappingDescription Y NewLeaseDuration, LA LISTA DE IGD:2 USA NewDescription Y NewLeaseTime
    private static UpnpResult.Mapping mapping(Map<String, String> values) {
        return new UpnpResult.Mapping(Text.clean(values.getOrDefault("NewProtocol", ""), 8).toUpperCase(Locale.ROOT),
                (int) number(values.getOrDefault("NewExternalPort", "")), Ip.parse(values.getOrDefault("NewInternalClient", "")),
                (int) number(values.getOrDefault("NewInternalPort", "")),
                Text.clean(values.getOrDefault("NewPortMappingDescription", values.getOrDefault("NewDescription", "")), TEXT_LIMIT),
                truthy(values.getOrDefault("NewEnabled", "")),
                number(values.getOrDefault("NewLeaseDuration", values.getOrDefault("NewLeaseTime", ""))),
                Text.clean(values.getOrDefault("NewRemoteHost", ""), TEXT_LIMIT));
    }

    // OBSERVACIONES Y VEREDICTO, PURA PARA PROBARLA SIN RED. cut: EL PLAZO COMPARTIDO DEJO LA LISTA INCOMPLETA
    static UpnpResult assess(Ip source, Ip host, Ssdp.Description device, String server, int version, Ip externalIp,
                             String status, String type, boolean nat, long uptime, String access, long upstream, long downstream,
                             List<UpnpResult.Mapping> mappings, boolean cut) {
        final List<Finding> findings = new ArrayList<>();
        final boolean doubleNat = externalIp != null && externalIp.scope() == Ip.Scope.PRIVATE;
        final boolean cgnat = externalIp != null && externalIp.scope() == Ip.Scope.SHARED;
        if (doubleNat) findings.add(new Finding(State.AMBER, "Doble NAT", "El router recibe la IP privada " + externalIp
                + " de otro router o del operador. El tráfico cruza dos NAT y abrir puertos solo en este router no basta."));
        if (cgnat) findings.add(new Finding(State.AMBER, "CGNAT del operador", "La IP WAN del router (" + externalIp
                + ") es del espacio compartido del operador y no recibe conexiones entrantes. Pide una IP pública si la necesitas."));
        if (!status.isEmpty() && !status.equalsIgnoreCase("Connected"))
            findings.add(new Finding(State.AMBER, "WAN sin conexión", "El router informa la conexión WAN como " + Text.clean(status, 40) + "."));
        final List<String> sensitive = new ArrayList<>(), outside = new ArrayList<>();
        int others = 0, own = 0, permanent = 0;
        for (final UpnpResult.Mapping mapping: mappings) {
            final String label = mapping.externalPort() + "/" + mapping.protocol() + " hacia "
                    + (mapping.internalClient() == null ? "?" : mapping.internalClient().text()) + ':' + mapping.internalPort()
                    + (mapping.description().isEmpty() ? "" : " (" + mapping.description() + ")");
            if (SENSITIVE.contains(mapping.internalPort()) || SENSITIVE.contains(mapping.externalPort())) sensitive.add(label);
            if (mapping.internalClient() == null || !Ssdp.onLink(source, mapping.internalClient())) outside.add(label);
            else if (mapping.internalClient().same(source)) own++;
            else others++;
            if (mapping.leaseSeconds() == 0) permanent++;
        }
        if (!sensitive.isEmpty()) findings.add(new Finding(State.BAD, "Puerto sensible abierto a Internet por UPnP",
                String.join(", ", sensitive.subList(0, Math.min(5, sensitive.size())))
                        + ". Cierra la redirección en el router y revisa qué programa la creó."));
        if (!outside.isEmpty()) findings.add(new Finding(State.AMBER, "Redirección hacia un destino fuera de la red",
                outside.getFirst() + ". Un router que acepta esto no cumple la especificación IGD, actualiza su firmware."));
        if (permanent > 0) findings.add(new Finding(State.AMBER, "Redirecciones permanentes", permanent
                + " redirecciones nunca caducan y siguen abiertas aunque el programa que las creó ya no las use."));
        if (own > 0) findings.add(new Finding(State.NEUTRAL, "Redirecciones hacia este equipo", own
                + " puertos de Internet llegan a este equipo. Si no reconoces el programa que los abrió, revísalo."));
        if (others > 0) findings.add(new Finding(State.NEUTRAL, "Redirecciones hacia otros equipos", others
                + " puertos de Internet llegan a otros equipos de tu red (consolas, cámaras, NAS)."));
        findings.add(new Finding(State.NEUTRAL, "UPnP IGD activo", "Cualquier programa de la red puede abrir puertos sin "
                + "contraseña. Mantén el firmware actualizado (CallStranger, CVE-2020-12695) y confirma en el router que UPnP no "
                + "responde desde Internet: eso no se puede comprobar desde la red local."));
        State state = State.GOOD;
        for (final Finding finding: findings) state = State.worst(false, state, finding.state());
        final String model = Ssdp.label(device.manufacturer(), device.modelName());
        final String summary = "UPnP IGD activo en " + (model.isEmpty() ? host.text() : model + " (" + host.text() + ")")
                + (externalIp == null ? "" : ". IP WAN " + externalIp.text()) + ". " + mappings.size()
                + (mappings.size() == 1 ? " redirección de puertos" : " redirecciones de puertos")
                + (cut ? " leídas antes de que el router dejara de responder a tiempo." : ".");
        return new UpnpResult(true, host, device.friendlyName(), device.manufacturer(), device.modelName(), device.modelNumber(),
                server, version, externalIp, Text.clean(status, 40), Text.clean(type, 40), nat, uptime, Text.clean(access, 40),
                upstream, downstream, mappings.subList(0, Math.min(MAX_MAPPINGS, mappings.size())), cut || mappings.size() > MAX_MAPPINGS,
                doubleNat, cgnat, findings, state, summary, System.currentTimeMillis());
    }

    private static UpnpResult absent(String summary) {
        return new UpnpResult(false, null, "", "", "", "", "", 0, null, "", "", false, 0, "", 0, 0, List.of(), false, false,
                false, List.of(), State.NEUTRAL, summary, System.currentTimeMillis());
    }

    // ACCION SOAP DE UPnP O TR-064 SIN CREDENCIALES Y CON CUERPO ACOTADO, SOLO HACIA EL HOST DE SU PROPIA URL DE CONTROL YA
    // VALIDADA (EN LA RED, AJENO A ESTE EQUIPO, SIN CONSULTA). CADA LLAMADA DURA timeoutMs COMO MUCHO Y NUNCA PASA deadline.
    // UNA FALLA DE RED DEVUELVE ESTADO 0 Y EL LLAMADOR DECIDE QUE SIGNIFICA CADA CODIGO
    static Soap call(Ip source, Ssdp.Service service, String action, Map<String, String> arguments, int timeoutMs, long deadline) {
        final String type = service.serviceType();
        final long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (service.controlUrl().isEmpty() || remaining < MIN_CALL_MS || !ACTION.matcher(action).matches()
                || !TYPE.matcher(type).matches()) return new Soap(0, Map.of(), -1, "");
        final URI control;
        final Ip target;
        try {
            control = Ssdp.local(source, null, service.controlUrl());
            target = Ip.parse(control.getHost());
        } catch (IOException rejected) {
            LOGGER.debug(IT, "UPnP control URL {} rejected: {}", service.controlUrl(), rejected.getMessage());
            return new Soap(0, Map.of(), -1, "");
        }
        final StringBuilder body = new StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<s:Envelope ")
                .append("xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" ")
                .append("s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:").append(action)
                .append(" xmlns:u=\"").append(type).append("\">");
        for (final Map.Entry<String, String> argument: arguments.entrySet())
            body.append('<').append(argument.getKey()).append('>').append(escape(argument.getValue())).append("</")
                    .append(argument.getKey()).append('>');
        body.append("</u:").append(action).append("></s:Body></s:Envelope>\r\n");
        try {
            // EL EJEMPLO DE UDA ESCRIBE SOAPACTION EN MAYUSCULAS Y ALGUNOS FIRMWARE SOLO RECONOCEN ESA FORMA
            final HttpRequest request = Http.request(control).timeout(Duration.ofMillis(Math.min(timeoutMs, remaining)))
                    .header("Content-Type", "text/xml; charset=\"utf-8\"").header("SOAPACTION", '"' + type + '#' + action + '"')
                    .POST(HttpRequest.BodyPublishers.noBody()).build();
            final Http.Response<byte[]> response = Http.bytes(request, source.inet(), target.inet(),
                    body.toString().getBytes(StandardCharsets.UTF_8), SOAP_LIMIT_BYTES);
            final String authenticate = Text.clean(response.headers().firstValue("WWW-Authenticate").orElse(""), TEXT_LIMIT);
            final Map<String, String> values = new LinkedHashMap<>();
            int error = response.statusCode() == 200 ? 0 : -1;
            try {
                final Xml.Node envelope = Xml.parse(response.body(), SOAP_LIMIT_BYTES);
                final Xml.Node fault = envelope.find("UPnPError");
                if (fault != null) error = (int) Math.clamp(number(fault.childText("errorCode"), -1), -1, Integer.MAX_VALUE);
                final Xml.Node result = envelope.find(action + "Response");
                if (result != null) for (final Xml.Node value: result.children()) {
                    if (values.size() >= MAX_VALUES) break;
                    values.putIfAbsent(value.name(), value.text());
                }
            } catch (IOException notXml) { /* UN 401 O UNA PAGINA HTML NO TRAEN SOBRE SOAP. */ }
            return new Soap(response.statusCode(), values, error, authenticate);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return new Soap(0, Map.of(), -1, "");
        } catch (IOException | IllegalArgumentException unavailable) {
            return new Soap(0, Map.of(), -1, "");
        }
    }

    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    // UNA IP WAN VALIDA: NI 0.0.0.0 NI VACIA
    private static boolean usable(Ip ip) {
        return ip != null && !ip.v6() && ip.scope() != Ip.Scope.UNSPECIFIED;
    }

    private static boolean truthy(String value) {
        return value.strip().equals("1") || value.strip().equalsIgnoreCase("true") || value.strip().equalsIgnoreCase("yes");
    }

    private static long number(String value) {
        return number(value, 0);
    }

    private static long number(String value, long fallback) {
        try {
            return Long.parseLong(value.strip());
        } catch (NumberFormatException invalid) {
            return fallback;
        }
    }
}
