package mx.nexus.diagnosis.component;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import mx.nexus.diagnosis.support.Threads;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiFunction;

// EQUIPO UPnP SIMULADO EN 127.0.0.1: RESPONDE M-SEARCH POR UDP Y SIRVE DESCRIPCIONES Y SOAP POR HTTP
final class UpnpFixture implements AutoCloseable {
    // RESPUESTA SOAP: ESTADO HTTP, CUERPO Y WWW-Authenticate OPCIONAL
    record Answer(int status, String body, String authenticate) {}

    private final HttpServer http;
    private final DatagramChannel ssdp;
    private final int ssdpPort;
    private final String host;
    private final List<String> searches = new CopyOnWriteArrayList<>(), actions = new CopyOnWriteArrayList<>();
    private final List<String> credentials = new CopyOnWriteArrayList<>(), requests = new CopyOnWriteArrayList<>();
    private final Map<String, String> documents = new ConcurrentHashMap<>(), announced = new ConcurrentHashMap<>();
    private volatile BiFunction<String, String, Answer> soap = (action, body) -> fault(401);

    UpnpFixture() throws IOException {
        this("127.0.0.1");
    }

    // OTRA DIRECCION DE BUCLE LOCAL (127.0.0.2) SIMULA UN SEGUNDO EQUIPO DE LA RED
    UpnpFixture(String host) throws IOException {
        this.host = host;
        this.http = HttpServer.create(new InetSocketAddress(host, 0), 0);
        this.http.createContext("/", this::serve);
        this.http.start();
        this.ssdp = DatagramChannel.open().bind(new InetSocketAddress(host, 0));
        this.ssdpPort = ((InetSocketAddress) this.ssdp.getLocalAddress()).getPort();
        Threads.start("upnp-fake-ssdp", () -> {
            final ByteBuffer buffer = ByteBuffer.allocate(4_096);
            try {
                while (true) {
                    buffer.clear();
                    final InetSocketAddress from = (InetSocketAddress) this.ssdp.receive(buffer);
                    final String request = new String(buffer.array(), 0, buffer.position(), StandardCharsets.US_ASCII);
                    this.searches.add(request);
                    final String st = request.lines().filter(line -> line.toUpperCase(Locale.ROOT).startsWith("ST:"))
                            .map(line -> line.substring(3).strip()).findFirst().orElse("");
                    final String path = this.announced.get(st);
                    if (path == null) continue;
                    // UNA RUTA SE ANUNCIA EN ESTE EQUIPO. UNA URL COMPLETA PUEDE APUNTAR A OTRO (RESPUESTA FALSIFICADA)
                    final String location = path.startsWith("http") ? path : base() + path;
                    final byte[] reply = ("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: " + location
                            + "\r\nSERVER: Linux/4.1 UPnP/1.0 miniupnpd/2.1\r\nST: " + st + "\r\nUSN: uuid:fixture::" + st + "\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII);
                    // DUPLICADO Y BASURA: LA BUSQUEDA DEBE DEDUPLICAR POR USN Y DESCARTAR LO QUE NO ES HTTP 200
                    this.ssdp.send(ByteBuffer.wrap(reply), from);
                    this.ssdp.send(ByteBuffer.wrap(reply), from);
                    this.ssdp.send(ByteBuffer.wrap("NOTIFY * HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII)), from);
                }
            } catch (IOException closed) { /* EL CIERRE DEL CANAL TERMINA EL HILO */ }
        });
    }

    String base() { return "http://" + this.host + ':' + this.http.getAddress().getPort(); }
    int port() { return this.http.getAddress().getPort(); }
    InetSocketAddress group() { return new InetSocketAddress(this.host, this.ssdpPort); }
    List<String> searches() { return List.copyOf(this.searches); }
    List<String> actions() { return List.copyOf(this.actions); }
    List<String> credentials() { return List.copyOf(this.credentials); }
    List<String> requests() { return List.copyOf(this.requests); }
    void document(String path, String xml) { this.documents.put(path, xml); }
    void announce(String st, String path) { this.announced.put(st, path); }
    void soap(BiFunction<String, String, Answer> handler) { this.soap = handler; }

    private void serve(HttpExchange exchange) throws IOException {
        if (exchange.getRequestHeaders().containsKey("Authorization")) this.credentials.add(exchange.getRequestHeaders().getFirst("Authorization"));
        this.requests.add(exchange.getRequestMethod() + ' ' + exchange.getRequestURI());
        final Answer answer;
        if (exchange.getRequestMethod().equals("POST")) {
            final String header = exchange.getRequestHeaders().getFirst("SOAPACTION");
            final String action = header == null ? "" : header.replace("\"", "").substring(header.replace("\"", "").indexOf('#') + 1);
            this.actions.add(action);
            answer = this.soap.apply(action, new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        } else {
            final String document = this.documents.get(exchange.getRequestURI().getPath());
            answer = document == null ? new Answer(404, "", "") : new Answer(200, document.replace("{base}", base()), "");
        }
        final byte[] body = answer.body().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "text/xml; charset=\"utf-8\"");
        if (!answer.authenticate().isEmpty()) exchange.getResponseHeaders().add("WWW-Authenticate", answer.authenticate());
        exchange.sendResponseHeaders(answer.status(), body.length == 0 ? -1 : body.length);
        if (body.length > 0) exchange.getResponseBody().write(body);
        exchange.close();
    }

    // SOBRE SOAP DE EXITO CON LOS ARGUMENTOS DE SALIDA ESCAPADOS
    static Answer ok(String action, Map<String, String> values) {
        final StringBuilder out = new StringBuilder("<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">"
                + "<s:Body><u:" + action + "Response xmlns:u=\"urn:test\">");
        values.forEach((name, value) -> out.append('<').append(name).append('>').append(value.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;")).append("</").append(name).append('>'));
        return new Answer(200, out.append("</u:").append(action).append("Response></s:Body></s:Envelope>").toString(), "");
    }

    // FALLA SOAP CON UN CODIGO UPnPError, COMO RESPONDEN LOS IGD Y TR-064
    static Answer fault(int code) {
        return new Answer(500, "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>"
                + "<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">"
                + "<errorCode>" + code + "</errorCode><errorDescription>error</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>", "");
    }

    // DESCRIPCION DE UN IGD CON SUBEQUIPOS WAN, URL RELATIVAS Y UNA URL HACIA OTRO HOST QUE DEBE DESCARTARSE
    static String igd(int version, String connection) {
        return "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion>"
                + "<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:" + version + "</deviceType>"
                + "<friendlyName>Huawei IGD</friendlyName><manufacturer>Huawei</manufacturer><modelName>Huawei EchoLife Series</modelName>"
                + "<modelNumber>HG8145V5</modelNumber><serialNumber>48575443ABCDEF</serialNumber><presentationURL>/</presentationURL>"
                + "<serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>"
                + "<serviceId>urn:upnp-org:serviceId:L3Forwarding1</serviceId><controlURL>http://203.0.113.9/ctl/L3F</controlURL>"
                + "<SCPDURL>/l3f.xml</SCPDURL></service></serviceList><deviceList><device>"
                + "<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><serviceList><service>"
                + "<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId>"
                + "<controlURL>/ctl/CmnIfCfg</controlURL><SCPDURL>/cmn.xml</SCPDURL></service></serviceList><deviceList><device>"
                + "<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><serviceList><service>"
                + "<serviceType>urn:schemas-upnp-org:service:" + connection + "</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>"
                + "<controlURL>ctl/IPConn</controlURL><SCPDURL>ipconn.xml</SCPDURL></service></serviceList></device></deviceList>"
                + "</device></deviceList></device></root>";
    }

    @Override
    public void close() throws IOException {
        this.http.stop(0);
        this.ssdp.close();
    }
}
