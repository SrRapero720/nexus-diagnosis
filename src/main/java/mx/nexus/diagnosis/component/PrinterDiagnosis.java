package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Xml;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/**
 * Diagnóstico de una impresora por IP: prueba sus protocolos de impresión, administración y descubrimiento sin
 * imprimir ni autenticarse, lee su estado y consumibles por IPP y SNMP y arma recomendaciones con documentación oficial.
 */
public final class PrinterDiagnosis {
    private static final Marker IT = MarkerManager.getMarker(PrinterDiagnosis.class.getSimpleName());
    // TCP: FTP, TELNET, PORTAL WEB, PORTAL HTTPS, SMB, LPD, IPP Y RAW. SOLO SE CONECTA Y CIERRA, SALVO LOS BANNERS
    private static final int[] PORTS = {21, 23, 80, 443, 445, 515, 631, 9100};
    private static final int BODY_LIMIT_BYTES = 65_536, BANNER_BYTES = 256, MAX_SUPPLIES = 16, TEXT_LIMIT = 80, WSD_PORT = 3702;
    // ALERTAS Y VERSIONES IPP QUE LLEGAN AL REPORTE: LA IMPRESORA PUEDE ANUNCIAR HASTA 1024 VALORES
    private static final int LOW_SUPPLY = 10, MAX_ALERTS = 16, MAX_VERSIONS = 8;
    // RUTAS ANUNCIADAS POR mDNS (rp DE IPP, rs DE eSCL): SOLO CARACTERES DE RUTA, SIN BARRAS EN LOS EXTREMOS NI ".."
    private static final Pattern PRINT_PATH = Pattern.compile("[^A-Za-z0-9/._-]"), SCAN_PATH = Pattern.compile("[^A-Za-z0-9/_-]"),
            LEADING_SLASHES = Pattern.compile("^/+"), EDGE_SLASHES = Pattern.compile("^/+|/+$"),
            SEVERITY = Pattern.compile("-(error|warning)$");
    // ATRIBUTOS DE GET-PRINTER-ATTRIBUTES (RFC 8011 Y PWG 5100.x)
    private static final List<String> IPP_ATTRIBUTES = List.of("printer-name", "printer-make-and-model", "printer-state",
            "printer-state-reasons", "printer-info", "printer-location", "ipp-versions-supported", "ipp-features-supported",
            "document-format-supported", "printer-firmware-string-version", "marker-names", "marker-levels", "urf-supported",
            "printer-uuid", "mopria-certified");
    // MIB-II, HOST-RESOURCES (RFC 2790) Y PRINTER-MIB (RFC 3805). LAS COLUMNAS SE RECORREN CON GETNEXT
    private static final String SYS_DESCR = "1.3.6.1.2.1.1.1.0", SYS_NAME = "1.3.6.1.2.1.1.5.0";
    private static final String HR_DEVICE_STATUS = "1.3.6.1.2.1.25.3.2.1.5", HR_PRINTER_STATUS = "1.3.6.1.2.1.25.3.5.1.1",
            HR_ERROR_STATE = "1.3.6.1.2.1.25.3.5.1.2", PRT_NAME = "1.3.6.1.2.1.43.5.1.1.16", PRT_SERIAL = "1.3.6.1.2.1.43.5.1.1.17",
            SUPPLY_NAME = "1.3.6.1.2.1.43.11.1.1.6", SUPPLY_MAX = "1.3.6.1.2.1.43.11.1.1.8", SUPPLY_LEVEL = "1.3.6.1.2.1.43.11.1.1.9";
    // hrPrinterDetectedErrorState: BIT 0 ES EL MAS ALTO DEL PRIMER OCTETO (RFC 2790). BAJO, CASI LLENO Y MANTENIMIENTO SOLO AVISAN
    private static final String[] ERROR_BITS = {"Poco papel", "Sin papel", "Tóner bajo", "Sin tóner", "Puerta abierta",
            "Atasco de papel", "Fuera de línea", "Requiere servicio", "Falta una bandeja de entrada", "Falta la bandeja de salida",
            "Falta un consumible", "Bandeja de salida casi llena", "Bandeja de salida llena", "Bandeja de entrada vacía",
            "Mantenimiento preventivo vencido"};
    private static final Set<Integer> WARNING_BITS = Set.of(0, 2, 11, 14);
    // MOTIVOS DE printer-state-reasons (RFC 8011 5.4.12) SIN SU SUFIJO DE SEVERIDAD
    private static final Map<String, String> REASONS = Map.ofEntries(Map.entry("media-empty", "Sin papel"),
            Map.entry("media-low", "Poco papel"), Map.entry("media-jam", "Atasco de papel"), Map.entry("media-needed", "Requiere papel"),
            Map.entry("toner-low", "Tóner bajo"), Map.entry("toner-empty", "Sin tóner"), Map.entry("marker-supply-low", "Consumible bajo"),
            Map.entry("marker-supply-empty", "Consumible agotado"), Map.entry("marker-waste-almost-full", "Depósito de residuos casi lleno"),
            Map.entry("marker-waste-full", "Depósito de residuos lleno"), Map.entry("door-open", "Puerta abierta"),
            Map.entry("cover-open", "Cubierta abierta"), Map.entry("input-tray-missing", "Falta una bandeja de entrada"),
            Map.entry("output-tray-missing", "Falta la bandeja de salida"), Map.entry("output-area-almost-full", "Bandeja de salida casi llena"),
            Map.entry("output-area-full", "Bandeja de salida llena"), Map.entry("paused", "En pausa"), Map.entry("shutdown", "Apagándose"),
            Map.entry("offline", "Fuera de línea"), Map.entry("spool-area-full", "Cola de impresión llena"),
            Map.entry("connecting-to-device", "Conectando con el dispositivo"), Map.entry("stopping", "Deteniéndose"));
    private static final Set<String> SEVERE_REASONS = Set.of("media-empty", "media-jam", "toner-empty", "marker-supply-empty",
            "marker-waste-full", "door-open", "cover-open", "input-tray-missing", "output-tray-missing", "output-area-full", "shutdown",
            "offline", "spool-area-full", "stopping");
    // SERVICIOS mDNS DE IMPRESION Y ESCANEO QUE SE PREGUNTAN AL EQUIPO
    private static final List<String> MDNS_SERVICES = List.of("_ipp._tcp.local.", "_ipps._tcp.local.", "_printer._tcp.local.",
            "_pdl-datastream._tcp.local.", "_uscan._tcp.local.", "_uscans._tcp.local.", "_scanner._tcp.local.");
    // WS-DISCOVERY 2005/04 (EL QUE HABLAN WSDAPI Y LAS IMPRESORAS WSD) SIN Types: EL EQUIPO RESPONDE CON TODOS SUS TIPOS
    private static final String WSD_PROBE = "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope"
            + " xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
            + " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><soap:Header>"
            + "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
            + "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
            + "<wsa:MessageID>%s</wsa:MessageID></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>";

    // DOCUMENTACION OFICIAL VERIFICADA: PROTOCOLOS Y CONTRASEÑA DE ADMINISTRADOR POR FABRICANTE, Y GUIAS GENERICAS
    private static final String GENERIC = "https://security.utexas.edu/multifunction-hardening-checklist";
    private static final String DRIVERLESS = "https://www.pwg.org/ipp/everywhere.html";
    private static final String STATE_REASONS = "https://www.rfc-editor.org/rfc/rfc8011#section-5.4.12";
    private static final String SNMP_STATUS = "https://support.xerox.com/en-us/article/KB0091982";
    private static final Map<String, Docs> DOCS = Map.of(
            "HP", new Docs("https://www.hp.com/us-en/shop/tech-takes/how-to-secure-home-printer-from-hackers",
                    "https://www.hp.com/us-en/shop/tech-takes/how-to-secure-home-printer-from-hackers"),
            "Brother", new Docs("https://support.brother.com/g/s/id/htmldoc/printer/hl6010dw/uke/html/GUID-6138A592-0F1A-4E55-9676-BBD34BE182F1_1.html",
                    "https://download.brother.com/welcome/doc101815/cv_eng_important_security_inklaser_a.pdf"),
            "Canon", new Docs("https://oip.manual.canon/USRMA-6512-zz-SSM-450-enUS/contents/devu-mcn_mng-rui-secpol.html", GENERIC),
            "Epson", new Docs("https://files.support.epson.com/docid/cpd6/cpd64779/source/printers/source/administration/references/web_config_protocol_settings_printers.html",
                    "https://files.support.epson.com/docid/cpd6/cpd62460/source/printers/source/administration/tasks/changing_admin_password.html"),
            "Xerox", new Docs("https://security.business.xerox.com/en-ac?p=3505", "https://security.business.xerox.com/en-ac?p=3505"));

    private PrinterDiagnosis() {}

    private record Docs(String protocols, String password) {}
    // RESULTADO DE CADA SONDA, VISIBLE EN EL PAQUETE PARA PROBAR LAS REGLAS SIN RED
    record Snmp(boolean answered, String description, String name, String serial, int deviceStatus, int printerStatus,
                        byte[] errors, List<PrinterReport.Supply> supplies) {
        static final Snmp NONE = new Snmp(false, "", "", "", 0, 0, new byte[0], List.of());
    }
    record IppFound(ServiceProbe.Ipp reply, String path) {}
    record Mdns(Map<String, Integer> ports, Map<String, Map<String, String>> txt) {
        static final Mdns NONE = new Mdns(Map.of(), Map.of());
        String text(String service, String key) { return txt.getOrDefault(service, Map.of()).getOrDefault(key, ""); }
    }
    record Wsd(boolean answered, boolean print, boolean scan) {
        static final Wsd NONE = new Wsd(false, false, false);
    }
    record Web(int status, String server, String title, String location) {}
    record Escl(String model, String serial, String version) {}
    record Handshake(ServiceProbe.Tls tls, String failure) {}

    /** Devuelve las IP de la red (todas si {@code segmentId} es null): primero las impresoras y luego el resto por IP. */
    public static List<Ip> candidates(Computer computer, String segmentId) {
        if (computer == null) return List.of();
        List<Device> printers = new ArrayList<>(), others = new ArrayList<>();
        Set<Ip> seen = new LinkedHashSet<>();
        for (Computer.Link link: computer.adapters())
            for (Segment network: link.networks()) {
                if (segmentId != null && !segmentId.equals(network.id())) continue;
                for (Device device: network.devices()) {
                    if (!seen.add(device.ip().identity())) continue;
                    Set<HostEvidence.Signal> signals = device.evidence().observed();
                    boolean printer = device.kind() == DeviceKind.PRINTER || device.evidence().services().printer()
                            || signals.contains(HostEvidence.Signal.IPP) || signals.contains(HostEvidence.Signal.RAW)
                            || signals.contains(HostEvidence.Signal.LPD);
                    (printer ? printers : others).add(device);
                }
            }
        printers.sort(Comparator.comparing(Device::ip));
        others.sort(Comparator.comparing(Device::ip));
        List<Ip> out = new ArrayList<>(printers.size() + others.size());
        for (Device device: printers) out.add(device.ip());
        for (Device device: others) out.add(device.ip());
        return List.copyOf(out);
    }

    /**
     * Diagnostica la impresora {@code target} desde {@code source} por la interfaz {@code ifIndex}. Bloquea unos
     * segundos: llamar desde un trabajo de fondo. Se detiene al interrumpir el hilo o cuando {@code current} es falso.
     * Solo acepta direcciones internas: IPv4 privada o compartida, IPv6 de enlace o única local (nunca una IPv6 global).
     *
     * @throws IllegalArgumentException si el destino no es un equipo interno de la misma familia que el origen
     * @throws CancellationException si se interrumpe o deja de ser vigente
     */
    public static PrinterReport run(Ip target, Ip source, int ifIndex, BooleanSupplier current) {
        if (target == null || source == null || target.v6() != source.v6()) throw new IllegalArgumentException("Target and source must share a family");
        // UNA IPv6 GLOBAL PUEDE SER CUALQUIER EQUIPO DE INTERNET: EL BARRIDO DE PUERTOS Y SNMP NUNCA SALEN DE LA RED INTERNA
        if (!(target.v6() ? target.scope() == Ip.Scope.LINK || target.scope() == Ip.Scope.PRIVATE : target.scope().internal()))
            throw new IllegalArgumentException("Printer diagnosis needs an internal unicast address");
        if (ifIndex <= 0) throw new IllegalArgumentException("Interface index is required");
        BooleanSupplier live = current == null ? () -> true : current;
        int timeout = LAN.serviceMs;
        InetAddress remote = target.zoned(ifIndex).inet(), local = source.zoned(ifIndex).inet();
        String host = target.v6() ? "[" + target.unzoned().text() + "]" : target.text();
        ExecutorService workers = Threads.fanout();
        List<Future<?>> launched = new ArrayList<>();
        try {
            // FASE 1: UDP (SNMP, mDNS, WSD, NBNS) EN PARALELO MIENTRAS UN SOLO SELECTOR PRUEBA LOS PUERTOS TCP
            Future<Snmp> snmp = submit(workers, launched, () -> snmp(remote, local, ifIndex, timeout));
            Future<Mdns> mdns = submit(workers, launched, () -> mdns(remote, local, ifIndex, timeout));
            Future<Wsd> wsd = submit(workers, launched, () -> wsd(remote, local, ifIndex, timeout));
            Future<LanName.Identity> netbios = target.v6() ? null
                    : submit(workers, launched, () -> LanName.nodeStatus(target, source, ifIndex, LAN.nameMs));
            List<Integer> open = Topology.openPorts(local, remote, PORTS, timeout, false);
            require(live);
            Mdns announced = value(mdns, timeout + 500L, Mdns.NONE);
            // FASE 2: LO QUE DEPENDE DE LOS PUERTOS ABIERTOS Y DE LA RUTA IPP QUE ANUNCIA mDNS (rp)
            List<String> paths = new ArrayList<>();
            for (String service: List.of("ipp", "ipps")) {
                String rp = PRINT_PATH.matcher(announced.text(service, "rp")).replaceAll("");
                if (!rp.isEmpty() && !rp.contains("..")) paths.add('/' + LEADING_SLASHES.matcher(rp).replaceAll(""));
            }
            for (String path: List.of("/ipp/print", "/ipp", "/")) if (!paths.contains(path)) paths.add(path);
            Future<IppFound> ipp = open.contains(631) ? submit(workers, launched, () -> ipp(host, local, remote, paths, timeout)) : null;
            Future<Handshake> ipps = open.contains(631) ? submit(workers, launched, () -> handshake(local, remote, 631, timeout)) : null;
            Future<Handshake> https = open.contains(443) ? submit(workers, launched, () -> handshake(local, remote, 443, timeout)) : null;
            Future<Web> web = open.contains(80) ? submit(workers, launched, () -> web(host, local, remote, timeout)) : null;
            Future<String> ftp = open.contains(21) ? submit(workers, launched, () -> banner(local, remote, 21, timeout)) : null;
            Future<String> telnet = open.contains(23) ? submit(workers, launched, () -> banner(local, remote, 23, timeout)) : null;
            int scanPort = announced.ports().getOrDefault("uscan", open.contains(80) ? 80 : 0);
            String scanRoot = EDGE_SLASHES.matcher(SCAN_PATH.matcher(announced.text("uscan", "rs")).replaceAll("")).replaceAll("");
            Future<Escl> escl = scanPort > 0 ? submit(workers, launched,
                    () -> escl(host, local, remote, scanPort, scanRoot.isEmpty() ? "eSCL" : scanRoot, timeout)) : null;
            return report(target, open, value(snmp, 2L * timeout + 500, Snmp.NONE), announced, value(wsd, timeout + 500L, Wsd.NONE),
                    netbios == null ? LanName.Identity.NONE : value(netbios, LAN.nameMs + 500L, LanName.Identity.NONE),
                    ipp == null ? null : value(ipp, 3L * timeout, null), ipps == null ? null : value(ipps, timeout + 500L, null),
                    https == null ? null : value(https, timeout + 500L, null), web == null ? null : value(web, timeout + 500L, null),
                    ftp == null ? null : value(ftp, timeout + 500L, ""), telnet == null ? null : value(telnet, timeout + 500L, ""),
                    escl == null ? null : value(escl, timeout + 500L, null), live);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new CancellationException("Printer diagnosis interrupted");
        } finally {
            for (Future<?> pending: launched) pending.cancel(true);
        }
    }

    static PrinterReport report(Ip target, List<Integer> open, Snmp snmp, Mdns mdns, Wsd wsd, LanName.Identity netbios,
                                        IppFound ipp, Handshake ipps, Handshake https, Web web, String ftp, String telnet, Escl escl,
                                        BooleanSupplier live) {
        require(live);
        ServiceProbe.Ipp attributes = ipp == null ? null : ipp.reply();
        String model = attributes != null ? attributes.text("printer-make-and-model") : "";
        if (model.isEmpty()) model = mdns.text("ipp", "ty");
        if (model.isEmpty()) model = mdns.text("ipps", "ty");
        if (model.isEmpty() && escl != null) model = escl.model();
        if (model.isEmpty()) model = snmp.description();
        String vendor = ServiceProbe.vendor(model + ' ' + mdns.text("ipp", "usb_mfg") + ' ' + snmp.description());
        String name = attributes != null && !attributes.text("printer-info").isEmpty() ? attributes.text("printer-info")
                : attributes != null && !attributes.text("printer-name").isEmpty() ? attributes.text("printer-name")
                : !snmp.name().isEmpty() ? snmp.name() : netbios.name();
        String firmware = attributes == null ? "" : attributes.text("printer-firmware-string-version");
        String serial = !snmp.serial().isEmpty() ? snmp.serial() : escl == null ? "" : escl.serial();

        // ESTADO: IPP PRIMERO (printer-state 3 INACTIVA, 4 PROCESANDO, 5 DETENIDA) Y LUEGO HOST-RESOURCES
        List<String> alerts = new ArrayList<>();
        boolean severe = false, warning = false;
        if (attributes != null) for (Object value: attributes.attributes().getOrDefault("printer-state-reasons", List.of())) {
            if (!(value instanceof String keyword) || keyword.equals("none") || keyword.endsWith("-report")) continue;
            String base = SEVERITY.matcher(keyword).replaceAll("");
            if (alerts.size() < MAX_ALERTS) alerts.add(REASONS.getOrDefault(base, clean(base)));
            if (keyword.endsWith("-error") || !keyword.endsWith("-warning") && SEVERE_REASONS.contains(base)) severe = true;
            else warning = true;
        }
        for (int bit = 0; bit < ERROR_BITS.length; bit++)
            if (bit / 8 < snmp.errors().length && (snmp.errors()[bit / 8] & (0x80 >> (bit % 8))) != 0) {
                if (WARNING_BITS.contains(bit)) warning = true;
                else severe = true;
                if (!alerts.contains(ERROR_BITS[bit]) && alerts.size() < MAX_ALERTS) alerts.add(ERROR_BITS[bit]);
            }
        int ippState = attributes == null ? 0 : integer(attributes.attributes().get("printer-state"));
        String status = switch (ippState) {
            case 3 -> "Lista";
            case 4 -> "Imprimiendo";
            case 5 -> "Detenida";
            default -> switch (snmp.printerStatus()) {
                case 3 -> "Lista";
                case 4 -> "Imprimiendo";
                case 5 -> "Calentando";
                default -> snmp.deviceStatus() == 5 ? "Detenida" : snmp.deviceStatus() == 3 ? "Con advertencias" : "Desconocido";
            };
        };
        boolean stopped = ippState == 5 || ippState == 0 && snmp.deviceStatus() == 5;
        State state = stopped || severe ? State.BAD : warning || snmp.deviceStatus() == 3 ? State.AMBER
                : status.equals("Desconocido") ? State.NEUTRAL : State.GOOD;

        // CONSUMIBLES: SNMP (PRINTER-MIB) O, SI NO RESPONDE, marker-names/marker-levels DE IPP
        List<PrinterReport.Supply> supplies = new ArrayList<>(snmp.supplies());
        if (supplies.isEmpty() && attributes != null) {
            List<Object> names = attributes.attributes().getOrDefault("marker-names", List.of());
            List<Object> levels = attributes.attributes().getOrDefault("marker-levels", List.of());
            for (int i = 0; i < names.size() && i < levels.size() && supplies.size() < MAX_SUPPLIES; i++)
                if (names.get(i) instanceof String label && levels.get(i) instanceof Integer level)
                    supplies.add(new PrinterReport.Supply(clean(label), level < 0 ? level : Math.min(100, level)));
        }

        // PROTOCOLOS
        List<PrinterReport.Probe> probes = new ArrayList<>();
        List<Object> versions = attributes == null ? List.of() : attributes.attributes().getOrDefault("ipp-versions-supported", List.of());
        probes.add(ipp != null ? new PrinterReport.Probe("IPP", 631, State.GOOD, "Responde en " + ipp.path()
                + (versions.isEmpty() ? "" : " · versiones " + String.join(", ", versions.stream().limit(MAX_VERSIONS)
                .map(version -> clean(String.valueOf(version))).toList())))
                : open.contains(631) ? new PrinterReport.Probe("IPP", 631, State.AMBER, "Puerto abierto sin respuesta IPP")
                : new PrinterReport.Probe("IPP", 631, State.NEUTRAL, "Cerrado"));
        probes.add(tlsProbe("IPPS", 631, ipps, open.contains(631)));
        probes.add(new PrinterReport.Probe("RAW / JetDirect", 9100, open.contains(9100) ? State.GOOD : State.NEUTRAL,
                open.contains(9100) ? "Abierto: impresión directa del puerto TCP/IP de Windows" : "Cerrado"));
        probes.add(new PrinterReport.Probe("LPD", 515, open.contains(515) ? State.AMBER : State.NEUTRAL,
                open.contains(515) ? "Abierto, sin autenticación" : "Cerrado"));
        boolean secureRedirect = web != null && web.location().toLowerCase(Locale.ROOT).startsWith("https:");
        String webDetail = web == null ? "Cerrado" : secureRedirect ? "Redirige a HTTPS"
                : web.status() == 401 ? "Pide contraseña" : "Portal sin cifrar · HTTP " + web.status()
                + (web.title().isEmpty() ? "" : " · " + web.title()) + (web.server().isEmpty() ? "" : " · " + web.server());
        boolean plainPortal = web != null && !secureRedirect && web.status() != 401;
        probes.add(new PrinterReport.Probe("Portal web (HTTP)", 80, web == null ? State.NEUTRAL : plainPortal ? State.AMBER : State.GOOD, webDetail));
        probes.add(tlsProbe("Portal web (HTTPS)", 443, https, open.contains(443)));
        probes.add(new PrinterReport.Probe("FTP", 21, ftp == null ? State.NEUTRAL : State.BAD,
                ftp == null ? "Cerrado" : "Abierto" + (ftp.isEmpty() ? "" : " · " + ftp)));
        probes.add(new PrinterReport.Probe("Telnet", 23, telnet == null ? State.NEUTRAL : State.BAD,
                telnet == null ? "Cerrado" : "Abierto" + (telnet.isEmpty() ? "" : " · " + telnet)));
        probes.add(new PrinterReport.Probe("SMB", 445, open.contains(445) ? State.AMBER : State.NEUTRAL,
                open.contains(445) ? "Servidor SMB activo" : "Cerrado"));
        probes.add(new PrinterReport.Probe("SNMP", 161, snmp.answered() ? State.AMBER : State.NEUTRAL,
                snmp.answered() ? "Responde a la comunidad public" + (snmp.description().isEmpty() ? "" : " · " + snmp.description())
                        : "Sin respuesta con la comunidad public"));
        probes.add(new PrinterReport.Probe("WSD", WSD_PORT, wsd.answered() ? State.GOOD : State.NEUTRAL, !wsd.answered()
                ? "Sin respuesta" : "Responde" + (wsd.print() ? " · impresión" : "") + (wsd.scan() ? " · escaneo" : "")));
        List<String> services = new ArrayList<>();
        for (String service: List.of("ipp", "ipps", "printer", "pdl-datastream", "uscan", "uscans", "scanner"))
            if (mdns.ports().containsKey(service) || mdns.txt().containsKey(service)) services.add("_" + service);
        probes.add(new PrinterReport.Probe("mDNS / Bonjour", 5353, services.isEmpty() ? State.NEUTRAL : State.GOOD,
                services.isEmpty() ? "Sin anuncios de impresión ni escaneo" : "Anuncia " + String.join(", ", services)));
        if (escl != null || mdns.ports().containsKey("uscan"))
            probes.add(new PrinterReport.Probe("eSCL (escaneo)", mdns.ports().getOrDefault("uscan", 80), escl == null ? State.AMBER : State.GOOD,
                    escl == null ? "Anunciado sin respuesta" : "Responde" + (escl.version().isEmpty() ? "" : " · versión " + escl.version())));
        boolean nbns = !netbios.equals(LanName.Identity.NONE);
        probes.add(new PrinterReport.Probe("NetBIOS / WINS", 137, nbns ? State.AMBER : State.NEUTRAL,
                nbns ? "Activo" + (netbios.name().isEmpty() ? "" : " · " + netbios.name()) : "Sin respuesta"));

        // RECOMENDACIONES (R3 A3): EXPOSICION, ESTADO, CIFRADO, DESCUBRIMIENTO Y BUENAS PRACTICAS
        Docs docs = DOCS.getOrDefault(vendor, new Docs(GENERIC, GENERIC));
        List<PrinterReport.Advice> advice = new ArrayList<>();
        if (telnet != null) advice.add(new PrinterReport.Advice(State.BAD,
                "Telnet está activo y transmite todo sin cifrar. Desactívalo desde la página web de la impresora.", docs.protocols()));
        if (ftp != null) advice.add(new PrinterReport.Advice(State.BAD,
                "FTP está activo y envía credenciales sin cifrar. Desactívalo si no lo usas.", docs.protocols()));
        if (!alerts.isEmpty() && (severe || stopped)) advice.add(new PrinterReport.Advice(State.BAD,
                "La impresora reporta: " + String.join(", ", alerts) + ". Revisa su panel, el papel, las tapas y los consumibles.", STATE_REASONS));
        else if (stopped) advice.add(new PrinterReport.Advice(State.BAD,
                "La impresora está detenida. Revisa su panel y reanúdala.", STATE_REASONS));
        if (snmp.answered()) advice.add(new PrinterReport.Advice(State.AMBER, "SNMP responde a la comunidad pública por defecto"
                + " (public). Cámbiala o usa SNMPv3. Si Windows consulta su estado por SNMP, usa la misma comunidad en su puerto TCP/IP.",
                docs.protocols()));
        boolean tlsWeb = https != null && https.tls() != null, tlsIpp = ipps != null && ipps.tls() != null;
        if (web != null && !tlsWeb) advice.add(new PrinterReport.Advice(State.AMBER,
                "La administración web no usa cifrado. Activa HTTPS en la impresora.", docs.protocols()));
        else if (plainPortal) advice.add(new PrinterReport.Advice(State.AMBER,
                "El portal también responde sin cifrar. Fuerza HTTPS y desactiva HTTP si el modelo lo permite.", docs.protocols()));
        if (open.contains(515)) advice.add(new PrinterReport.Advice(State.AMBER,
                "LPD está activo y no pide autenticación. Desactívalo si imprimes por IPP o por el puerto TCP/IP.", docs.protocols()));
        if (open.contains(445)) advice.add(new PrinterReport.Advice(State.AMBER,
                "La impresora tiene un servidor SMB activo. Desactívalo si no escaneas a carpetas ni imprimes por SMB.", docs.protocols()));
        if (nbns) advice.add(new PrinterReport.Advice(State.AMBER,
                "NetBIOS (WINS) está activo. Desactívalo si nadie usa su nombre NetBIOS.", docs.protocols()));
        if (ipp != null && !tlsIpp && !tlsWeb) advice.add(new PrinterReport.Advice(State.AMBER,
                "IPP funciona sin cifrado. Activa IPPS si la impresora lo admite.", docs.protocols()));
        for (Handshake handshake: Arrays.asList(ipps, https)) {
            if (handshake == null) continue;
            if (handshake.tls() == null && handshake.failure().contains("protocol")) advice.add(new PrinterReport.Advice(State.AMBER,
                    "La impresora solo ofrece TLS antiguo o incompatible. Actualiza su firmware y exige TLS 1.2 o superior.", docs.protocols()));
            else if (handshake.tls() != null && handshake.tls().leaf() != null && handshake.tls().leaf().getNotAfter().before(new Date()))
                advice.add(new PrinterReport.Advice(State.AMBER, "Su certificado HTTPS venció. Genera uno nuevo desde la página web.", docs.protocols()));
        }
        for (PrinterReport.Supply supply: supplies)
            if (supply.level() >= 0 && supply.level() <= LOW_SUPPLY) advice.add(new PrinterReport.Advice(State.AMBER,
                    "Consumible bajo: " + supply.name() + " " + supply.level() + " %. Prepara el reemplazo.", STATE_REASONS));
        if (ipp != null && services.isEmpty()) advice.add(new PrinterReport.Advice(State.AMBER,
                "mDNS (Bonjour) no responde. AirPrint, Mopria y el descubrimiento IPP no la encontrarán. Actívalo.", docs.protocols()));
        if (wsd.answered()) advice.add(new PrinterReport.Advice(State.NEUTRAL, "WSD suele dejar la impresora sin conexión en"
                + " Windows. Agrégala con un puerto TCP/IP estándar o como impresora IPP. Si no usas WSD, desactívalo.", docs.protocols()));
        if (!snmp.answered() && (open.contains(9100) || open.contains(515))) advice.add(new PrinterReport.Advice(State.NEUTRAL,
                "No responde a SNMP. Si Windows la muestra sin conexión, desmarca Estado SNMP habilitado en su puerto TCP/IP.", SNMP_STATUS));
        for (Handshake handshake: Arrays.asList(ipps, https))
            if (handshake != null && handshake.tls() != null && handshake.tls().leaf() != null
                    && handshake.tls().leaf().getSubjectX500Principal().equals(handshake.tls().leaf().getIssuerX500Principal())) {
                advice.add(new PrinterReport.Advice(State.NEUTRAL,
                        "El certificado HTTPS es autofirmado. Es normal en impresoras, pero no prueba su identidad.", docs.protocols()));
                break;
            }
        if (!versions.isEmpty() && versions.stream().noneMatch(version -> String.valueOf(version).startsWith("2.")))
            advice.add(new PrinterReport.Advice(State.NEUTRAL, "Solo admite IPP 1.x. Windows la maneja igual.", DRIVERLESS));
        advice.add(new PrinterReport.Advice(State.NEUTRAL, "Reserva su IP en el router (DHCP) o asígnale una IP fija para que el"
                + " puerto de impresión de Windows no quede apuntando a otra dirección.", GENERIC));
        if (web != null || tlsWeb) advice.add(new PrinterReport.Advice(State.NEUTRAL, vendor.equals("Brother")
                ? "Cambia la contraseña de administrador. En Brother la inicial está en la etiqueta del equipo marcada Pwd."
                : "Cambia la contraseña de administrador de la página web si conserva la de fábrica.", docs.password()));
        List<Object> features = attributes == null ? List.of() : attributes.attributes().getOrDefault("ipp-features-supported", List.of());
        boolean driverless = features.contains("ipp-everywhere") || attributes != null && attributes.attributes().containsKey("urf-supported")
                || !mdns.text("ipp", "urf").isEmpty() || !mdns.text("ipp", "mopria-certified").isEmpty()
                || attributes != null && attributes.attributes().containsKey("mopria-certified");
        if (driverless) advice.add(new PrinterReport.Advice(State.GOOD, "Admite impresión sin controlador (IPP Everywhere,"
                + " AirPrint o Mopria). En Windows agrégala como impresora IPP.", DRIVERLESS));
        advice.sort(Comparator.comparingInt(item -> -item.severity().severity(true)));
        LOGGER.debug(IT, "Printer diagnosis of {}: {} open ports, IPP {}, SNMP {}", target, open.size(), ipp != null, snmp.answered());
        return new PrinterReport(target, System.currentTimeMillis(), vendor, clean(model), clean(name), clean(firmware), clean(serial),
                state, status, alerts, supplies, probes, advice);
    }

    private static PrinterReport.Probe tlsProbe(String protocol, int port, Handshake handshake, boolean open) {
        if (!open || handshake == null) return new PrinterReport.Probe(protocol, port, State.NEUTRAL, "Cerrado");
        if (handshake.tls() == null) return new PrinterReport.Probe(protocol, port, State.NEUTRAL, "Sin TLS en este puerto");
        boolean self = handshake.tls().leaf() != null
                && handshake.tls().leaf().getSubjectX500Principal().equals(handshake.tls().leaf().getIssuerX500Principal());
        return new PrinterReport.Probe(protocol, port, State.GOOD, handshake.tls().protocol() + (self ? " · certificado autofirmado" : ""));
    }

    // GET DE IDENTIDAD, GETNEXT DE LAS COLUMNAS DE ESTADO Y RECORRIDO ACOTADO DE LA TABLA DE CONSUMIBLES (COMUNIDAD public)
    private static Snmp snmp(InetAddress target, InetAddress local, int ifIndex, int timeout) {
        long first = System.nanoTime() + timeout * 1_000_000L, deadline = System.nanoTime() + 2L * timeout * 1_000_000L;
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, local, new InetSocketAddress(target, 161))) {
            var system = ServiceProbe.snmpExchange(ServiceProbe.snmpSocket(socket, first), List.of(SYS_DESCR, SYS_NAME), 0xA0);
            if (system.isEmpty()) return Snmp.NONE;
            ServiceProbe.SnmpQuery query = ServiceProbe.snmpSocket(socket, deadline);
            String description = text(system.get(SYS_DESCR)), name = text(system.get(SYS_NAME)), serial = "";
            int printerStatus = 0, deviceStatus = 0;
            byte[] errors = new byte[0];
            String index = "";
            for (var entry: ServiceProbe.snmpExchange(query, List.of(HR_PRINTER_STATUS, HR_ERROR_STATE, PRT_SERIAL, PRT_NAME), 0xA1).entrySet()) {
                String oid = entry.getKey();
                if (oid.startsWith(HR_PRINTER_STATUS + '.')) {
                    printerStatus = number(entry.getValue());
                    index = oid.substring(HR_PRINTER_STATUS.length() + 1);
                } else if (oid.startsWith(HR_ERROR_STATE + '.') && entry.getValue().tag() == 4) errors = entry.getValue().bytes();
                else if (oid.startsWith(PRT_SERIAL + '.')) serial = text(entry.getValue());
                else if (oid.startsWith(PRT_NAME + '.') && !text(entry.getValue()).isEmpty()) name = text(entry.getValue());
            }
            // prtMarkerSuppliesDescription: CADA FILA <hrDeviceIndex>.<n> DA SU CAPACIDAD (.8) Y SU NIVEL (.9)
            Map<String, String> names = new LinkedHashMap<>();
            String cursor = SUPPLY_NAME;
            while (names.size() < MAX_SUPPLIES && System.nanoTime() < deadline) {
                var next = ServiceProbe.snmpExchange(query, List.of(cursor), 0xA1);
                if (next.size() != 1) break;
                var entry = next.entrySet().iterator().next();
                if (!entry.getKey().startsWith(SUPPLY_NAME + '.') || entry.getKey().equals(cursor)) break;
                cursor = entry.getKey();
                names.put(cursor.substring(SUPPLY_NAME.length() + 1), text(entry.getValue()));
            }
            List<String> oids = new ArrayList<>();
            for (String row: names.keySet()) { oids.add(SUPPLY_MAX + '.' + row); oids.add(SUPPLY_LEVEL + '.' + row); }
            if (!index.isEmpty()) oids.add(HR_DEVICE_STATUS + '.' + index);
            var values = oids.isEmpty() ? Map.<String, ServiceProbe.SnmpValue>of() : ServiceProbe.snmpExchange(query, oids, 0xA0);
            if (!index.isEmpty()) deviceStatus = number(values.get(HR_DEVICE_STATUS + '.' + index));
            List<PrinterReport.Supply> supplies = new ArrayList<>();
            for (var row: names.entrySet()) {
                int max = number(values.get(SUPPLY_MAX + '.' + row.getKey())), level = number(values.get(SUPPLY_LEVEL + '.' + row.getKey()));
                // NIVEL -3 SIGNIFICA "QUEDA ALGO" Y -2 DESCONOCIDO. CON CAPACIDAD POSITIVA EL NIVEL SE VUELVE PORCENTAJE
                int percent = level == -3 ? -3 : level >= 0 && max > 0 ? Math.min(100, (int) (level * 100L / max)) : -1;
                supplies.add(new PrinterReport.Supply(row.getValue().isEmpty() ? "Consumible " + row.getKey() : row.getValue(), percent));
            }
            return new Snmp(true, description, name, serial, deviceStatus, printerStatus, errors, supplies);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException unavailable) {
            LOGGER.debug(IT, "Printer SNMP unavailable at {}", target, unavailable);
        }
        return Snmp.NONE;
    }

    // mDNS UNICAST AL PUERTO 5353 DEL EQUIPO (RFC 6762): PUERTO DE CADA SERVICIO (SRV) Y SU TXT (rp, ty, URF, rs...)
    private static Mdns mdns(InetAddress target, InetAddress local, int ifIndex, int timeout) {
        Map<String, Integer> ports = new LinkedHashMap<>();
        Map<String, Map<String, String>> txt = new LinkedHashMap<>();
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, local, new InetSocketAddress(target, 5353))) {
            Message query = new Message(0);
            for (String service: MDNS_SERVICES)
                query.addRecord(Record.newRecord(Name.fromString(service), Type.PTR, DClass.IN | 0x8000), Section.QUESTION);
            socket.send(query.toWire());
            long deadline = System.nanoTime() + timeout * 1_000_000L;
            while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline) {
                byte[] bytes = socket.receive();
                if (bytes == null) { Thread.sleep(10); continue; }
                Message response = new Message(bytes);
                for (int section = Section.ANSWER; section <= Section.ADDITIONAL; section++)
                    for (Record record: response.getSection(section)) {
                        String owner = record.getName().toString().toLowerCase(Locale.ROOT), service = null;
                        for (String candidate: MDNS_SERVICES)
                            if (owner.endsWith('.' + candidate)) service = candidate.substring(1, candidate.indexOf("._tcp"));
                        if (service == null) continue;
                        if (record instanceof SRVRecord srv) ports.putIfAbsent(service, srv.getPort());
                        if (record instanceof TXTRecord text) for (String field: text.getStrings()) {
                            int equal = field.indexOf('=');
                            if (equal < 1) continue;
                            Map<String, String> fields = txt.computeIfAbsent(service, ignored -> new LinkedHashMap<>());
                            if (fields.size() < 64) fields.putIfAbsent(field.substring(0, equal).toLowerCase(Locale.ROOT), clean(field.substring(equal + 1)));
                        }
                    }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException unavailable) {
            LOGGER.debug(IT, "Printer mDNS unavailable at {}", target, unavailable);
        }
        return new Mdns(Map.copyOf(ports), Map.copyOf(txt));
    }

    // PROBE WS-DISCOVERY DIRIGIDO A UDP 3702 DEL EQUIPO. SOLO VALE UN ProbeMatches QUE RESPONDE A NUESTRO MessageID
    private static Wsd wsd(InetAddress target, InetAddress local, int ifIndex, int timeout) {
        String id = "urn:uuid:" + UUID.randomUUID();
        byte[] probe = WSD_PROBE.formatted(id).getBytes(StandardCharsets.UTF_8);
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, local, new InetSocketAddress(target, WSD_PORT))) {
            socket.send(probe);
            long start = System.nanoTime(), deadline = start + timeout * 1_000_000L;
            boolean resent = false;
            while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline) {
                // UDP: UN SEGUNDO ENVIO A MITAD DEL PLAZO CUBRE UNA PERDIDA
                if (!resent && System.nanoTime() - start >= timeout * 500_000L) { socket.send(probe); resent = true; }
                byte[] bytes = socket.receive();
                if (bytes == null) { Thread.sleep(10); continue; }
                Wsd found = wsdMatch(bytes, id);
                if (found.answered()) return found;
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException unavailable) {
            LOGGER.debug(IT, "Printer WSD unavailable at {}", target, unavailable);
        }
        return Wsd.NONE;
    }

    static Wsd wsdMatch(byte[] datagram, String messageId) {
        try {
            Xml.Node root = Xml.parse(datagram, BODY_LIMIT_BYTES);
            Xml.Node match = root.find("ProbeMatch"), relates = root.find("RelatesTo");
            if (match == null || relates != null && !relates.text().equals(messageId)) return Wsd.NONE;
            String types = match.childText("Types");
            return new Wsd(true, types.contains("PrintDeviceType"), types.contains("ScanDeviceType"));
        } catch (IOException malformed) {
            return Wsd.NONE;
        }
    }

    // GET-PRINTER-ATTRIBUTES POR HTTP 631: CADA RUTA CON IPP 2.0 Y, SI LA RECHAZA POR VERSION (0x0503), CON 1.1
    private static IppFound ipp(String host, InetAddress local, InetAddress target, List<String> paths, int timeout)
            throws InterruptedException {
        long deadline = System.nanoTime() + 3L * timeout * 1_000_000L;
        for (String path: paths)
            for (int version: new int[]{0x0200, 0x0101}) {
                long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                if (remaining < 1) return null;
                try {
                    byte[] body = ServiceProbe.ippRequest("ipp://" + host + ":631" + path, version, IPP_ATTRIBUTES);
                    var response = Http.bytes(Http.request(URI.create("http://" + host + ":631" + path))
                            .timeout(Duration.ofMillis(Math.min(timeout, remaining))).header("Content-Type", "application/ipp")
                            .POST(HttpRequest.BodyPublishers.noBody()).build(), local, target, body, BODY_LIMIT_BYTES);
                    ServiceProbe.Ipp reply = response.statusCode() == 200 ? ServiceProbe.ipp(response.body()) : null;
                    if (reply == null) break;
                    if (reply.status() == 0x0503) continue;
                    if (reply.status() <= 0x00FF) return new IppFound(reply, path);
                    break;
                } catch (IOException failure) {
                    break;
                }
            }
        return null;
    }

    // SALUDO TLS DE CAPTURA: NUNCA SE ENVIAN DATOS POR UN TLS SIN VALIDAR, SOLO SE LEEN PROTOCOLO Y CERTIFICADO
    private static Handshake handshake(InetAddress local, InetAddress target, int port, int timeout) {
        try {
            return new Handshake(ServiceProbe.handshake(local, target, port, timeout), "");
        } catch (IOException | RuntimeException failure) {
            String reason = failure.getMessage() == null ? "" : failure.getMessage().toLowerCase(Locale.ROOT);
            return new Handshake(null, reason);
        }
    }

    // PORTAL WEB EN EL 80: ESTADO, CABECERA Server, REDIRECCION Y TITULO. SOLO SE LEEN LOS PRIMEROS 64 KB
    private static Web web(String host, InetAddress local, InetAddress target, int timeout) {
        try (Http.Exchange page = Http.open(Http.request("http://" + host + '/').timeout(Duration.ofMillis(timeout)).GET().build(),
                local, target, null)) {
            String server = clean(page.headers().firstValue("Server").orElse(""));
            String location = clean(page.headers().firstValue("Location").orElse(""));
            String title = page.statusCode() >= 200 && page.statusCode() < 300
                    ? clean(Topology.titleFromLanding(new String(page.body().readNBytes(BODY_LIMIT_BYTES), StandardCharsets.UTF_8))) : "";
            return new Web(page.statusCode(), server, title, location);
        } catch (IOException | RuntimeException unavailable) {
            return new Web(0, "", "", "");
        }
    }

    // BANNER DE FTP O TELNET: SOLO SE LEE LO QUE EL SERVIDOR ENVIA AL CONECTAR. NUNCA SE ESCRIBE
    private static String banner(InetAddress local, InetAddress target, int port, int timeout) {
        try (Socket socket = new Socket()) {
            socket.bind(new InetSocketAddress(local, 0));
            socket.connect(new InetSocketAddress(target, port), timeout);
            socket.setSoTimeout(Math.min(timeout, 1_500));
            InputStream input = socket.getInputStream();
            byte[] bytes = input.readNBytes(1);
            if (bytes.length == 0) return "";
            byte[] rest = new byte[BANNER_BYTES - 1];
            int count = 0;
            try { count = Math.max(0, input.read(rest)); } catch (IOException silent) { /* EL BANNER PUEDE SER UN SOLO PAQUETE. */ }
            StringBuilder text = new StringBuilder();
            // TELNET NEGOCIA CON BYTES IAC (0xFF...) QUE NO SON TEXTO: SOLO QUEDA ASCII IMPRIMIBLE
            for (int i = -1; i < count; i++) {
                int c = (i < 0 ? bytes[0] : rest[i]) & 255;
                if (c >= 0x20 && c < 0x7F) text.append((char) c);
                else if ((c == '\r' || c == '\n') && !text.isEmpty()) text.append(' ');
            }
            return clean(text.toString());
        } catch (IOException | RuntimeException unavailable) {
            return "";
        }
    }

    // eSCL: GET <raiz>/ScannerCapabilities DEVUELVE XML CON pwg:MakeAndModel, pwg:SerialNumber Y pwg:Version
    private static Escl escl(String host, InetAddress local, InetAddress target, int port, String root, int timeout) {
        try {
            var response = Http.bytes(Http.request(URI.create("http://" + host + ':' + port + '/' + root + "/ScannerCapabilities"))
                    .timeout(Duration.ofMillis(timeout)).GET().build(), local, target, null, BODY_LIMIT_BYTES);
            if (response.statusCode() != 200) return null;
            Xml.Node capabilities = Xml.parse(response.body(), BODY_LIMIT_BYTES);
            if (!capabilities.name().equalsIgnoreCase("ScannerCapabilities")) return null;
            return new Escl(clean(capabilities.childText("MakeAndModel")), clean(capabilities.childText("SerialNumber")),
                    clean(capabilities.childText("Version")));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException | RuntimeException unavailable) {
            return null;
        }
    }

    // UTILITY

    private static <T> Future<T> submit(ExecutorService workers, List<Future<?>> launched, Callable<T> task) {
        Future<T> future = workers.submit(task);
        launched.add(future);
        return future;
    }

    // CADA SONDA APORTA POR SEPARADO: UNA QUE NO TERMINA A TIEMPO SE CANCELA Y DEJA SU VALOR VACIO
    private static <T> T value(Future<T> future, long timeoutMs, T fallback) throws InterruptedException {
        try {
            T value = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            return value == null ? fallback : value;
        } catch (ExecutionException | TimeoutException | CancellationException failed) {
            future.cancel(true);
            return fallback;
        }
    }

    private static void require(BooleanSupplier live) {
        if (Thread.currentThread().isInterrupted() || !live.getAsBoolean()) throw new CancellationException("Printer diagnosis cancelled");
    }

    // ENTERO BER CON SIGNO (LOS NIVELES -2 Y -3 DE PRINTER-MIB SON NEGATIVOS). 0 SI NO ES UN ENTERO
    static int number(ServiceProbe.SnmpValue value) {
        if (value == null || value.tag() != 2 || value.bytes().length < 1 || value.bytes().length > 4) return 0;
        int number = value.bytes()[0];
        for (int i = 1; i < value.bytes().length; i++) number = number << 8 | value.bytes()[i] & 255;
        return number;
    }

    private static int integer(List<Object> values) {
        return values != null && !values.isEmpty() && values.getFirst() instanceof Integer number ? number : 0;
    }

    private static String text(ServiceProbe.SnmpValue value) {
        return value == null || value.tag() != 4 ? "" : clean(new String(value.bytes(), StandardCharsets.UTF_8));
    }

    // TEXTO DE UN EQUIPO NO CONFIABLE: SIN CONTROLES NI FORMATO Y CON LARGO ACOTADO
    private static String clean(String value) {
        return Text.clean(value, TEXT_LIMIT);
    }
}
