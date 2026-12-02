package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.FingerprintResult.Evidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Oui;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/**
 * Huella del router desde la LAN: une OUI, portal web, certificado TLS, SNMP, UPnP, TR-064, versión DNS CHAOS y puertos
 * abiertos en fabricante, modelo, firmware y confianza, más las observaciones de seguridad. Solo lee, nunca inicia
 * sesión ni prueba contraseñas.
 */
public final class RouterFingerprint {
    private static final Marker IT = MarkerManager.getMarker(RouterFingerprint.class.getSimpleName());
    // SSH, TELNET, DNS, WEB, SSDP, TR-069, WINBOX, WEB ALTERNA Y TR-064
    private static final int[] PORTS = {22, 23, 53, 80, 443, 1900, 7547, 8080, 8291, 8443, 49_000};
    private static final int PAGE_LIMIT_BYTES = 16_384, TEXT_LIMIT = 160;
    // PESOS POR SEÑAL, LA CONFIANZA NUNCA LLEGA AL 100 % SIN REUNIR AL MENOS STRONG PUNTOS DE ACUERDO
    private static final int UPNP = 30, TR064 = 30, SNMP = 20, TITLE = 20, REALM = 20, OUI = 15, TLS = 15, SERVER = 15,
            PORTS_HINT = 15, SSDP = 10, CHAOS = 10, NETBIOS = 10, ISP = 5, STRONG = 50;
    private static final Pattern REALM_VALUE = Pattern.compile("realm=\"([^\"]{1,120})\"", Pattern.CASE_INSENSITIVE);
    // MODELOS ZTE QUE ENTREGAN TELMEX Y TOTALPLAY, NOMBRADOS EN EL TITULO DE SU PORTAL
    private static final Pattern ZTE_MODEL = Pattern.compile("(?i)\\b(F6[678]0L?)\\b");
    // PALABRA CLAVE (MINUSCULAS) Y FABRICANTE. LAS PALABRAS DE HASTA CUATRO LETRAS EXIGEN PALABRA COMPLETA, LOS MODELOS
    // CON DIGITOS VALEN COMO PREFIJO (F670L)
    private static final Map<String, String> VENDORS = vendors("huawei=Huawei", "echolife=Huawei", "hg8245=Huawei", "hg8145=Huawei",
            "hn8145=Huawei", "zte=ZTE", "zxhn=ZTE", "f660=ZTE", "f670=ZTE", "f680=ZTE", "tp-link=TP-Link", "tplink=TP-Link",
            "archer=TP-Link", "mercusys=Mercusys", "netgear=Netgear", "asus=ASUS", "asustek=ASUS", "rt-ac=ASUS", "rt-ax=ASUS",
            "gt-ax=ASUS", "linksys=Linksys", "d-link=D-Link",
            "dlink=D-Link", "mikrotik=MikroTik", "routeros=MikroTik", "ubiquiti=Ubiquiti", "unifi=Ubiquiti", "edgeos=Ubiquiti",
            "avm=AVM", "fritz=AVM", "technicolor=Technicolor", "vantiva=Technicolor", "thomson=Technicolor", "sagemcom=Sagemcom",
            "f@st=Sagemcom", "arris=Arris", "commscope=Arris", "zyxel=Zyxel", "cisco=Cisco", "nokia=Nokia", "alcatel=Nokia",
            "xiaomi=Xiaomi", "tenda=Tenda", "totolink=TOTOLINK", "fiberhome=FiberHome", "askey=Askey", "sercomm=Sercomm",
            "actiontec=Actiontec", "calix=Calix", "hitron=Hitron", "ubee=Ubee", "motorola=Motorola", "intelbras=Intelbras",
            "mitrastar=MitraStar", "skyworth=Skyworth", "kaon=Kaon", "openwrt=OpenWrt", "dd-wrt=DD-WRT", "pfsense=pfSense",
            "opnsense=OPNsense", "synology=Synology", "eero=eero", "aruba=Aruba", "ruckus=Ruckus", "cambium=Cambium",
            "draytek=DrayTek", "fortinet=Fortinet", "fortigate=Fortinet", "sonicwall=SonicWall", "juniper=Juniper",
            "belkin=Belkin", "buffalo=Buffalo", "edimax=Edimax", "trendnet=TRENDnet", "compal=Compal", "cudy=Cudy",
            "gl.inet=GL.iNet", "teltonika=Teltonika", "sophos=Sophos");

    private RouterFingerprint() {}

    // PORTAL WEB DEL ROUTER: ESTADO, CABECERA Server, REINO DE WWW-Authenticate, TITULO UTIL Y REDIRECCION
    record Landing(int status, String server, String realm, String title, String location) {
        static final Landing NONE = new Landing(0, "", "", "", "");
    }

    /**
     * Reúne la huella de {@code gateway} desde {@code source} por la interfaz {@code ifIndex}. {@code mac} puede ser null
     * (se resuelve por ARP) y {@code upnp} y {@code tr064} son los resultados ya medidos o null. Bloquea.
     */
    public static FingerprintResult inspect(Ip source, int ifIndex, Ip gateway, Mac mac, UpnpResult upnp, Tr064Result tr064,
                                            int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 30_000) throw new IllegalArgumentException("Fingerprint timeout must be 100..30000 ms");
        if (source == null || gateway == null || source.v6() || gateway.v6())
            return new FingerprintResult(gateway, "", "", "", 0, List.of(), List.of(), List.of(), State.NEUTRAL,
                    "La interfaz no tiene una puerta de enlace IPv4.", System.currentTimeMillis());
        final List<Future<?>> launched = new ArrayList<>();
        try {
            // SNMP, CERTIFICADO Y TITULO LOS REUNE ServiceProbe, DNS CHAOS VA EN PARALELO MIENTRAS SE PRUEBAN LOS PUERTOS
            final Future<ServiceInfo> services = Threads.fanout().submit(() -> ServiceProbe.inspect(gateway, source, ifIndex));
            final Future<String> chaos = Threads.fanout().submit(() -> chaos(source, gateway, timeoutMs));
            final Future<LanName.Identity> netbios = Threads.fanout().submit(() -> LanName.nodeStatus(gateway, source, ifIndex, timeoutMs));
            launched.add(services);
            launched.add(chaos);
            launched.add(netbios);
            final List<Integer> answered = Topology.openPorts(source.inet(), gateway.inet(), PORTS, timeoutMs, false);
            final List<Integer> open = new ArrayList<>();
            for (final int port: PORTS) if (answered.contains(port)) open.add(port);
            final Landing landing = open.contains(80) ? landing(source, gateway, 80, timeoutMs)
                    : open.contains(8080) ? landing(source, gateway, 8080, timeoutMs) : Landing.NONE;
            // LA MAC DE ARP ES LA DEL ENLACE, EL UNIT_ID DE NETBIOS SOLO LA SUSTITUYE SI ARP NO RESPONDE
            final LanName.Identity name = result(netbios, 2L * timeoutMs + 500, LanName.Identity.NONE);
            final Mac arp = mac != null || ifIndex <= 0 ? mac : Iphlp.resolveNeighbor(ifIndex, gateway).mac();
            return assess(gateway, arp != null ? arp : name.mac(), landing, result(services, 2L * LAN.serviceMs + 1_000, ServiceInfo.NONE),
                    open, result(chaos, 2L * timeoutMs + 500, ""), upnp, tr064, name.name());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return new FingerprintResult(gateway, "", "", "", 0, List.of(), List.of(), List.of(), State.NEUTRAL,
                    "La identificación del router se canceló.", System.currentTimeMillis());
        } finally {
            for (final Future<?> pending: launched) pending.cancel(true);
        }
    }

    // FABRICANTE CON MAS PESO, MODELO DE SU FUENTE MAS FUERTE, CONFIANZA Y OBSERVACIONES, PURA PARA PROBARLA SIN RED
    static FingerprintResult assess(Ip gateway, Mac mac, Landing landing, ServiceInfo services, List<Integer> open, String chaos,
                                    UpnpResult upnp, Tr064Result tr064, String netbios) {
        final List<Evidence> evidence = new ArrayList<>();
        final String source = services.source().toUpperCase(Locale.ROOT);
        if (tr064 != null && tr064.present() && !(tr064.manufacturer() + tr064.modelName()).isBlank())
            add(evidence, "TR-064", join(tr064.manufacturer(), tr064.modelName(), tr064.softwareVersion()),
                    named(tr064.manufacturer() + ' ' + tr064.modelName()), TR064);
        if (upnp != null && upnp.present() && !(upnp.manufacturer() + upnp.modelName()).isBlank())
            add(evidence, "UPnP", join(upnp.manufacturer(), upnp.modelName(), upnp.modelNumber()),
                    named(upnp.manufacturer() + ' ' + upnp.modelName() + ' ' + upnp.friendlyName()), UPNP);
        if (source.contains("SNMP") && !services.model().isBlank()) add(evidence, "SNMP", services.model(), vendor(services.model()), SNMP);
        final String title = !landing.title().isBlank() ? landing.title() : source.contains("HTTP") ? services.name() : "";
        if (!title.isBlank()) add(evidence, "HTTP título", title, vendor(title), TITLE);
        if (!landing.realm().isBlank()) add(evidence, "HTTP reino", landing.realm(), vendor(landing.realm()), REALM);
        final String ouiVendor = mac == null ? null : Oui.vendor(mac);
        if (ouiVendor != null && !ouiVendor.isBlank()) add(evidence, "OUI", ouiVendor, named(ouiVendor), OUI);
        if (source.contains("TLS") && !(services.vendor() + services.hostname()).isBlank())
            add(evidence, "TLS", join(services.vendor(), services.hostname()), services.vendor().isBlank() ? vendor(services.hostname())
                    : named(services.vendor()), TLS);
        if (!landing.server().isBlank()) add(evidence, "HTTP Server", landing.server(), vendor(landing.server()), SERVER);
        if (upnp != null && upnp.present() && !upnp.server().isBlank()) add(evidence, "SSDP Server", upnp.server(), vendor(upnp.server()), SSDP);
        if (!chaos.isBlank()) add(evidence, "DNS CHAOS", chaos, vendor(chaos), CHAOS);
        if (!netbios.isBlank()) add(evidence, "NetBIOS", netbios, vendor(netbios), NETBIOS);
        if (open.contains(8291)) add(evidence, "Puertos", "Winbox (8291)", "MikroTik", PORTS_HINT);
        // PISTAS DE CPE DE OPERADORES DE MEXICO Y LATAM: SOLO EVIDENCIA DEBIL, NUNCA NOMBRAN UN MODELO POR SI SOLAS
        final String known = top(evidence);
        final String address = gateway.text();
        if (address.equals("192.168.1.254") && List.of("Huawei", "ZTE", "Technicolor", "Sagemcom").contains(known))
            add(evidence, "Pista de operador", "Puerta 192.168.1.254, común en módems de Telmex Infinitum", known, ISP);
        if (address.equals("192.168.100.1") && known.equals("Huawei"))
            add(evidence, "Pista de operador", "Puerta 192.168.100.1, común en ONT Huawei de Telmex y Totalplay", known, ISP);
        if (address.equals("192.168.0.1") && List.of("Arris", "Technicolor", "Sagemcom", "Hitron", "Ubee").contains(known))
            add(evidence, "Pista de operador", "Puerta 192.168.0.1, común en cablemódems de Izzi y Megacable", known, ISP);
        final Matcher zte = ZTE_MODEL.matcher(title);
        if (zte.find()) add(evidence, "Pista de operador", "ZTE " + zte.group(1).toUpperCase(Locale.ROOT)
                + ", común en Telmex y Totalplay", "ZTE", ISP);
        // CONFIANZA: PESO DEL FABRICANTE GANADOR SOBRE LO QUE NOMBRA A ALGUNO, CON UN PISO PARA QUE UNA SEÑAL DEBIL NO BASTE
        final String vendor = top(evidence);
        final int attributed = evidence.stream().filter(item -> !item.vendor().isEmpty()).mapToInt(Evidence::weight).sum();
        final int score = evidence.stream().filter(item -> item.vendor().equals(vendor)).mapToInt(Evidence::weight).sum();
        final int confidence = vendor.isEmpty() ? 0 : (int) Math.round(100.0 * score / Math.max(attributed, STRONG));
        String model = "";
        if (tr064 != null && tr064.present() && !tr064.modelName().isBlank() && sameVendor(vendor, tr064.manufacturer() + ' ' + tr064.modelName()))
            model = tr064.modelName();
        else if (upnp != null && upnp.present() && !upnp.modelName().isBlank()
                && sameVendor(vendor, upnp.manufacturer() + ' ' + upnp.modelName() + ' ' + upnp.friendlyName()))
            model = join(upnp.modelName(), upnp.modelNumber().chars().anyMatch(Character::isDigit)
                    && !upnp.modelName().toLowerCase(Locale.ROOT).contains(upnp.modelNumber().toLowerCase(Locale.ROOT)) ? upnp.modelNumber() : "");
        else if (zte.find(0) && vendor.equals("ZTE")) model = zte.group(1).toUpperCase(Locale.ROOT);
        final String firmware = tr064 != null && tr064.present() ? tr064.softwareVersion() : "";
        final List<Finding> findings = findings(open, landing, services, upnp);
        State state = open.isEmpty() && evidence.isEmpty() ? State.NEUTRAL : State.GOOD;
        for (final Finding finding: findings) state = State.worst(false, state, finding.state());
        final long warnings = findings.stream().filter(finding -> finding.state() == State.BAD || finding.state() == State.AMBER).count();
        final String summary = (vendor.isEmpty() ? "No se pudo identificar el fabricante del router."
                : "Router " + Ssdp.label(vendor, model) + " (confianza " + confidence + " %).")
                + (warnings == 0 ? "" : warnings == 1 ? " 1 observación de seguridad." : " " + warnings + " observaciones de seguridad.");
        return new FingerprintResult(gateway, vendor, model, firmware, confidence, evidence, open, findings, state, summary, System.currentTimeMillis());
    }

    // OBSERVACIONES DE SEGURIDAD QUE SE VEN DESDE LA LAN
    private static List<Finding> findings(List<Integer> open, Landing landing, ServiceInfo services, UpnpResult upnp) {
        final List<Finding> findings = new ArrayList<>();
        if (open.contains(23)) findings.add(new Finding(State.BAD, "Telnet abierto en el router", "Telnet envía usuario y contraseña "
                + "sin cifrar y es la puerta de entrada de botnets como Mirai. Desactívalo y administra el router por HTTPS."));
        if (landing.server().toLowerCase(Locale.ROOT).contains("rompager/4.07")) findings.add(new Finding(State.BAD,
                "Servidor web vulnerable", "RomPager 4.07 tiene el fallo Misfortune Cookie (CVE-2014-9222). Actualiza el firmware o "
                + "pide al operador un equipo nuevo."));
        if (open.contains(7547)) findings.add(new Finding(State.AMBER, "TR-069 responde en la red local", "Es la gestión remota del "
                + "operador (puerto 7547). Confirma con tu proveedor que no esté expuesta a Internet."));
        final boolean secure = open.contains(443) || open.contains(8443) || landing.location().toLowerCase(Locale.ROOT).startsWith("https");
        if ((open.contains(80) || open.contains(8080)) && !secure) findings.add(new Finding(State.AMBER,
                "Administración solo por HTTP", "La contraseña del router viaja sin cifrar por la red. Activa HTTPS en el router si lo permite."));
        if (services.source().toUpperCase(Locale.ROOT).contains("SNMP")) findings.add(new Finding(State.AMBER,
                "SNMP con la comunidad public", "El router entrega su descripción a cualquier equipo de la red. Desactiva SNMP o cambia la comunidad."));
        if (open.contains(22)) findings.add(new Finding(State.NEUTRAL, "SSH abierto", "El router acepta administración por SSH. "
                + "Usa una contraseña fuerte o desactívalo si no lo usas."));
        if (upnp != null && upnp.present()) findings.add(new Finding(State.NEUTRAL, "UPnP IGD habilitado",
                "Cualquier equipo de la red puede abrir puertos hacia Internet. Desactívalo si no lo necesitas."));
        return findings;
    }

    // GET / DEL ROUTER DESDE EL ORIGEN, SIN SEGUIR REDIRECCIONES, SOLO SE LEE LA CABECERA HTML
    private static Landing landing(Ip source, Ip gateway, int port, int timeoutMs) {
        try (Http.Exchange page = Http.open(Http.request("http://" + gateway.text() + (port == 80 ? "" : ":" + port) + '/')
                .timeout(Duration.ofMillis(timeoutMs)).GET().build(), source.inet(), gateway.inet(), null)) {
            final Matcher realm = REALM_VALUE.matcher(page.headers().firstValue("WWW-Authenticate").orElse(""));
            final String title = page.statusCode() >= 200 && page.statusCode() < 300
                    ? Topology.titleFromLanding(new String(page.body().readNBytes(PAGE_LIMIT_BYTES), StandardCharsets.UTF_8)) : "";
            return new Landing(page.statusCode(), Text.clean(page.headers().firstValue("Server").orElse(""), TEXT_LIMIT),
                    realm.find() ? Text.clean(realm.group(1), TEXT_LIMIT) : "", Text.clean(title, TEXT_LIMIT),
                    Text.clean(page.headers().firstValue("Location").orElse(""), TEXT_LIMIT));
        } catch (IOException | RuntimeException unavailable) {
            return Landing.NONE;
        }
    }

    // DNS CHAOS (version.bind, version.server) AL RESOLUTOR DEL ROUTER: dnsmasq Y unbound SUELEN DECIR SU VERSION
    private static String chaos(Ip source, Ip gateway, int timeoutMs) {
        for (final String name: List.of("version.bind.", "version.server.")) {
            try {
                final SimpleResolver resolver = new SimpleResolver(new InetSocketAddress(gateway.inet(), 53));
                resolver.setLocalAddress(new InetSocketAddress(source.inet(), 0));
                resolver.setTimeout(Duration.ofMillis(timeoutMs));
                final Message response = resolver.send(Message.newQuery(Record.newRecord(Name.fromConstantString(name), Type.TXT, DClass.CH)));
                if (response.getRcode() != Rcode.NOERROR) continue;
                for (final Record record: response.getSection(Section.ANSWER))
                    if (record instanceof TXTRecord text && !text.getStrings().isEmpty()) return Text.clean(String.join(" ", text.getStrings()), 128);
            } catch (IOException | RuntimeException unavailable) {
                LOGGER.debug(IT, "DNS CHAOS {} unanswered by {}", name, gateway);
            }
        }
        return "";
    }

    private static <T> T result(Future<T> pending, long timeoutMs, T fallback) throws InterruptedException {
        try {
            return pending.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (ExecutionException | TimeoutException failed) {
            pending.cancel(true);
            return fallback;
        }
    }

    private static void add(List<Evidence> evidence, String source, String value, String vendor, int weight) {
        evidence.add(new Evidence(source, Text.clean(value, TEXT_LIMIT), vendor, weight));
    }

    // FABRICANTE CON MAS PESO, EN EMPATE GANA EL QUE APARECIO PRIMERO (LAS FUENTES FUERTES VAN PRIMERO)
    private static String top(List<Evidence> evidence) {
        final Map<String, Integer> scores = new LinkedHashMap<>();
        for (final Evidence item: evidence) if (!item.vendor().isEmpty()) scores.merge(item.vendor(), item.weight(), Integer::sum);
        String best = "";
        int score = 0;
        for (final Map.Entry<String, Integer> entry: scores.entrySet()) if (entry.getValue() > score) {
            best = entry.getKey();
            score = entry.getValue();
        }
        return best;
    }

    // FABRICANTE CONOCIDO NOMBRADO EN EL TEXTO, SI NINGUNO, EL TEXTO HASTA LA PRIMERA COMA (OUI, CERTIFICADO, UPnP)
    static String named(String text) {
        final String known = vendor(text);
        if (!known.isEmpty()) return known;
        final String cleaned = Text.clean(text, TEXT_LIMIT).split(",", 2)[0].strip();
        return cleaned.length() <= 40 ? cleaned : cleaned.substring(0, 40).strip();
    }

    // SOLO FABRICANTES DE LA TABLA: UN TEXTO LIBRE (Server, TITULO) NO PUEDE INVENTAR UNO
    static String vendor(String text) {
        if (text == null || text.isBlank()) return "";
        final String lower = text.toLowerCase(Locale.ROOT);
        for (final Map.Entry<String, String> entry: VENDORS.entrySet()) {
            int at = lower.indexOf(entry.getKey());
            while (at >= 0) {
                final int end = at + entry.getKey().length();
                final boolean left = at == 0 || !Character.isLetterOrDigit(lower.charAt(at - 1));
                final boolean right = entry.getKey().length() > 4 || entry.getKey().chars().anyMatch(Character::isDigit)
                        || end == lower.length() || !Character.isLetterOrDigit(lower.charAt(end));
                if (left && right) return entry.getValue();
                at = lower.indexOf(entry.getKey(), at + 1);
            }
        }
        return "";
    }

    private static boolean sameVendor(String vendor, String text) {
        return !vendor.isEmpty() && vendor.equals(named(text));
    }

    private static String join(String... parts) {
        final StringBuilder out = new StringBuilder();
        for (final String part: parts) if (part != null && !part.isBlank()) out.append(out.isEmpty() ? "" : " ").append(part.strip());
        return out.toString();
    }

    private static Map<String, String> vendors(String... pairs) {
        final Map<String, String> out = new LinkedHashMap<>();
        for (final String pair: pairs) {
            final int equals = pair.indexOf('=');
            out.put(pair.substring(0, equals), pair.substring(equals + 1));
        }
        return out;
    }
}
