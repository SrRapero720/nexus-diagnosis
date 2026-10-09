package mx.nexus.diagnosis.config;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.Type;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.boot.CrashReporter;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.Writer;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.*;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;

// AJUSTES EDITABLES INICIALIZADOS CON VALORES PREDETERMINADOS Y SOBRESCRITOS DESDE EL ARCHIVO EXTERNO
// CONNECTION.PROPERTIES DE %APPDATA%\nexus-diagnosis, QUE ESCRIBE LA PANTALLA DE CONFIGURACIÓN.
public final class Settings {
    private static final Marker IT = MarkerManager.getMarker(Settings.class.getSimpleName());
    private static final Path FILE = CrashReporter.configDir().resolve("connection.properties");
    private static final Properties DEFAULTS = defaults();
    private static Settings instance;

    // PING
    public String pingHost = DEFAULTS.getProperty("ping.host");
    public static final int PING_COUNT_MIN = 2, PING_COUNT_MAX = 10000;
    public static final int PING_INTERVAL_MIN = 200, PING_INTERVAL_MAX = 3600000;
    public static final int PING_TIMEOUT_MIN = 100, PING_TIMEOUT_MAX = 60000;
    public static final int TRACE_HOPS_MIN = 1, TRACE_HOPS_MAX = 255;
    public static final int BANDWIDTH_DURATION_MIN = 4, BANDWIDTH_DURATION_MAX = 300;
    public static final int BANDWIDTH_RETRIES_MIN = 0, BANDWIDTH_RETRIES_MAX = 5;
    public int pingCount = defaultInt("ping.count");
    public int pingIntervalMs = defaultInt("ping.interval.ms");
    public int pingTimeoutMs = defaultInt("ping.timeout.ms");
    public String pingFamily = DEFAULTS.getProperty("ping.family");

    // TRACEROUTE
    public String traceHost = DEFAULTS.getProperty("traceroute.host");
    public int traceMaxHops = defaultInt("traceroute.maxhops");
    public boolean traceResolve = Boolean.parseBoolean(DEFAULTS.getProperty("traceroute.resolve"));
    public String vpnNetworks = DEFAULTS.getProperty("topology.vpn.networks");
    public String traceFamily = DEFAULTS.getProperty("traceroute.family");

    // ANCHO DE BANDA: CLAVES ESTABLES ASCII PARA connection.properties; LA ETIQUETA HUMANA SALE DE bwLabel
    public static final String BW_QRO = "QRO";
    public static final String BW_DAL = "DAL";
    public static final String BW_CUSTOM = "CUSTOM";
    public static final String BW_QRO_IP = "121.127.43.65";
    public static final String BW_DAL_IP = "89.187.164.1";
    public static final int IPERF_PORT = 5201;

    public String bwServer = DEFAULTS.getProperty("bandwidth.server");
    public int bwDurationSec = defaultInt("bandwidth.duration.s");
    public int bwRetries = defaultInt("bandwidth.retries");
    public String bwFamily = DEFAULTS.getProperty("bandwidth.family");
    // SOLO APLICAN CUANDO bwServer == BW_CUSTOM; EL PROTOCOLO SE PERSISTE COMO CLAVE "IPERF" | "HTTP"
    public String bwCustomHost = DEFAULTS.getProperty("bandwidth.custom.host");
    public String bwCustomProtocol = DEFAULTS.getProperty("bandwidth.custom.protocol");

    // LA PRUEBA SATURA EL ENLACE CONTRA UN SERVIDOR PUBLICO AJENO: HACE FALTA CONSENTIMIENTO Y UN INTERVALO MINIMO
    public boolean bwConsent = Boolean.parseBoolean(DEFAULTS.getProperty("bandwidth.consent"));
    public long bwLastRunAt = Long.parseLong(DEFAULTS.getProperty("bandwidth.lastrun.epoch.ms"));

    // WIFI: REFRESCO DE LA CACHE WLAN; NO FUERZA UN ESCANEO RF
    public static final int WIFI_REFRESH_MIN_SECONDS = 1, WIFI_REFRESH_MAX_SECONDS = 5,
            WIFI_REFRESH_DEFAULT_SECONDS = defaultInt("wifi.refresh.interval.s");
    public int wifiRefreshSeconds = WIFI_REFRESH_DEFAULT_SECONDS;

    // DNS
    public String dnsHostname = DEFAULTS.getProperty("dns.hostname");
    public final List<Resolver> resolvers = new ArrayList<>();
    public final List<String> dnsRecords = new ArrayList<>();
    public static final int DNS_RESOLVERS_MAX = 32, DNS_RECORDS_MAX = 16;
    public static final List<Resolver> DEFAULT_RESOLVERS = Arrays.stream(DEFAULTS.getProperty("dns.resolvers").split(";"))
            .map(pair -> pair.split("=", 2)).map(pair -> new Resolver(pair[0], pair[1])).toList();

    // LAS ANCLAS BASE SIEMPRE PARTICIPAN; EL ARCHIVO SOLO GUARDA LOS DESTINOS ADICIONALES.
    public static final List<String> IPV6_DEFAULT_HOSTS = List.of("google.com", "cloudflare.com", "wikipedia.org");
    public static final int IPV6_HOSTS_MAX = 16;
    public final List<String> ipv6Hosts = new ArrayList<>();

    public record Resolver(String name, String ip) {}

    private volatile Map<Timing, Integer> timings;

    Settings() {
        resolvers.addAll(DEFAULT_RESOLVERS);
        dnsRecords.addAll(List.of(DEFAULTS.getProperty("dns.records").split(",")));
        for (String host: DEFAULTS.getProperty("ipv6.hosts").split(",")) if (!host.isBlank()) ipv6Hosts.add(host);
        EnumMap<Timing, Integer> values = new EnumMap<>(Timing.class);
        for (Timing timing: Timing.values()) values.put(timing, timing.initial());
        timings = Map.copyOf(values);
    }

    public int timing(Timing timing) {
        return timings.get(timing);
    }

    public long millis(Timing timing) {
        return timing.millis(timing(timing));
    }

    public synchronized void timing(Timing timing, int value) {
        EnumMap<Timing, Integer> values = new EnumMap<>(timings);
        values.put(timing, value);
        timings = Map.copyOf(values);
    }

    // CREA UN BORRADOR INDEPENDIENTE PARA EDITARLO SIN TOCAR LA CONFIGURACION ACTIVA.
    public synchronized Settings copy() {
        Settings draft = new Settings();
        draft.copyFrom(this);
        return draft;
    }

    // INSTALA UN BORRADOR COMPLETO DE FORMA ATOMICA Y CONSERVA UNA MARCA DE ANCHO DE BANDA MAS NUEVA.
    public static synchronized boolean install(Settings draft) {
        if (draft == null || !draft.validationError().isEmpty()) return false;
        Settings current = instance;
        if (current != null && current.bwLastRunAt > draft.bwLastRunAt) draft.bwLastRunAt = current.bwLastRunAt;
        instance = draft;
        return true;
    }

    // PERSISTE E INSTALA EL BORRADOR SOLO SI LA ESCRITURA TERMINA CORRECTAMENTE.
    public static synchronized boolean persistAndInstall(Settings draft) {
        if (draft == null || !draft.validationError().isEmpty()) return false;
        Settings current = instance;
        if (current != null && current.bwLastRunAt > draft.bwLastRunAt) draft.bwLastRunAt = current.bwLastRunAt;
        if (!draft.save()) return false;
        instance = draft;
        return true;
    }

    private void copyFrom(Settings source) {
        pingHost = source.pingHost;
        pingCount = source.pingCount;
        pingIntervalMs = source.pingIntervalMs;
        pingTimeoutMs = source.pingTimeoutMs;
        pingFamily = source.pingFamily;
        traceHost = source.traceHost;
        traceMaxHops = source.traceMaxHops;
        traceResolve = source.traceResolve;
        vpnNetworks = source.vpnNetworks;
        traceFamily = source.traceFamily;
        bwServer = source.bwServer;
        bwDurationSec = source.bwDurationSec;
        bwRetries = source.bwRetries;
        bwFamily = source.bwFamily;
        bwCustomHost = source.bwCustomHost;
        bwCustomProtocol = source.bwCustomProtocol;
        bwConsent = source.bwConsent;
        bwLastRunAt = source.bwLastRunAt;
        wifiRefreshSeconds = source.wifiRefreshSeconds;
        dnsHostname = source.dnsHostname;
        resolvers.clear();
        resolvers.addAll(source.resolvers);
        dnsRecords.clear();
        dnsRecords.addAll(source.dnsRecords);
        ipv6Hosts.clear();
        ipv6Hosts.addAll(source.ipv6Hosts);
        timings = source.timings;
    }

    public static synchronized Settings get() {
        if (instance == null) instance = load();
        return instance;
    }

    private static Settings load() {
        return load(FILE);
    }

    static Settings load(Path file) {
        Settings s = new Settings();
        if (Files.exists(file)) {
            Properties p = new Properties();
            try (Reader in = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                p.load(in);
                if (p.isEmpty() || !DEFAULTS.keySet().containsAll(p.keySet()) || !s.overlay(p))
                    throw new IllegalArgumentException("Invalid or empty connection settings");
                LOGGER.info(IT, "Read user settings from {}", file.toAbsolutePath());
                return s;
            } catch (IOException | IllegalArgumentException e) {
                LOGGER.warn(IT, "Could not read {}, using defaults", file, e);
            }
        }
        // LA RECUPERACION REEMPLAZA EL ARCHIVO COMPLETO; NUNCA PUBLICA UN BORRADOR PARCIAL.
        s.save(file);
        return s;
    }

    private static Properties defaults() {
        Properties defaults = new Properties();
        var resource = Settings.class.getResourceAsStream("/connection.properties");
        if (resource == null) throw new IllegalStateException("Missing bundled connection.properties");
        try (Reader reader = new InputStreamReader(resource, StandardCharsets.UTF_8)) {
            defaults.load(reader);
            return defaults;
        } catch (IOException invalid) {
            throw new IllegalStateException("Cannot read bundled connection.properties", invalid);
        }
    }

    static int defaultInt(String key) {
        return Integer.parseInt(DEFAULTS.getProperty(key));
    }

    // INDICA SI PROCEDE MEDIR EL ANCHO DE BANDA SIN PREGUNTAR: HAY CONSENTIMIENTO Y PASO EL INTERVALO MINIMO.
    public boolean bwAutoAllowed() {
        return bwConsent && System.currentTimeMillis() - bwLastRunAt >= millis(BW_AUTO_INTERVAL);
    }

    // ETIQUETA EN ESPANOL DE UN SERVIDOR DE ANCHO DE BANDA A PARTIR DE SU CLAVE ESTABLE.
    public static String bwLabel(String key) {
        return switch (key == null ? "" : key) {
            case BW_DAL -> "Dallas, TX — DataPacket iPerf";
            case BW_CUSTOM -> "Personalizado";
            // QRO Y CUALQUIER CLAVE DESCONOCIDA CAEN AL SERVIDOR POR DEFECTO (QUERETARO)
            default -> "Querétaro — DataPacket iPerf";
        };
    }

    // AJUSTA LA VENTANA TOTAL DE IPERF A DOS FASES ENTERAS DE IGUAL DURACION.
    public static int normalizeBandwidthDuration(String server, String protocol, int seconds) {
        int value = Math.clamp(seconds, BANDWIDTH_DURATION_MIN, BANDWIDTH_DURATION_MAX);
        if (!BW_CUSTOM.equals(server) || !"HTTP".equalsIgnoreCase(protocol))
            return (value & 1) == 0 ? value : Math.min(BANDWIDTH_DURATION_MAX, value + 1);
        return value;
    }

    // SOBRESCRIBE SOLO LAS CLAVES PRESENTES; LO AUSENTE CONSERVA EL DEFAULT
    boolean overlay(Properties p) {
        Settings draft = copy();
        try {
            draft.applyProperties(p);
        } catch (IllegalArgumentException invalid) {
            LOGGER.warn(IT, "Rejected malformed settings: {}", invalid.getMessage());
            return false;
        }
        String error = draft.validationError();
        if (!error.isEmpty()) {
            LOGGER.warn(IT, "Rejected invalid settings: {}", error);
            return false;
        }
        copyFrom(draft);
        return true;
    }

    private void applyProperties(Properties p) {
        for (Timing timing: Timing.values()) timing(timing, intProp(p, timing.key(), timing(timing)));
        pingHost = p.getProperty("ping.host", pingHost).trim();
        pingCount = intProp(p, "ping.count", pingCount);
        pingIntervalMs = intProp(p, "ping.interval.ms", pingIntervalMs);
        pingTimeoutMs = intProp(p, "ping.timeout.ms", pingTimeoutMs);
        pingFamily = familyProp(p, "ping.family", pingFamily);
        traceHost = p.getProperty("traceroute.host", traceHost).trim();
        traceMaxHops = intProp(p, "traceroute.maxhops", traceMaxHops);
        traceResolve = booleanProp(p, "traceroute.resolve", traceResolve);
        vpnNetworks = p.getProperty("topology.vpn.networks", vpnNetworks).trim();
        traceFamily = familyProp(p, "traceroute.family", traceFamily);
        bwServer = p.getProperty("bandwidth.server", bwServer).trim();
        bwFamily = familyProp(p, "bandwidth.family", bwFamily);
        bwCustomHost = p.getProperty("bandwidth.custom.host", bwCustomHost).trim();
        bwCustomProtocol = protocolProp(p, "bandwidth.custom.protocol", bwCustomProtocol);
        bwDurationSec = intProp(p, "bandwidth.duration.s", bwDurationSec);
        bwRetries = intProp(p, "bandwidth.retries", bwRetries);
        bwConsent = booleanProp(p, "bandwidth.consent", bwConsent);
        bwLastRunAt = longProp(p, "bandwidth.lastrun.epoch.ms", bwLastRunAt);
        wifiRefreshSeconds = intProp(p, "wifi.refresh.interval.s", wifiRefreshSeconds);
        dnsHostname = p.getProperty("dns.hostname", dnsHostname).trim();

        String res = p.getProperty("dns.resolvers", "");
        if (p.containsKey("dns.resolvers")) {
            resolvers.clear();
            for (String pair: res.split(";")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) throw new IllegalArgumentException("Malformed DNS resolver");
                resolvers.add(new Resolver(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim()));
            }
        }
        String rec = p.getProperty("dns.records", "");
        if (p.containsKey("dns.records")) {
            dnsRecords.clear();
            for (String r: rec.split(",")) if (!r.isBlank()) dnsRecords.add(r.trim());
        }
        if (p.containsKey("ipv6.hosts")) {
            ipv6Hosts.clear();
            for (String host: p.getProperty("ipv6.hosts").split(","))
                if (!host.isBlank()) ipv6Hosts.add(host.trim().toLowerCase(Locale.ROOT));
        }
    }

    public boolean save() {
        return save(FILE);
    }

    boolean save(Path target) {
        String error = validationError();
        if (!error.isEmpty()) {
            LOGGER.warn(IT, "Settings were not saved: {}", error);
            return false;
        }
        Path temporary = null;
        try {
            Path parent = target.toAbsolutePath().getParent();
            temporary = Files.createTempFile(parent, target.getFileName().toString() + ".", ".tmp");
        } catch (IOException e) {
            LOGGER.error(IT, "Could not prepare settings file {}", target, e);
            return false;
        }
        try (Writer out = Files.newBufferedWriter(temporary, StandardCharsets.UTF_8)) {
            properties().store(out, "Nexus Diagnosis user settings");
        } catch (IOException e) {
            LOGGER.error(IT, "Could not write {}", target, e);
            if (temporary != null) try {
                Files.deleteIfExists(temporary);
            } catch (IOException ignored) {}
            return false;
        }
        try {
            Files.move(temporary, target, ATOMIC_MOVE, REPLACE_EXISTING);
            LOGGER.info(IT, "Saved user settings to {}", target.toAbsolutePath());
            return true;
        } catch (IOException e) {
            LOGGER.error(IT, "Could not write {}", target, e);
            if (temporary != null) try {
                Files.deleteIfExists(temporary);
            } catch (IOException ignored) {}
            return false;
        }
    }

    Properties properties() {
        Properties p = new Properties();
        for (Timing timing: Timing.values()) p.setProperty(timing.key(), Integer.toString(timing(timing)));
        p.setProperty("ping.host", pingHost);
        p.setProperty("ping.count", Integer.toString(pingCount));
        p.setProperty("ping.interval.ms", Integer.toString(pingIntervalMs));
        p.setProperty("ping.timeout.ms", Integer.toString(pingTimeoutMs));
        p.setProperty("ping.family", pingFamily);
        p.setProperty("traceroute.host", traceHost);
        p.setProperty("traceroute.maxhops", Integer.toString(traceMaxHops));
        p.setProperty("traceroute.resolve", Boolean.toString(traceResolve));
        p.setProperty("topology.vpn.networks", vpnNetworks);
        p.setProperty("traceroute.family", traceFamily);
        p.setProperty("bandwidth.server", bwServer);
        p.setProperty("bandwidth.duration.s", Integer.toString(bwDurationSec));
        p.setProperty("bandwidth.retries", Integer.toString(bwRetries));
        p.setProperty("bandwidth.family", bwFamily);
        p.setProperty("bandwidth.custom.host", bwCustomHost);
        p.setProperty("bandwidth.custom.protocol", bwCustomProtocol);
        p.setProperty("bandwidth.consent", Boolean.toString(bwConsent));
        p.setProperty("bandwidth.lastrun.epoch.ms", Long.toString(bwLastRunAt));
        p.setProperty("wifi.refresh.interval.s", Integer.toString(wifiRefreshSeconds));
        p.setProperty("dns.hostname", dnsHostname);

        StringBuilder res = new StringBuilder();
        for (Resolver r: resolvers) {
            if (res.length() > 0) res.append(';');
            res.append(r.name()).append('=').append(r.ip());
        }
        p.setProperty("dns.resolvers", res.toString());
        p.setProperty("dns.records", String.join(",", dnsRecords));
        p.setProperty("ipv6.hosts", String.join(",", ipv6Hosts));

        return p;
    }

    public List<String> ipv6Targets() {
        List<String> hosts = new ArrayList<>(IPV6_DEFAULT_HOSTS);
        hosts.addAll(ipv6Hosts);
        return List.copyOf(hosts);
    }

    // LA MISMA VALIDACION PROTEGE LA UI, LA CARGA EXTERNA Y LA ESCRITURA ANTES DE ABRIR EL ARCHIVO.
    public String validationError() {
        for (Timing timing: Timing.values()) {
            int value = timing(timing);
            if (value < timing.min() || value > timing.max())
                return timing.label() + ": valor fuera de " + timing.min() + "–" + timing.max() + " " + timing.unit() + ".";
        }
        if (timing(DHCP_RETRY) >= timing(DHCP_WINDOW)) return "El reintento DHCP debe ser menor que la ventana de observación.";
        if (pingCount < PING_COUNT_MIN || pingCount > PING_COUNT_MAX)
            return "Cantidad de paquetes de Ping: ingresa un valor entre " + PING_COUNT_MIN + " y " + PING_COUNT_MAX + ".";
        if (pingIntervalMs < PING_INTERVAL_MIN || pingIntervalMs > PING_INTERVAL_MAX)
            return "Intervalo de Ping: ingresa un valor entre " + PING_INTERVAL_MIN + " y " + PING_INTERVAL_MAX + " ms.";
        if (pingTimeoutMs < PING_TIMEOUT_MIN || pingTimeoutMs > PING_TIMEOUT_MAX)
            return "Tiempo de espera de Ping: ingresa un valor entre " + PING_TIMEOUT_MIN + " y " + PING_TIMEOUT_MAX + " ms.";
        if (traceMaxHops < TRACE_HOPS_MIN || traceMaxHops > TRACE_HOPS_MAX)
            return "Traceroute admite entre " + TRACE_HOPS_MIN + " y " + TRACE_HOPS_MAX + " saltos.";
        if (bwDurationSec < BANDWIDTH_DURATION_MIN || bwDurationSec > BANDWIDTH_DURATION_MAX)
            return "El ancho de banda requiere entre " + BANDWIDTH_DURATION_MIN + " y " + BANDWIDTH_DURATION_MAX + " segundos.";
        if (bwRetries < BANDWIDTH_RETRIES_MIN || bwRetries > BANDWIDTH_RETRIES_MAX)
            return "Los reintentos máximos de ancho de banda deben estar entre " + BANDWIDTH_RETRIES_MIN + " y " + BANDWIDTH_RETRIES_MAX + ".";
        if (wifiRefreshSeconds < WIFI_REFRESH_MIN_SECONDS || wifiRefreshSeconds > WIFI_REFRESH_MAX_SECONDS)
            return "La actualización Wi-Fi debe estar entre 1 y 5 segundos.";
        if (!validHost(pingHost)) return "El destino de Ping debe ser una IP válida o un nombre de host.";
        if (!validHost(traceHost)) return "El destino de traceroute debe ser una IP válida o un nombre de host.";
        try { vpnCidrs(); } catch (IllegalArgumentException invalid) { return invalid.getMessage(); }
        if (!List.of("IPv4", "IPv6").contains(pingFamily == null ? "" : pingFamily)
                || !List.of("IPv4", "IPv6").contains(traceFamily == null ? "" : traceFamily)
                || !List.of("IPv4", "IPv6").contains(bwFamily == null ? "" : bwFamily)) return "Selecciona IPv4 o IPv6 para cada prueba.";
        if (!List.of(BW_QRO, BW_DAL, BW_CUSTOM).contains(bwServer == null ? "" : bwServer)) return "Selecciona un servidor de ancho de banda válido.";
        if (!"HTTP".equals(bwCustomProtocol) && !"IPERF".equals(bwCustomProtocol)) return "Selecciona HTTP o iPerf para el servidor personalizado.";
        if (bwCustomHost == null || bwCustomHost.length() > 2048) return "El destino de ancho de banda supera 2048 caracteres.";
        if (BW_CUSTOM.equals(bwServer)) {
            if ("IPERF".equals(bwCustomProtocol) && !validHost(bwCustomHost)) return "El servidor iPerf debe ser una IP válida o un nombre de host.";
            if ("HTTP".equals(bwCustomProtocol)) {
                try {
                    URI uri = URI.create(bwCustomHost.startsWith("http://") || bwCustomHost.startsWith("https://")
                            ? bwCustomHost : "http://" + bwCustomHost);
                    if (uri.getHost() == null || !validHost(uri.getHost()) || uri.getUserInfo() != null
                            || uri.getPort() == 0 || uri.getPort() > 65535 || uri.getFragment() != null)
                        return "El servidor HTTP debe ser una dirección HTTP/HTTPS válida, con puerto entre 1 y 65535.";
                } catch (IllegalArgumentException e) {
                    return "El servidor HTTP debe ser una dirección HTTP/HTTPS válida.";
                }
            }
        }
        if ((!BW_CUSTOM.equals(bwServer) || !"HTTP".equals(bwCustomProtocol)) && (bwDurationSec & 1) != 0)
            return "La duración de iPerf debe ser par para medir descarga y subida por igual.";
        if (bwLastRunAt < 0) return "La fecha de la última prueba de ancho de banda no es válida.";
        if (!validHost(dnsHostname)) return "El nombre a comprobar por DNS no es válido.";
        if (resolvers.isEmpty() || resolvers.size() > DNS_RESOLVERS_MAX)
            return "Mantén entre 1 y " + DNS_RESOLVERS_MAX + " servidores DNS de comprobación.";
        Set<InetAddress> resolverIps = new HashSet<>();
        for (Resolver resolver: resolvers) {
            if (resolver == null || resolver.name() == null || resolver.name().isBlank() || resolver.name().length() > 80
                    || resolver.name().chars().anyMatch(c -> Character.isISOControl(c) || c == ';' || c == '='))
                return "Cada servidor DNS requiere un nombre válido de hasta 80 caracteres, sin ; ni =.";
            try {
                InetAddress ip = InetAddress.ofLiteral(resolver.ip() == null ? "" : resolver.ip());
                if (ip.isAnyLocalAddress() || ip.isMulticastAddress()) return "La IP de un servidor DNS debe ser un destino unicast.";
                if (!resolverIps.add(ip)) return "Los servidores DNS de comprobación no pueden repetir la misma IP.";
            } catch (IllegalArgumentException e) {
                return "Cada servidor DNS requiere una dirección IPv4 o IPv6 válida.";
            }
        }
        if (dnsRecords.isEmpty() || dnsRecords.size() > DNS_RECORDS_MAX) return "Selecciona entre 1 y " + DNS_RECORDS_MAX + " tipos de registro DNS.";
        Set<String> records = new HashSet<>();
        for (String record: dnsRecords) {
            if (record == null || Type.value(record) <= 0 || !records.add(record.toUpperCase(Locale.ROOT)))
                return "Los tipos de registro DNS deben ser válidos y no repetirse.";
        }
        if (ipv6Hosts.size() + IPV6_DEFAULT_HOSTS.size() > IPV6_HOSTS_MAX)
            return "La comprobación de doble pila admite hasta " + IPV6_HOSTS_MAX + " destinos en total.";
        Set<String> hosts = new HashSet<>(IPV6_DEFAULT_HOSTS);
        for (String host: ipv6Hosts) {
            if (!validHostname(host) || host.endsWith(".") || host.matches("[0-9.]+"))
                return "Cada destino de doble pila debe ser un nombre DNS válido, sin IP, URL ni puerto.";
            if (!hosts.add(host.toLowerCase(Locale.ROOT))) return "Los destinos de doble pila no pueden repetirse.";
        }
        return "";
    }

    public List<String> vpnCidrs() {
        if (vpnNetworks.isBlank()) return List.of();
        Set<String> result = new LinkedHashSet<>();
        for (String network: vpnNetworks.split("[,;\\s]+")) {
            String[] parts = network.split("/");
            int prefix;
            try { prefix = parts.length == 2 ? Integer.parseInt(parts[1]) : -1; }
            catch (NumberFormatException invalid) { prefix = -1; }
            InetAddress address = parts.length == 2 ? IpTools.parseIp(parts[0]) : null;
            boolean v6 = address != null && address.getAddress().length == 16 && !parts[0].contains("%")
                    && (IpTools.isGlobalV6(parts[0]) || (address.getAddress()[0] & 0xFE) == 0xFC);
            if (!(v6 && prefix >= 16 && prefix <= 128) && (parts.length != 2 || !IpTools.isV4Literal(parts[0])
                    || !IpTools.isPrivate(parts[0]) || IpTools.isCgnat(parts[0]) || prefix < 8 || prefix > 32))
                throw new IllegalArgumentException("Usa prefijos IPv4 privados o IPv6 GUA/ULA; en IPv6 solo se sondean destinos conocidos o /128 explícitos.");
            result.add(network);
        }
        if (result.size() > 8) throw new IllegalArgumentException("Se admiten hasta ocho redes VPN adicionales.");
        return List.copyOf(result);
    }

    private static boolean validHost(String host) {
        if (host == null || host.isBlank() || !host.equals(host.trim())) return false;
        try {
            InetAddress.ofLiteral(host);
            return true;
        } catch (IllegalArgumentException e) {
            return !host.matches("[0-9.]+") && validHostname(host);
        }
    }

    private static boolean validHostname(String host) {
        if (host == null || host.isBlank() || host.length() > 253) return false;
        String name = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        for (String label: name.split("\\.", -1))
            if (!label.matches("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")) return false;
        return true;
    }

    private static int intProp(Properties p, String key, int def) {
        return p.containsKey(key) ? Integer.parseInt(p.getProperty(key).trim()) : def;
    }

    private static long longProp(Properties p, String key, long def) {
        return p.containsKey(key) ? Long.parseLong(p.getProperty(key).trim()) : def;
    }

    private static boolean booleanProp(Properties p, String key, boolean def) {
        if (!p.containsKey(key)) return def;
        String value = p.getProperty(key).trim();
        if (!"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value))
            throw new IllegalArgumentException("Invalid boolean: " + key);
        return Boolean.parseBoolean(value);
    }

    private static String familyProp(Properties p, String key, String def) {
        String value = p.getProperty(key, def).trim();
        if (!"IPv4".equalsIgnoreCase(value) && !"IPv6".equalsIgnoreCase(value))
            throw new IllegalArgumentException("Invalid address family: " + key);
        return "IPv6".equalsIgnoreCase(value) ? "IPv6" : "IPv4";
    }

    private static String protocolProp(Properties p, String key, String def) {
        String value = p.getProperty(key, def).trim();
        if (!"HTTP".equalsIgnoreCase(value) && !"IPERF".equalsIgnoreCase(value))
            throw new IllegalArgumentException("Invalid bandwidth protocol: " + key);
        return value.toUpperCase(Locale.ROOT);
    }

    // LIMITA EL INTERVALO WI-FI AL RANGO QUE LA INTERFAZ PERMITE PROGRAMAR.
    public static int clampWifiRefreshSeconds(int seconds) {
        return Math.max(WIFI_REFRESH_MIN_SECONDS, Math.min(WIFI_REFRESH_MAX_SECONDS, seconds));
    }
}
