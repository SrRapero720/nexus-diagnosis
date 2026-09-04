package com.nexus.diagnosis.config;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.BW_AUTO_INTERVAL;
import static com.nexus.diagnosis.config.Timing.DHCP_WINDOW;
import static com.nexus.diagnosis.config.Timing.DHCP_RETRY;

/**
 * Ajustes editables de las pruebas. Se siembran con los valores por defecto y se sobrescriben con el
 * fichero externo {@code connection.properties} del directorio de trabajo, que la pantalla de Configuracion escribe.
 */
public final class Settings {
    private static final Marker IT = MarkerManager.getMarker(Settings.class.getSimpleName());
    private static final Path FILE = Path.of("connection.properties");
    private static Settings instance;

    // PING
    public String pingHost = "8.8.8.8";
    public int pingCount = 20;
    public int pingIntervalMs = 1000;
    public int pingTimeoutMs = 2000;
    public String pingFamily = "IPv4";

    // TRACEROUTE
    public String traceHost = "1.1.1.1";
    public int traceMaxHops = 30;
    public boolean traceResolve = false;
    public String traceFamily = "IPv4";

    // ANCHO DE BANDA: CLAVES ESTABLES ASCII PARA connection.properties; LA ETIQUETA HUMANA SALE DE bwLabel
    public static final String BW_QRO = "QRO";
    public static final String BW_DAL = "DAL";
    public static final String BW_CUSTOM = "CUSTOM";
    public static final String BW_QRO_IP = "121.127.43.65";
    public static final String BW_DAL_IP = "89.187.164.1";
    public static final int IPERF_PORT = 5201;

    public String bwServer = BW_QRO;
    public int bwDurationSec = 16;
    public String bwFamily = "IPv4";
    // SOLO APLICAN CUANDO bwServer == BW_CUSTOM; EL PROTOCOLO SE PERSISTE COMO CLAVE "IPERF" | "HTTP"
    public String bwCustomHost = "";
    public String bwCustomProtocol = "IPERF";

    // LA PRUEBA SATURA EL ENLACE CONTRA UN SERVIDOR PUBLICO AJENO: HACE FALTA CONSENTIMIENTO Y UN INTERVALO MINIMO
    public boolean bwConsent;
    public long bwLastRunAt;

    // WIFI: REFRESCO DE LA CACHE WLAN; NO FUERZA UN ESCANEO RF
    public static final int WIFI_REFRESH_MIN_SECONDS = 1, WIFI_REFRESH_MAX_SECONDS = 5,
            WIFI_REFRESH_DEFAULT_SECONDS = 1;
    public int wifiRefreshSeconds = WIFI_REFRESH_DEFAULT_SECONDS;

    // MODO NEXUS: PUERTO UDP DEL ORQUESTADOR; LOS CLIENTES USAN UN PUERTO EFIMERO PERSISTENTE
    public static final int NEXUS_PORT = 63987;

    // DNS
    public String dnsHostname = "example.com";
    public final List<Resolver> resolvers = new ArrayList<>();
    public final List<String> dnsRecords = new ArrayList<>();

    public record Resolver(String name, String ip) {}

    private volatile Map<Timing, Integer> timings;

    Settings() {
        EnumMap<Timing, Integer> values = new EnumMap<>(Timing.class);
        for (Timing timing: Timing.values()) values.put(timing, timing.initial());
        timings = Map.copyOf(values);
    }

    public int timing(Timing timing) { return timings.get(timing); }

    public long millis(Timing timing) { return timing.millis(timing(timing)); }

    public synchronized void timing(Timing timing, int value) {
        EnumMap<Timing, Integer> values = new EnumMap<>(timings);
        values.put(timing, timing.clamp(value));
        timings = Map.copyOf(values);
    }

    /** Crea un borrador independiente para editarlo sin tocar la configuracion activa. */
    public synchronized Settings copy() {
        Settings draft = new Settings();
        draft.copyFrom(this);
        return draft;
    }

    /** Instala un borrador completo de forma atomica y conserva una marca de ancho de banda mas nueva. */
    public static synchronized void install(Settings draft) {
        if (draft == null) throw new IllegalArgumentException("settings draft is null");
        Settings current = instance;
        if (current != null && current.bwLastRunAt > draft.bwLastRunAt) draft.bwLastRunAt = current.bwLastRunAt;
        instance = draft;
    }

    /** Persiste e instala el borrador solo si la escritura termina correctamente. */
    public static synchronized boolean persistAndInstall(Settings draft) {
        if (draft == null) throw new IllegalArgumentException("settings draft is null");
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
        traceFamily = source.traceFamily;
        bwServer = source.bwServer;
        bwDurationSec = source.bwDurationSec;
        bwFamily = source.bwFamily;
        bwCustomHost = source.bwCustomHost;
        bwCustomProtocol = source.bwCustomProtocol;
        bwConsent = source.bwConsent;
        bwLastRunAt = source.bwLastRunAt;
        wifiRefreshSeconds = source.wifiRefreshSeconds;
        dnsHostname = source.dnsHostname;
        resolvers.addAll(source.resolvers);
        dnsRecords.addAll(source.dnsRecords);
        timings = source.timings;
    }

    public static synchronized Settings get() {
        if (instance == null) instance = load();
        return instance;
    }

    private static Settings load() {
        Settings s = new Settings();
        s.resolvers.add(new Resolver("Cloudflare", "1.1.1.1"));
        s.resolvers.add(new Resolver("Google", "8.8.8.8"));
        s.resolvers.add(new Resolver("Quad9", "9.9.9.9"));
        s.resolvers.add(new Resolver("ISP Nexus", "80.58.61.250"));
        s.dnsRecords.addAll(List.of("A", "AAAA", "NS"));

        if (Files.isReadable(FILE)) {
            Properties p = new Properties();
            try (Reader in = Files.newBufferedReader(FILE, StandardCharsets.UTF_8)) {
                p.load(in);
                s.overlay(p);
                LOGGER.info(IT, "Loaded user settings from {}", FILE.toAbsolutePath());
            } catch (IOException e) {
                LOGGER.warn(IT, "Could not read {}, using defaults", FILE, e);
            }
        }
        return s;
    }

    /** Indica si procede medir el ancho de banda sin preguntar: hay consentimiento y paso el intervalo minimo. */
    public boolean bwAutoAllowed() {
        return bwConsent && System.currentTimeMillis() - bwLastRunAt >= millis(BW_AUTO_INTERVAL);
    }

    /** Etiqueta en espanol de un servidor de ancho de banda a partir de su clave estable. */
    public static String bwLabel(String key) {
        return switch (key == null ? "" : key) {
            case BW_DAL -> "Dallas, TX — DataPacket iPerf";
            case BW_CUSTOM -> "Personalizado";
            // QRO Y CUALQUIER CLAVE DESCONOCIDA CAEN AL SERVIDOR POR DEFECTO (QUERETARO)
            default -> "Querétaro — DataPacket iPerf";
        };
    }

    /** Ajusta la ventana total de iPerf a dos fases enteras de igual duracion. */
    public static int normalizeBandwidthDuration(String server, String protocol, int seconds) {
        int value = Math.clamp(seconds, 4, 300);
        if (!BW_CUSTOM.equals(server) || !"HTTP".equalsIgnoreCase(protocol))
            return (value & 1) == 0 ? value : Math.min(300, value + 1);
        return value;
    }

    // SOBRESCRIBE SOLO LAS CLAVES PRESENTES; LO AUSENTE CONSERVA EL DEFAULT
    void overlay(Properties p) {
        for (Timing timing: Timing.values()) timing(timing, intProp(p, timing.key(), timing(timing)));
        if (timing(DHCP_RETRY) >= timing(DHCP_WINDOW)) timing(DHCP_RETRY, timing(DHCP_WINDOW) / 2);
        pingHost = p.getProperty("ping.host", pingHost).trim();
        pingCount = Math.clamp(intProp(p, "ping.count", pingCount), 2, 10000);
        pingIntervalMs = Math.clamp(intProp(p, "ping.interval.ms", pingIntervalMs), 200, 3600000);
        pingTimeoutMs = Math.clamp(intProp(p, "ping.timeout.ms", pingTimeoutMs), 100, 60000);
        pingFamily = familyProp(p, "ping.family", pingFamily);
        traceHost = p.getProperty("traceroute.host", traceHost).trim();
        traceMaxHops = Math.clamp(intProp(p, "traceroute.maxhops", traceMaxHops), 1, 255);
        traceResolve = Boolean.parseBoolean(p.getProperty("traceroute.resolve", Boolean.toString(traceResolve)));
        traceFamily = familyProp(p, "traceroute.family", traceFamily);
        bwServer = p.getProperty("bandwidth.server", bwServer).trim();
        // SOLO LAS TRES CLAVES REGISTRADAS SON VALIDAS; CUALQUIER OTRO VALOR CAE AL DEFAULT (QUERETARO) Y SE AVISA
        if (!bwServer.equals(BW_QRO) && !bwServer.equals(BW_DAL) && !bwServer.equals(BW_CUSTOM)) {
            LOGGER.warn(IT, "bandwidth.server='{}' is not a known key, using {}", bwServer, BW_QRO);
            bwServer = BW_QRO;
        }
        bwFamily = familyProp(p, "bandwidth.family", bwFamily);
        bwCustomHost = p.getProperty("bandwidth.custom.host", bwCustomHost).trim();
        bwCustomProtocol = protocolProp(p, "bandwidth.custom.protocol", bwCustomProtocol);
        bwDurationSec = normalizeBandwidthDuration(bwServer, bwCustomProtocol,
                Math.clamp(intProp(p, "bandwidth.duration.s", bwDurationSec), 4, 300));
        bwConsent = Boolean.parseBoolean(p.getProperty("bandwidth.consent", Boolean.toString(bwConsent)));
        bwLastRunAt = longProp(p, "bandwidth.lastrun.epoch.ms", bwLastRunAt);
        wifiRefreshSeconds = clampWifiRefreshSeconds(intProp(p, "wifi.refresh.interval.s", wifiRefreshSeconds));
        dnsHostname = p.getProperty("dns.hostname", dnsHostname).trim();

        String res = p.getProperty("dns.resolvers", "");
        if (p.containsKey("dns.resolvers")) {
            resolvers.clear();
            for (String pair: res.split(";")) {
                int eq = pair.indexOf('=');
                if (eq > 0) resolvers.add(new Resolver(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim()));
            }
        }
        String rec = p.getProperty("dns.records", "");
        if (p.containsKey("dns.records")) {
            dnsRecords.clear();
            for (String r: rec.split(",")) if (!r.isBlank()) dnsRecords.add(r.trim());
        }
    }

    public boolean save() {
        return save(FILE);
    }

    boolean save(Path target) {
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
            if (temporary != null) try { Files.deleteIfExists(temporary); } catch (IOException ignored) { }
            return false;
        }
        try {
            Files.move(temporary, target, ATOMIC_MOVE, REPLACE_EXISTING);
            LOGGER.info(IT, "Saved user settings to {}", target.toAbsolutePath());
            return true;
        } catch (IOException e) {
            LOGGER.error(IT, "Could not write {}", target, e);
            if (temporary != null) try { Files.deleteIfExists(temporary); } catch (IOException ignored) { }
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
        p.setProperty("traceroute.family", traceFamily);
        p.setProperty("bandwidth.server", bwServer);
        p.setProperty("bandwidth.duration.s", Integer.toString(bwDurationSec));
        p.setProperty("bandwidth.family", bwFamily);
        p.setProperty("bandwidth.custom.host", bwCustomHost);
        p.setProperty("bandwidth.custom.protocol", bwCustomProtocol);
        p.setProperty("bandwidth.consent", Boolean.toString(bwConsent));
        p.setProperty("bandwidth.lastrun.epoch.ms", Long.toString(bwLastRunAt));
        wifiRefreshSeconds = clampWifiRefreshSeconds(wifiRefreshSeconds);
        p.setProperty("wifi.refresh.interval.s", Integer.toString(wifiRefreshSeconds));
        p.setProperty("dns.hostname", dnsHostname);

        StringBuilder res = new StringBuilder();
        for (Resolver r: resolvers) {
            if (res.length() > 0) res.append(';');
            res.append(r.name()).append('=').append(r.ip());
        }
        p.setProperty("dns.resolvers", res.toString());
        p.setProperty("dns.records", String.join(",", dnsRecords));

        return p;
    }

    private static int intProp(Properties p, String key, int def) {
        try {
            return Integer.parseInt(p.getProperty(key, "").trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static long longProp(Properties p, String key, long def) {
        try {
            return Long.parseLong(p.getProperty(key, "").trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static String familyProp(Properties p, String key, String def) {
        String value = p.getProperty(key, def).trim();
        return "IPv6".equalsIgnoreCase(value) ? "IPv6" : "IPv4";
    }

    private static String protocolProp(Properties p, String key, String def) {
        String value = p.getProperty(key, def).trim();
        return "HTTP".equalsIgnoreCase(value) ? "HTTP" : "IPERF";
    }

    /** Limita el intervalo Wi-Fi al rango que la interfaz permite programar. */
    public static int clampWifiRefreshSeconds(int seconds) {
        return Math.max(WIFI_REFRESH_MIN_SECONDS, Math.min(WIFI_REFRESH_MAX_SECONDS, seconds));
    }
}
