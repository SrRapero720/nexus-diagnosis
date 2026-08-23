package com.nexus.diagnosis.config;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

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
    public int pingIntervalMs = 500;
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
    public int bwDurationSec = 15;
    public String bwFamily = "IPv4";
    // SOLO APLICAN CUANDO bwServer == BW_CUSTOM; EL PROTOCOLO SE PERSISTE COMO CLAVE "IPERF" | "HTTP"
    public String bwCustomHost = "";
    public String bwCustomProtocol = "IPERF";

    // LA PRUEBA SATURA EL ENLACE CONTRA UN SERVIDOR PUBLICO AJENO: HACE FALTA CONSENTIMIENTO Y UN INTERVALO MINIMO
    public static final long BW_MIN_INTERVAL_MS = 6L * 60 * 60 * 1000;
    public static final String BW_ATTRIBUTION =
            "Mide contra servidores iperf3 públicos cortesía de DataPacket; transfiere varios GB por prueba.";
    public boolean bwConsent;
    public long bwLastRunAt;

    // MODO NEXUS: PUERTO UDP DEL ORQUESTADOR; LOS CLIENTES USAN UN PUERTO EFIMERO PERSISTENTE
    public static final int NEXUS_PORT = 63987;

    // DNS
    public String dnsHostname = "example.com";
    public final List<Resolver> resolvers = new ArrayList<>();
    public final List<String> dnsRecords = new ArrayList<>();

    public record Resolver(String name, String ip) {}

    private Settings() {}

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
        return bwConsent && System.currentTimeMillis() - bwLastRunAt >= BW_MIN_INTERVAL_MS;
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

    // SOBRESCRIBE SOLO LAS CLAVES PRESENTES; LO AUSENTE CONSERVA EL DEFAULT
    private void overlay(Properties p) {
        pingHost = p.getProperty("ping.host", pingHost).trim();
        pingCount = intProp(p, "ping.count", pingCount);
        pingIntervalMs = intProp(p, "ping.interval.ms", pingIntervalMs);
        pingTimeoutMs = intProp(p, "ping.timeout.ms", pingTimeoutMs);
        pingFamily = p.getProperty("ping.family", pingFamily).trim();
        traceHost = p.getProperty("traceroute.host", traceHost).trim();
        traceMaxHops = intProp(p, "traceroute.maxhops", traceMaxHops);
        traceResolve = Boolean.parseBoolean(p.getProperty("traceroute.resolve", Boolean.toString(traceResolve)));
        traceFamily = p.getProperty("traceroute.family", traceFamily).trim();
        bwServer = p.getProperty("bandwidth.server", bwServer).trim();
        // SOLO LAS TRES CLAVES REGISTRADAS SON VALIDAS; CUALQUIER OTRO VALOR CAE AL DEFAULT (QUERETARO) Y SE AVISA
        if (!bwServer.equals(BW_QRO) && !bwServer.equals(BW_DAL) && !bwServer.equals(BW_CUSTOM)) {
            LOGGER.warn(IT, "bandwidth.server='{}' is not a known key, using {}", bwServer, BW_QRO);
            bwServer = BW_QRO;
        }
        bwDurationSec = intProp(p, "bandwidth.duration.s", bwDurationSec);
        bwFamily = p.getProperty("bandwidth.family", bwFamily).trim();
        bwCustomHost = p.getProperty("bandwidth.custom.host", bwCustomHost).trim();
        bwCustomProtocol = p.getProperty("bandwidth.custom.protocol", bwCustomProtocol).trim();
        bwConsent = Boolean.parseBoolean(p.getProperty("bandwidth.consent", Boolean.toString(bwConsent)));
        bwLastRunAt = longProp(p, "bandwidth.lastrun.epoch.ms", bwLastRunAt);
        dnsHostname = p.getProperty("dns.hostname", dnsHostname).trim();

        String res = p.getProperty("dns.resolvers", "");
        if (!res.isBlank()) {
            resolvers.clear();
            for (String pair: res.split(";")) {
                int eq = pair.indexOf('=');
                if (eq > 0) resolvers.add(new Resolver(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim()));
            }
        }
        String rec = p.getProperty("dns.records", "");
        if (!rec.isBlank()) {
            dnsRecords.clear();
            for (String r: rec.split(",")) if (!r.isBlank()) dnsRecords.add(r.trim());
        }
    }

    public void save() {
        Properties p = new Properties();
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
        p.setProperty("dns.hostname", dnsHostname);

        StringBuilder res = new StringBuilder();
        for (Resolver r: resolvers) {
            if (res.length() > 0) res.append(';');
            res.append(r.name()).append('=').append(r.ip());
        }
        p.setProperty("dns.resolvers", res.toString());
        p.setProperty("dns.records", String.join(",", dnsRecords));

        try (Writer out = Files.newBufferedWriter(FILE, StandardCharsets.UTF_8)) {
            p.store(out, "Nexus Diagnosis user settings");
            LOGGER.info(IT, "Saved user settings to {}", FILE.toAbsolutePath());
        } catch (IOException e) {
            LOGGER.error(IT, "Could not write {}", FILE, e);
        }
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
}
