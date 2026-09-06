package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.HTTP_TIMEOUT;

/**
 * Enriquecimiento RDAP: consulta {@code rdap.org/ip/<ip>} (que redirige al RIR que asigna el prefijo, LACNIC
 * para Mexico) y extrae el nombre de la red, el pais y la organizacion titular sin dependencia JSON, con
 * rastreo dirigido igual que hacia SystemInfo. El resultado se cachea por IP durante la sesion.
 */
public final class Rdap {
    private static final Marker IT = MarkerManager.getMarker(Rdap.class.getSimpleName());
    private static final Map<String, Info> CACHE = new ConcurrentHashMap<>();
    private static final int MAX_REDIRECTS = 4;

    private Rdap() {
    }

    /**
     * Datos RDAP de una red: nombre de la red, pais y organizacion titular; {@link #best()} da el mejor rotulo.
     */
    public record Info(String name, String country, String org) {
        public String best() {
            return org != null && !org.isBlank() ? org : name;
        }
    }

    /** Consulta cacheada por IP; null si no hay respuesta util o la IP es invalida. */
    /**
     * Consulta RDAP usando el timeout capturado por la sonda llamadora.
     */
    public static Info of(String ip, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        return of(ip, candidate -> fetch(candidate, settings));
    }

    static Info of(String ip, Function<String, Info> lookup) {
        if (ip == null || ip.isBlank()) return null;
        Info cached = CACHE.get(ip);
        if (cached != null) return cached;
        Info fresh = lookup.apply(ip);
        if (fresh != null && fresh.best() != null && !fresh.best().isBlank()) CACHE.put(ip, fresh);
        return fresh;
    }

    // UNA PETICION (SIGUIENDO REDIRECCIONES A MANO, EL CLIENTE COMPARTIDO NO LOS SIGUE) Y SE PARSEA EL CUERPO
    private static Info fetch(String ip, Settings settings) {
        String url = "https://rdap.org/ip/" + ip;
        try {
            for (int hop = 0; hop < MAX_REDIRECTS; hop++) {
                HttpResponse<String> r = Http.http().send(Http.request(url)
                                .timeout(Duration.ofMillis(settings.millis(HTTP_TIMEOUT))).header("Accept", "application/rdap+json").GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                int sc = r.statusCode();
                if (sc >= 300 && sc < 400) {
                    String loc = r.headers().firstValue("location").orElse(null);
                    if (loc == null || loc.isBlank()) return null;
                    url = loc;
                    continue;
                }
                return sc == 200 ? parse(r.body()) : null;
            }
            return null;
        } catch (Exception e) {
            LOGGER.debug(IT, "RDAP lookup failed for {}", ip, e);
            return null;
        }
    }

    /**
     * Extrae de un cuerpo RDAP el nombre de la red (primer {@code name}), el pais y la organizacion titular
     * (fn de la entidad con rol registrant o administrative). Defensivo: los RIR varian el formato del payload.
     */
    public static Info parse(String json) {
        String name = firstGroup(json, "\"name\"\\s*:\\s*\"([^\"]+)\"");
        String country = firstGroup(json, "\"country\"\\s*:\\s*\"([A-Za-z]{2})\"");
        String org = entityOrg(json);
        if (name == null && country == null && org == null) return null;
        return new Info(name, country, org);
    }

    // ORGANIZACION: fn DE LA ENTIDAD registrant (SI NO, administrative; SI NO, LA PRIMERA CON fn)
    private static String entityOrg(String json) {
        String[] blocks = json.split("\"objectClassName\"\\s*:\\s*\"entity\"");
        String registrant = null, admin = null, first = null;
        for (int i = 1; i < blocks.length; i++) {
            String blk = blocks[i];
            String fn = firstGroup(blk, "\"fn\"\\s*,\\s*\\{[^}]*\\}\\s*,\\s*\"text\"\\s*,\\s*\"([^\"]+)\"");
            if (fn == null || fn.isBlank()) continue;
            if (first == null) first = fn;
            if (registrant == null && hasRole(blk, "registrant")) registrant = fn;
            if (admin == null && hasRole(blk, "administrative")) admin = fn;
        }
        return registrant != null ? registrant : admin != null ? admin : first;
    }

    private static boolean hasRole(String blk, String role) {
        return blk.matches("(?s).*\"roles\"\\s*:\\s*\\[[^\\]]*\"" + role + "\"[^\\]]*\\].*");
    }

    private static String firstGroup(String text, String regex) {
        Matcher m = Pattern.compile(regex).matcher(text);
        return m.find() ? m.group(1) : null;
    }
}
