package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.BoundedCache;
import mx.nexus.diagnosis.data.Endpoint;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Enriquecimiento RDAP: consulta rdap.org/ip/<ip> (que redirige al RIR que asigna el prefijo, LACNIC para México) y extrae el nombre de la red, el país y la organización titular sin dependencia JSON.
 * El rastreo dirigido es igual que hacia SystemInfo.
 */
public final class Rdap {
    private static final Marker IT = MarkerManager.getMarker(Rdap.class.getSimpleName());
    private static final BoundedCache<Ip, Info> CACHE = new BoundedCache<>(1024);
    private static final int MAX_REDIRECTS = 4;

    private Rdap() {}

    /** Datos RDAP de una red: nombre, país y organización titular, {@link #best()} da el mejor rótulo. */
    public record Info(String name, String country, String org) {
        /** Devuelve el mejor rótulo disponible de la red. */
        public String best() {
            return org != null && !org.isBlank() ? org : name;
        }
    }

    /** Consulta cacheada por IP, o devuelve null si no hay respuesta útil o la IP no es pública (ningún RIR la registra). */
    public static Info of(Ip ip) {
        return of(ip, Rdap::fetch);
    }

    static Info of(Ip ip, Function<Ip, Info> lookup) {
        if (ip == null || !ip.global()) return null;
        ip = ip.identity();
        Info cached = CACHE.get(ip);
        if (cached != null) return cached;
        Info fresh = lookup.apply(ip);
        if (fresh != null && fresh.best() != null && !fresh.best().isBlank()) CACHE.put(ip, fresh);
        return fresh;
    }

    // UNA PETICION (SIGUIENDO REDIRECCIONES A MANO, EL CLIENTE COMPARTIDO NO LOS SIGUE) Y SE PARSEA EL CUERPO
    private static Info fetch(Ip ip) {
        String url = "https://" + Endpoint.RDAP.host() + "/ip/" + ip.text();
        try {
            for (int hop = 0; hop < MAX_REDIRECTS; hop++) {
                Http.Response<String> r = Http.text(Http.request(url).header("Accept", "application/rdap+json").GET().build());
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
     * Extrae de un cuerpo RDAP el nombre de la red (primer name), el país y la organización titular (fn de la entidad con rol registrant o administrative).
     * Es defensivo porque los RIR varían el formato del payload.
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
