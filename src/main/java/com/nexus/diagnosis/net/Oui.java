package com.nexus.diagnosis.net;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Fabricante de una MAC por su OUI, consultado a la API publica de macvendors y cacheado por prefijo.
 * Es la version "facil" hasta empaquetar la base OUI del IEEE offline (mismo espiritu que la GeoLite del catalogo).
 */
public final class Oui {
    private static final ConcurrentMap<String, String> CACHE = new ConcurrentHashMap<>();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    // LA API GRATUITA LIMITA A ~1 req/s: SE ESPACIAN LAS CONSULTAS PARA NO COMER 429
    private static final Object GATE = new Object();
    private static volatile long lastCall;

    private Oui() {}

    // NOMBRE DEL FABRICANTE, O null SI NO SE CONOCE / NO HAY RED
    public static String vendor(String mac) {
        String oui = prefix(mac);
        if (oui == null) return null;
        String v = CACHE.computeIfAbsent(oui, Oui::fetch);
        return v.isBlank() ? null : v;
    }

    // "" MARCA "CONSULTADO Y DESCONOCIDO" PARA NO REPETIR LA PETICION
    private static String fetch(String oui) {
        synchronized (GATE) {
            long wait = 1100 - (System.currentTimeMillis() - lastCall);
            if (wait > 0) {
                try {
                    Thread.sleep(wait);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return "";
                }
            }
            lastCall = System.currentTimeMillis();
        }
        try {
            HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(URI.create("https://api.macvendors.com/" + oui))
                    .timeout(Duration.ofSeconds(3)).GET().build(), HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() == 200) return r.body().trim();
        } catch (Exception e) {
            LOGGER.debug("OUI lookup failed for {}", oui, e);
        }
        return "";
    }

    private static String prefix(String mac) {
        if (mac == null || mac.length() < 8) return null;
        return mac.substring(0, 8).toUpperCase();
    }
}
