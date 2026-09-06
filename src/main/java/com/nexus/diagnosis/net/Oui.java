package com.nexus.diagnosis.net;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.GZIPInputStream;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Fabricante de una MAC por su OUI (prefijo MA-L de 6 hex) contra la base IEEE empaquetada offline
 * ({@code oui.tsv.gz}, ~40k entradas). Se carga perezosamente una sola vez a un mapa en memoria.
 */
public final class Oui {
    private static final Marker IT = MarkerManager.getMarker(Oui.class.getSimpleName());
    private static final String RESOURCE = "/oui.tsv.gz";
    // CARGA PEREZOSA UNICA (volatile + DOBLE COMPROBACION); EL MAPA ES DE SOLO LECTURA TRAS PUBLICARSE
    private static volatile Map<String, String> table;

    private Oui() {
    }

    // NOMBRE DEL FABRICANTE, O null SI EL PREFIJO NO ESTA EN LA BASE
    public static String vendor(String mac) {
        String oui = prefix(mac);
        return oui == null ? null : table().get(oui);
    }

    private static Map<String, String> table() {
        Map<String, String> t = table;
        if (t == null) {
            synchronized (Oui.class) {
                t = table;
                if (t == null) {
                    t = load();
                    table = t;
                }
            }
        }
        return t;
    }

    // LEE oui.tsv.gz (PREFIX\tVENDOR POR LINEA) A UN HashMap; DEVUELVE VACIO SI FALTA EL RECURSO
    private static Map<String, String> load() {
        Map<String, String> map = new HashMap<>(1 << 16);
        try (InputStream in = Oui.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                LOGGER.warn(IT, "OUI database {} not found on classpath", RESOURCE);
                return map;
            }
            try (BufferedReader r = new BufferedReader(new InputStreamReader(new GZIPInputStream(in), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    int tab = line.indexOf('\t');
                    if (tab == 6) map.put(line.substring(0, 6), line.substring(tab + 1));
                }
            }
            LOGGER.info(IT, "Loaded {} OUI vendor prefixes", map.size());
        } catch (IOException e) {
            LOGGER.warn(IT, "OUI database load failed", e);
        }
        return map;
    }

    // PRIMEROS 6 HEX EN MAYUSCULAS SIN SEPARADORES (AA:BB:CC / AA-BB-CC -> AABBCC), O null SI NO LLEGAN A 6
    private static String prefix(String mac) {
        if (mac == null) return null;
        StringBuilder b = new StringBuilder(6);
        for (int i = 0; i < mac.length() && b.length() < 6; i++) {
            char c = mac.charAt(i);
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                b.append(Character.toUpperCase(c));
            }
        }
        return b.length() == 6 ? b.toString() : null;
    }
}
