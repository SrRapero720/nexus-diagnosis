package mx.nexus.diagnosis.data;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.GZIPInputStream;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// FABRICANTE DE UNA MAC POR SU OUI (PREFIJO MA-L DE 6 HEX) CONTRA LA BASE IEEE EMPAQUETADA
// OFFLINE (OUI.TSV.GZ, ~40K ENTRADAS). SE CARGA PEREZOSAMENTE UNA SOLA VEZ A TABLAS COMPACTAS EN MEMORIA.
public final class Oui {
    private static final Marker IT = MarkerManager.getMarker(Oui.class.getSimpleName());
    private static final String RESOURCE = "/oui.tsv.gz";
    // CARGA PEREZOSA UNICA (volatile + DOBLE COMPROBACION); LAS TABLAS SON DE SOLO LECTURA TRAS PUBLICARSE
    private static volatile Table table;

    // PREFIJOS DE 24 BITS ORDENADOS Y SU FABRICANTE EN LA MISMA POSICION: BUSQUEDA BINARIA SIN NODOS NI CLAVES String
    private record Table(int[] prefixes, String[] vendors) {}

    private Oui() {}

    // NOMBRE DEL FABRICANTE, O null SI NO HAY MAC O SU PREFIJO NO ESTA EN LA BASE
    public static String vendor(Mac mac) {
        if (mac == null) return null;
        Table t = table();
        int i = Arrays.binarySearch(t.prefixes, mac.oui());
        return i < 0 ? null : t.vendors[i];
    }

    private static Table table() {
        Table t = table;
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

    // LEE oui.tsv.gz (PREFIX\tVENDOR POR LINEA); DEVUELVE TABLAS VACIAS SI FALTA EL RECURSO
    private static Table load() {
        int[] prefixes = new int[1 << 16];
        String[] vendors = new String[1 << 16];
        int count = 0;
        try (InputStream in = Oui.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                LOGGER.warn(IT, "OUI database {} not found on classpath", RESOURCE);
                return new Table(new int[0], new String[0]);
            }
            // UN MISMO FABRICANTE POSEE CIENTOS DE PREFIJOS: TODOS COMPARTEN UNA SOLA INSTANCIA DE SU NOMBRE
            Map<String, String> names = new HashMap<>(1 << 15);
            try (BufferedReader r = new BufferedReader(new InputStreamReader(new GZIPInputStream(in), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.indexOf('\t') != 6) continue;
                    int oui;
                    try { oui = Integer.parseInt(line, 0, 6, 16); }
                    catch (NumberFormatException invalid) { continue; }
                    if (count == prefixes.length) {
                        prefixes = Arrays.copyOf(prefixes, count * 2);
                        vendors = Arrays.copyOf(vendors, count * 2);
                    }
                    prefixes[count] = oui;
                    vendors[count++] = names.computeIfAbsent(line.substring(7), name -> name);
                }
            }
        } catch (IOException e) {
            LOGGER.warn(IT, "OUI database load failed", e);
        }
        // ORDEN ESTABLE (PREFIJO << 32 | LINEA): ANTE PREFIJOS DUPLICADOS GANA LA ULTIMA LINEA, COMO EL put DE UN MAPA
        long[] order = new long[count];
        for (int i = 0; i < count; i++) order[i] = ((long) prefixes[i] << 32) | i;
        Arrays.sort(order);
        int[] keys = new int[count];
        String[] sorted = new String[count];
        int size = 0;
        for (long entry: order) {
            int oui = (int) (entry >>> 32);
            String vendor = vendors[(int) entry];
            if (size > 0 && keys[size - 1] == oui) sorted[size - 1] = vendor;
            else {
                keys[size] = oui;
                sorted[size++] = vendor;
            }
        }
        LOGGER.info(IT, "Loaded {} OUI vendor prefixes", size);
        return new Table(Arrays.copyOf(keys, size), Arrays.copyOf(sorted, size));
    }
}
