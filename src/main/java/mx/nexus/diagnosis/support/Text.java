package mx.nexus.diagnosis.support;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Formateo de texto compartido por las capas de red, reporte e interfaz, con tasas, latencias, sellos de tiempo y el guion
 * para valores ausentes.
 */
public final class Text {
    // GUION LARGO PARA UN VALOR AUSENTE O EN BLANCO
    private static final String DASH = "-";

    private static final DateTimeFormatter FMT_HM = DateTimeFormatter.ofPattern("HH:mm");
    private static final DateTimeFormatter FMT_HMS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final DateTimeFormatter FMT_STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final DateTimeFormatter FMT_HUMAN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private Text() {}

    /** Devuelve los Mbps a partir de los bytes transferidos y el tiempo en nanosegundos. */
    public static double mbps(long bytes, long nanos) {
        return nanos > 0 ? bytes * 8.0 / (nanos / 1e9) / 1e6 : 0;
    }

    /** Devuelve la tasa como par número y unidad, en Gbps con 2 decimales desde 1000 Mbps y si no en Mbps enteros. */
    public static String[] rate(double mbps) {
        if (mbps >= 1000) return new String[]{String.format(Locale.US, "%.2f", mbps / 1000), "Gbps"};
        return new String[]{Long.toString(Math.round(mbps)), "Mbps"};
    }

    /** Devuelve la tasa en una sola línea con número y unidad. */
    public static String rateLine(double mbps) {
        String[] f = rate(mbps);
        return f[0] + " " + f[1];
    }

    /** Devuelve la latencia en ms con 2 decimales bajo 10, 1 decimal bajo 100 y entera por encima. */
    public static String ms(double ms) {
        if (ms < 10) return String.format(Locale.US, "%.2f ms", ms);
        if (ms < 100) return String.format(Locale.US, "%.1f ms", ms);
        return Math.round(ms) + " ms";
    }

    /**
     * Devuelve la latencia entera en ms, o un guion si es negativa (sin medida). El nombre distinto de ms(double) es
     * intencional.
     */
    public static String msOrDash(long v) {
        return v < 0 ? DASH : v + " ms";
    }

    /** Devuelve el texto, o un guion si es null o está en blanco. */
    public static String dash(String s) {
        return s == null || s.isBlank() ? DASH : s;
    }

    /** Devuelve "medido a las HH:mm" para los sellos de las tarjetas, vacío si no hay medida (0). */
    public static String measuredAt(long epochMs) {
        return epochMs <= 0 ? "" : "medido a las " + hm(epochMs);
    }

    /** Devuelve la hora local HH:mm de un epoch en milisegundos. */
    public static String hm(long epochMs) {
        return FMT_HM.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    /** Devuelve la hora local HH:mm:ss de un epoch en milisegundos. */
    public static String hms(long epochMs) {
        return FMT_HMS.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    /** Devuelve el sello compacto yyyyMMdd-HHmmss de un epoch en milisegundos, para nombres de archivo. */
    public static String stamp(long epochMs) {
        return FMT_STAMP.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    /** Devuelve el sello legible yyyy-MM-dd HH:mm:ss de un epoch en milisegundos. */
    public static String human(long epochMs) {
        return FMT_HUMAN.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    /**
     * Devuelve texto de red o radio apto para mostrar: controles y espacios seguidos quedan en un solo espacio, los
     * caracteres de formato (bidi, ancho cero, etiquetas invisibles) se quitan y el resultado no pasa de {@code limit}.
     */
    public static String clean(final String value, final int limit) {
        return untrusted(value, limit, true);
    }

    /** Devuelve un identificador de red o radio (SSID, perfil) sin controles ni formato. Sin ellos vuelve intacto. */
    public static String identifier(final String value, final int limit) {
        return untrusted(value, limit, false);
    }

    // POR PUNTO DE CODIGO: LAS ETIQUETAS INVISIBLES (U+E0000) SON PARES SUSTITUTOS. collapse JUNTA ESPACIOS Y QUITA LOS
    // DE LOS EXTREMOS. EL CORTE NUNCA PARTE UN PAR SUSTITUTO
    private static String untrusted(final String value, final int limit, final boolean collapse) {
        if (value == null || limit <= 0) return "";
        final StringBuilder out = new StringBuilder(Math.min(value.length(), limit));
        boolean pending = false;
        for (int at = 0; at < value.length(); ) {
            final int code = value.codePointAt(at);
            at += Character.charCount(code);
            if (Character.getType(code) == Character.FORMAT) continue;
            final boolean control = Character.isISOControl(code);
            if (collapse && (control || Character.isWhitespace(code))) {
                pending = !out.isEmpty();
                continue;
            }
            final int width = control ? 1 : Character.charCount(code);
            if (width > limit - out.length() - (pending ? 1 : 0)) break;
            if (pending) out.append(' ');
            pending = false;
            if (control) out.append(' ');
            else out.appendCodePoint(code);
        }
        return out.toString();
    }
}
