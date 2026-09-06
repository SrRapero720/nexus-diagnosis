package com.nexus.diagnosis.net;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Formateo de texto compartido por las capas de red, reporte e interfaz: tasas de transferencia (Mbps/Gbps),
 * latencias en ms, sellos de tiempo y el guion largo para valores ausentes. Una sola definicion evita que los
 * formatos diverjan.
 */
public final class Text {
    // GUION LARGO PARA UN VALOR AUSENTE O EN BLANCO
    private static final String DASH = "—";

    private static final DateTimeFormatter FMT_HM = DateTimeFormatter.ofPattern("HH:mm");
    private static final DateTimeFormatter FMT_HMS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final DateTimeFormatter FMT_STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final DateTimeFormatter FMT_HUMAN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private Text() {
    }

    // MBPS A PARTIR DE BYTES TRANSFERIDOS Y EL TIEMPO EN NANOSEGUNDOS
    public static double mbps(long bytes, long nanos) {
        return nanos > 0 ? bytes * 8.0 / (nanos / 1e9) / 1e6 : 0;
    }

    // TASA FORMATEADA COMO PAR {NUMERO, UNIDAD}: Gbps CON 2 DECIMALES POR ENCIMA DE 1000 Mbps, SI NO Mbps ENTERO
    public static String[] rate(double mbps) {
        if (mbps >= 1000) return new String[]{String.format(Locale.US, "%.2f", mbps / 1000), "Gbps"};
        return new String[]{Long.toString(Math.round(mbps)), "Mbps"};
    }

    // TASA EN UNA SOLA LINEA "NUMERO UNIDAD"
    public static String rateLine(double mbps) {
        String[] f = rate(mbps);
        return f[0] + " " + f[1];
    }

    // LATENCIA EN ms: SUB-ms CON 2 DECIMALES (<10), 1 DECIMAL (<100), ENTERO POR ENCIMA
    public static String ms(double ms) {
        if (ms < 10) return String.format(Locale.US, "%.2f ms", ms);
        if (ms < 100) return String.format(Locale.US, "%.1f ms", ms);
        return Math.round(ms) + " ms";
    }

    // LATENCIA ENTERA EN ms; GUION LARGO PARA VALORES NEGATIVOS (SIN MEDIDA). NOMBRE DISTINTO A ms(double) A PROPOSITO
    public static String msOrDash(long v) {
        return v < 0 ? DASH : v + " ms";
    }

    // EL TEXTO, O EL GUION LARGO CUANDO ES null O ESTA EN BLANCO
    public static String dash(String s) {
        return s == null || s.isBlank() ? DASH : s;
    }

    // "medido a las HH:mm" PARA LOS SELLOS DE LAS TARJETAS; CADENA VACIA SI NO HAY MEDIDA (0)
    public static String measuredAt(long epochMs) {
        return epochMs <= 0 ? "" : "medido a las " + hm(epochMs);
    }

    // HORA LOCAL HH:mm A PARTIR DE EPOCH-MILLIS
    public static String hm(long epochMs) {
        return FMT_HM.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    // HORA LOCAL HH:mm:ss A PARTIR DE EPOCH-MILLIS
    public static String hms(long epochMs) {
        return FMT_HMS.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    // SELLO COMPACTO yyyyMMdd-HHmmss A PARTIR DE EPOCH-MILLIS (NOMBRES DE FICHERO)
    public static String stamp(long epochMs) {
        return FMT_STAMP.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }

    // SELLO LEGIBLE yyyy-MM-dd HH:mm:ss A PARTIR DE EPOCH-MILLIS
    public static String human(long epochMs) {
        return FMT_HUMAN.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }
}
