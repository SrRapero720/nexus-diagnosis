package com.nexus.diagnosis.net;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Locale;

/**
 * Recursos de red compartidos: un unico {@link HttpClient} reutilizable para las consultas cortas
 * (identidad publica, OUI) y las utilidades de tasa de transferencia (bytes/ns a Mbps y su formato).
 */
public final class NetTool {
    // CLIENTE UNICO: EVITA CREAR (Y FILTRAR) UN HttpClient POR CADA CONSULTA CORTA
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(4)).build();

    private NetTool() {}

    /** Cliente HTTP compartido para consultas cortas; el timeout por peticion se fija en cada {@code HttpRequest}. */
    public static HttpClient http() {
        return HTTP;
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
}
