package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Duration;

import static com.nexus.diagnosis.config.Timing.HTTP_TIMEOUT;

/**
 * Recurso HTTP compartido de la capa de red: un unico {@link HttpClient} reutilizable para las consultas
 * cortas (identidad publica, RDAP, DoH, PAC), identificadas ante los servicios con el User-Agent del producto.
 */
public final class Http {
    // CLIENTE UNICO: EVITA CREAR (Y FILTRAR) UN HttpClient POR CADA CONSULTA CORTA.
    // EL LIMITE ES DE LA PETICION, PORQUE EL CLIENTE PUEDE SEGUIR ATENDIENDO UNA CORRIDA ANTERIOR.
    private static final HttpClient CLIENT = HttpClient.newBuilder().build();
    // ESTE PRODUCTO SE IDENTIFICA ANTE LOS SERVICIOS PUBLICOS QUE CONSULTA; EL DEFECTO DEL JDK NO DICE QUIEN LLAMA
    private static final String USER_AGENT = "NexusDiagnosis (Nexus Telecomm network diagnostics)";

    private Http() {
    }

    /**
     * Cliente HTTP compartido para consultas cortas; el timeout por peticion se fija en cada {@code HttpRequest}.
     */
    public static HttpClient http() {
        return CLIENT;
    }

    /**
     * Constructor de peticion ya identificado con el User-Agent del producto; toda salida HTTP pasa por aqui.
     */
    public static HttpRequest.Builder request(URI uri) {
        return HttpRequest.newBuilder(uri).timeout(Duration.ofMillis(Settings.get().millis(HTTP_TIMEOUT)))
                .header("User-Agent", USER_AGENT);
    }

    /**
     * Igual que {@link #request(URI)} a partir de una URL en texto.
     */
    public static HttpRequest.Builder request(String url) {
        return request(URI.create(url));
    }
}
