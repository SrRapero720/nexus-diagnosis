package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Duration;

import static com.nexus.diagnosis.config.Timing.HTTP_TIMEOUT;

// RECURSO HTTP COMPARTIDO DE LA CAPA DE RED: UN UNICO HTTPCLIENT REUTILIZABLE PARA LAS CONSULTAS CORTAS
// (IDENTIDAD PUBLICA, RDAP, DOH, PAC), IDENTIFICADAS ANTE LOS SERVICIOS CON EL USER-AGENT DEL PRODUCTO.
public final class Http {
    // CLIENTE UNICO: EVITA CREAR (Y FILTRAR) UN HttpClient POR CADA CONSULTA CORTA.
    // EL LIMITE ES DE LA PETICION, PORQUE EL CLIENTE PUEDE SEGUIR ATENDIENDO UNA CORRIDA ANTERIOR.
    private static final HttpClient CLIENT = HttpClient.newBuilder().build();
    // ESTE PRODUCTO SE IDENTIFICA ANTE LOS SERVICIOS PUBLICOS QUE CONSULTA; EL DEFECTO DEL JDK NO DICE QUIEN LLAMA
    private static final String USER_AGENT = "NexusDiagnosis (Nexus Telecomm network diagnostics)";

    private Http() {}

    // CLIENTE HTTP COMPARTIDO PARA CONSULTAS CORTAS; EL TIMEOUT POR PETICION SE FIJA EN CADA HTTPREQUEST.
    public static HttpClient http() {
        return CLIENT;
    }

    // CONSTRUCTOR DE PETICION YA IDENTIFICADO CON EL USER-AGENT DEL PRODUCTO; TODA SALIDA HTTP PASA POR AQUI.
    public static HttpRequest.Builder request(URI uri) {
        return HttpRequest.newBuilder(uri).timeout(Duration.ofMillis(Settings.get().millis(HTTP_TIMEOUT)))
                .header("User-Agent", USER_AGENT);
    }

    // IGUAL QUE #REQUEST(URI) A PARTIR DE UNA URL EN TEXTO.
    public static HttpRequest.Builder request(String url) {
        return request(URI.create(url));
    }
}
