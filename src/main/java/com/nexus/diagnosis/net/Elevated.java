package com.nexus.diagnosis.net;

import com.nexus.diagnosis.win.Elevate;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.util.function.Function;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Orquestacion del lado del padre para una sesion con el helper elevado, compartida por el diagnostico
 * profundo y la escritura de configuracion: enlaza el endpoint ANTES de elevar, lanza el helper, acepta su
 * conexion, responde el reto del secreto y entrega un peer autenticado al cuerpo. Nunca dispara un UAC fuera
 * de la accion explicita del usuario que la invoca. El desenlace conserva DECLINED / UNAVAILABLE_IN_DEV /
 * FAILED para que cada llamador lo mapee a su propio resultado sin perder informacion.
 */
public final class Elevated {
    private static final Marker IT = MarkerManager.getMarker(Elevated.class.getSimpleName());
    private static final long ACCEPT_DEADLINE_MS = 60_000;   // EL USUARIO PUEDE TARDAR EN EL PROMPT DEL UAC
    private static final int REAP_TIMEOUT_MS = 8_000;

    private Elevated() {
    }

    /**
     * Desenlace de una sesion elevada.
     */
    public enum Outcome {OK, DECLINED, UNAVAILABLE_IN_DEV, FAILED}

    /**
     * Resultado de {@link #run}: el desenlace, el codigo Win32 de la elevacion (0 salvo fallo de lanzamiento) y el valor.
     */
    public record Session<T>(Outcome outcome, int code, T value) {
    }

    /**
     * Corre la sesion elevada e invoca {@code body} con un peer ya autenticado; el cuerpo captura sus propias
     * IOException y las mapea a su tipo. Es la ruta del padre que eleva: no debe usarse ya elevado.
     */
    public static <T> Session<T> run(Function<HelperPipe.Peer, T> body) {
        if (!HelperPipe.available() || !Elevate.available()) {
            LOGGER.warn(IT, "elevation unavailable: native transport/elevation not bound");
            return new Session<>(Outcome.FAILED, -1, null);
        }
        // BIND ANTES DE ELEVAR: SI NO SE PUEDE CREAR EL ENDPOINT, ABORTAR SIN ELEVAR
        HelperPipe.Server server = HelperPipe.create();
        if (server == null) {
            LOGGER.warn(IT, "could not bind helper endpoint; aborting without elevation");
            return new Session<>(Outcome.FAILED, -1, null);
        }
        try {
            Elevate.Result el = Elevate.launch(server.id(), server.token());
            switch (el.state()) {
                case DECLINED -> {
                    return new Session<>(Outcome.DECLINED, 0, null);
                }
                case UNAVAILABLE_IN_DEV -> {
                    return new Session<>(Outcome.UNAVAILABLE_IN_DEV, 0, null);
                }
                case LAUNCHED -> {
                }
                default -> {
                    return new Session<>(Outcome.FAILED, el.error(), null);
                }
            }
            try {
                // PID DEL PROCESO LANZADO; EL HANDLE ABIERTO LO FIJA CONTRA REUSO DURANTE LA ACEPTACION
                HelperPipe.Peer peer = server.accept(el.pid(), ACCEPT_DEADLINE_MS);
                if (peer == null) {
                    LOGGER.warn(IT, "elevated helper did not connect/verify within {} ms", ACCEPT_DEADLINE_MS);
                    return new Session<>(Outcome.FAILED, 0, null);
                }
                try {
                    // EL HELPER RETA PRIMERO: SIN RESPONDER LA PRUEBA DEL SECRETO NO SIRVE NINGUNA OPERACION
                    if (!HelperProtocol.answerChallenge(peer, server.token())) {
                        LOGGER.warn(IT, "helper challenge could not be answered");
                        return new Session<>(Outcome.FAILED, 0, null);
                    }
                    return new Session<>(Outcome.OK, 0, body.apply(peer));
                } catch (IOException e) {
                    LOGGER.warn(IT, "helper challenge failed", e);
                    return new Session<>(Outcome.FAILED, 0, null);
                } finally {
                    peer.close();
                }
            } finally {
                Elevate.reap(el.process(), REAP_TIMEOUT_MS);
            }
        } finally {
            server.close();
        }
    }
}
