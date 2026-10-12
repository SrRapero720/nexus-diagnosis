package mx.nexus.diagnosis.helper;

import mx.nexus.diagnosis.nativebridge.Elevate;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.util.function.Function;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// ORQUESTACION DEL PADRE PARA UNA SESION CON EL HELPER ELEVADO, USADA POR DIAGNOSTICO PROFUNDO Y CONFIGURACION.
// ENLAZA ANTES DE ELEVAR, AUTENTICA EL RETO Y CONSERVA EL DESENLACE PARA QUE CADA LLAMADOR LO MAPEE.
public final class Elevated {
    private static final Marker IT = MarkerManager.getMarker(Elevated.class.getSimpleName());
    private static final long ACCEPT_DEADLINE_MS = 60_000;   // EL USUARIO PUEDE TARDAR EN EL PROMPT DEL UAC
    private static final int REAP_TIMEOUT_MS = 8_000;

    private Elevated() {}

    // DESENLACE DE UNA SESION ELEVADA.
    public enum Outcome {OK, DECLINED, UNAVAILABLE_IN_DEV, FAILED}

    // RESULTADO DE #RUN: EL DESENLACE, EL CODIGO WIN32 DE LA ELEVACION (0 SALVO FALLO DE LANZAMIENTO) Y EL VALOR.
    public record Session<T>(Outcome outcome, int code, T value) {}

    // CORRE LA SESION ELEVADA E INVOCA BODY CON UN PEER YA AUTENTICADO; EL CUERPO CAPTURA SUS
    // PROPIAS IOEXCEPTION Y LAS MAPEA A SU TIPO. UN PADRE YA ELEVADO LANZA EL HELPER CON SU MISMO TOKEN, SIN UAC.
    public static <T> Session<T> run(Function<HelperPipe.Peer, T> body) {
        return run(Boolean.getBoolean("nexus.dev.elevate"), body);
    }

    public static <T> Session<T> run(boolean development, Function<HelperPipe.Peer, T> body) {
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
            Elevate.Result el = Elevate.launch(server.id(), server.token(), development);
            switch (el.state()) {
                case DECLINED -> {
                    return new Session<>(Outcome.DECLINED, 0, null);
                }
                case UNAVAILABLE_IN_DEV -> {
                    return new Session<>(Outcome.UNAVAILABLE_IN_DEV, 0, null);
                }
                case LAUNCHED -> {}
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
