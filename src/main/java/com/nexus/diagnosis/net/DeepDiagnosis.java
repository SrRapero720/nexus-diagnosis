package com.nexus.diagnosis.net;

import java.io.IOException;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Response;
import com.nexus.diagnosis.net.HelperProtocol.Status;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Entrada unica del diagnostico profundo (§13). Si el proceso ya esta elevado corre las operaciones en el
 * propio proceso; si no, enlaza el endpoint ANTES de elevar, lanza el helper elevado, corre el conjunto cerrado
 * de operaciones y devuelve un {@link DeepResult} con los datos o un estado honesto. NO se llama al arrancar ni
 * en ningun temporizador: solo por accion explicita del usuario (X+1 conecta el boton).
 */
public final class DeepDiagnosis {
    private static final Marker IT = MarkerManager.getMarker(DeepDiagnosis.class.getSimpleName());

    private static final long ACCEPT_DEADLINE_MS = 60_000;   // EL USUARIO PUEDE TARDAR EN EL PROMPT DEL UAC
    private static final int REAP_TIMEOUT_MS = 5_000;

    private DeepDiagnosis() {}

    /** Estado del diagnostico profundo: datos (OK), o un estado honesto que X+1 pinta sin que parezca un error. */
    public enum State { OK, REQUIRES_ELEVATION, DECLINED, FAILED, UNAVAILABLE_IN_DEV }

    /** Resultado del diagnostico profundo: estado, si el motor WFP se abrio, y el codigo Win32 exacto observado. */
    public record DeepResult(State state, boolean wfpEngineOpened, int wfpCode) {}

    /**
     * Corre el diagnostico profundo una sola vez. Elevado: en proceso. Sin elevar: enlaza, eleva y delega en el
     * helper. Nunca dispara un UAC automatico fuera de esta llamada iniciada por el usuario.
     */
    public static DeepResult run() {
        if (Privilege.elevated()) {
            Wfp.EngineProbe p = Wfp.probeEngine();
            DeepResult r = fromProbe(p);
            LOGGER.info(IT, "Deep diagnosis in-process (elevated): wfpOpened={} code={} -> {}", p.opened(), p.code(), r.state());
            return r;
        }
        if (!HelperPipe.available() || !Elevate.available()) {
            LOGGER.warn(IT, "deep diagnosis unavailable: native transport/elevation not bound");
            return new DeepResult(State.FAILED, false, -1);
        }
        // BIND ANTES DE ELEVAR: SI NO SE PUEDE CREAR EL ENDPOINT, ABORTAR SIN ELEVAR
        HelperPipe.Server server = HelperPipe.create();
        if (server == null) {
            LOGGER.warn(IT, "could not bind helper endpoint; aborting without elevation");
            return new DeepResult(State.FAILED, false, -1);
        }
        try {
            Elevate.Result el = Elevate.launch(server.id());
            if (el.state() == Elevate.State.DECLINED) return new DeepResult(State.DECLINED, false, 0);
            if (el.state() == Elevate.State.UNAVAILABLE_IN_DEV) return new DeepResult(State.UNAVAILABLE_IN_DEV, false, 0);
            if (el.state() != Elevate.State.LAUNCHED) return new DeepResult(State.FAILED, false, el.error());
            try {
                // PID DEL PROCESO LANZADO; EL HANDLE ABIERTO LO FIJA CONTRA REUSO DURANTE LA ACEPTACION
                HelperPipe.Peer peer = server.accept(el.pid(), ACCEPT_DEADLINE_MS);
                if (peer == null) {
                    LOGGER.warn(IT, "elevated helper did not connect/verify within {} ms", ACCEPT_DEADLINE_MS);
                    return new DeepResult(State.FAILED, false, 0);
                }
                try {
                    return exchange(peer);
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

    // PING PARA CONFIRMAR EL CANAL, LUEGO WFP_ENGINE_PROBE; DECODIFICA opened+code DEL PAYLOAD
    private static DeepResult exchange(HelperPipe.Peer peer) {
        try {
            HelperProtocol.writeRequest(peer, Op.PING, null);
            Response pong = HelperProtocol.readResponse(peer);
            if (pong == null || pong.status() != Status.OK) {
                LOGGER.warn(IT, "helper PING failed: {}", pong == null ? "EOF" : pong.status());
                return new DeepResult(State.FAILED, false, 0);
            }
            HelperProtocol.writeRequest(peer, Op.WFP_ENGINE_PROBE, null);
            Response resp = HelperProtocol.readResponse(peer);
            if (resp == null || resp.payload().length < 5) {
                LOGGER.warn(IT, "helper WFP probe returned no payload");
                return new DeepResult(State.FAILED, false, 0);
            }
            byte[] pl = resp.payload();
            boolean opened = pl[0] != 0;
            int code = ((pl[1] & 0xFF) << 24) | ((pl[2] & 0xFF) << 16) | ((pl[3] & 0xFF) << 8) | (pl[4] & 0xFF);
            DeepResult r = new DeepResult(opened ? State.OK : State.REQUIRES_ELEVATION, opened, code);
            LOGGER.info(IT, "Deep diagnosis via helper: wfpOpened={} code={} -> {}", opened, code, r.state());
            return r;
        } catch (IOException e) {
            LOGGER.warn(IT, "helper exchange failed", e);
            return new DeepResult(State.FAILED, false, 0);
        }
    }

    // OPENED -> OK (LIMITE ELEVADO ALCANZA WFP); NO OPENED -> REQUIRES_ELEVATION CON EL CODIGO OBSERVADO
    private static DeepResult fromProbe(Wfp.EngineProbe p) {
        return new DeepResult(p.opened() ? State.OK : State.REQUIRES_ELEVATION, p.opened(), p.code());
    }
}
