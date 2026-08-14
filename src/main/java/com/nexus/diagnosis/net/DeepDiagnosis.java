package com.nexus.diagnosis.net;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Response;
import com.nexus.diagnosis.net.HelperProtocol.Status;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Entrada unica del diagnostico profundo (§13). Si el proceso ya esta elevado corre las operaciones en el
 * propio proceso; si no, enlaza el endpoint ANTES de elevar, lanza el helper elevado, corre el conjunto cerrado
 * de operaciones (sonda del motor WFP, resumen de filtros ALE y muestra ETW acotada) y devuelve un
 * {@link DeepResult} con los datos o un estado honesto. NO se llama al arrancar ni en ningun temporizador: solo
 * por accion explicita del usuario.
 */
public final class DeepDiagnosis {
    private static final Marker IT = MarkerManager.getMarker(DeepDiagnosis.class.getSimpleName());

    private static final long ACCEPT_DEADLINE_MS = 60_000;   // EL USUARIO PUEDE TARDAR EN EL PROMPT DEL UAC
    private static final int REAP_TIMEOUT_MS = 8_000;

    private DeepDiagnosis() {}

    /** Estado del diagnostico profundo: datos (OK), o un estado honesto que se pinta sin que parezca un error. */
    public enum State { OK, REQUIRES_ELEVATION, DECLINED, FAILED, UNAVAILABLE_IN_DEV }

    /**
     * Resultado del diagnostico profundo: estado, si el motor WFP se abrio y el codigo Win32 exacto, mas los
     * hechos ricos del conjunto cerrado —el resumen de filtros ALE, la muestra ETW y el resumen de eventos ETW—
     * anulables cuando no se midieron (estados honestos) o llegaron malformados. El constructor corto cubre los
     * estados sin datos.
     */
    public record DeepResult(State state, boolean wfpEngineOpened, int wfpCode, Wfp.FilterSummary filters,
                             Etw.Sample etw, Etw.Events etwEvents) {
        public DeepResult(State state, boolean wfpEngineOpened, int wfpCode) {
            this(state, wfpEngineOpened, wfpCode, null, null, null);
        }
    }

    /**
     * Corre el diagnostico profundo una sola vez. Elevado: en proceso. Sin elevar: enlaza, eleva y delega en el
     * helper. Nunca dispara un UAC automatico fuera de esta llamada iniciada por el usuario.
     */
    public static DeepResult run() {
        if (Privilege.elevated()) {
            Wfp.EngineProbe p = Wfp.probeEngine();
            Wfp.FilterSummary fs = Wfp.filterSummary();
            Etw.Sample es = Etw.sample();
            Etw.Events ev = Etw.events();
            DeepResult r = new DeepResult(p.opened() ? State.OK : State.REQUIRES_ELEVATION, p.opened(), p.code(), fs, es, ev);
            LOGGER.info(IT, "Deep diagnosis in-process (elevated): wfpOpened={} code={} filters={}/{} etwStarted={} etwEvents={}/{} -> {}",
                    p.opened(), p.code(), fs.blocking(), fs.total(), es.started(), ev.started(), ev.eventsSeen(), r.state());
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
            Elevate.Result el = Elevate.launch(server.id(), server.token());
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
                    return exchange(peer, server.token());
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

    // SALUDO, PING PARA CONFIRMAR EL CANAL, LUEGO EL CONJUNTO CERRADO; DECODIFICA CADA PAYLOAD CON VALIDACION ESTRICTA
    private static DeepResult exchange(HelperPipe.Peer peer, String token) {
        try {
            // EL HELPER RETA PRIMERO: SIN RESPONDER CON LA PRUEBA DEL SECRETO NO SIRVE NINGUNA OPERACION
            if (!HelperProtocol.answerChallenge(peer, token)) {
                LOGGER.warn(IT, "helper challenge could not be answered");
                return new DeepResult(State.FAILED, false, 0);
            }
            HelperProtocol.writeRequest(peer, Op.PING, null);
            Response pong = HelperProtocol.readResponse(peer);
            if (pong == null || pong.status() != Status.OK) {
                LOGGER.warn(IT, "helper PING failed: {}", pong == null ? "EOF" : pong.status());
                return new DeepResult(State.FAILED, false, 0);
            }
            HelperProtocol.writeRequest(peer, Op.WFP_ENGINE_PROBE, null);
            Response probe = HelperProtocol.readResponse(peer);
            if (probe == null || probe.payload().length < 5) {
                LOGGER.warn(IT, "helper WFP probe returned no payload");
                return new DeepResult(State.FAILED, false, 0);
            }
            byte[] pl = probe.payload();
            boolean opened = pl[0] != 0;
            int code = i32(pl, 1);

            // EL PAYLOAD VIENE DE UN PROCESO ELEVADO PERO NUNCA SE CONFIA CIEGO: DECODE DEFENSIVO CON COTAS DE TAMANO
            HelperProtocol.writeRequest(peer, Op.WFP_FILTER_SUMMARY, null);
            Wfp.FilterSummary filters = decodeFilters(payloadOf(HelperProtocol.readResponse(peer)));
            HelperProtocol.writeRequest(peer, Op.ETW_SAMPLE, null);
            Etw.Sample etw = decodeEtw(payloadOf(HelperProtocol.readResponse(peer)));
            HelperProtocol.writeRequest(peer, Op.ETW_EVENTS, null);
            Etw.Events etwEvents = decodeEtwEvents(payloadOf(HelperProtocol.readResponse(peer)));

            DeepResult r = new DeepResult(opened ? State.OK : State.REQUIRES_ELEVATION, opened, code, filters, etw, etwEvents);
            LOGGER.info(IT, "Deep diagnosis via helper: wfpOpened={} code={} filters={} etwStarted={} etwEvents={} -> {}",
                    opened, code, filters != null ? filters.blocking() + "/" + filters.total() : "none",
                    etw != null && etw.started(),
                    etwEvents != null ? etwEvents.started() + "/" + etwEvents.eventsSeen() : "none", r.state());
            return r;
        } catch (IOException e) {
            LOGGER.warn(IT, "helper exchange failed", e);
            return new DeepResult(State.FAILED, false, 0);
        }
    }

    private static byte[] payloadOf(Response r) {
        return r == null ? null : r.payload();
    }

    // ===================== DECODE ESTRICTO DE PAYLOADS =====================

    // WFP_FILTER_SUMMARY: opened(1) code(4) total(4) blocking(4) capped(1) providerCount(2) nameCount(1) + entradas
    static Wfp.FilterSummary decodeFilters(byte[] pl) {
        if (pl == null || pl.length < 17) return null;
        boolean opened = pl[0] != 0;
        int code = i32(pl, 1);
        int total = i32(pl, 5);
        int blocking = i32(pl, 9);
        boolean capped = pl[13] != 0;
        int providerCount = u16(pl, 14);
        int nameCount = pl[16] & 0xFF;
        if (nameCount > providerCount || nameCount > Wfp.MAX_PROVIDER_NAMES) return null;
        int idx = 17;
        List<Wfp.ProviderBlock> providers = new ArrayList<>();
        for (int i = 0; i < nameCount; i++) {
            if (idx + 3 > pl.length) return null;
            int blk = u16(pl, idx);
            idx += 2;
            int nameLen = pl[idx] & 0xFF;
            idx += 1;
            if (nameLen > Wfp.MAX_PROVIDER_NAME_BYTES || idx + nameLen > pl.length) return null;
            providers.add(new Wfp.ProviderBlock(new String(pl, idx, nameLen, StandardCharsets.UTF_8), blk));
            idx += nameLen;
        }
        return new Wfp.FilterSummary(opened, code, total, blocking, capped, providers, providerCount);
    }

    // ETW_SAMPLE: started(1) providerEnabled(1) code(4) elapsedMs(4) numberOfBuffers(4) buffersWritten(4) eventsLost(4) realtimeLost(4)
    static Etw.Sample decodeEtw(byte[] pl) {
        if (pl == null || pl.length < 26) return null;
        return new Etw.Sample(pl[0] != 0, pl[1] != 0, i32(pl, 2), i32(pl, 6),
                u32(pl, 10), u32(pl, 14), u32(pl, 18), u32(pl, 22));
    }

    // ETW_EVENTS: started(1) code(4) elapsedMs(4) eventsSeen(4) histCount(1) + histCount{ id(2) count(4) }
    // + mapped(1) + (si mapped) retrans(4) rstIn(4) rstOut(4) connFail(4). CABECERA FIJA DE 14 + EL FLAG mapped
    static Etw.Events decodeEtwEvents(byte[] pl) {
        if (pl == null || pl.length < 14) return null;
        boolean started = pl[0] != 0;
        int code = i32(pl, 1);
        int elapsed = i32(pl, 5);
        long seen = u32(pl, 9);
        int count = pl[13] & 0xFF;
        if (count > Etw.MAX_HISTOGRAM_IDS) return null;
        int idx = 14;
        List<Etw.IdCount> hist = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            if (idx + 6 > pl.length) return null;
            hist.add(new Etw.IdCount(u16(pl, idx), u32(pl, idx + 2)));
            idx += 6;
        }
        // EL FLAG mapped ES OBLIGATORIO EN LA TRAMA: SI FALTA, ES MALFORMADA
        if (idx >= pl.length) return null;
        boolean mapped = pl[idx] != 0;
        idx += 1;
        long retrans = 0, rstIn = 0, rstOut = 0, connFail = 0;
        if (mapped) {
            if (idx + 16 > pl.length) return null;
            retrans = u32(pl, idx);
            rstIn = u32(pl, idx + 4);
            rstOut = u32(pl, idx + 8);
            connFail = u32(pl, idx + 12);
        }
        return new Etw.Events(started, code, elapsed, seen, hist, mapped, retrans, rstIn, rstOut, connFail);
    }

    private static int i32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static long u32(byte[] b, int off) {
        return i32(b, off) & 0xFFFFFFFFL;
    }
}
