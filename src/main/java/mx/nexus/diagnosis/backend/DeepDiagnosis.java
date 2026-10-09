package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.LanAnomalies.DhcpScan;
import mx.nexus.diagnosis.backend.HelperProtocol.Op;
import mx.nexus.diagnosis.backend.HelperProtocol.Response;
import mx.nexus.diagnosis.backend.HelperProtocol.Status;
import mx.nexus.diagnosis.nativebridge.DhcpRaw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Wfp;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.*;

// DIAGNOSTICO PROFUNDO CON UNA SESION ELEVADA AUTENTICADA PARA TODA LA MONITORIZACION.
public final class DeepDiagnosis {
    private static final Marker IT = MarkerManager.getMarker(DeepDiagnosis.class.getSimpleName());

    private DeepDiagnosis() {}

    // ESTADO DEL DIAGNOSTICO PROFUNDO: DATOS (OK), O UN ESTADO HONESTO QUE SE PINTA SIN QUE PAREZCA UN ERROR.
    public enum State {OK, REQUIRES_ELEVATION, DECLINED, FAILED, UNAVAILABLE_IN_DEV}

    // RESULTADO DEL DIAGNOSTICO PROFUNDO: ESTADO, APERTURA WFP, CODIGO WIN32 Y HECHOS DEL CONJUNTO CERRADO.
    // LOS RESUMENES ALE/ETW/PUENTE SON NULOS CUANDO NO SE MIDIERON O LLEGARON MALFORMADOS.
    public record DeepResult(State state, boolean wfpEngineOpened, int wfpCode, Wfp.FilterSummary filters,
                             Etw.Sample etw, Etw.Events etwEvents, DhcpScan dhcp, BridgeAudit.Audit bridgeAudit) {
        public DeepResult(State state, boolean wfpEngineOpened, int wfpCode) {
            this(state, wfpEngineOpened, wfpCode, null, null, null, null, null);
        }
    }

    // CORRE UNA RONDA EN PROCESO SI YA HAY PRIVILEGIOS, O DELEGA EN EL HELPER ELEVADO.
    public static DeepResult run(Settings config) {
        if (Privilege.elevated()) {
            Wfp.EngineProbe p = Wfp.probeEngine();
            Wfp.FilterSummary fs = Wfp.filterSummary();
            Etw.Sample es = Etw.sample(config.timing(ETW_SAMPLE));
            Etw.Events ev = Etw.events(config.timing(ETW_EVENTS));
            DhcpTarget target = dhcpTarget();
            DhcpScan dhcp = target == null ? new DhcpScan(System.currentTimeMillis(), false,
                    "Sin adaptador IPv4 apto", false, List.of())
                    : DhcpRaw.audit(target.guid(), target.ipv4(), config.timing(DHCP_WINDOW), config.timing(DHCP_RETRY));
            BridgeAudit.Audit bridge = BridgeAudit.capture();
            DeepResult r = new DeepResult(p.opened() ? State.OK : State.REQUIRES_ELEVATION, p.opened(), p.code(),
                    fs, es, ev, dhcp, bridge);
            LOGGER.info(IT, "Deep diagnosis in-process: wfpOpened={} code={} filters={}/{} etwStarted={} etwEvents={}/{} dhcp={} bridge={} -> {}",
                    p.opened(), p.code(), fs.blocking(), fs.total(), es.started(), ev.started(), ev.eventsSeen(),
                    dhcp.servers().size(), bridge.verdict(), r.state());
            return r;
        }
        // ELEVACION COMPARTIDA: ENLAZA, ELEVA, ACEPTA Y AUTENTICA; EL CUERPO CORRE EL CONJUNTO CERRADO SOBRE EL PEER
        Elevated.Session<DeepResult> s = Elevated.run(peer -> exchange(peer, config));
        return switch (s.outcome()) {
            case OK -> s.value();
            case DECLINED -> new DeepResult(State.DECLINED, false, 0);
            case UNAVAILABLE_IN_DEV -> new DeepResult(State.UNAVAILABLE_IN_DEV, false, 0);
            case FAILED -> new DeepResult(State.FAILED, false, s.code());
        };
    }

    // PIDE UAC UNA VEZ: EL RECHAZO O UN CANAL ROTO FINALIZAN EL MONITOR SIN NUEVOS PROMPTS.
    public static void monitor(Supplier<Settings> settings, BooleanSupplier ready, Runnable progress,
                               Consumer<DeepResult> result) {
        if (Privilege.elevated()) {
            repeat(null, settings, ready, progress, result);
            return;
        }
        Elevated.Session<Void> session = Elevated.run(true, peer -> {
            repeat(peer, settings, ready, progress, result);
            return null;
        });
        switch (session.outcome()) {
            case DECLINED -> result.accept(new DeepResult(State.DECLINED, false, 0));
            case UNAVAILABLE_IN_DEV -> result.accept(new DeepResult(State.UNAVAILABLE_IN_DEV, false, 0));
            case FAILED -> result.accept(new DeepResult(State.FAILED, false, session.code()));
            case OK -> {}
        }
    }

    // TODO EL CANAL VIVE EN SU HILO PROPIETARIO; LOS LATIDOS EVITAN CADUCAR ENTRE RONDAS.
    static void repeat(HelperProtocol.Channel peer, Supplier<Settings> settings, BooleanSupplier ready,
                       Runnable progress, Consumer<DeepResult> result) {
        long completed = 0;
        long selection = Diagnostics.selectionEpoch();
        while (!Thread.currentThread().isInterrupted()) {
            Settings config = settings.get();
            try {
                if (selection != Diagnostics.selectionEpoch()) {
                    selection = Diagnostics.selectionEpoch();
                    completed = 0;
                }
                if (ready.getAsBoolean()) WanProbe.service(peer);
                if (ready.getAsBoolean() && (completed == 0
                        || System.nanoTime() - completed >= config.millis(DEEP_INTERVAL) * 1_000_000L)) {
                    progress.run();
                    DeepResult measured = peer == null ? run(config) : exchange(peer, config);
                    if (config == settings.get()) Diagnostics.publish(selection, () -> result.accept(measured));
                    if (measured.state() == State.FAILED) return;
                    completed = config == settings.get() && selection == Diagnostics.selectionEpoch() ? System.nanoTime() : 0;
                } else if (peer != null) {
                    HelperProtocol.writeRequest(peer, Op.PING, null);
                    Response pong = HelperProtocol.readResponse(peer);
                    if (pong == null || pong.status() != Status.OK) throw new IOException("helper heartbeat failed");
                }
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (IOException e) {
                LOGGER.warn(IT, "deep monitor lost its authenticated helper", e);
                result.accept(new DeepResult(State.FAILED, false, 0));
                return;
            }
        }
    }

    // PING PARA CONFIRMAR EL CANAL YA AUTENTICADO, LUEGO EL CONJUNTO CERRADO; DECODIFICA CADA PAYLOAD CON VALIDACION ESTRICTA
    private static DeepResult exchange(HelperProtocol.Channel peer, Settings config) {
        try {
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
            HelperProtocol.writeRequest(peer, Op.ETW_SAMPLE, Json.write(Map.of(ETW_SAMPLE.key(), config.timing(ETW_SAMPLE))).getBytes(StandardCharsets.UTF_8));
            Etw.Sample etw = decodeEtw(payloadOf(HelperProtocol.readResponse(peer)));
            HelperProtocol.writeRequest(peer, Op.ETW_EVENTS, Json.write(Map.of(ETW_EVENTS.key(), config.timing(ETW_EVENTS))).getBytes(StandardCharsets.UTF_8));
            Etw.Events etwEvents = decodeEtwEvents(payloadOf(HelperProtocol.readResponse(peer)));

            DhcpTarget target = dhcpTarget();
            DhcpScan dhcp;
            if (target == null) {
                dhcp = new DhcpScan(System.currentTimeMillis(), false, "Sin adaptador IPv4 apto", false, List.of());
            } else {
                byte[] request = Json.write(Map.of("ifGuid", target.guid(), "ipv4", target.ipv4(),
                                DHCP_WINDOW.key(), config.timing(DHCP_WINDOW), DHCP_RETRY.key(), config.timing(DHCP_RETRY)))
                        .getBytes(StandardCharsets.UTF_8);
                HelperProtocol.writeRequest(peer, Op.DHCP_AUDIT, request);
                Response response = HelperProtocol.readResponse(peer);
                dhcp = response != null && response.status() == Status.OK ? DhcpProbe.decode(response.payload()) : null;
                if (dhcp == null) dhcp = new DhcpScan(System.currentTimeMillis(), false,
                        "Respuesta DHCP del helper malformada", false, List.of());
            }

            HelperProtocol.writeRequest(peer, Op.BRIDGE_AUDIT, null);
            Response bridgeResponse = HelperProtocol.readResponse(peer);
            BridgeAudit.Audit bridge = bridgeResponse != null && bridgeResponse.status() == Status.OK
                    ? BridgeAudit.decode(bridgeResponse.payload()) : null;

            DeepResult r = new DeepResult(opened ? State.OK : State.REQUIRES_ELEVATION, opened, code,
                    filters, etw, etwEvents, dhcp, bridge);
            LOGGER.info(IT, "Deep diagnosis via helper: wfpOpened={} code={} filters={} etwStarted={} etwEvents={} dhcp={} bridge={} -> {}",
                    opened, code, filters != null ? filters.blocking() + "/" + filters.total() : "none",
                    etw != null && etw.started(),
                    etwEvents != null ? etwEvents.started() + "/" + etwEvents.eventsSeen() : "none",
                    dhcp.servers().size(), bridge != null ? bridge.verdict() : "none", r.state());
            return r;
        } catch (IOException e) {
            LOGGER.warn(IT, "helper exchange failed", e);
            return new DeepResult(State.FAILED, false, 0);
        }
    }

    private static byte[] payloadOf(Response r) {
        return r == null ? null : r.payload();
    }

    private static DhcpTarget dhcpTarget() {
        AdapterFacts.Nic primary;
        try { primary = Diagnostics.selected(AdapterFacts.capture()); }
        catch (IllegalArgumentException unavailable) { return null; }
        if (primary == null || primary.guid() == null || primary.unicastV4().isEmpty()) return null;
        return new DhcpTarget(primary.guid(), primary.unicastV4().getFirst().ip());
    }

    private record DhcpTarget(String guid, String ipv4) {}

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
