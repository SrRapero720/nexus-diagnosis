package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.LanAnomalies.DhcpScan;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.config.NexusConfig.Deep;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Wfp;
import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
/** Diagnóstico profundo en el propio proceso: la interfaz siempre corre elevada, así que WFP, ETW y DHCP crudo se leen aquí. */
public final class DeepDiagnosis {
    private static final Marker IT = MarkerManager.getMarker(DeepDiagnosis.class.getSimpleName());

    private DeepDiagnosis() {}

    /** Estado del diagnóstico profundo: datos (OK), motor WFP sin abrir por falta de elevación, o una ronda que falló. */
    public enum State {OK, REQUIRES_ELEVATION, FAILED}

    /** Resultado del diagnóstico profundo con estado, apertura de WFP, código Win32 y hechos del conjunto cerrado. Los resúmenes ALE, ETW, DHCP y puente son nulos cuando no se midieron. */
    public record DeepResult(State state, boolean wfpEngineOpened, int wfpCode, Wfp.FilterSummary filters,
                             Etw.Sample etw, Etw.Events etwEvents, DhcpScan dhcp, BridgeAudit.Audit bridgeAudit) {
        /** Crea un resultado sin resúmenes de ALE, ETW, DHCP ni puente. */
        public DeepResult(State state, boolean wfpEngineOpened, int wfpCode) {
            this(state, wfpEngineOpened, wfpCode, null, null, null, null, null);
        }
    }

    /** Corre una ronda completa en el proceso, sin elevación (solo la captura de verificación) no se abre ninguna sesión. */
    public static DeepResult run(Deep config) {
        String rejected = config.error();
        if (!rejected.isEmpty()) throw new IllegalArgumentException(rejected);
        if (!Privilege.elevated()) return new DeepResult(State.REQUIRES_ELEVATION, false, 0);
        Wfp.EngineProbe p = Wfp.probeEngine();
        Wfp.FilterSummary fs = Wfp.filterSummary();
        Etw.Sample es = Etw.sample(config.etwSampleMs);
        Etw.Events ev = Etw.events(config.etwEventsMs);
        Adapter.Snapshot adapters = AdapterFacts.capture();
        Adapter primary;
        try { primary = Diagnostics.selected(adapters); }
        catch (IllegalArgumentException unavailable) { primary = null; }
        Ip client = primary == null ? null : primary.localV4();
        DhcpScan dhcp = client == null || primary.guid() == null
                ? new DhcpScan(System.currentTimeMillis(), false, "Sin adaptador IPv4 apto", false, List.of())
                : DhcpProbe.audit(primary.guid(), client, config.dhcpWindowMs, config.dhcpRetryMs);
        BridgeAudit.Audit bridge = BridgeAudit.capture(adapters);
        DeepResult r = new DeepResult(p.opened() ? State.OK : State.REQUIRES_ELEVATION, p.opened(), p.code(),
                fs, es, ev, dhcp, bridge);
        LOGGER.info(IT, "Deep diagnosis in-process: wfpOpened={} code={} filters={}/{} etwStarted={} etwEvents={}/{} dhcp={} bridge={} -> {}",
                p.opened(), p.code(), fs.blocking(), fs.total(), es.started(), ev.started(), ev.eventsSeen(),
                dhcp.servers().size(), bridge.verdict(), r.state());
        return r;
    }
}
