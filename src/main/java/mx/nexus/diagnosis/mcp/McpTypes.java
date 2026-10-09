package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.backend.*;
import mx.nexus.diagnosis.backend.result.*;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.report.DiagnosisReport;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

// EL MISMO GRAFO DE RECORDS DEFINE LA SERIALIZACIÓN DISPONIBLE EN LA IMAGEN NATIVA.
public final class McpTypes {
    private McpTypes() {}

    public static Set<Class<?>> records() {
        Set<Class<?>> result = new LinkedHashSet<>();
        for (Class<?> type: List.of(DiagnosisReport.class, Computer.Snapshot.class, Settings.Resolver.class,
                AdapterFacts.Snapshot.class, LocalLoad.Plan.class, LocalLoad.Progress.class, DeepDiagnosis.DeepResult.class,
                IdentityProbe.Identity.class, PingProbe.Result.class, Traceroute.Hop.class, Traceroute.Leg.class, SystemInfo.Hardware.class,
                DnsAggregate.class, DnsHealth.class, Eyeballs.Report.class, Assessment.class, Pmtu.PathMtu.class,
                MultiWan.Result.class, LanAnomalies.class, Interference.class, WifiState.class,
                TlsInspect.Verdict.class, RootStore.Audit.class, ProxyConfig.ProxyState.class,
                NetServices.Service.class, Etw.EtwCapability.class, PortScanner.Summary.class, PortScanner.Result.class,
                ServiceInfo.class, Asn.class, AdapterDriver.Snapshot.class, AdapterDriver.Result.class,
                Iphlp.Neighbor.class, Iphlp.IpPath.class, Iphlp.IfRow.class, Iphlp.IfStats.class,
                Ras.Connection.class, NetworkDiagnosis.Metadata.class, LanActions.WakeResult.class,
                NetConfig.TemporaryAddressState.class, NetConfig.BatchResult.class, Elevated.Session.class)) collect(type, result);
        return Set.copyOf(result);
    }

    private static void collect(Type type, Set<Class<?>> result) {
        if (type instanceof ParameterizedType parameterized) {
            collect(parameterized.getRawType(), result);
            for (Type argument: parameterized.getActualTypeArguments()) collect(argument, result);
        } else if (type instanceof Class<?> record && record.isRecord() && result.add(record)) {
            for (var component: record.getRecordComponents()) collect(component.getGenericType(), result);
        }
    }
}
