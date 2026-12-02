package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.LanActions;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.helper.Elevated;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.report.DiagnosisReport;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Neighbor;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.History;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.UpnpResult;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.AdapterBinding;
import mx.nexus.diagnosis.data.BluetoothPan;
import mx.nexus.diagnosis.data.ControlResult;
import mx.nexus.diagnosis.data.HotspotState;
import mx.nexus.diagnosis.data.NetProfile;
import mx.nexus.diagnosis.data.NetfixResult;
import mx.nexus.diagnosis.data.VpnEntry;
import mx.nexus.diagnosis.data.WifiInterface;
import mx.nexus.diagnosis.data.WifiNetwork;
import mx.nexus.diagnosis.data.WifiProfile;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Registro de los records que definen la serialización disponible en la imagen nativa, a partir del mismo grafo de tipos. */
public final class McpTypes {
    private McpTypes() {}

    /** Devuelve los records alcanzables desde los resultados de las herramientas. */
    public static Set<Class<?>> records() {
        Set<Class<?>> result = new LinkedHashSet<>();
        for (Class<?> type: List.of(DiagnosisReport.class, Computer.class, Dns.class,
                Adapter.Snapshot.class, DeepDiagnosis.DeepResult.class,
                PingProbe.Result.class, Traceroute.Leg.class, SystemInfo.Hardware.class,
                DnsAggregate.class, DnsHealth.class, Eyeballs.Report.class, DualStack.Assessment.class, Pmtu.PathMtu.class,
                LanAnomalies.class, Interference.class, WifiState.class,
                TlsInspect.Verdict.class, RootStore.Audit.class, ProxyConfig.ProxyState.class,
                NetServices.Service.class, Etw.EtwCapability.class, PortScanner.Summary.class, PortScanner.Result.class,
                ServiceInfo.class, Asn.class, AdapterDriver.Snapshot.class, AdapterDriver.Result.class,
                Neighbor.class, Iphlp.IpPath.class, Iphlp.IfRow.class, Iphlp.IfStats.class,
                Ras.Connection.class, NetworkDiagnosis.Metadata.class, LanActions.WakeResult.class,
                NetConfig.TemporaryAddressState.class, NetConfig.BatchResult.class, Elevated.Session.class,
                TcpReport.class, EventReport.class, LinkReport.class,
                NatResult.class, SipAlgResult.class, UpnpResult.class, Tr064Result.class, FingerprintResult.class,
                ControlResult.class, WifiInterface.class, WifiNetwork.class, WifiProfile.class, VpnEntry.class, HotspotState.class,
                BluetoothPan.class, NetProfile.class, AdapterBinding.class, NetfixResult.class, History.class, History.Span.class, PrinterReport.class))
            collect(type, result);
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
