package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.BandwidthResult;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.PingStats;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;

import java.util.List;
import java.util.Map;

/**
 * Resultados crudos que retienen el diagnóstico continuo y las acciones del usuario para armar el reporte sin la interfaz.
 * Un valor nulo o un sello temporal cero indica que la sección no se ha medido.
 */
public record ReportInput(long now, String host,
                          PublicIdentity publicIdentity, TopologyUpstream upstream, Ip localV4, Ip gatewayV4,
                          long identityAt,
                          Adapter.Snapshot adapters, long adaptersAt,
                          Pmtu.PathMtu pmtu, long pmtuAt,
                          BufferbloatResult bloat, long bloatAt,
                          Eyeballs.Report eyeballs, DualStack.Assessment dualStack, long eyeAt,
                          PingStats ping, long pingAt,
                          List<Hop> trace, List<Traceroute.Leg> traceLegs, long traceAt,
                          BandwidthResult bandwidth, long bandwidthAt,
                          SystemInfo.Hardware hardware, long hardwareAt,
                          LanAnomalies lan,
                          Map<Ip, DnsAggregate> dnsAggregates, Map<Ip, Long> dnsAt,
                          List<DnsHealth> dnsHealth,
                          Interference interference, long interferenceAt,
                          DeepDiagnosis.DeepResult deep, long deepAt,
                          LinkReport link, TcpReport tcp, EventReport windowsEvents,
                          NatResult nat, SipAlgResult sipAlg, long natAt,
                          UpnpResult upnp, Tr064Result tr064, FingerprintResult router, long routerAt,
                          PortScanner.Summary portScan, List<Integer> openPorts, long portScanAt,
                          List<EventLog.Entry> events,
                          Computer topology, Draft settings) {}
