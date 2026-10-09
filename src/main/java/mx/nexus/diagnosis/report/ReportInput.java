package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.*;
import mx.nexus.diagnosis.backend.*;
import mx.nexus.diagnosis.model.Computer;

import java.util.List;
import java.util.Map;

// RESULTADOS CRUDOS COPIADOS POR EL CONTROLADOR PARA ARMAR EL REPORTE SIN DEPENDER DE LA INTERFAZ.
// UN VALOR NULO O UN SELLO TEMPORAL CERO INDICA QUE LA SECCIÓN NO SE HA MEDIDO.
public record ReportInput(long now, String host,
                          IdentityProbe.Identity publicIdentity,
                          Asn publicAsn, Asn egressAsn, int privateLevels, String localV4, String gatewayV4,
                          long identityAt,
                          MultiWan.Result multiWan, long multiWanAt,
                          AdapterFacts.Snapshot adapters, long adaptersAt,
                          Pmtu.PathMtu pmtu, long pmtuAt,
                          BufferbloatResult bloat, long bloatAt,
                          Eyeballs.Report eyeballs, Assessment dualStack, long eyeAt,
                          PingStats ping, long pingAt,
                          List<Traceroute.Hop> trace, List<Traceroute.Leg> traceLegs, long traceAt,
                          BandwidthResult bandwidth, long bandwidthAt,
                          SystemInfo.Hardware hardware, long hardwareAt,
                          LanAnomalies lan,
                          Map<String, DnsAggregate> dnsAggregates, Map<String, Long> dnsAt,
                          List<DnsHealth> dnsHealth,
                          Interference interference, long interferenceAt,
                          DeepDiagnosis.DeepResult deep, long deepAt,
                          PortScanner.Summary portScan, List<Integer> openPorts, long portScanAt,
                          List<EventLog.Entry> events,
                          Computer.Snapshot topology, Settings settings) {}
