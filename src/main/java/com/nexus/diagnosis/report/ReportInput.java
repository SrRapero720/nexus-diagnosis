package com.nexus.diagnosis.report;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;

import java.util.List;
import java.util.Map;

/**
 * Todos los resultados crudos que {@link ReportCollector} necesita para armar un {@link DiagnosisReport}, ya
 * copiados fuera de sus campos de handoff. Es el unico puente entre {@code MainController} (que solo reune sus
 * campos y delega) y el colector, para que el reporte pueda probarse con datos sinteticos sin construir la GUI.
 * Un valor {@code null} o un sello {@code 0} significa "esa seccion no se ha medido".
 */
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
                          List<Traceroute.Hop> trace, long traceAt,
                          BandwidthResult bandwidth, long bandwidthAt,
                          SystemInfo.Hardware hardware, long hardwareAt,
                          LanAnomalies lan,
                          Map<String, DnsAggregate> dnsAggregates, Map<String, Long> dnsAt,
                          List<DnsHealth> dnsHealth,
                          Interference interference, long interferenceAt,
                          DeepDiagnosis.DeepResult deep, long deepAt,
                          PortScanner.Summary portScan, List<Integer> openPorts, long portScanAt,
                          List<EventLog.Entry> events,
                          LiveTopology topology, Settings settings) {
}
