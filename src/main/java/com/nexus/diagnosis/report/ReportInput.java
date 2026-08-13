package com.nexus.diagnosis.report;

import java.util.List;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Asn;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.DnsGuard;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.IdentityProbe;
import com.nexus.diagnosis.net.Interference;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.Traceroute;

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
                          AdapterFacts.Snapshot adapters, long adaptersAt,
                          Pmtu.PathMtu pmtu, long pmtuAt,
                          Bufferbloat.Result bloat, long bloatAt,
                          Eyeballs.Report eyeballs, DualStack.Assessment dualStack, long eyeAt,
                          PingStats ping, long pingAt,
                          List<Traceroute.Hop> trace, long traceAt,
                          BandwidthResult bandwidth, long bandwidthAt,
                          SystemInfo.Hardware hardware, long hardwareAt,
                          List<DnsGuard.Health> dnsHealth,
                          Interference interference, long interferenceAt,
                          DeepDiagnosis.DeepResult deep, long deepAt,
                          LiveTopology topology, Settings settings) {}
