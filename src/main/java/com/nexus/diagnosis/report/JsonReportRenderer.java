package com.nexus.diagnosis.report;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

import com.nexus.diagnosis.report.DiagnosisReport.Adapter;
import com.nexus.diagnosis.report.DiagnosisReport.Bandwidth;
import com.nexus.diagnosis.report.DiagnosisReport.Bufferbloat;
import com.nexus.diagnosis.report.DiagnosisReport.CgnatReason;
import com.nexus.diagnosis.report.DiagnosisReport.Deep;
import com.nexus.diagnosis.report.DiagnosisReport.DeepProvider;
import com.nexus.diagnosis.report.DiagnosisReport.Dns;
import com.nexus.diagnosis.report.DiagnosisReport.DnsResolver;
import com.nexus.diagnosis.report.DiagnosisReport.DualStack;
import com.nexus.diagnosis.report.DiagnosisReport.EyeLeg;
import com.nexus.diagnosis.report.DiagnosisReport.EyeRace;
import com.nexus.diagnosis.report.DiagnosisReport.Hardware;
import com.nexus.diagnosis.report.DiagnosisReport.Identity;
import com.nexus.diagnosis.report.DiagnosisReport.Interference;
import com.nexus.diagnosis.report.DiagnosisReport.LocalConfig;
import com.nexus.diagnosis.report.DiagnosisReport.LogExcerpt;
import com.nexus.diagnosis.report.DiagnosisReport.Nic;
import com.nexus.diagnosis.report.DiagnosisReport.Ping;
import com.nexus.diagnosis.report.DiagnosisReport.Pmtu;
import com.nexus.diagnosis.report.DiagnosisReport.Proxy;
import com.nexus.diagnosis.report.DiagnosisReport.ReportMeta;
import com.nexus.diagnosis.report.DiagnosisReport.RootCert;
import com.nexus.diagnosis.report.DiagnosisReport.Roots;
import com.nexus.diagnosis.report.DiagnosisReport.Route;
import com.nexus.diagnosis.report.DiagnosisReport.Service;
import com.nexus.diagnosis.report.DiagnosisReport.TlsChain;
import com.nexus.diagnosis.report.DiagnosisReport.Topology;
import com.nexus.diagnosis.report.DiagnosisReport.TopologyDevice;
import com.nexus.diagnosis.report.DiagnosisReport.TopologySubnet;
import com.nexus.diagnosis.report.DiagnosisReport.Trace;
import com.nexus.diagnosis.report.DiagnosisReport.TraceHop;
import com.nexus.diagnosis.report.DiagnosisReport.Wifi;
import com.nexus.diagnosis.report.DiagnosisReport.WifiScan;

/**
 * Serializador JSON escrito a mano tras la costura {@link ReportRenderer}. Recorre el arbol campo a campo (sin
 * reflexion, native-image limpio), en orden de declaracion (claves estables). Una seccion ausente ({@code null})
 * omite su clave por completo; una medida-pero-vacia aparece con su {@code at} y listas {@code []}. El texto
 * español sale en UTF-8 tal cual y solo se escapan los caracteres estructurales y de control; los dobles no
 * finitos ({@code NaN}/{@code Infinity}) se emiten como {@code null} porque JSON no los admite.
 */
public final class JsonReportRenderer implements ReportRenderer {
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    @Override
    public Rendered render(DiagnosisReport r) {
        StringBuilder b = new StringBuilder(8192);
        report(b, r);
        byte[] bytes = b.toString().getBytes(StandardCharsets.UTF_8);
        String stamp = STAMP.format(Instant.ofEpochMilli(r.meta().at()).atZone(ZoneId.systemDefault()));
        return new Rendered(bytes, "nexus-diagnosis-" + stamp + ".json", "application/json; charset=utf-8");
    }

    // ===================== RAIZ Y SECCIONES =====================

    private static void report(StringBuilder b, DiagnosisReport r) {
        b.append('{');
        key(b, "meta");
        meta(b, r.meta());
        if (r.identity() != null) { key(b, "identity"); identity(b, r.identity()); }
        if (r.localConfig() != null) { key(b, "localConfig"); localConfig(b, r.localConfig()); }
        if (r.ping() != null) { key(b, "ping"); ping(b, r.ping()); }
        if (r.trace() != null) { key(b, "trace"); trace(b, r.trace()); }
        if (r.bufferbloat() != null) { key(b, "bufferbloat"); bufferbloat(b, r.bufferbloat()); }
        if (r.bandwidth() != null) { key(b, "bandwidth"); bandwidth(b, r.bandwidth()); }
        if (r.pmtu() != null) { key(b, "pmtu"); pmtu(b, r.pmtu()); }
        if (r.dualStack() != null) { key(b, "dualStack"); dualStack(b, r.dualStack()); }
        if (r.hardware() != null) { key(b, "hardware"); hardware(b, r.hardware()); }
        if (r.dns() != null) { key(b, "dns"); dns(b, r.dns()); }
        if (r.interference() != null) { key(b, "interference"); interference(b, r.interference()); }
        if (r.topology() != null) { key(b, "topology"); topology(b, r.topology()); }
        if (r.log() != null) { key(b, "log"); log(b, r.log()); }
        b.append('}');
    }

    private static void meta(StringBuilder b, ReportMeta m) {
        b.append('{');
        key(b, "at"); b.append(m.at());
        key(b, "app"); str(b, m.app());
        key(b, "version"); str(b, m.version());
        key(b, "host"); str(b, m.host());
        key(b, "os"); str(b, m.os());
        key(b, "arch"); str(b, m.arch());
        key(b, "java"); str(b, m.java());
        b.append('}');
    }

    private static void identity(StringBuilder b, Identity s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "publicV4"); str(b, s.publicV4());
        key(b, "publicV6"); str(b, s.publicV6());
        key(b, "asn"); intOpt(b, s.asn());
        key(b, "isp"); str(b, s.isp());
        key(b, "asnPrefix"); str(b, s.asnPrefix());
        key(b, "asnCountry"); str(b, s.asnCountry());
        key(b, "egressAsn"); intOpt(b, s.egressAsn());
        key(b, "egressIsp"); str(b, s.egressIsp());
        key(b, "privateLevels"); b.append(s.privateLevels());
        key(b, "localV4"); str(b, s.localV4());
        key(b, "gatewayV4"); str(b, s.gatewayV4());
        key(b, "cgnat"); b.append(s.cgnat());
        key(b, "cgnatReasons"); b.append('[');
        for (CgnatReason c: s.cgnatReasons()) {
            comma(b);
            b.append('{');
            key(b, "code"); str(b, c.code());
            key(b, "text"); str(b, c.text());
            b.append('}');
        }
        b.append(']');
        b.append('}');
    }

    private static void localConfig(StringBuilder b, LocalConfig s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "primaryAdapter"); str(b, s.primaryAdapter());
        key(b, "gatewayV4"); str(b, s.gatewayV4());
        key(b, "gatewayV6"); str(b, s.gatewayV6());
        key(b, "mtuV4"); b.append(s.mtuV4());
        key(b, "mtuV6"); b.append(s.mtuV6());
        key(b, "dnsServers"); strArray(b, s.dnsServers());
        key(b, "defaultRouteConflictV4"); b.append(s.defaultRouteConflictV4());
        key(b, "adapters"); b.append('[');
        for (Adapter a: s.adapters()) { comma(b); adapter(b, a); }
        b.append(']');
        key(b, "routes"); b.append('[');
        for (Route rt: s.routes()) { comma(b); route(b, rt); }
        b.append(']');
        b.append('}');
    }

    private static void adapter(StringBuilder b, Adapter a) {
        b.append('{');
        key(b, "friendly"); str(b, a.friendly());
        key(b, "description"); str(b, a.description());
        key(b, "mac"); str(b, a.mac());
        key(b, "category"); str(b, a.category());
        key(b, "up"); b.append(a.up());
        key(b, "txSpeed"); b.append(a.txSpeed());
        key(b, "rxSpeed"); b.append(a.rxSpeed());
        key(b, "mtuV4"); b.append(a.mtuV4());
        key(b, "mtuV6"); b.append(a.mtuV6());
        key(b, "ipv4Metric"); b.append(a.ipv4Metric());
        key(b, "ipv6Metric"); b.append(a.ipv6Metric());
        key(b, "dhcpV4"); str(b, a.dhcpV4());
        key(b, "dnsSuffix"); str(b, a.dnsSuffix());
        key(b, "ipv4"); strArray(b, a.ipv4());
        key(b, "ipv6"); strArray(b, a.ipv6());
        key(b, "dnsV4"); strArray(b, a.dnsV4());
        key(b, "dnsV6"); strArray(b, a.dnsV6());
        key(b, "gatewayV4"); str(b, a.gatewayV4());
        key(b, "gatewayV6"); str(b, a.gatewayV6());
        b.append('}');
    }

    private static void route(StringBuilder b, Route r) {
        b.append('{');
        key(b, "destPrefix"); str(b, r.destPrefix());
        key(b, "prefixLen"); b.append(r.prefixLen());
        key(b, "nextHop"); str(b, r.nextHop());
        key(b, "ifIndex"); b.append(r.ifIndex());
        key(b, "metric"); b.append(r.metric());
        key(b, "loopback"); b.append(r.loopback());
        key(b, "isDefault"); b.append(r.isDefault());
        b.append('}');
    }

    private static void ping(StringBuilder b, Ping s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "host"); str(b, s.host());
        key(b, "family"); str(b, s.family());
        key(b, "last"); b.append(s.last());
        key(b, "min"); b.append(s.min());
        key(b, "avg"); b.append(s.avg());
        key(b, "max"); b.append(s.max());
        key(b, "jitter"); b.append(s.jitter());
        key(b, "loss"); b.append(s.loss());
        key(b, "series"); b.append('[');
        for (Double d: s.series()) { comma(b); dbl(b, d); }
        b.append(']');
        b.append('}');
    }

    private static void trace(StringBuilder b, Trace s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "host"); str(b, s.host());
        key(b, "family"); str(b, s.family());
        key(b, "hops"); b.append('[');
        for (TraceHop h: s.hops()) {
            comma(b);
            b.append('{');
            key(b, "n"); b.append(h.n());
            key(b, "ip"); str(b, h.ip());
            key(b, "host"); str(b, h.host());
            key(b, "ok"); b.append(h.ok());
            key(b, "ms"); str(b, h.ms());
            b.append('}');
        }
        b.append(']');
        b.append('}');
    }

    private static void bufferbloat(StringBuilder b, Bufferbloat s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "grade"); str(b, s.grade());
        key(b, "gradeState"); str(b, s.gradeState());
        key(b, "baselineMs"); b.append(s.baselineMs());
        key(b, "downBloatMs"); b.append(s.downBloatMs());
        key(b, "upBloatMs"); b.append(s.upBloatMs());
        key(b, "p95Down"); b.append(s.p95Down());
        key(b, "p95Up"); b.append(s.p95Up());
        key(b, "upPresent"); b.append(s.upPresent());
        b.append('}');
    }

    private static void bandwidth(StringBuilder b, Bandwidth s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "server"); str(b, s.server());
        key(b, "family"); str(b, s.family());
        key(b, "ok"); b.append(s.ok());
        key(b, "reason"); str(b, s.reason());
        key(b, "dlMbps"); dbl(b, s.dlMbps());
        key(b, "ulMbps"); dbl(b, s.ulMbps());
        key(b, "jitterMs"); dbl(b, s.jitterMs());
        key(b, "dlRate"); str(b, s.dlRate());
        key(b, "ulRate"); str(b, s.ulRate());
        b.append('}');
    }

    private static void pmtu(StringBuilder b, Pmtu s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "target"); str(b, s.target());
        key(b, "mtu"); b.append(s.mtu());
        key(b, "verdict"); str(b, s.verdict());
        key(b, "verdictText"); str(b, s.verdictText());
        key(b, "state"); str(b, s.state());
        key(b, "pppoeHint"); str(b, s.pppoeHint());
        key(b, "mtuV4"); b.append(s.mtuV4());
        key(b, "mtuV6"); b.append(s.mtuV6());
        b.append('}');
    }

    private static void dualStack(StringBuilder b, DualStack s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "verdict"); str(b, s.verdict());
        key(b, "verdictText"); str(b, s.verdictText());
        key(b, "state"); str(b, s.state());
        key(b, "hasGlobalV6"); b.append(s.hasGlobalV6());
        key(b, "hasV6Gateway"); b.append(s.hasV6Gateway());
        key(b, "hasV6Dns"); b.append(s.hasV6Dns());
        key(b, "v6Egress"); b.append(s.v6Egress());
        key(b, "eyeVerdict"); str(b, s.eyeVerdict());
        key(b, "eyeText"); str(b, s.eyeText());
        key(b, "eyeState"); str(b, s.eyeState());
        key(b, "v4AvgMs"); b.append(s.v4AvgMs());
        key(b, "v6AvgMs"); b.append(s.v6AvgMs());
        key(b, "v4Ok"); b.append(s.v4Ok());
        key(b, "v6Ok"); b.append(s.v6Ok());
        key(b, "v6Resolved"); b.append(s.v6Resolved());
        key(b, "races"); b.append('[');
        for (EyeRace r: s.races()) { comma(b); eyeRace(b, r); }
        b.append(']');
        b.append('}');
    }

    private static void eyeRace(StringBuilder b, EyeRace r) {
        b.append('{');
        key(b, "host"); str(b, r.host());
        key(b, "v4"); eyeLeg(b, r.v4());
        key(b, "v6"); eyeLeg(b, r.v6());
        b.append('}');
    }

    private static void eyeLeg(StringBuilder b, EyeLeg l) {
        if (l == null) { b.append("null"); return; }
        b.append('{');
        key(b, "resolved"); b.append(l.resolved());
        key(b, "addr"); str(b, l.addr());
        key(b, "connected"); b.append(l.connected());
        key(b, "connectMs"); b.append(l.connectMs());
        key(b, "tls"); b.append(l.tls());
        key(b, "tlsMs"); b.append(l.tlsMs());
        key(b, "tlsStall"); b.append(l.tlsStall());
        key(b, "text"); str(b, l.text());
        key(b, "state"); str(b, l.state());
        b.append('}');
    }

    private static void hardware(StringBuilder b, Hardware s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "nic");
        if (s.nic() == null) b.append("null"); else nic(b, s.nic());
        key(b, "wifi");
        if (s.wifi() == null) b.append("null"); else wifi(b, s.wifi());
        b.append('}');
    }

    private static void nic(StringBuilder b, Nic n) {
        b.append('{');
        key(b, "description"); str(b, n.description());
        key(b, "friendly"); str(b, n.friendly());
        key(b, "category"); str(b, n.category());
        key(b, "up"); b.append(n.up());
        key(b, "txSpeed"); b.append(n.txSpeed());
        key(b, "mediaConnectState"); b.append(n.mediaConnectState());
        key(b, "mediaState"); str(b, n.mediaState());
        key(b, "driverProvider"); str(b, n.driverProvider());
        key(b, "driverVersion"); str(b, n.driverVersion());
        key(b, "driverDate"); str(b, n.driverDate());
        key(b, "driverYear"); b.append(n.driverYear());
        key(b, "driverOutdated"); b.append(n.driverOutdated());
        key(b, "driverState"); str(b, n.driverState());
        key(b, "problemCode"); b.append(n.problemCode());
        key(b, "problemText"); str(b, n.problemText());
        key(b, "inErrors"); b.append(n.inErrors());
        key(b, "outErrors"); b.append(n.outErrors());
        key(b, "inDiscards"); b.append(n.inDiscards());
        key(b, "outDiscards"); b.append(n.outDiscards());
        key(b, "inErrorsPerSec"); b.append(n.inErrorsPerSec());
        key(b, "outErrorsPerSec"); b.append(n.outErrorsPerSec());
        key(b, "inDiscardsPerSec"); b.append(n.inDiscardsPerSec());
        key(b, "outDiscardsPerSec"); b.append(n.outDiscardsPerSec());
        key(b, "counterState"); str(b, n.counterState());
        b.append('}');
    }

    private static void wifi(StringBuilder b, Wifi w) {
        b.append('{');
        key(b, "present"); b.append(w.present());
        key(b, "connected"); b.append(w.connected());
        key(b, "ssid"); str(b, w.ssid());
        key(b, "bssid"); str(b, w.bssid());
        key(b, "phy"); str(b, w.phy());
        key(b, "signalPct"); b.append(w.signalPct());
        key(b, "rxKbps"); b.append(w.rxKbps());
        key(b, "txKbps"); b.append(w.txKbps());
        key(b, "auth"); str(b, w.auth());
        key(b, "cipher"); str(b, w.cipher());
        key(b, "channel"); b.append(w.channel());
        key(b, "band"); str(b, w.band());
        key(b, "overlap24"); b.append(w.overlap24());
        key(b, "congestionState"); str(b, w.congestionState());
        key(b, "coChannel"); b.append(w.coChannel());
        key(b, "scan"); b.append('[');
        for (WifiScan sc: w.scan()) {
            comma(b);
            b.append('{');
            key(b, "ssid"); str(b, sc.ssid());
            key(b, "bssid"); str(b, sc.bssid());
            key(b, "rssiDbm"); b.append(sc.rssiDbm());
            key(b, "channel"); b.append(sc.channel());
            key(b, "band"); str(b, sc.band());
            b.append('}');
        }
        b.append(']');
        b.append('}');
    }

    private static void dns(StringBuilder b, Dns s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "hostname"); str(b, s.hostname());
        key(b, "manipulation"); b.append(s.manipulation());
        key(b, "dohAggregate"); str(b, s.dohAggregate());
        key(b, "dotAggregate"); str(b, s.dotAggregate());
        key(b, "dnssecAggregate"); str(b, s.dnssecAggregate());
        key(b, "leaksAggregate"); str(b, s.leaksAggregate());
        key(b, "resolvers"); b.append('[');
        for (DnsResolver rv: s.resolvers()) { comma(b); dnsResolver(b, rv); }
        b.append(']');
        b.append('}');
    }

    private static void dnsResolver(StringBuilder b, DnsResolver r) {
        b.append('{');
        key(b, "at"); b.append(r.at());
        key(b, "name"); str(b, r.name());
        key(b, "ip"); str(b, r.ip());
        key(b, "hijack"); b.append(r.hijack());
        key(b, "divergent"); b.append(r.divergent());
        key(b, "dnssecValidates"); b.append(r.dnssecValidates());
        key(b, "dnssecEnforces"); b.append(r.dnssecEnforces());
        key(b, "dot"); str(b, r.dot());
        key(b, "doh"); str(b, r.doh());
        key(b, "hostsShadowed"); b.append(r.hostsShadowed());
        key(b, "dohState"); str(b, r.dohState());
        key(b, "dotState"); str(b, r.dotState());
        key(b, "dnssecState"); str(b, r.dnssecState());
        key(b, "leaksState"); str(b, r.leaksState());
        b.append('}');
    }

    private static void interference(StringBuilder b, Interference s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "headline"); str(b, s.headline());
        key(b, "headlineState"); str(b, s.headlineState());
        key(b, "tlsOverall"); str(b, s.tlsOverall());
        key(b, "tlsText"); str(b, s.tlsText());
        key(b, "tlsSeverity"); str(b, s.tlsSeverity());
        key(b, "flaggedHosts"); strArray(b, s.flaggedHosts());
        key(b, "chains"); b.append('[');
        for (TlsChain c: s.chains()) { comma(b); tlsChain(b, c); }
        b.append(']');
        key(b, "roots");
        if (s.roots() == null) b.append("null"); else roots(b, s.roots());
        key(b, "proxyState"); str(b, s.proxyState());
        key(b, "proxyText"); str(b, s.proxyText());
        key(b, "wpadState"); str(b, s.wpadState());
        key(b, "wpadText"); str(b, s.wpadText());
        key(b, "wpadResolves"); b.append(s.wpadResolves());
        key(b, "pacProbe"); str(b, s.pacProbe());
        key(b, "proxies"); b.append('[');
        for (Proxy p: s.proxies()) { comma(b); proxy(b, p); }
        b.append(']');
        key(b, "serviceState"); str(b, s.serviceState());
        key(b, "serviceText"); str(b, s.serviceText());
        key(b, "services"); b.append('[');
        for (Service sv: s.services()) { comma(b); service(b, sv); }
        b.append(']');
        key(b, "etwState"); str(b, s.etwState());
        key(b, "etwText"); str(b, s.etwText());
        key(b, "etwAvailable"); b.append(s.etwAvailable());
        key(b, "etwReason"); str(b, s.etwReason());
        key(b, "deep");
        if (s.deep() == null) b.append("null"); else deep(b, s.deep());
        b.append('}');
    }

    private static void tlsChain(StringBuilder b, TlsChain c) {
        b.append('{');
        key(b, "host"); str(b, c.host());
        key(b, "state"); str(b, c.state());
        key(b, "stateText"); str(b, c.stateText());
        key(b, "detail"); str(b, c.detail());
        key(b, "leafSubject"); str(b, c.leafSubject());
        key(b, "leafIssuer"); str(b, c.leafIssuer());
        key(b, "leafIssuerOrg"); str(b, c.leafIssuerOrg());
        key(b, "chainLen"); b.append(c.chainLen());
        key(b, "topSubject"); str(b, c.topSubject());
        key(b, "topIssuer"); str(b, c.topIssuer());
        key(b, "protocol"); str(b, c.protocol());
        key(b, "cipher"); str(b, c.cipher());
        key(b, "anchor"); str(b, c.anchor());
        b.append('}');
    }

    private static void roots(StringBuilder b, Roots r) {
        b.append('{');
        key(b, "overall"); str(b, r.overall());
        key(b, "text"); str(b, r.text());
        key(b, "lmTotal"); b.append(r.lmTotal());
        key(b, "cuTotal"); b.append(r.cuTotal());
        key(b, "userInstalled"); b.append(r.userInstalled());
        key(b, "outsideBaseline"); b.append(r.outsideBaseline());
        key(b, "suspicious"); b.append(r.suspicious());
        key(b, "expired"); b.append(r.expired());
        key(b, "suspiciousCerts"); b.append('[');
        for (RootCert c: r.suspiciousCerts()) { comma(b); rootCert(b, c); }
        b.append(']');
        b.append('}');
    }

    private static void rootCert(StringBuilder b, RootCert c) {
        b.append('{');
        key(b, "store"); str(b, c.store());
        key(b, "subject"); str(b, c.subject());
        key(b, "issuer"); str(b, c.issuer());
        key(b, "thumbprint"); str(b, c.thumbprint());
        key(b, "selfSigned"); b.append(c.selfSigned());
        key(b, "expired"); b.append(c.expired());
        b.append('}');
    }

    private static void proxy(StringBuilder b, Proxy p) {
        b.append('{');
        key(b, "source"); str(b, p.source());
        key(b, "enabled"); b.append(p.enabled());
        key(b, "server"); str(b, p.server());
        key(b, "bypass"); str(b, p.bypass());
        key(b, "pacUrl"); str(b, p.pacUrl());
        key(b, "autoDetect"); b.append(p.autoDetect());
        b.append('}');
    }

    private static void service(StringBuilder b, Service sv) {
        b.append('{');
        key(b, "name"); str(b, sv.name());
        key(b, "display"); str(b, sv.display());
        key(b, "stateText"); str(b, sv.stateText());
        key(b, "running"); b.append(sv.running());
        key(b, "stopped"); b.append(sv.stopped());
        key(b, "automatic"); b.append(sv.automatic());
        key(b, "state"); str(b, sv.state());
        b.append('}');
    }

    private static void deep(StringBuilder b, Deep d) {
        b.append('{');
        key(b, "at"); b.append(d.at());
        key(b, "state"); str(b, d.state());
        key(b, "text"); str(b, d.text());
        key(b, "wfpEngineOpened"); b.append(d.wfpEngineOpened());
        key(b, "wfpCode"); b.append(d.wfpCode());
        key(b, "filtersText"); str(b, d.filtersText());
        key(b, "filtersState"); str(b, d.filtersState());
        key(b, "filtersOpened"); b.append(d.filtersOpened());
        key(b, "filtersTotal"); b.append(d.filtersTotal());
        key(b, "filtersBlocking"); b.append(d.filtersBlocking());
        key(b, "filtersCapped"); b.append(d.filtersCapped());
        key(b, "filterProviders"); b.append('[');
        for (DeepProvider p: d.filterProviders()) {
            comma(b);
            b.append('{');
            key(b, "name"); str(b, p.name());
            key(b, "blocking"); b.append(p.blocking());
            b.append('}');
        }
        b.append(']');
        key(b, "etwText"); str(b, d.etwText());
        key(b, "etwState"); str(b, d.etwState());
        key(b, "etwStarted"); b.append(d.etwStarted());
        key(b, "etwProviderEnabled"); b.append(d.etwProviderEnabled());
        key(b, "etwElapsedMs"); b.append(d.etwElapsedMs());
        key(b, "etwBuffersWritten"); b.append(d.etwBuffersWritten());
        key(b, "etwEventsLost"); b.append(d.etwEventsLost());
        key(b, "etwCode"); b.append(d.etwCode());
        key(b, "etwEventsText"); str(b, d.etwEventsText());
        key(b, "etwEventsState"); str(b, d.etwEventsState());
        key(b, "etwEventsStarted"); b.append(d.etwEventsStarted());
        key(b, "etwEventsMapped"); b.append(d.etwEventsMapped());
        key(b, "etwEventsSeen"); b.append(d.etwEventsSeen());
        key(b, "etwRetrans"); b.append(d.etwRetrans());
        key(b, "etwRstIn"); b.append(d.etwRstIn());
        key(b, "etwRstOut"); b.append(d.etwRstOut());
        key(b, "etwConnFail"); b.append(d.etwConnFail());
        key(b, "etwEventsCode"); b.append(d.etwEventsCode());
        b.append('}');
    }

    private static void topology(StringBuilder b, Topology s) {
        b.append('{');
        key(b, "at"); b.append(s.at());
        key(b, "subnets"); b.append('[');
        for (TopologySubnet sub: s.subnets()) { comma(b); topologySubnet(b, sub); }
        b.append(']');
        b.append('}');
    }

    private static void topologySubnet(StringBuilder b, TopologySubnet s) {
        b.append('{');
        key(b, "cidr"); str(b, s.cidr());
        key(b, "label"); str(b, s.label());
        key(b, "glyph"); str(b, s.glyph());
        key(b, "devices"); b.append('[');
        for (TopologyDevice d: s.devices()) {
            comma(b);
            b.append('{');
            key(b, "ip"); str(b, d.ip());
            key(b, "mac"); str(b, d.mac());
            key(b, "router"); b.append(d.router());
            key(b, "online"); b.append(d.online());
            key(b, "name"); str(b, d.name());
            key(b, "kindLabel"); str(b, d.kindLabel());
            key(b, "vendor"); str(b, d.vendor());
            key(b, "v6"); str(b, d.v6());
            key(b, "v6Local"); str(b, d.v6Local());
            b.append('}');
        }
        b.append(']');
        b.append('}');
    }

    private static void log(StringBuilder b, LogExcerpt l) {
        b.append('{');
        key(b, "at"); b.append(l.at());
        key(b, "path"); str(b, l.path());
        key(b, "totalBytes"); b.append(l.totalBytes());
        key(b, "includedBytes"); b.append(l.includedBytes());
        key(b, "truncated"); b.append(l.truncated());
        key(b, "text"); str(b, l.text());
        b.append('}');
    }

    // ===================== PRIMITIVAS JSON =====================

    // COMA SOLO CUANDO YA HAY UN ELEMENTO EN EL AMBITO: EVITA LLEVAR UNA PILA DE AMBITOS
    private static void comma(StringBuilder b) {
        char c = b.charAt(b.length() - 1);
        if (c != '{' && c != '[' && c != ':') b.append(',');
    }

    private static void key(StringBuilder b, String name) {
        comma(b);
        b.append('"').append(name).append("\":");
    }

    private static void strArray(StringBuilder b, List<String> list) {
        b.append('[');
        for (String s: list) { comma(b); str(b, s); }
        b.append(']');
    }

    private static void intOpt(StringBuilder b, Integer v) {
        if (v == null) b.append("null"); else b.append(v.intValue());
    }

    // DOBLE FINITO COMO NUMERO; NaN/Infinity COMO null (JSON NO LOS ADMITE)
    private static void dbl(StringBuilder b, Double v) {
        if (v == null || !Double.isFinite(v)) b.append("null"); else b.append(v.doubleValue());
    }

    private static void dbl(StringBuilder b, double v) {
        if (!Double.isFinite(v)) b.append("null"); else b.append(v);
    }

    // CADENA ESCAPADA (O null): SOLO SE ESCAPAN COMILLAS, BARRA Y CONTROL; EL RESTO SALE EN UTF-8 TAL CUAL
    private static void str(StringBuilder b, String s) {
        if (s == null) { b.append("null"); return; }
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        b.append('"');
    }
}
