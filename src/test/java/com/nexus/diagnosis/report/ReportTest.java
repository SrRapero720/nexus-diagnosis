package com.nexus.diagnosis.report;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Asn;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.DnsGuard;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.IdentityProbe;
import com.nexus.diagnosis.net.Interference;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.NicHardware;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.net.Traceroute;
import com.nexus.diagnosis.net.Wifi;
import com.nexus.diagnosis.report.LiveTopology.TopoSeed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas headless del modelo canonico: serializa un reporte lleno y otro con todas las secciones ausentes,
 * verifica que ausente != vacio, que el escape y el UTF-8 dan la vuelta, que el extracto de log queda acotado,
 * y que el texto de los mapeadores GUI-free aparece en el modelo (sin raspar la UI). No construye MainController.
 */
class ReportTest {
    private static final JsonReportRenderer JSON = new JsonReportRenderer();

    // ===================== (a) REPORTE LLENO: JSON BIEN FORMADO CON LAS CLAVES ESPERADAS =====================

    @Test
    void fullReportSerializesWellFormedWithSections() {
        DiagnosisReport r = ReportCollector.collect(fullInput());
        String json = json(r);
        assertTrue(wellFormed(json), "el JSON debe estar bien formado");
        for (String key: List.of("meta", "identity", "localConfig", "ping", "trace", "bufferbloat", "bandwidth",
                "pmtu", "dualStack", "hardware", "dns", "interference", "topology")) {
            assertTrue(json.contains("\"" + key + "\":"), "falta la clave " + key);
        }
        // NUMERO NO FINITO NUNCA SALE CRUDO
        assertFalse(json.contains("NaN"));
        assertFalse(json.contains("Infinity"));
    }

    // ===================== (b) TODO AUSENTE: LA CLAVE SE OMITE; MEDIDO-PERO-VACIO SE QUEDA CON [] =====================

    @Test
    void absentSectionsAreOmittedButEmptyOnesStay() {
        // trace MEDIDO PERO VACIO (LISTA NO NULA, SIN SALTOS); TODO LO DEMAS AUSENTE
        ReportInput in = new ReportInput(1_700_000_000_000L, null, null, null, null, 0, null, null, 0,
                null, 0, null, 0, null, 0, null, null, 0, null, 0, List.of(), 1_700_000_000_000L, null, 0,
                null, 0, List.of(), null, 0, null, 0, new LiveTopology(), Settings.get());
        String json = json(ReportCollector.collect(in));
        assertTrue(wellFormed(json));
        // MEDIDO-PERO-VACIO: PRESENTE CON SU at Y hops VACIO
        assertTrue(json.contains("\"trace\":"), "trace medido debe estar presente");
        assertTrue(json.contains("\"hops\":[]"), "trace vacio debe tener hops []");
        // AUSENTE: CLAVE OMITIDA POR COMPLETO
        for (String key: List.of("identity", "localConfig", "ping", "bufferbloat", "bandwidth", "pmtu",
                "dualStack", "hardware", "dns", "interference", "topology")) {
            assertFalse(json.contains("\"" + key + "\":"), key + " ausente no debe aparecer");
        }
    }

    // ===================== (c) ESCAPE Y UTF-8 DAN LA VUELTA =====================

    @Test
    void escapesQuotesBackslashNewlineAndKeepsAccents() {
        long now = 1_700_000_000_000L;
        String text = "a\"b\\c\nñÁé — fin";
        DiagnosisReport.ReportMeta meta = new DiagnosisReport.ReportMeta(now, "Nexus Diagnosis", null, "host",
                "os", "x64", "25");
        DiagnosisReport.LogExcerpt log = new DiagnosisReport.LogExcerpt(now, "logs/x.log", 100, 30, false, text);
        DiagnosisReport r = new DiagnosisReport(meta, null, null, null, null, null, null, null, null, null,
                null, null, null, log);
        String json = json(r);
        assertTrue(wellFormed(json));
        // COMILLA -> \" , BARRA -> \\ , SALTO DE LINEA -> \n , ACENTOS TAL CUAL (UTF-8)
        assertTrue(json.contains("a\\\"b\\\\c\\nñÁé — fin"), "escape/UTF-8 incorrecto: " + json);
    }

    // ===================== (d) EXTRACTO DE LOG ACOTADO =====================

    @Test
    void logExcerptIsBoundedOnOversizedFile(@TempDir Path dir) throws IOException {
        Path big = dir.resolve("big.log");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 50; i++) sb.append("0123456789\n");   // 550 BYTES
        Files.writeString(big, sb.toString(), StandardCharsets.UTF_8);

        DiagnosisReport.LogExcerpt le = ReportCollector.logExcerpt(big, 0, 100);
        assertTrue(le.truncated(), "un fichero mayor que el tope debe marcarse truncado");
        assertTrue(le.includedBytes() <= 100, "el trozo incluido no puede pasar el tope");
        assertEquals(550, le.totalBytes());

        // FICHERO PEQUEÑO: NI TRUNCADO NI RECORTADO; FICHERO AUSENTE: SECCION NULA
        Path small = dir.resolve("small.log");
        Files.writeString(small, "una linea\n", StandardCharsets.UTF_8);
        DiagnosisReport.LogExcerpt full = ReportCollector.logExcerpt(small, 0, 100);
        assertFalse(full.truncated());
        assertEquals(full.totalBytes(), full.includedBytes());
        assertNull(ReportCollector.logExcerpt(dir.resolve("missing.log"), 0, 100));
    }

    // ===================== (e) EL TEXTO DE LOS MAPEADORES APARECE EN EL MODELO =====================

    @Test
    void mapperWordingReachesTheModel() {
        String json = json(ReportCollector.collect(fullInput()));
        // PathPills
        assertTrue(json.contains("MTU reducida por el operador"), "falta el texto PMTU de PathPills");
        assertTrue(json.contains("Firma de enlace PPPoE"), "falta la firma PPPoE de PathPills");
        assertTrue(json.contains("Doble pila correcta"), "falta el texto de doble pila de PathPills");
        // InterferencePills
        assertTrue(json.contains("Sin interceptación TLS"), "falta el texto TLS de InterferencePills");
        assertTrue(json.contains("Almacén limpio"), "falta el texto de raices de InterferencePills");
        // PathPills (CGNAT) reutiliza la palabra del mapeador
        assertTrue(json.contains("rango compartido 100.64/10"), "falta el criterio CGNAT de PathPills");
        // DnsPills: la clasificacion de fugas del resolver secuestrado sale BAD, y hay manipulacion
        assertTrue(json.contains("\"leaksState\":\"BAD\""), "DnsPills.leaks no clasifico el secuestro");
        assertTrue(json.contains("\"manipulation\":true"), "no se detecto la manipulacion DNS");
    }

    // ===================== HELPERS =====================

    private static String json(DiagnosisReport r) {
        return new String(JSON.render(r).bytes(), StandardCharsets.UTF_8);
    }

    // VALIDADOR ESTRUCTURAL LIGERO: LLAVES/CORCHETES BALANCEADOS, STRINGS CERRADOS Y SIN CONTROL CRUDO DENTRO
    private static boolean wellFormed(String s) {
        int brace = 0, bracket = 0;
        boolean inStr = false, esc = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                else if (c < 0x20) return false;
            } else {
                switch (c) {
                    case '"' -> inStr = true;
                    case '{' -> brace++;
                    case '}' -> { if (--brace < 0) return false; }
                    case '[' -> bracket++;
                    case ']' -> { if (--bracket < 0) return false; }
                    default -> { /* ESPACIOS, COMAS, DOS PUNTOS, NUMEROS, LITERALES */ }
                }
            }
        }
        return brace == 0 && bracket == 0 && !inStr;
    }

    // REPORTE SINTETICO CON MUCHAS SECCIONES POBLADAS (SIN CONSTRUIR MainController)
    private static ReportInput fullInput() {
        long now = 1_700_000_000_000L;
        Asn asn = new Asn(64500, "Example ISP", "203.0.113.0/24", "MX");

        Iphlp.Unicast u4 = new Iphlp.Unicast("192.168.1.10", 24);
        Iphlp.Unicast u6 = new Iphlp.Unicast("2001:db8::10", 64);
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Marvell AQtion 10Gbit", "AA:BB:CC:DD:EE:FF",
                AdapterFacts.Category.ETHERNET, true, 6, 12, 10_000_000_000L, 10_000_000_000L, 1500, 1492, 25, 25,
                "192.168.1.1", "lan", List.of(u4), List.of(u6), List.of("192.168.1.1"), List.of(),
                "192.168.1.1", "");
        Iphlp.Route route = new Iphlp.Route("0.0.0.0", 0, "192.168.1.1", 12, 25, false);
        AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(nic), nic, List.of(route));

        Pmtu.PathMtu pmtu = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        Bufferbloat.Result bloat = new Bufferbloat.Result(20, 5, 8, "A", 30, 40, true);

        Eyeballs.Leg leg = new Eyeballs.Leg(true, "142.250.1.1", true, 20, true, 8, false);
        Eyeballs.Race race = new Eyeballs.Race("google.com", leg, leg);
        Eyeballs.Report eye = new Eyeballs.Report(List.of(race), Eyeballs.Verdict.V6_OK, 20, 25, 1, 1, 1, true);
        DualStack.Assessment ds = new DualStack.Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true,
                Eyeballs.Verdict.V6_OK);

        PingStats ping = new PingStats(12, 10, 14, 20, 5, 0, new double[]{10, 12, 14, 20});
        List<Traceroute.Hop> trace = List.of(new Traceroute.Hop(1, "192.168.1.1", "router.lan", true, "1 ms"),
                new Traceroute.Hop(2, "", "", false, ""));
        BandwidthResult bw = new BandwidthResult(95.5, 40.2, 3.1, true, "");

        Iphlp.IfStats stats = new Iphlp.IfStats(12, "Ethernet", "Marvell AQtion 10Gbit", 0, 0, 1, 1, 1,
                10_000_000_000L, 10_000_000_000L, 100, 100, 0, 0, 100, 100, 0, 0);
        NicHardware.NicDevice dev = new NicHardware.NicDevice("Marvell AQtion 10Gbit", "Marvell", "PCI",
                "3.1.8.0", "4-17-2019", "Marvell", 0, "OK");
        SystemInfo.NicHealth nh = new SystemInfo.NicHealth(nic, stats, dev, 0, 0, 0, 0);
        Wifi.WifiState wifi = new Wifi.WifiState(false, false, null, List.of());
        SystemInfo.Hardware hw = new SystemInfo.Hardware(nh, wifi);

        List<DnsGuard.Health> health = List.of(
                new DnsGuard.Health("Cloudflare", "1.1.1.1", false, false, true, true, DnsGuard.Probe.SUPPORTED,
                        DnsGuard.Probe.SUPPORTED, false, now),
                new DnsGuard.Health("Secuestrador", "9.9.9.9", true, false, false, false, DnsGuard.Probe.REFUSED,
                        DnsGuard.Probe.UNKNOWN, false, now));

        TlsInspect.Chain chain = new TlsInspect.Chain("google.com", TlsInspect.State.CLEAN, "valid", "CN=google",
                "CN=GTS", "Google", 3, "CN=GTS Root", "CN=GTS Root", null, null, "TLSv1.3",
                "TLS_AES_128_GCM_SHA256", "GTS Root");
        TlsInspect.Verdict tls = new TlsInspect.Verdict(List.of(chain), TlsInspect.State.CLEAN, List.of());
        RootStore.Audit roots = new RootStore.Audit(120, 5, List.of(), List.of(), List.of(), List.of(), 0);
        ProxyConfig.ProxyState proxy = new ProxyConfig.ProxyState(
                List.of(new ProxyConfig.Proxy("WinINET", false, "", "", null, false)), false, "");
        List<NetServices.Service> services = List.of(new NetServices.Service("BFE", "Base Filtering Engine", 4, 2));
        Etw.EtwCapability etw = new Etw.EtwCapability(false, "not elevated and not in Performance Log Users");
        Interference interference = new Interference(tls, roots, proxy, services, etw);
        DeepDiagnosis.DeepResult deep = new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0);

        LiveTopology topo = new LiveTopology();
        topo.upsert("192.168.1.0/24", "DHCP primario", "glyph", List.of(
                new TopoSeed("192.168.1.1", "AA:BB:CC:DD:EE:FF", true, "Router", "", "fe80::1"),
                new TopoSeed("192.168.1.10", "CC:DD:EE:FF:00:11", false, "Dispositivo", "2806:2f0:71c0::10", "fe80::10")));
        topo.enrich("192.168.1.0/24", "192.168.1.10", "my-laptop", "Portátil", "Dell");

        // IDENTIDAD PUBLICA SINTETICA: EL ISP DE RDAP DEBE GANARLE AL NOMBRE DE AS AL ARMAR LA SECCION
        IdentityProbe.Identity pubId = new IdentityProbe.Identity("187.191.7.29", "2806:2f0:71c0::1",
                asn, asn, "TOTAL PLAY TELECOMUNICACIONES", "cymru+rdap");
        return new ReportInput(now, "nexus-pc", pubId, asn, asn, 2, "100.64.1.5", "192.168.1.1", now, snap, now,
                pmtu, now, bloat, now, eye, ds, now, ping, now, trace, now, bw, now, hw, now, health,
                interference, now, deep, now, topo, Settings.get());
    }
}
