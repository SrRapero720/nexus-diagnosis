package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.State;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica los candidatos, la lectura de WSD y SNMP y las reglas de estado y recomendaciones del diagnóstico de impresoras. */
@DisplayName("Diagnóstico de impresoras")
public class PrinterDiagnosisTest {
    private static final Ip TARGET = Ip.parse("192.168.1.40");

    private static Device device(String ip, DeviceKind kind, HostEvidence evidence) {
        return new Device("", Ip.parse(ip), null, false, null, null, List.of(), "", kind, "", "", evidence, Device.Presence.OBSERVED, 0, 0);
    }

    private static ServiceProbe.Ipp ipp(Map<String, List<Object>> attributes) {
        return new ServiceProbe.Ipp(0x0200, 0, attributes);
    }

    @Nested
    @DisplayName("Candidatos")
    class Candidates {
        @Test
        @DisplayName("Primero las impresoras y luego el resto por IP numérica, sin repetir")
        void printersFirstThenByNumericIp() {
            HostEvidence raw = HostEvidence.NONE.withServices(new ServiceInfo("", "", "", "", false, List.of(), "TCP",
                    Set.of(HostEvidence.Signal.RAW)));
            Segment lan = new Segment("lan:5:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "LAN", Segment.Kind.PRIMARY_DHCP,
                    Segment.Layout.CHAIN, 0, List.of(device("192.168.1.100", DeviceKind.LAPTOP, HostEvidence.NONE),
                    device("192.168.1.9", DeviceKind.PHONE, HostEvidence.NONE), device("192.168.1.50", DeviceKind.GENERIC, raw),
                    device("192.168.1.20", DeviceKind.PRINTER, HostEvidence.NONE)), "", "");
            Segment vpn = new Segment("vpn:9:guid", "", Prefix.parse("10.8.0.0/24"), "VPN", Segment.Kind.VPN, Segment.Layout.BRANCH, 1,
                    List.of(device("10.8.0.7", DeviceKind.NAS, HostEvidence.NONE), device("192.168.1.9", DeviceKind.PHONE, HostEvidence.NONE)), "", "");
            Computer computer = new Computer(1, 1, List.of(new Computer.Link(null, List.of(lan, vpn), List.of())));
            assertEquals(List.of(Ip.parse("192.168.1.20"), Ip.parse("192.168.1.50"), Ip.parse("10.8.0.7"), Ip.parse("192.168.1.9"),
                    Ip.parse("192.168.1.100")), PrinterDiagnosis.candidates(computer, null));
            assertEquals(List.of(Ip.parse("10.8.0.7"), Ip.parse("192.168.1.9")), PrinterDiagnosis.candidates(computer, "vpn:9:guid"));
            assertEquals(List.of(), PrinterDiagnosis.candidates(null, null));
        }

        @Test
        @DisplayName("Solo diagnostica direcciones internas de la familia del origen")
        void rejectsPublicAndMismatchedTargets() {
            assertThrows(IllegalArgumentException.class, () -> PrinterDiagnosis.run(Ip.parse("8.8.8.8"), Ip.parse("192.168.1.2"), 5, null));
            assertThrows(IllegalArgumentException.class, () -> PrinterDiagnosis.run(TARGET, Ip.parse("fe80::2"), 5, null));
            assertThrows(IllegalArgumentException.class, () -> PrinterDiagnosis.run(Ip.parse("224.0.0.251"), Ip.parse("192.168.1.2"), 5, null));
            assertThrows(IllegalArgumentException.class, () -> PrinterDiagnosis.run(TARGET, Ip.parse("192.168.1.2"), 0, null));
        }

        @Test
        @DisplayName("Una IPv6 global nunca es destino: el barrido y SNMP no salen a Internet")
        void rejectsGlobalIpv6() {
            assertThrows(IllegalArgumentException.class, () -> PrinterDiagnosis.run(Ip.parse("2606:4700:4700::1111"),
                    Ip.parse("2806:2f0:71c0:f527::2"), 5, null));
            assertThrows(IllegalArgumentException.class, () -> PrinterDiagnosis.run(Ip.parse("::1"), Ip.parse("fe80::2"), 5, null));
        }
    }

    @Nested
    @DisplayName("Topes del reporte")
    class Caps {
        @Test
        @DisplayName("Las alertas y las versiones IPP que anuncia la impresora se acotan y se sanean")
        void alertsAndVersionsAreCapped() {
            Map<String, List<Object>> attributes = new LinkedHashMap<>();
            List<Object> reasons = new ArrayList<>(), versions = new ArrayList<>();
            for (int i = 0; i < 40; i++) reasons.add("vendor-reason-" + i + "-error");
            for (int i = 0; i < 30; i++) versions.add("2." + i + "‮");
            attributes.put("printer-state-reasons", reasons);
            attributes.put("ipp-versions-supported", versions);
            attributes.put("printer-state", List.of(3));
            PrinterReport report = PrinterDiagnosis.report(TARGET, List.of(631), PrinterDiagnosis.Snmp.NONE, PrinterDiagnosis.Mdns.NONE,
                    PrinterDiagnosis.Wsd.NONE, LanName.Identity.NONE, new PrinterDiagnosis.IppFound(ipp(attributes), "/ipp/print"), null, null,
                    null, null, null, null, () -> true);
            assertEquals(16, report.alerts().size());
            assertEquals(State.BAD, report.state(), "every reason still counts for the state");
            String ipp = report.probes().stream().filter(probe -> probe.protocol().equals("IPP")).findFirst().orElseThrow().detail();
            assertEquals(8, ipp.substring(ipp.indexOf("versiones ") + 10).split(", ").length);
            assertFalse(ipp.contains("‮"), "announced text never carries bidi controls");
        }
    }

    @Nested
    @DisplayName("Lectura de respuestas")
    class Parsing {
        @Test
        @DisplayName("WSD acepta solo el ProbeMatches que responde a su MessageID")
        void wsdMatchesOnlyItsOwnProbe() {
            String reply = """
                    <soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                      xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
                      <soap:Header><wsa:RelatesTo>urn:uuid:ours</wsa:RelatesTo></soap:Header>
                      <soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>
                        <wsd:Types>wsdp:Device wprt:PrintDeviceType</wsd:Types><wsd:XAddrs>http://192.168.1.40:3911/</wsd:XAddrs>
                      </wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>""";
            PrinterDiagnosis.Wsd found = PrinterDiagnosis.wsdMatch(reply.getBytes(StandardCharsets.UTF_8), "urn:uuid:ours");
            assertTrue(found.answered());
            assertTrue(found.print());
            assertFalse(found.scan());
            assertFalse(PrinterDiagnosis.wsdMatch(reply.getBytes(StandardCharsets.UTF_8), "urn:uuid:other").answered());
            assertFalse(PrinterDiagnosis.wsdMatch("<!DOCTYPE x [<!ENTITY a 'b'>]><x/>".getBytes(StandardCharsets.UTF_8), "urn:uuid:ours").answered(),
                    "a DTD is never expanded");
        }

        @Test
        @DisplayName("Los enteros SNMP conservan su signo")
        void snmpIntegersAreSigned() {
            assertEquals(-3, PrinterDiagnosis.number(new ServiceProbe.SnmpValue(2, new byte[]{(byte) 0xFD})));
            assertEquals(-2, PrinterDiagnosis.number(new ServiceProbe.SnmpValue(2, new byte[]{(byte) 0xFF, (byte) 0xFE})));
            assertEquals(200, PrinterDiagnosis.number(new ServiceProbe.SnmpValue(2, new byte[]{0, (byte) 0xC8})));
            assertEquals(0, PrinterDiagnosis.number(new ServiceProbe.SnmpValue(4, new byte[]{1})));
        }
    }

    @Nested
    @DisplayName("Reglas")
    class Rules {
        @Test
        @DisplayName("Una impresora expuesta y detenida reporta sus fallas y lo urgente primero")
        void exposedStoppedPrinter() {
            Map<String, List<Object>> attributes = new LinkedHashMap<>();
            attributes.put("printer-make-and-model", List.of("HP LaserJet Pro M404dn"));
            attributes.put("printer-info", List.of("Oficina"));
            attributes.put("printer-state", List.of(5));
            attributes.put("printer-state-reasons", List.of("media-jam-error", "toner-low-warning"));
            attributes.put("ipp-versions-supported", List.of("1.0", "1.1", "2.0"));
            attributes.put("printer-firmware-string-version", List.of("002.2318A"));
            // BITS 2 (TONER BAJO) Y 5 (ATASCO) DEL PRIMER OCTETO
            PrinterDiagnosis.Snmp snmp = new PrinterDiagnosis.Snmp(true, "HP ETHERNET MULTI-ENVIRONMENT", "NPI3C2AF4", "PHBQ123",
                    3, 1, new byte[]{0x24}, List.of(new PrinterReport.Supply("Black Cartridge", 7)));
            PrinterReport report = PrinterDiagnosis.report(TARGET, List.of(21, 23, 80, 515, 631, 9100), snmp, PrinterDiagnosis.Mdns.NONE,
                    PrinterDiagnosis.Wsd.NONE, new LanName.Identity("NPI3C2AF4", null, true),
                    new PrinterDiagnosis.IppFound(ipp(attributes), "/ipp/print"), new PrinterDiagnosis.Handshake(null, "unsupported or unrecognized ssl message"),
                    null, new PrinterDiagnosis.Web(200, "HP HTTP Server", "HP LaserJet", ""), "220 JD FTP Server Ready", "", null, () -> true);
            assertEquals("HP", report.vendor());
            assertEquals("HP LaserJet Pro M404dn", report.model());
            assertEquals("Oficina", report.name());
            assertEquals("002.2318A", report.firmware());
            assertEquals("PHBQ123", report.serial());
            assertEquals(State.BAD, report.state());
            assertEquals("Detenida", report.status());
            assertEquals(List.of("Atasco de papel", "Tóner bajo"), report.alerts(), "IPP and SNMP report the same jam once");
            assertEquals(State.BAD, report.advice().getFirst().severity());
            assertTrue(report.advice().getFirst().url().startsWith("https://www.hp.com/"), "HP rules point to HP documentation");
            List<String> texts = report.advice().stream().map(PrinterReport.Advice::text).toList();
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("Telnet")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("FTP")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("SNMP responde")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("La administración web no usa cifrado")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("LPD")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("NetBIOS")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("IPP funciona sin cifrado")));
            assertTrue(texts.stream().anyMatch(text -> text.contains("Black Cartridge 7 %")));
            assertTrue(texts.stream().anyMatch(text -> text.startsWith("mDNS (Bonjour) no responde")));
            for (int i = 1; i < report.advice().size(); i++)
                assertTrue(report.advice().get(i - 1).severity().severity(true) >= report.advice().get(i).severity().severity(true),
                        "advice is ordered from urgent to informative");
            Map<String, State> probes = new LinkedHashMap<>();
            for (PrinterReport.Probe probe: report.probes()) probes.put(probe.protocol(), probe.state());
            assertEquals(State.BAD, probes.get("Telnet"));
            assertEquals(State.BAD, probes.get("FTP"));
            assertEquals(State.GOOD, probes.get("IPP"));
            assertEquals(State.NEUTRAL, probes.get("IPPS"));
            assertEquals(State.AMBER, probes.get("Portal web (HTTP)"));
            assertEquals(State.AMBER, probes.get("SNMP"));
        }

        @Test
        @DisplayName("Una impresora lista y sin SNMP recibe consejos informativos con documentación genérica")
        void quietPrinterWithOnlyRaw() {
            PrinterReport report = PrinterDiagnosis.report(TARGET, List.of(9100), PrinterDiagnosis.Snmp.NONE,
                    new PrinterDiagnosis.Mdns(Map.of("pdl-datastream", 9100), Map.of()), new PrinterDiagnosis.Wsd(true, true, false),
                    LanName.Identity.NONE, null, null, null, null, null, null, null, () -> true);
            assertEquals(State.NEUTRAL, report.state());
            assertEquals("Desconocido", report.status());
            List<String> urls = report.advice().stream().map(PrinterReport.Advice::url).toList();
            assertTrue(urls.contains("https://support.xerox.com/en-us/article/KB0091982"), "the Windows SNMP status advice cites the vendor KB");
            assertTrue(report.advice().stream().allMatch(advice -> advice.severity() == State.NEUTRAL));
            assertTrue(report.advice().stream().anyMatch(advice -> advice.text().startsWith("WSD")));
        }

        @Test
        @DisplayName("La impresión sin controlador se anuncia como capacidad positiva")
        void driverlessPrintingIsPositive() {
            Map<String, List<Object>> attributes = new LinkedHashMap<>();
            attributes.put("printer-make-and-model", List.of("Brother MFC-L2710DW"));
            attributes.put("printer-state", List.of(3));
            attributes.put("ipp-features-supported", List.of("ipp-everywhere"));
            PrinterReport report = PrinterDiagnosis.report(TARGET, List.of(80, 631), PrinterDiagnosis.Snmp.NONE,
                    new PrinterDiagnosis.Mdns(Map.of("ipp", 631), Map.of("ipp", Map.of("rp", "ipp/print"))), PrinterDiagnosis.Wsd.NONE,
                    LanName.Identity.NONE, new PrinterDiagnosis.IppFound(ipp(attributes), "/ipp/print"), null, null,
                    new PrinterDiagnosis.Web(401, "", "", ""), null, null, null, () -> true);
            assertEquals(State.GOOD, report.state());
            assertEquals("Lista", report.status());
            assertTrue(report.advice().stream().anyMatch(advice -> advice.severity() == State.GOOD
                    && advice.url().equals("https://www.pwg.org/ipp/everywhere.html")));
            assertTrue(report.advice().stream().anyMatch(advice -> advice.text().contains("etiqueta del equipo marcada Pwd")
                    && advice.url().startsWith("https://download.brother.com/")));
            assertThrows(CancellationException.class, () -> PrinterDiagnosis.report(TARGET, List.of(),
                    PrinterDiagnosis.Snmp.NONE, PrinterDiagnosis.Mdns.NONE, PrinterDiagnosis.Wsd.NONE, LanName.Identity.NONE, null, null,
                    null, null, null, null, null, () -> false));
        }
    }
}
