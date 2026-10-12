package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.orchestrator.ReportInput;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.report.DiagnosisReport.SettingGroup;
import mx.nexus.diagnosis.report.DiagnosisReport.SettingValue;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// PRUEBAS HEADLESS DEL MODELO CANONICO: VERIFICA QUE EL EXTRACTO DE LOG QUEDA ACOTADO, QUE AUSENCIAS SE REPORTAN COMO
// NULAS Y QUE EL VEREDICTO DNS DE LAS PILDORAS LLEGA AL MODELO. NO CONSTRUYE MAINCONTROLLER.
class ReportTest {

    @Test
    void collectedEvidenceCannotBeEditedThroughNestedLists() throws Exception {
        assertFrozen(ReportCollector.collect(ReportFixtures.fullInput()));
    }

    @Test
    void reportRetainsSamplesWhenTheSourceListChanges() {
        List<Double> samples = new ArrayList<>(List.of(10.0, -1.0, 30.0));
        DiagnosisReport.Ping ping = new DiagnosisReport.Ping(1, "host", "IPv4", 30, 10, 20, 30, 20, 33, samples);
        samples.clear();
        assertEquals(List.of(10.0, -1.0, 30.0), ping.series());
    }

    private static void assertFrozen(Object value) throws Exception {
        if (value instanceof List<?> list) {
            for (Object item: list) assertFrozen(item);
            assertThrows(UnsupportedOperationException.class, list::clear);
        } else if (value instanceof Record record) {
            for (var component: record.getClass().getRecordComponents())
                assertFrozen(component.getAccessor().invoke(record));
        }
    }

    @Test
    void dnsVerdictReachesTheModel() {
        DiagnosisReport r = ReportCollector.collect(ReportFixtures.fullInput());
        assertTrue(r.dns().manipulation(), "no se detecto la manipulacion DNS del fixture");
        assertTrue(r.dns().resolvers().stream().anyMatch(x -> x.leaksState() == State.BAD),
                "DnsVerdict.leaks no clasifico el secuestro como BAD");
    }

    @Test
    void effectiveSettingsIncludeDefaultAndAdditionalDualStackDestinationsAsAFrozenSnapshot() {
        ReportInput input = ReportFixtures.fullInput();
        input.settings().ipv6().hosts = List.of("extra.example");
        DiagnosisReport report = ReportCollector.collect(input);
        SettingGroup group = report.settings().groups().stream()
                .filter(value -> value.name().equals("Doble pila / IPv6")).findFirst().orElseThrow();
        assertEquals("ipv6.targets", group.values().getFirst().key());
        assertEquals("google.com, cloudflare.com, wikipedia.org, extra.example", group.values().getFirst().value());
        assertEquals("ipv6.hosts", group.values().getLast().key());
        assertEquals("extra.example", group.values().getLast().value());
        input.settings().ipv6().hosts = List.of();
        assertTrue(group.values().getFirst().value().contains("extra.example"));
    }

    @Test
    void effectiveSettingsRetainTheBandwidthRetryLimitAndServerLabel() {
        ReportInput input = ReportFixtures.fullInput();
        input.settings().bandwidth().retries = 5;
        DiagnosisReport report = ReportCollector.collect(input);
        SettingGroup group = report.settings().groups().stream()
                .filter(value -> value.name().equals("Ancho de banda")).findFirst().orElseThrow();
        SettingValue retries = group.values().stream().filter(value -> value.key().equals("bandwidth.retries")).findFirst().orElseThrow();
        assertEquals("5", retries.value());
        assertEquals("reintentos", retries.unit());
        assertEquals(Endpoint.IPERF_QRO.name(), group.values().stream()
                .filter(value -> value.key().equals("bandwidth.server")).findFirst().orElseThrow().value());
        assertTrue(group.values().stream().noneMatch(value -> value.key().contains("consent") || value.key().contains("lastrun")));
        input.settings().bandwidth().retries = 0;
        assertEquals("5", retries.value());
    }

    @Test
    void lanAnomaliesReachTheCanonicalModel() {
        DiagnosisReport.Lan lan = ReportCollector.collect(ReportFixtures.fullInput()).lan();

        LanAnomalies measured = lan.anomalies();
        assertEquals(LanAnomalies.Level.DANGER, lan.level());
        assertEquals(1, measured.access().size());
        assertEquals(LanAnomalies.Level.GOOD, measured.access().getFirst().dhcpLevel());
        assertEquals(LanAnomalies.Level.GOOD, measured.access().getFirst().gatewayLevel());
        assertEquals(LanAnomalies.Level.DANGER, lan.dhcpLevel());
        assertTrue(lan.dhcpConfigurationsDiffer());
        assertTrue(measured.dhcp().at() > 0);
        assertEquals(2, measured.dhcp().servers().size());
        assertFalse(measured.dhcp().servers().getLast().wpad().isBlank());
        assertEquals(LanAnomalies.Level.DANGER, measured.traffic().getFirst().level());
        assertTrue(measured.traffic().getFirst().reason().contains("Tormenta broadcast entrante"));
        assertEquals(LanAnomalies.Level.DANGER, measured.conflictLevel());
        assertEquals(Ip.parse("192.168.1.50"), measured.conflicts().getFirst().ip());
        assertEquals(LanAnomalies.Level.DANGER, measured.conflicts().getFirst().level());
        assertEquals(2, measured.conflicts().getFirst().macs().size());
    }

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

        // FICHERO PEQUENO: NI TRUNCADO NI RECORTADO; FICHERO AUSENTE: SECCION NULA
        Path small = dir.resolve("small.log");
        Files.writeString(small, "una linea\n", StandardCharsets.UTF_8);
        DiagnosisReport.LogExcerpt full = ReportCollector.logExcerpt(small, 0, 100);
        assertFalse(full.truncated());
        assertEquals(full.totalBytes(), full.includedBytes());
        assertNull(ReportCollector.logExcerpt(dir.resolve("missing.log"), 0, 100));
    }
}
