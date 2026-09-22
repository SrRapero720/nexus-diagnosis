package com.nexus.diagnosis.report;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.nexus.diagnosis.NexusDiagnosis;
import com.nexus.diagnosis.config.Timing;
import com.nexus.diagnosis.net.Topology;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// PRUEBA EL PDF SIN JAVAFX: ESTRUCTURA, TEXTO DEL MODELO, PAGINACIÓN, AUSENCIAS Y SECCIONES VACÍAS.
// VERIFICA QUE DEFLATE COMPRIMA EL CONTENIDO Y REUTILIZA LAS ENTRADAS SINTÉTICAS DEL REPORTE.
class PdfReportTest {

    @Test
    void wanBranchesPrintVisibleParentPathsWithoutLeakingTechnicalIds() throws Exception {
        ReportInput input = ReportFixtures.emptyTraceInput();
        LiveTopology topology = input.topology();
        topology.upsert("technical/router/a", "", "192.168.1.0/24", "Router A", "technical-glyph",
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), "", true);
        topology.upsert("technical/router/b", "", "192.168.1.0/24", "Router B", "technical-glyph",
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 1, List.of(), "", true);
        topology.upsert("technical/wan/b", "technical/router/b", "", "WAN0", "technical-glyph",
                Topology.Kind.WAN, Topology.Layout.BRANCH, 0,
                List.of(new LiveTopology.TopoSeed("10.0.0.1", "", true, "Router", "", "")),
                "Segundo salto observado desde el adaptador B. Prefijo desconocido.", true);
        topology.upsert("technical/wan/a", "technical/router/a", "", "WAN0", "technical-glyph",
                Topology.Kind.WAN, Topology.Layout.BRANCH, 0,
                List.of(new LiveTopology.TopoSeed("10.0.0.1", "", true, "Router", "", "")),
                "Segundo salto observado desde el adaptador A. Prefijo desconocido.", true);
        DiagnosisReport report = ReportCollector.collect(input);
        String pdf = latin1(new PdfReportRenderer(false).render(report));
        assertTrue(pdf.contains("Router A -> WAN0"));
        assertTrue(pdf.contains("Router B -> WAN0"));
        assertTrue(pdf.contains("Rutas observadas"));
        assertTrue(pdf.contains("Actualización del inventario"));
        assertTrue(pdf.contains("Prefijo desconocido."));
        assertTrue(pdf.contains("Nombre: 10.0.0.1"));
        assertFalse(pdf.contains("PTR: 10.0.0.1"));
        assertFalse(pdf.contains("technical/"));
        assertFalse(pdf.contains("technical-glyph"));
        assertTrue(pdf.indexOf("Router A -> WAN0") < pdf.indexOf("Router B -> WAN0"));
        assertEquals(List.of("technical/router/a", "technical/wan/a", "technical/router/b", "technical/wan/b"),
                report.topology().subnets().stream().map(DiagnosisReport.SubnetNode::id).toList());

        String requested = System.getenv("NEXUS_TOPOLOGY_PDF_TEST_OUTPUT");
        if (requested != null && !requested.isBlank()) {
            Path target = Path.of(requested).toAbsolutePath();
            Files.createDirectories(target.getParent());
            Files.write(target, new PdfReportRenderer().render(report));
        }
    }

    // ===================== (a) REPORTE LLENO: PDF VALIDO CON EL TEXTO VERBATIM DEL MODELO =====================

    @Test
    void fullReportIsValidPdfWithVerbatimWording() {
        DiagnosisReport r = ReportCollector.collect(ReportFixtures.fullInput());
        assertEquals(com.nexus.diagnosis.data.HostEvidence.Ipv6Source.EUI64_ICMP,
                r.topology().subnets().getFirst().devices().get(1).evidence().ipv6Source());
        byte[] out = new PdfReportRenderer(false).render(r);
        String pdf = latin1(out);

        assertTrue(pdf.startsWith("%PDF-"), "debe empezar con la cabecera %PDF-");
        assertTrue(pdf.contains("%%EOF"), "debe terminar con la marca %%EOF");
        assertTrue(count(pdf, "/MediaBox") >= 1, "debe tener al menos una pagina");
        assertTrue(pdf.contains("/Type /Catalog"), "falta el catalogo");
        assertTrue(pdf.contains("/BaseFont /Helvetica-Bold"), "falta la fuente Helvetica-Bold");
        assertTrue(pdf.contains("/Encoding /WinAnsiEncoding"), "las fuentes deben ir en WinAnsi");

        // TEXTO VERBATIM DE LOS MAPEADORES (SIN RASPAR LA UI): TLS, RAICES, PMTU, DOBLE PILA, PPPOE Y CGNAT
        assertTrue(pdf.contains("Sin interceptación TLS"), "falta el texto de estado TLS");
        assertFalse(pdf.contains("Titular"), "el reporte no debe duplicar TLS bajo un titular heredado");
        assertTrue(pdf.contains("Interceptado"), "falta la evidencia DNS/53 por resolver");
        assertTrue(pdf.contains("Almacén limpio"), "falta el texto de estado de raices");
        assertTrue(pdf.contains("PMTU 1492"), "falta el texto PMTU");
        assertTrue(pdf.contains("Doble pila correcta"), "falta el texto de doble pila");
        assertTrue(pdf.contains("compatible con PPPoE"), "falta la indicación PPPoE de PathVerdict");
        assertTrue(pdf.contains("rango compartido 100.64/10"), "falta el criterio CGNAT de PathVerdict");
        // NOTA WAVEFORM DE BUFFERBLOAT (LA NOTA + SU GRADO) Y DATOS DE TABLAS
        assertTrue(pdf.contains("Nota Waveform"), "falta la nota Waveform de bufferbloat");
        assertTrue(pdf.contains("router.lan"), "falta el nombre PTR del salto de traza");
        assertTrue(pdf.contains("my-laptop"), "falta el nombre de dispositivo enriquecido");
        assertTrue(pdf.contains("EUI-64"), "falta la evidencia IPv6 inferida");
        assertTrue(pdf.contains("ADB"), "falta la evidencia Android por ADB");
        assertTrue(pdf.contains("192.168.0.42"), "missing upstream device");
        assertTrue(pdf.contains("Ventana de sondeo inferida 192.168.0.0/24."), "falta la cobertura del descubrimiento");
        // ANOMALIAS LAN: DHCP MULTIPLE CON CONFIGURACION DIVERGENTE, TORMENTA Y CONFLICTO DE IP
        assertTrue(pdf.contains("Anomalías de la LAN"), "falta la sección de anomalías LAN");
        assertTrue(pdf.contains("2 respondedores con configuraciones diferentes"), "falta el conflicto DHCP");
        assertTrue(pdf.contains("Tormenta broadcast entrante sostenida"), "falta la evidencia de tormenta");
        assertTrue(pdf.contains("192.168.1.50"), "falta la IP en conflicto");
        assertTrue(pdf.contains("00:11:22:33:44:55"), "falta la primera MAC del conflicto");
        assertTrue(pdf.contains("66:77:88:99:AA:BB"), "falta la segunda MAC del conflicto");
        // NOMBRE DE FICHERO SUGERIDO
        String name = PdfReportRenderer.suggestedName(r.meta().at());
        assertTrue(name.matches("nexus-diagnosis-report-\\d{8}-\\d{6}\\.pdf"), name);
    }

    @Test
    void generatedReportLabelsAreInSpanish() {
        DiagnosisReport report = ReportCollector.collect(ReportFixtures.fullInput());
        String pdf = latin1(new PdfReportRenderer(false).render(report));

        assertTrue(pdf.contains("MTU de ruta"), "falta la etiqueta española de MTU de ruta");
        assertTrue(pdf.contains("Nombre de host comprobado"), "falta la etiqueta española del nombre de host");
        assertTrue(pdf.contains("Fuera de referencia"), "falta la etiqueta española de raíces fuera de referencia");
        assertTrue(pdf.contains("hardware y controlador"), "falta la etiqueta española del controlador");
        assertTrue(pdf.contains("errores entrada/salida"), "falta la dirección española de los contadores");
        assertTrue(pdf.contains("En ejecución"), "falta el estado español de servicios");
    }

    @Test
    void reportIncludesVersionEventsAndCompleteTechnicalEvidence() {
        DiagnosisReport report = ReportCollector.collect(ReportFixtures.fullInput());
        String pdf = latin1(new PdfReportRenderer(false).render(report));

        assertEquals(NexusDiagnosis.VERSION, report.meta().version());
        assertEquals(2, report.events().entries().size());
        DiagnosisReport.EventEntry event = report.events().entries().getFirst();
        assertEquals(77, event.id());
        assertEquals(State.BAD.name(), event.state());
        assertTrue(event.active());
        assertEquals(4_000, event.durationMs());
        assertEquals(3, event.symptoms());

        assertTrue(pdf.contains(NexusDiagnosis.VERSION), "falta la versión de la aplicación");
        assertTrue(pdf.contains("Registro de eventos"), "falta el historial de eventos");
        assertTrue(pdf.contains("Caída correlacionada"), "falta el título del evento");
        assertTrue(pdf.contains("Puerta de enlace inaccesible."), "falta la primera línea del detalle");
        assertTrue(pdf.contains("Internet sin respuesta."), "falta la segunda línea del detalle");
        assertTrue(pdf.contains("Incidente relacionado:"), "falta la correlación del evento");
        assertTrue(pdf.contains("Duración: 4000 ms"), "falta la duración cruda del evento");
        assertTrue(pdf.contains("Síntomas: 3"), "falta el contador de síntomas");
        assertTrue(pdf.contains("epoch 1700000000000 ms"), "faltan los sellos epoch de depuración");

        assertTrue(pdf.contains("Serie RTT"), "falta la serie completa de ping");
        assertTrue(pdf.contains("Métrica IPv4/IPv6: 25 / 25"), "faltan las métricas del adaptador");
        assertTrue(pdf.contains("errores entrada/salida 7/8 por s"), "faltan las tasas del NIC");
        assertTrue(pdf.contains("AB:11:22:33:44:66"), "falta un BSSID consolidado");
        assertTrue(pdf.contains("localhost;*.lan"), "faltan las exclusiones del proxy");
        assertTrue(pdf.contains("Proveedor VPN de prueba"), "faltan los proveedores WFP");
        assertTrue(pdf.contains("Código: 54"), "falta el código del motor WFP");
        assertTrue(pdf.contains("Búferes escritos: 16"), "faltan los contadores de la muestra ETW");
        assertTrue(pdf.contains("RST entrada/salida: 12/13"), "faltan los contadores de eventos ETW");
        assertTrue(pdf.contains("Puente Ethernet / Wi-Fi"), "falta la auditoría de puente en el reporte");
        assertTrue(pdf.contains("Doble enlace sin puente"), "falta el veredicto de doble enlace en el reporte");
        assertTrue(pdf.contains("Ethernet activo: sí"), "falta la evidencia Ethernet de la auditoría de puente");
    }

    @Test
    void reportIncludesWanDnsPortScanAndEveryEffectiveTiming() {
        DiagnosisReport report = ReportCollector.collect(ReportFixtures.fullInput());
        String pdf = latin1(new PdfReportRenderer(false).render(report));

        assertEquals(1, report.multiWan().paths().size());
        DiagnosisReport.WanPath path = report.multiWan().paths().getFirst();
        assertEquals("{846EE342-7039-11DE-9D20-806E6F6E6963}", path.guid());
        assertEquals(24, path.attempted());
        assertEquals(22, path.answered());
        assertEquals(3, path.destinations());
        assertEquals(2, path.confirmed());
        assertTrue(path.sufficient());
        assertTrue(path.multipleEgress());
        assertEquals(14, path.exits().getFirst().flows());

        assertEquals(2, report.dnsChecks().resolvers().size());
        DiagnosisReport.DnsMeasurement cloudflare = report.dnsChecks().resolvers().getFirst();
        assertEquals("Cloudflare", cloudflare.name());
        assertEquals(3, cloudflare.ok());
        assertEquals(3, cloudflare.total());
        assertEquals(12.0, cloudflare.averageMs());
        assertEquals(13.5, cloudflare.dnssecMs());
        assertTrue(cloudflare.ad());
        assertFalse(cloudflare.dnssecFail());

        assertEquals("192.168.1.10", report.portScan().address());
        assertEquals(65_535, report.portScan().tested());
        assertEquals(List.of(22, 443), report.portScan().openPorts());

        Set<String> settingKeys = report.settings().groups().stream()
                .flatMap(group -> group.values().stream())
                .map(DiagnosisReport.SettingValue::key).collect(Collectors.toSet());
        for (Timing timing: Timing.values())
            assertTrue(settingKeys.contains(timing.key()), "falta el ajuste " + timing.key());
        assertTrue(settingKeys.contains("ping.host"));
        assertTrue(settingKeys.contains("traceroute.maxhops"));
        assertTrue(settingKeys.contains("bandwidth.server"));
        assertTrue(settingKeys.contains("bandwidth.custom.host"));
        assertTrue(settingKeys.contains("wifi.refresh.interval.s"));
        assertTrue(settingKeys.contains("dns.resolver.1"));
        assertTrue(settingKeys.contains("dns.records"));

        assertTrue(pdf.contains("Detección Multi-WAN"));
        assertTrue(pdf.contains("198.51.100.40"));
        assertTrue(pdf.contains("Intentos/respuestas: 24/22"));
        assertTrue(pdf.contains("Comprobación DNS"));
        assertTrue(pdf.contains("Respuestas: 3/3"));
        assertTrue(pdf.contains("Bandera AD: sí"));
        assertTrue(pdf.contains("SERVFAIL: sí"));
        assertTrue(pdf.contains("Último escaneo de puertos"));
        assertTrue(pdf.contains("22, 443"));
        assertTrue(pdf.contains("Ajustes efectivos"));
        assertTrue(pdf.contains("deep.dhcp.retry.ms"));
    }

    @Test
    void writesFullReportWhenOutputPathIsRequested() throws Exception {
        String requested = System.getenv("NEXUS_PDF_TEST_OUTPUT");
        assumeTrue(requested != null && !requested.isBlank(), "NEXUS_PDF_TEST_OUTPUT no solicitado");
        Path target = Path.of(requested).toAbsolutePath();
        Path parent = target.getParent();
        if (parent != null) Files.createDirectories(parent);

        DiagnosisReport report = ReportCollector.collect(ReportFixtures.fullInput());
        assertTrue(report.multiWan() != null && report.dnsChecks() != null && report.portScan() != null
                && report.settings() != null && report.events() != null, "el fixture debe llenar las secciones de depuración");
        Files.write(target, new PdfReportRenderer().render(report));
        assertTrue(Files.size(target) > 0);
    }

    @Test
    void hardBreaksAndTallTableRowsKeepTheirLayoutAcrossPages() {
        assertEquals(List.of("primera", "segunda", "", "cuarta"),
                PdfReportRenderer.wrap("primera\r\nsegunda\n\ncuarta", "F1", 9, 300));

        DiagnosisReport base = ReportCollector.collect(ReportFixtures.fullInput());
        String detail = String.join(" ", Collections.nCopies(2_000, "detalle-extenso"));
        DiagnosisReport.EventEntry event = new DiagnosisReport.EventEntry(900, ReportFixtures.NOW,
                ReportFixtures.NOW + 1, State.AMBER.name(), "Evento alto", detail, true, 77, 1, 9);
        StringBuilder log = new StringBuilder();
        for (int i = 0; i < 140; i++) log.append(String.format("línea-técnica-%03d%n", i));
        DiagnosisReport report = replaceDiagnostics(base,
                new DiagnosisReport.EventHistory(ReportFixtures.NOW, List.of(event)),
                new DiagnosisReport.LogExcerpt(ReportFixtures.NOW, "logs/prueba.log", log.length(),
                        log.length(), false, log.toString()));
        String pdf = latin1(new PdfReportRenderer(false).render(report));

        assertTrue(count(pdf, "/MediaBox") > 3, "la fila alta debe paginarse");
        assertTrue(count(pdf, "Inicio / actualización") > 1, "la cabecera debe repetirse al continuar la fila");
        assertTrue(pdf.contains("línea-técnica-000"), "el registro técnico perdió sus primeras líneas");
        assertTrue(pdf.contains("línea-técnica-139"), "el registro técnico perdió sus últimas líneas");
        assertTrue(pdf.contains("Registro técnico"), "falta el nombre diferenciado del log técnico");

        double heading = baseline(pdf, "Adaptadores");
        double next = baseline(pdf, "Adaptador");
        assertTrue(heading - next >= PdfReportRenderer.leading(PdfReportRenderer.H2),
                "el contenido posterior se superpone al H2");
        Matcher positions = Pattern.compile("1 0 0 1 [-0-9.]+ ([-0-9.]+) Tm").matcher(pdf);
        while (positions.find()) {
            double y = Double.parseDouble(positions.group(1));
            assertTrue(y >= PdfReportRenderer.FOOTER_Y,
                    () -> "texto fuera del área imprimible: y=" + y);
        }
    }

    // ===================== (b) COMPRESION ACTIVA: PDF VALIDO PERO SIN LAS CADENAS EN CRUDO =====================

    @Test
    void compressedReportHidesRawWordingButStaysValid() {
        DiagnosisReport r = ReportCollector.collect(ReportFixtures.fullInput());
        byte[] out = new PdfReportRenderer().render(r);
        String pdf = latin1(out);

        assertTrue(pdf.startsWith("%PDF-"));
        assertTrue(pdf.contains("%%EOF"));
        assertTrue(pdf.contains("/Filter /FlateDecode"), "el flujo debe ir comprimido con Flate");
        assertTrue(count(pdf, "/MediaBox") >= 1);
        // COMPRIMIDO: EL TEXTO YA NO APARECE EN CRUDO
        assertFalse(pdf.contains("Sin interceptación TLS"), "comprimido no debe llevar el texto en crudo");
        assertFalse(pdf.contains("router.lan"), "comprimido no debe llevar el texto en crudo");
    }

    // ===================== (c) MINIMO: AUSENTE != VACIO (SECCION OMITIDA vs NOTA MEDIDA-PERO-VACIA) =====================

    @Test
    void minimalReportOmitsAbsentAndNotesEmptyMeasured() {
        DiagnosisReport r = ReportCollector.collect(ReportFixtures.emptyTraceInput());
        byte[] out = new PdfReportRenderer(false).render(r);
        String pdf = latin1(out);

        assertTrue(pdf.startsWith("%PDF-"));
        assertTrue(pdf.contains("%%EOF"));
        assertTrue(count(pdf, "/MediaBox") >= 1);

        // PRESENTE: LA TRAZA MEDIDA-PERO-VACIA APARECE BAJO "Ruta y enlace" CON SU NOTA EXPLICITA
        assertTrue(pdf.contains("Ruta y enlace"), "la seccion de ruta debe estar presente");
        assertTrue(pdf.contains("Traceroute"), "la traza medida debe estar presente");
        assertTrue(pdf.contains("Medido sin resultados"), "falta la nota de seccion medida-pero-vacia");

        // AUSENTE: LAS SECCIONES NO MEDIDAS NO APARECEN (SE USAN TITULOS EN ESPAÑOL QUE NO SALEN EN UN LOG INGLES)
        assertFalse(pdf.contains("(Identidad) Tj"), "identidad ausente no debe aparecer");
        assertFalse(pdf.contains("Interferencia"), "interferencia ausente no debe aparecer");
        assertFalse(pdf.contains("Salud de DNS"), "DNS ausente no debe aparecer");
        assertFalse(pdf.contains("Dispositivos en la red local"), "topologia ausente no debe aparecer");
        assertFalse(pdf.contains("Configuración local"), "config local ausente no debe aparecer");
        assertFalse(pdf.contains("Anomalías de la LAN"), "LAN ausente no debe aparecer");
    }

    // ===================== HELPERS =====================

    // DECODIFICA EN ISO-8859-1: WinAnsi 0xA0-0xFF COINCIDE CON Latin-1, ASI QUE LOS ACENTOS DAN LA VUELTA
    private static String latin1(byte[] bytes) {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }

    private static int count(String s, String sub) {
        int n = 0, i = 0;
        while ((i = s.indexOf(sub, i)) >= 0) {
            n++;
            i += sub.length();
        }
        return n;
    }

    private static DiagnosisReport replaceDiagnostics(DiagnosisReport report,
                                                       DiagnosisReport.EventHistory events,
                                                       DiagnosisReport.LogExcerpt log) {
        return new DiagnosisReport(report.meta(), report.identity(), report.multiWan(), report.localConfig(),
                report.ping(), report.trace(), report.bufferbloat(), report.bandwidth(), report.pmtu(),
                report.dualStack(), report.hardware(), report.lan(), report.dnsChecks(), report.dns(),
                report.interference(), report.topology(), report.portScan(), report.settings(), events, log);
    }

    private static double baseline(String pdf, String text) {
        Matcher matcher = Pattern.compile("1 0 0 1 [-0-9.]+ ([-0-9.]+) Tm \\("
                + Pattern.quote(text) + "\\) Tj ET").matcher(pdf);
        assertTrue(matcher.find(), "no se encontró la línea PDF: " + text);
        return Double.parseDouble(matcher.group(1));
    }
}
