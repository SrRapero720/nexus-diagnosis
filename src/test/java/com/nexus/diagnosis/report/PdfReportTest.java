package com.nexus.diagnosis.report;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas headless del renderizador PDF (sin arrancar JavaFX): comprueba que el fichero es un PDF valido a
 * grandes rasgos (cabecera %PDF-, marca %%EOF y al menos una pagina), que con la compresion desactivada las
 * cadenas españolas de los mapeadores viajan tal cual, que una seccion ausente no aparece y una medida-pero-vacia
 * deja su nota, y que con la compresion activada esas mismas cadenas ya no estan en crudo. Reusa ReportFixtures.
 */
class PdfReportTest {

    // ===================== (a) REPORTE LLENO: PDF VALIDO CON EL TEXTO VERBATIM DEL MODELO =====================

    @Test
    void fullReportIsValidPdfWithVerbatimWording() {
        DiagnosisReport r = ReportCollector.collect(ReportFixtures.fullInput());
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
        assertTrue(pdf.contains("MTU reducida por el operador"), "falta el texto PMTU");
        assertTrue(pdf.contains("Doble pila correcta"), "falta el texto de doble pila");
        assertTrue(pdf.contains("Firma de enlace PPPoE"), "falta la firma PPPoE de PathVerdict");
        assertTrue(pdf.contains("rango compartido 100.64/10"), "falta el criterio CGNAT de PathVerdict");
        // NOTA WAVEFORM DE BUFFERBLOAT (LA NOTA + SU GRADO) Y DATOS DE TABLAS
        assertTrue(pdf.contains("Nota Waveform"), "falta la nota Waveform de bufferbloat");
        assertTrue(pdf.contains("router.lan"), "falta el nombre PTR del salto de traza");
        assertTrue(pdf.contains("my-laptop"), "falta el nombre de dispositivo enriquecido");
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
        assertFalse(pdf.contains("Identidad"), "identidad ausente no debe aparecer");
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
}
