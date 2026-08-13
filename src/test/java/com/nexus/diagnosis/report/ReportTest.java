package com.nexus.diagnosis.report;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
        DiagnosisReport r = ReportCollector.collect(ReportFixtures.fullInput());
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
        String json = json(ReportCollector.collect(ReportFixtures.emptyTraceInput()));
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
        String json = json(ReportCollector.collect(ReportFixtures.fullInput()));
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
}
