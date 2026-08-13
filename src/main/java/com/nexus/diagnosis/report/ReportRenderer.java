package com.nexus.diagnosis.report;

/**
 * Costura de salida del reporte: convierte un {@link DiagnosisReport} en bytes con su nombre de fichero y tipo
 * de contenido sugeridos. El serializador JSON es su primera implementacion; X+2b añade el PDF tras la misma
 * costura. Es una costura, no un framework: sin registro, sin descubrimiento, sin configuracion.
 */
public interface ReportRenderer {

    /** Los bytes producidos, el nombre de fichero sugerido y el tipo de contenido. */
    record Rendered(byte[] bytes, String filename, String contentType) {}

    Rendered render(DiagnosisReport report);
}
