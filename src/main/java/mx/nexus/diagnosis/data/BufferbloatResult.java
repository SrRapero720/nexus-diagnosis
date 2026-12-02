package mx.nexus.diagnosis.data;

/** Resultado de bufferbloat con la línea base, la hinchazón y el p95 de latencia por fase, y la nota. */
public record BufferbloatResult(int baselineMs, int downBloatMs, int upBloatMs, String grade, int p95Down, int p95Up,
                                boolean upPresent) {}
