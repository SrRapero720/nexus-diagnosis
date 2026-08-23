package com.nexus.diagnosis.data;

/**
 * Resultado: linea base, hinchazon por fase (mediana bajo carga - base), p95 de latencia por fase y la nota.
 */
public record BufferbloatResult(int baselineMs, int downBloatMs, int upBloatMs, String grade, int p95Down, int p95Up,
                                boolean upPresent) {
}
