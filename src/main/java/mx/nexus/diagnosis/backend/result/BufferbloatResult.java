package mx.nexus.diagnosis.backend.result;

// RESULTADO: LINEA BASE, HINCHAZON POR FASE (MEDIANA BAJO CARGA - BASE), P95 DE LATENCIA POR FASE Y LA NOTA.
public record BufferbloatResult(int baselineMs, int downBloatMs, int upBloatMs, String grade, int p95Down, int p95Up,
                                boolean upPresent) {}
