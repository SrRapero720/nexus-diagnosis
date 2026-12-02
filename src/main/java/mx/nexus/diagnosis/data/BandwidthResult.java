package mx.nexus.diagnosis.data;

/**
 * Velocidades y jitter medidos para el reporte, con el motivo si falla. Las fases pendientes son no finitas y el modelo las
 * vuelve nulas.
 */
public record BandwidthResult(double dlMbps, double ulMbps, double jitterMs, boolean ok, String reason) {}
