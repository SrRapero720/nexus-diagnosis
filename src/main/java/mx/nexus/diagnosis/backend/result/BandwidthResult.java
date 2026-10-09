package mx.nexus.diagnosis.backend.result;

// RESULTADO PARA EL REPORTE: VELOCIDADES Y JITTER MEDIDOS; SI FALLA, INCLUYE EL MOTIVO
// CONSERVA LAS FASES COMPLETADAS; LAS PENDIENTES SON NO FINITAS Y SE CONVIERTEN A NULAS EN EL MODELO.
public record BandwidthResult(double dlMbps, double ulMbps, double jitterMs, boolean ok, String reason) {}
