package com.nexus.diagnosis.data;

// RESULTADO PARA EL REPORTE: VELOCIDADES Y JITTER MEDIDOS; SI FALLA, INCLUYE EL MOTIVO
// Y MARCA EL RESULTADO COMO FALLIDO CON VELOCIDADES NO FINITAS, CONVERTIDAS A NULAS EN EL MODELO.
public record BandwidthResult(double dlMbps, double ulMbps, double jitterMs, boolean ok, String reason) {}
