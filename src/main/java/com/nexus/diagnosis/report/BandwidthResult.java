package com.nexus.diagnosis.report;

/**
 * Resultado de la prueba de ancho de banda retenido para el reporte: la vista lo pintaba y lo descartaba. En el
 * exito lleva las velocidades y el jitter; en el fallo lleva {@code ok=false}, el motivo y velocidades no finitas
 * ({@link Double#NaN}) que el serializador emite como {@code null}.
 */
public record BandwidthResult(double dlMbps, double ulMbps, double jitterMs, boolean ok, String reason) {}
