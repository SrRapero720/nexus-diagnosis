package com.nexus.diagnosis.report;

/**
 * Foto inmutable de las estadisticas de la ventana de ping publicada al final de {@code samplePing}: el reporte
 * la lee de un handoff volatil sin tocar el {@code pingWindow}, que se muta en los hilos del pool. El arreglo
 * {@code series} se asigna nuevo en cada muestreo y no se vuelve a mutar tras publicarse, asi que compartir la
 * referencia no crea una carrera con el escritor.
 */
public record PingStats(int last, int min, int avg, int max, int jitter, int loss, double[] series) {}
