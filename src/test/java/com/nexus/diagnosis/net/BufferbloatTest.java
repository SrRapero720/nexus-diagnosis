package com.nexus.diagnosis.net;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Verifica la aritmetica de bufferbloat con muestras sinteticas y deterministas: mediana (par e impar),
 * percentil por rango mas cercano y la escala de calificacion de Waveform, incluidos los limites exactos
 * de cada nota. No toca la red; solo las funciones puras de calculo.
 */
class BufferbloatTest {

    // LISTA [from..to] INCLUSIVE COMO DOBLES, PARA PERCENTILES DETERMINISTAS
    private static List<Double> range(int from, int to) {
        List<Double> out = new ArrayList<>();
        for (int i = from; i <= to; i++) out.add((double) i);
        return out;
    }

    @Test
    void medianOddAndEven() {
        assertEquals(2.0, Bufferbloat.median(List.of(3.0, 1.0, 2.0)), "odd median is the middle after sorting");
        assertEquals(2.5, Bufferbloat.median(List.of(4.0, 1.0, 3.0, 2.0)), "even median averages the two central");
        assertEquals(10.0, Bufferbloat.median(List.of(10.0)), "single sample is its own median");
        assertEquals(0.0, Bufferbloat.median(List.of()), "empty sample yields 0");
    }

    @Test
    void percentileNearestRank() {
        assertEquals(95.0, Bufferbloat.percentile(range(1, 100), 95), "p95 of 1..100 is 95 (rank 95)");
        assertEquals(19.0, Bufferbloat.percentile(range(1, 20), 95), "p95 of 1..20 is 19 (ceil(19)=19)");
        assertEquals(5.0, Bufferbloat.percentile(range(1, 10), 50), "p50 of 1..10 is 5 (rank 5)");
        assertEquals(7.0, Bufferbloat.percentile(List.of(7.0), 95), "single sample is every percentile");
    }

    @Test
    void gradeScaleAndExactBoundaries() {
        // POR DEBAJO DE CADA UMBRAL
        assertEquals("A+", Bufferbloat.grade(0));
        assertEquals("A+", Bufferbloat.grade(4.999));
        assertEquals("A", Bufferbloat.grade(29.999));
        assertEquals("B", Bufferbloat.grade(64.999));
        assertEquals("C", Bufferbloat.grade(199.999));
        assertEquals("D", Bufferbloat.grade(399.999));
        // EXACTAMENTE EN EL UMBRAL CAE A LA NOTA INFERIOR (LOS CORTES SON ESTRICTOS "<")
        assertEquals("A", Bufferbloat.grade(5));
        assertEquals("B", Bufferbloat.grade(30));
        assertEquals("C", Bufferbloat.grade(65));
        assertEquals("D", Bufferbloat.grade(200));
        assertEquals("F", Bufferbloat.grade(400));
        assertEquals("F", Bufferbloat.grade(1000));
    }
}
