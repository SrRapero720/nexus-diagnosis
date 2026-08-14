package com.nexus.diagnosis.ui;

import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.layout.Pane;
import javafx.scene.paint.Color;
import javafx.scene.paint.CycleMethod;
import javafx.scene.paint.LinearGradient;
import javafx.scene.paint.Stop;
import javafx.scene.shape.StrokeLineCap;
import javafx.scene.shape.StrokeLineJoin;

/**
 * Grafica de linea del historial de latencia: relleno degradado, guias de min/max y trazo del acento.
 * Redibuja al cambiar de tamano o de muestras; el eje vertical se auto-escala al rango observado.
 */
final class Sparkline extends Pane {
    private final Canvas canvas = new Canvas();
    private double[] samples = new double[0];

    // GUIAS Y DEGRADADO CONSTANTES: redraw() CORRE EN CADA MUESTRA Y EN CADA PIXEL DE REDIMENSIONADO
    private static final Color GUIDE_MAX = Fluent.C_AMBER.deriveColor(0, 1, 1, 0.7);
    private static final Color GUIDE_MIN = Fluent.C_GREEN.deriveColor(0, 1, 1, 0.7);
    private static final LinearGradient FILL = new LinearGradient(0, 0, 0, 1, true, CycleMethod.NO_CYCLE,
            new Stop(0, Color.web(Fluent.ACCENT, 0.32)), new Stop(1, Color.web(Fluent.ACCENT, 0)));

    Sparkline() {
        getChildren().add(canvas);
    }

    void setSamples(double[] s) {
        samples = s;
        redraw();
    }

    @Override
    protected void layoutChildren() {
        canvas.setWidth(getWidth());
        canvas.setHeight(getHeight());
        redraw();
    }

    private void redraw() {
        GraphicsContext g = canvas.getGraphicsContext2D();
        double w = canvas.getWidth(), h = canvas.getHeight();
        g.clearRect(0, 0, w, h);
        if (samples.length < 2 || w <= 0 || h <= 0) return;

        double dmin = Double.MAX_VALUE, dmax = -Double.MAX_VALUE;
        for (double v: samples) {
            if (v < dmin) dmin = v;
            if (v > dmax) dmax = v;
        }
        double lo = dmin - 3, hi = dmax + 3;
        if (hi <= lo) hi = lo + 1;
        double pad = 8;
        int n = samples.length;

        // GUIAS PUNTEADAS: MAXIMO ARRIBA (AMBAR), MINIMO ABAJO (VERDE)
        double yMax = y(dmax, h, pad, lo, hi), yMin = y(dmin, h, pad, lo, hi);
        g.setLineWidth(1);
        g.setLineDashes(4, 4);
        g.setStroke(GUIDE_MAX);
        g.strokeLine(0, yMax, w, yMax);
        g.setStroke(GUIDE_MIN);
        g.strokeLine(0, yMin, w, yMin);
        g.setLineDashes();

        double[] xs = new double[n], ys = new double[n];
        for (int i = 0; i < n; i++) {
            xs[i] = i / (double) (n - 1) * w;
            ys[i] = y(samples[i], h, pad, lo, hi);
        }

        // RELLENO DEGRADADO BAJO LA CURVA
        g.beginPath();
        g.moveTo(0, h);
        for (int i = 0; i < n; i++) g.lineTo(xs[i], ys[i]);
        g.lineTo(w, h);
        g.closePath();
        g.setFill(FILL);
        g.fill();

        // TRAZO
        g.setStroke(Fluent.C_ACCENT);
        g.setLineWidth(2.25);
        g.setLineCap(StrokeLineCap.ROUND);
        g.setLineJoin(StrokeLineJoin.ROUND);
        g.strokePolyline(xs, ys, n);
    }

    private static double y(double v, double h, double pad, double lo, double hi) {
        return h - pad - (v - lo) / (hi - lo) * (h - pad * 2);
    }
}
