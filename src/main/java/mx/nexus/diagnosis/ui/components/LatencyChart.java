package mx.nexus.diagnosis.ui.components;

import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.layout.Pane;
import javafx.scene.paint.Color;
import javafx.scene.paint.CycleMethod;
import javafx.scene.paint.LinearGradient;
import javafx.scene.paint.Stop;
import javafx.scene.shape.StrokeLineCap;
import javafx.scene.shape.StrokeLineJoin;

// GRAFICA DE LINEA DEL HISTORIAL DE LATENCIA: RELLENO DEGRADADO, GUIAS DE MIN/MAX Y TRAZO DEL ACENTO. REDIBUJA AL
// CAMBIAR DE TAMANO O DE MUESTRAS; EL EJE VERTICAL SE AUTO-ESCALA AL RANGO OBSERVADO.
public final class LatencyChart extends Pane {
    private final Canvas canvas = new Canvas();
    private double[] samples = new double[0], xs = new double[0], ys = new double[0];
    private int sampleCount;
    private boolean dirty;

    // GUIAS Y DEGRADADO CONSTANTES: redraw() CORRE EN CADA MUESTRA Y EN CADA PIXEL DE REDIMENSIONADO
    private static final Color GUIDE_MAX = Components.C_AMBER.deriveColor(0, 1, 1, 0.7);
    private static final Color GUIDE_MIN = Components.C_GREEN.deriveColor(0, 1, 1, 0.7);
    private static final LinearGradient FILL = new LinearGradient(0, 0, 0, 1, true, CycleMethod.NO_CYCLE,
            new Stop(0, Color.web(Components.ACCENT, 0.32)), new Stop(1, Color.web(Components.ACCENT, 0)));

    public LatencyChart() {
        getStyleClass().add("nx-latency-chart");
        getChildren().add(canvas);
    }

    // DESCARTA MUESTRAS AUSENTES: NO FABRICA UNA LATENCIA PERFECTA PARA VALORES INVALIDOS.
    public void setSamples(double[] values) {
        int length = values == null ? 0 : values.length;
        boolean changed = false;
        if (samples.length < length) {
            samples = new double[length];
            xs = new double[length];
            ys = new double[length];
            changed = true;
        }
        int valid = 0;
        for (int i = 0; i < length; i++) {
            double value = values[i];
            if (!Double.isFinite(value) || value < 0) continue;
            changed |= samples[valid] != value;
            samples[valid++] = value;
        }
        changed |= sampleCount != valid;
        if (!changed) return;
        sampleCount = valid;
        dirty = true;
        requestLayout();
    }

    @Override
    protected void layoutChildren() {
        double width = getWidth(), height = getHeight();
        if (canvas.getWidth() != width || canvas.getHeight() != height) {
            canvas.setWidth(width);
            canvas.setHeight(height);
            dirty = true;
        }
        if (!dirty) return;
        dirty = false;
        redraw();
    }

    private void redraw() {
        GraphicsContext g = canvas.getGraphicsContext2D();
        double w = canvas.getWidth(), h = canvas.getHeight();
        g.clearRect(0, 0, w, h);
        if (sampleCount < 2 || w <= 0 || h <= 0) return;

        double dmin = Double.MAX_VALUE, dmax = -Double.MAX_VALUE;
        for (int i = 0; i < sampleCount; i++) {
            double v = samples[i];
            if (v < dmin) dmin = v;
            if (v > dmax) dmax = v;
        }
        double lo = dmin - 3, hi = dmax + 3;
        if (hi <= lo) hi = lo + 1;
        double pad = 8;
        int n = sampleCount;

        // GUIAS PUNTEADAS: MAXIMO ARRIBA (AMBAR), MINIMO ABAJO (VERDE)
        double yMax = y(dmax, h, pad, lo, hi), yMin = y(dmin, h, pad, lo, hi);
        g.setLineWidth(1);
        g.setLineDashes(4, 4);
        g.setStroke(GUIDE_MAX);
        g.strokeLine(0, yMax, w, yMax);
        g.setStroke(GUIDE_MIN);
        g.strokeLine(0, yMin, w, yMin);
        g.setLineDashes();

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
        g.setStroke(Components.C_ACCENT);
        g.setLineWidth(2.25);
        g.setLineCap(StrokeLineCap.ROUND);
        g.setLineJoin(StrokeLineJoin.ROUND);
        g.strokePolyline(xs, ys, n);
    }

    private static double y(double v, double h, double pad, double lo, double hi) {
        return h - pad - (v - lo) / (hi - lo) * (h - pad * 2);
    }
}
