package com.nexus.diagnosis.ui;

import java.util.function.DoubleConsumer;

import javafx.animation.AnimationTimer;
import javafx.geometry.VPos;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.layout.Pane;
import javafx.scene.paint.Color;
import javafx.scene.paint.CycleMethod;
import javafx.scene.paint.LinearGradient;
import javafx.scene.paint.Paint;
import javafx.scene.paint.Stop;
import javafx.scene.shape.StrokeLineCap;
import javafx.scene.text.Font;
import javafx.scene.text.TextAlignment;

/**
 * Velocimetro de ancho de banda: arco de 245 grados con doble escala (0-1G en pasos de 100M y 1-10G en pasos de 1G),
 * aguja y color segun la fase (descarga en azul, subida en morado). Dibuja sobre el sistema logico 380x300 del mock
 * y lo escala uniformemente al tamano del canvas para conservar el circulo.
 */
final class Gauge extends Pane {
    private static final double CX = 190, CY = 190, R = 150, START = -212.5, SWEEP = 245;
    // DEGRADADOS CONSTANTES DEL ARCO (DESCARGA AZUL, SUBIDA MORADO): SE CONSTRUYEN UNA VEZ, NO POR FOTOGRAMA
    private static final LinearGradient GRAD_DL = new LinearGradient(0, 0, 1, 0, true, CycleMethod.NO_CYCLE,
            new Stop(0, Fluent.C_ACCENT_600), new Stop(0.55, Fluent.C_ACCENT), new Stop(1, Fluent.C_ACCENT_200));
    private static final LinearGradient GRAD_UL = new LinearGradient(0, 0, 1, 0, true, CycleMethod.NO_CYCLE,
            new Stop(0, Fluent.C_UP_0), new Stop(0.55, Fluent.C_UP_1), new Stop(1, Fluent.C_UP_2));
    // COLORES, FUENTE Y ETIQUETAS DE LA ESCALA: CONSTANTES, NO SE RECONSTRUYEN EN CADA UNO DE LOS ~60 FOTOGRAMAS/s
    private static final Color TICK_MAJOR = Color.web(Fluent.N400, 0.85), TICK_MINOR = Color.web(Fluent.N400, 0.45);
    private static final Font LABEL_FONT = Font.font("Segoe UI", 11.5);
    private static final String[] GIG_LABELS = {"2G", "3G", "4G", "5G", "6G", "7G", "8G", "9G", "10G"};

    private final Canvas canvas = new Canvas();
    private double value;       // VALOR MOSTRADO, ANIMADO HACIA target
    private double target;      // VALOR OBJETIVO FIJADO POR setValue
    private boolean upload;
    private DoubleConsumer onValue;
    private Runnable onSettled;
    // ANIMA LA AGUJA A ~60fps CON EASING EXPONENCIAL: SUAVIZA ENTRE LOS TICKS DE ~250 ms
    private final AnimationTimer anim = new AnimationTimer() {
        @Override
        public void handle(long now) {
            double diff = target - value;
            if (Math.abs(diff) < 0.5) {
                value = target;
                redraw();
                emit();
                stop();
                Runnable settled = onSettled;
                onSettled = null;
                if (settled != null) settled.run();
                return;
            }
            value += diff * 0.16;
            redraw();
            emit();
        }
    };

    Gauge() {
        getChildren().add(canvas);
    }

    void setValue(double mbps, boolean upload) {
        this.target = mbps;
        this.upload = upload;
        onSettled = null;
        anim.start();   // IDEMPOTENTE SI YA CORRE
    }

    void transitionToZero(boolean upload, Runnable onComplete) {
        target = 0;
        this.upload = upload;
        onSettled = onComplete;
        anim.start();
    }

    void setPhase(boolean upload) {
        this.upload = upload;
        redraw();
    }

    // DEVOLUCION LLAMADA EN CADA FOTOGRAMA CON EL VALOR ANIMADO (PARA EL NUMERO DESTACADO)
    void setOnValue(DoubleConsumer c) {
        this.onValue = c;
    }

    private void emit() {
        if (onValue != null) onValue.accept(value);
    }

    @Override
    protected void layoutChildren() {
        canvas.setWidth(getWidth());
        canvas.setHeight(getHeight());
        redraw();
    }

    // MAPEA Mbps A FRACCION DEL ARCO: 0-1000 OCUPA LA PRIMERA MITAD, 1000-10000 LA SEGUNDA
    private static double vfrac(double v) {
        return v <= 1000 ? v / 1000 * 0.5 : 0.5 + (v - 1000) / 9000 * 0.5;
    }

    private static double ax(double f, double r) {
        return CX + r * Math.cos(Math.toRadians(START + f * SWEEP));
    }

    private static double ay(double f, double r) {
        return CY + r * Math.sin(Math.toRadians(START + f * SWEEP));
    }

    private void redraw() {
        GraphicsContext g = canvas.getGraphicsContext2D();
        double w = canvas.getWidth(), h = canvas.getHeight();
        g.clearRect(0, 0, w, h);
        if (w <= 0 || h <= 0) return;

        double scale = Math.min(w / 380.0, h / 300.0);
        g.save();
        g.translate((w - 380 * scale) / 2, (h - 300 * scale) / 2);
        g.scale(scale, scale);

        ticks(g);
        arc(g, 0, 1, Fluent.C_N800, 13);
        double frac = vfrac(Math.min(10000, value));
        if (frac > 0.001) arc(g, 0, frac, upload ? GRAD_UL : GRAD_DL, 13);
        needle(g, frac);

        Color hub = upload ? Fluent.C_PURPLE : Fluent.C_ACCENT_300;
        g.setFill(Fluent.C_SURFACE);
        g.fillOval(CX - 9, CY - 9, 18, 18);
        g.setStroke(hub);
        g.setLineWidth(3);
        g.strokeOval(CX - 9, CY - 9, 18, 18);
        g.restore();
    }

    // ARCO MUESTREADO EN SEGMENTOS PARA CLAVAR LA GEOMETRIA DEL MOCK (Y HACIA ABAJO)
    private void arc(GraphicsContext g, double f0, double f1, Paint stroke, double width) {
        int steps = Math.max(2, (int) ((f1 - f0) * SWEEP));
        g.beginPath();
        for (int i = 0; i <= steps; i++) {
            double f = f0 + (f1 - f0) * i / steps;
            double x = ax(f, R), y = ay(f, R);
            if (i == 0) g.moveTo(x, y);
            else g.lineTo(x, y);
        }
        g.setLineCap(StrokeLineCap.ROUND);
        g.setLineWidth(width);
        g.setStroke(stroke);
        g.stroke();
    }

    private void ticks(GraphicsContext g) {
        for (int v = 0; v <= 1000; v += 100) {
            double f = vfrac(v);
            boolean major = v % 500 == 0;
            tick(g, f, major);
            if (major) label(g, f, v == 0 ? "0" : v == 1000 ? "1G" : "0.5G");
        }
        for (int gg = 2; gg <= 10; gg++) {
            double f = vfrac(gg * 1000);
            tick(g, f, true);
            label(g, f, GIG_LABELS[gg - 2]);
        }
    }

    private void tick(GraphicsContext g, double f, boolean major) {
        g.setStroke(major ? TICK_MAJOR : TICK_MINOR);
        g.setLineWidth(major ? 2.4 : 1.3);
        g.setLineCap(StrokeLineCap.ROUND);
        g.strokeLine(ax(f, R + (major ? 17 : 13)), ay(f, R + (major ? 17 : 13)), ax(f, R + 9.5), ay(f, R + 9.5));
    }

    private void label(GraphicsContext g, double f, String text) {
        g.setFill(Fluent.C_N500);
        g.setFont(LABEL_FONT);
        g.setTextAlign(TextAlignment.CENTER);
        g.setTextBaseline(VPos.CENTER);
        g.fillText(text, ax(f, R + 29), ay(f, R + 29));
    }

    // AGUJA DIBUJADA EN VERTICAL Y ROTADA SOBRE EL PIVOTE, IGUAL QUE EL transform DEL MOCK
    private void needle(GraphicsContext g, double frac) {
        g.save();
        g.translate(CX, CY);
        g.rotate(-122.5 + frac * SWEEP);
        g.translate(-CX, -CY);
        g.setFill(upload ? Fluent.C_PURPLE : Fluent.C_ACCENT_300);
        g.beginPath();
        g.moveTo(185.5, 196);
        g.lineTo(194.5, 196);
        g.lineTo(190.8, 76);
        g.lineTo(189.2, 76);
        g.closePath();
        g.fill();
        g.restore();
    }
}
