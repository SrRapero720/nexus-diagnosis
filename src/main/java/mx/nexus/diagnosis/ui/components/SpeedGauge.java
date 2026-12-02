package mx.nexus.diagnosis.ui.components;

import java.util.function.DoubleConsumer;
import javafx.animation.AnimationTimer;
import javafx.geometry.VPos;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.layout.Pane;
import javafx.scene.paint.*;
import javafx.scene.shape.ArcType;
import javafx.scene.shape.StrokeLineCap;
import javafx.scene.text.Font;
import javafx.scene.text.TextAlignment;

/** Velocímetro de 245° con escala de 0 a 1 gigabit/s en pasos de 100 megabits/s y de 1 a 10 en pasos de 1 gigabit/s. */
public final class SpeedGauge extends Pane {
    private static final double CX = 190, CY = 190, R = 150, START = -212.5, SWEEP = 245;
    // DEGRADADOS CONSTANTES DEL ARCO (DESCARGA MORADA, SUBIDA AZUL): SE CONSTRUYEN UNA VEZ, NO POR FOTOGRAMA
    private static final LinearGradient GRAD_DL = new LinearGradient(0, 0, 1, 0, true, CycleMethod.NO_CYCLE,
            new Stop(0, Components.C_ACCENT_600), new Stop(0.55, Components.C_ACCENT), new Stop(1, Components.C_ACCENT_300));
    private static final LinearGradient GRAD_UL = new LinearGradient(0, 0, 1, 0, true, CycleMethod.NO_CYCLE,
            new Stop(0, Components.C_INFO_BASE), new Stop(1, Components.C_INFO));
    // COLORES, FUENTE Y ETIQUETAS DE LA ESCALA: CONSTANTES, NO SE RECONSTRUYEN EN CADA UNO DE LOS ~60 FOTOGRAMAS/s
    private static final Color TICK_MAJOR = Color.web(Components.N400, 0.85), TICK_MINOR = Color.web(Components.N400, 0.45);
    private static final Font LABEL_FONT = Font.font("Segoe UI", 11.5);
    private static final String[] GIG_LABELS = {"2G", "3G", "4G", "5G", "6G", "7G", "8G", "9G", "10G"};

    private final Canvas background = new Canvas();
    private final Canvas canvas = new Canvas();
    private long previousFrame;
    private boolean animating, closed;
    private double value;       // VALOR MOSTRADO, ANIMADO HACIA target
    private double target;      // VALOR OBJETIVO FIJADO POR value(mbps, upload)
    private boolean upload;
    private DoubleConsumer onValue;
    private Runnable onSettled;
    /** Crea el velocímetro con el fondo fijo y un lienzo propio por aguja. */
    public SpeedGauge() {
        getChildren().addAll(background, canvas);
        setMouseTransparent(true);
        sceneProperty().addListener((observable, previous, scene) -> {
            if (scene == null && animating) settle();
        });
        visibleProperty().addListener((observable, previous, visible) -> {
            if (!visible && animating) settle();
        });
    }

    /** Mueve la aguja al valor en Mbps de la fase de descarga o de subida. */
    public void value(double mbps, boolean upload) {
        if (closed) return;
        target = Double.isFinite(mbps) ? Math.max(0, mbps) : 0;
        this.upload = upload;
        onSettled = null;
        animate();
    }

    /** Anima la aguja hasta cero y avisa al terminar. */
    public void transitionToZero(boolean upload, Runnable onComplete) {
        if (closed) return;
        target = 0;
        this.upload = upload;
        onSettled = onComplete;
        animate();
    }

    /** Cambia la fase activa a descarga o subida. */
    public void phase(boolean upload) {
        if (this.upload == upload) return;
        this.upload = upload;
        redraw();
    }

    /** Registra el consumidor que recibe cada valor mostrado. */
    public void onValue(DoubleConsumer consumer) {
        onValue = consumer;
    }

    /** Detiene las animaciones del velocímetro. */
    public void close() {
        closed = true;
        animation.stop();
        animating = false;
        previousFrame = 0;
        onSettled = null;
        onValue = null;
    }

    private void animate() {
        if (getScene() == null || !isVisible() || Math.abs(target - value) < 0.5) {
            settle();
            return;
        }
        if (animating) return;
        previousFrame = 0;
        animating = true;
        animation.start();
    }

    private void settle() {
        animation.stop();
        animating = false;
        previousFrame = 0;
        value = target;
        redraw();
        emit();
        Runnable completed = onSettled;
        onSettled = null;
        if (completed != null) completed.run();
    }

    private void emit() {
        if (onValue != null) onValue.accept(value);
    }

    @Override
    protected void layoutChildren() {
        double width = getWidth(), height = getHeight();
        if (canvas.getWidth() == width && canvas.getHeight() == height) return;
        background.setWidth(width);
        background.setHeight(height);
        canvas.setWidth(width);
        canvas.setHeight(height);
        GraphicsContext graphics = background.getGraphicsContext2D();
        graphics.clearRect(0, 0, width, height);
        if (width > 0 && height > 0) {
            double scale = Math.min(width / 380, height / 300);
            graphics.save();
            graphics.translate((width - 380 * scale) / 2, (height - 300 * scale) / 2);
            graphics.scale(scale, scale);
            ticks(graphics);
            arc(graphics, 0, 1, Components.C_N800, 13);
            graphics.restore();
        }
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

        double frac = vfrac(Math.min(10000, value));
        if (frac > 0.001) arc(g, 0, frac, upload ? GRAD_UL : GRAD_DL, 13);
        needle(g, frac);

        Color hub = upload ? Components.C_INFO : Components.C_ACCENT_300;
        g.setFill(Components.C_SURFACE);
        g.fillOval(CX - 9, CY - 9, 18, 18);
        g.setStroke(hub);
        g.setLineWidth(3);
        g.strokeOval(CX - 9, CY - 9, 18, 18);
        g.restore();
    }

    // BLOQUE DE CONTENIDO: EL ARCO NATIVO EVITA CIENTOS DE SEGMENTOS TRIGONOMETRICOS POR FOTOGRAMA.
    private void arc(GraphicsContext graphics, double start, double end, Paint stroke, double width) {
        graphics.setLineCap(StrokeLineCap.ROUND);
        graphics.setLineWidth(width);
        graphics.setStroke(stroke);
        graphics.strokeArc(CX - R, CY - R, R * 2, R * 2, -START - start * SWEEP,
                -(end - start) * SWEEP, ArcType.OPEN);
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
        g.setFill(Components.C_N500);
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
        g.setFill(upload ? Components.C_INFO : Components.C_ACCENT_300);
        g.beginPath();
        g.moveTo(185.5, 196);
        g.lineTo(194.5, 196);
        g.lineTo(190.8, 76);
        g.lineTo(189.2, 76);
        g.closePath();
        g.fill();
        g.restore();
    }
    // EL TIEMPO REAL CONSERVA EL SUAVIZADO AUNQUE LA FRECUENCIA DE PULSOS VARIE.
    private final AnimationTimer animation = new AnimationTimer() {
        @Override
        public void handle(long now) {
            if (getScene() == null || !isVisible()
                    || getScene().getWindow() != null && !getScene().getWindow().isShowing()
                    || Math.abs(target - value) < 0.5) {
                settle();
                return;
            }
            double elapsed = previousFrame == 0 ? 1.0 / 60 : Math.max(0, (now - previousFrame) / 1e9);
            previousFrame = now;
            value += (target - value) * -Math.expm1(-10.46 * elapsed);
            redraw();
            emit();
        }
    };
}
