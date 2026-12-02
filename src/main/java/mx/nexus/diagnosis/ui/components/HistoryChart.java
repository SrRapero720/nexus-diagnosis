package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.History;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import javafx.geometry.VPos;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.layout.Pane;
import javafx.scene.paint.Color;
import javafx.scene.shape.Line;
import javafx.scene.text.Font;
import javafx.scene.text.TextAlignment;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Gráfica Canvas del historial sobre un eje de tiempo real: banda de mínimo a máximo, promedio por minuto, minutos sin
 * respuesta, pérdidas y marcas de picos, caídas y cambios de ruta. Solo redibuja al cambiar los datos o el tamaño.
 */
public final class HistoryChart extends Pane {
    // MARGENES DEL AREA DE TRAZO: EJE DE LATENCIA A LA IZQUIERDA, CARRIL DE MARCAS ARRIBA Y HORAS ABAJO
    private static final double LEFT = 50, RIGHT = 10, TOP = 18, BOTTOM = 22, LOSS_TICK = 6;
    private static final long MINUTE_MS = 60_000;
    private static final String[] MONTHS = {"ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"};
    // ESCALONES DEL EJE DE LATENCIA EN ms: SUS CUARTOS SON ENTEROS Y LA REJILLA SE LEE SIN DECIMALES
    private static final double[] STEPS = {20, 40, 60, 80, 100, 120, 160, 200, 300, 400, 600, 800, 1_000, 2_000, 4_000, 10_000};
    private static final Font AXIS = Font.font("Consolas", 11), EMPTY = Font.font("Segoe UI", 13);
    private static final Color BAND = C_ACCENT.deriveColor(0, 1, 1, 0.28), LINE = C_ACCENT_300, GRID = C_N800, LABEL = C_N500,
            OUTAGE = C_RED.deriveColor(0, 1, 1, 0.18), ROUTE = C_INFO.deriveColor(0, 1, 1, 0.55);

    private final Canvas canvas = new Canvas();
    private final Line cursor = new Line();
    private final ZoneId zone = ZoneId.systemDefault();
    private History history;
    private double yMax = 50, drawnWidth = -1, drawnHeight = -1;
    private boolean dirty = true;
    private Consumer<String> hover = text -> {};

    /** Gráfica vacía hasta recibir datos con data. */
    public HistoryChart() {
        this.getStyleClass().add("nx-history-chart");
        this.cursor.getStyleClass().add("nx-history-cursor");
        this.cursor.setManaged(false);
        this.cursor.setMouseTransparent(true);
        this.cursor.setVisible(false);
        this.getChildren().addAll(this.canvas, this.cursor);
        this.setMinSize(0, 0);
        // LECTURA BAJO EL PUNTERO: EL MINUTO MAS CERCANO CON SU PROMEDIO, RANGO Y PERDIDA
        this.setOnMouseMoved(event -> this.point(event.getX()));
        this.setOnMouseExited(event -> {
            this.cursor.setVisible(false);
            this.hover.accept(null);
        });
    }

    /** Recibe la ventana a dibujar. Con los mismos datos no redibuja. */
    public void data(History next) {
        if (next != null && next.equals(this.history)) return;
        this.history = next;
        this.dirty = true;
        this.requestLayout();
    }

    /** Fija quién muestra la lectura del minuto bajo el puntero (null al salir). */
    public void hover(Consumer<String> hover) {
        this.hover = hover == null ? text -> {} : hover;
    }

    @Override
    protected void layoutChildren() {
        double width = this.snapSizeX(this.getWidth()), height = this.snapSizeY(this.getHeight());
        this.canvas.setWidth(width);
        this.canvas.setHeight(height);
        if (!this.dirty && width == this.drawnWidth && height == this.drawnHeight) return;
        this.dirty = false;
        this.drawnWidth = width;
        this.drawnHeight = height;
        this.draw(width, height);
    }

    private void draw(double width, double height) {
        GraphicsContext g = this.canvas.getGraphicsContext2D();
        g.clearRect(0, 0, width, height);
        double plotW = width - LEFT - RIGHT, plotH = height - TOP - BOTTOM;
        if (this.history == null || plotW <= 20 || plotH <= 20) return;
        History h = this.history;
        List<History.Bucket> buckets = h.buckets();
        // ESCALA: EL PERCENTIL 98 DE LOS MAXIMOS PARA QUE UN SOLO EXTREMO NO APLASTE LA GRAFICA. LO QUE PASE SE RECORTA ARRIBA
        double[] maxima = buckets.stream().filter(bucket -> bucket.avg() >= 0).mapToDouble(bucket -> Math.max(bucket.max(), bucket.avg())).sorted().toArray();
        double top = maxima.length == 0 ? 0 : maxima[Math.min(maxima.length - 1, (int) Math.floor(maxima.length * 0.98))];
        double averages = buckets.stream().mapToDouble(History.Bucket::avg).max().orElse(0);
        this.yMax = STEPS[STEPS.length - 1];
        for (final double step: STEPS) if (step >= Math.max(top, averages) * 1.1) {
            this.yMax = step;
            break;
        }
        g.setFont(AXIS);
        g.setTextBaseline(VPos.CENTER);
        g.setLineWidth(1);
        // REJILLA HORIZONTAL CON SUS ms
        g.setTextAlign(TextAlignment.RIGHT);
        for (int i = 0; i <= 4; i++) {
            double value = this.yMax * i / 4, y = Math.round(this.y(value, plotH)) + 0.5;
            g.setStroke(GRID);
            g.strokeLine(LEFT, y, LEFT + plotW, y);
            g.setFill(LABEL);
            g.fillText(String.format(Locale.ROOT, "%.0f ms", value), LEFT - 8, y);
        }
        // HORAS: UNA MARCA CADA DOS HORAS LOCALES Y LA MEDIANOCHE LLEVA LA FECHA
        g.setTextAlign(TextAlignment.CENTER);
        ZonedDateTime tick = Instant.ofEpochMilli(h.from()).atZone(this.zone).truncatedTo(ChronoUnit.HOURS);
        while (tick.toInstant().toEpochMilli() < h.from() || tick.getHour() % 2 != 0) tick = tick.plusHours(1);
        for (; tick.toInstant().toEpochMilli() <= h.to(); tick = tick.plusHours(2)) {
            double x = Math.round(this.x(tick.toInstant().toEpochMilli(), plotW)) + 0.5;
            g.setStroke(GRID);
            g.strokeLine(x, TOP + plotH, x, TOP + plotH + 4);
            g.setFill(LABEL);
            g.fillText(tick.getHour() == 0 ? tick.getDayOfMonth() + " " + MONTHS[tick.getMonthValue() - 1]
                    : String.format(Locale.ROOT, "%02d:00", tick.getHour()), x, TOP + plotH + 13);
        }
        if (buckets.isEmpty() && h.events().isEmpty()) {
            g.setFont(EMPTY);
            g.setFill(LABEL);
            g.fillText("Sin datos en este intervalo", LEFT + plotW / 2, TOP + plotH / 2);
            return;
        }
        double minute = Math.max(1.5, plotW * MINUTE_MS / Math.max(1, h.to() - h.from()));
        // MINUTOS SIN NINGUNA RESPUESTA: COLUMNA ROJA A TODO LO ALTO
        g.setFill(OUTAGE);
        for (final History.Bucket bucket: buckets)
            if (bucket.sent() > 0 && bucket.avg() < 0) g.fillRect(this.x(bucket.minute(), plotW), TOP, minute, plotH);
        // BANDA MINIMO-MAXIMO Y PROMEDIO POR TRAMOS CONTINUOS: UN MINUTO SIN DATOS CORTA EL TRAZO
        double[] xs = new double[buckets.size()], lows = new double[buckets.size()], highs = new double[buckets.size()],
                avgs = new double[buckets.size()];
        int run = 0;
        long previous = Long.MIN_VALUE;
        for (final History.Bucket bucket: buckets) {
            if (bucket.avg() < 0) {
                this.stroke(g, xs, lows, highs, avgs, run);
                run = 0;
                continue;
            }
            if (run > 0 && bucket.minute() - previous > MINUTE_MS * 3 / 2) {
                this.stroke(g, xs, lows, highs, avgs, run);
                run = 0;
            }
            previous = bucket.minute();
            xs[run] = this.x(bucket.minute() + MINUTE_MS / 2, plotW);
            lows[run] = this.y(bucket.min() >= 0 ? bucket.min() : bucket.avg(), plotH);
            highs[run] = this.y(bucket.max() >= 0 ? bucket.max() : bucket.avg(), plotH);
            avgs[run] = this.y(bucket.avg(), plotH);
            run++;
        }
        this.stroke(g, xs, lows, highs, avgs, run);
        // PERDIDA PARCIAL: MARCA AL PIE, ROJA DESDE EL 5 %
        for (final History.Bucket bucket: buckets) {
            if (bucket.lost() <= 0 || bucket.avg() < 0) continue;
            g.setFill(bucket.loss() >= 5 ? C_RED : C_AMBER);
            g.fillRect(this.x(bucket.minute(), plotW), TOP + plotH - LOSS_TICK, minute, LOSS_TICK);
        }
        // CARRIL SUPERIOR: PICOS (TRIANGULO AMBAR), CAMBIOS DE RUTA (ROMBO AZUL CON LINEA), CAIDAS (ROJO) Y RECUPERACIONES (VERDE)
        double lane = TOP / 2;
        for (final History.Event event: h.events()) {
            double x = this.x(event.at(), plotW);
            switch (event.kind()) {
                case LATENCY_SPIKE -> {
                    g.setFill(C_AMBER);
                    g.fillPolygon(new double[]{x - 4.5, x + 4.5, x}, new double[]{lane + 4, lane + 4, lane - 4}, 3);
                }
                case ROUTE_CHANGED -> {
                    g.setStroke(ROUTE);
                    g.setLineDashes(3, 3);
                    g.strokeLine(Math.round(x) + 0.5, TOP, Math.round(x) + 0.5, TOP + plotH);
                    g.setLineDashes((double[]) null);
                    g.setFill(C_INFO);
                    g.fillPolygon(new double[]{x - 4.5, x, x + 4.5, x}, new double[]{lane, lane - 4.5, lane, lane + 4.5}, 4);
                }
                case INTERNET_LOST, NETWORK_LOST, GATEWAY_LOST, DNS_FAILURE, PACKET_LOSS -> {
                    g.setFill(C_RED);
                    g.fillOval(x - 3.5, lane - 3.5, 7, 7);
                }
                case INTERNET_RESTORED, NETWORK_RESTORED, GATEWAY_RESTORED, DNS_RESTORED -> {
                    g.setFill(C_GREEN);
                    g.fillOval(x - 3, lane - 3, 6, 6);
                }
                case WINDOWS_ERROR -> {
                    g.setFill(C_AMBER);
                    g.fillOval(x - 3, lane - 3, 6, 6);
                }
                default -> {
                    g.setFill(LABEL);
                    g.fillOval(x - 2.5, lane - 2.5, 5, 5);
                }
            }
        }
    }

    // UN TRAMO CONTINUO ES UNA BANDA ENTRE MINIMO Y MAXIMO CON LA LINEA DEL PROMEDIO. UN SOLO MINUTO QUEDA COMO BARRA Y PUNTO
    private void stroke(GraphicsContext g, double[] xs, double[] lows, double[] highs, double[] avgs, int count) {
        if (count == 0) return;
        if (count == 1) {
            g.setStroke(BAND);
            g.setLineWidth(3);
            g.strokeLine(xs[0], lows[0], xs[0], highs[0]);
            g.setFill(LINE);
            g.fillOval(xs[0] - 2, avgs[0] - 2, 4, 4);
            g.setLineWidth(1);
            return;
        }
        double[] polygonX = new double[count * 2], polygonY = new double[count * 2];
        for (int i = 0; i < count; i++) {
            polygonX[i] = xs[i];
            polygonY[i] = highs[i];
            polygonX[count * 2 - 1 - i] = xs[i];
            polygonY[count * 2 - 1 - i] = lows[i];
        }
        g.setFill(BAND);
        g.fillPolygon(polygonX, polygonY, count * 2);
        g.setStroke(LINE);
        g.setLineWidth(1.6);
        g.strokePolyline(Arrays.copyOf(xs, count), Arrays.copyOf(avgs, count), count);
        g.setLineWidth(1);
    }

    private void point(double pointer) {
        History h = this.history;
        double plotW = this.getWidth() - LEFT - RIGHT;
        if (h == null || plotW <= 20 || pointer < LEFT || pointer > LEFT + plotW) {
            this.cursor.setVisible(false);
            this.hover.accept(null);
            return;
        }
        long at = h.from() + Math.round((pointer - LEFT) / plotW * (h.to() - h.from()));
        History.Bucket nearest = null;
        for (final History.Bucket bucket: h.buckets())
            if (Math.abs(bucket.minute() + MINUTE_MS / 2 - at) <= MINUTE_MS * 2
                    && (nearest == null || Math.abs(bucket.minute() - at) < Math.abs(nearest.minute() - at))) nearest = bucket;
        ZonedDateTime time = Instant.ofEpochMilli(nearest == null ? at : nearest.minute()).atZone(this.zone);
        String clock = String.format(Locale.ROOT, "%02d:%02d", time.getHour(), time.getMinute());
        this.hover.accept(nearest == null ? clock + " · sin datos" : nearest.avg() < 0 ? clock + " · sin respuesta"
                : String.format(Locale.ROOT, "%s · %.1f ms (%.1f a %.1f) · pérdida %.0f %%", clock, nearest.avg(),
                Math.max(0, nearest.min()), Math.max(0, nearest.max()), nearest.loss()));
        double x = Math.round(pointer) + 0.5;
        this.cursor.setStartX(x);
        this.cursor.setEndX(x);
        this.cursor.setStartY(TOP);
        this.cursor.setEndY(this.getHeight() - BOTTOM);
        this.cursor.setVisible(true);
    }

    private double x(long at, double plotW) {
        History h = this.history;
        return LEFT + (double) (at - h.from()) / Math.max(1, h.to() - h.from()) * plotW;
    }

    private double y(double value, double plotH) {
        return TOP + plotH - Math.clamp(value, 0, this.yMax) / this.yMax * plotH;
    }
}
