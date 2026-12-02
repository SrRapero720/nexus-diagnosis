package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.History;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Tarjeta Historial: latencia y eventos que guardó el escáner persistente, en ventanas de 12 horas navegables. Por
 * defecto sigue las últimas 12 horas y se recarga cada minuto mientras está a la vista.
 */
public final class HistoryPane {
    /** Duración de cada ventana del historial. */
    public static final long WINDOW_MS = 12 * 3_600_000L;
    private static final long MINUTE_MS = 60_000, REFRESH_MS = 60_000;
    private static final int EVENT_LIMIT = 200;
    // GLIFOS: HISTORIAL (history) Y FLECHAS DE NAVEGACION (chevron-left, chevron-right)
    private static final String I_HISTORY = "", I_PREVIOUS = "", I_NEXT = "";
    private static final String[] MONTHS = {"ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"};
    private static final String[] DAYS = {"lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"};

    private final VBox node;
    private final HistoryChart chart = new HistoryChart();
    private final Label range, summary;
    private final VBox events, empty;
    private final List<Node> data;
    private final Button previous = iconButton(I_PREVIOUS, "12 horas antes", this::earlier),
            next = iconButton(I_NEXT, "12 horas después", this::later), refresh = iconButton(I_REFRESH, "Actualizar", this::refresh);
    private final ZoneId zone = ZoneId.systemDefault();
    private BiConsumer<Long, Long> loader = (from, to) -> {};
    private History shown;
    // FIN DE LA VENTANA ELEGIDA. NEGATIVO SIGUE LAS ULTIMAS 12 HORAS
    private long end = -1, loadedAt;
    private boolean loading, visible;
    private String totals = "";

    /** Arma la tarjeta vacía. La primera carga llega al mostrarse la vista Herramientas. */
    public HistoryPane() {
        FxmlView view = new FxmlView("/ui/components/tools-history.fxml");
        this.range = view.node("range");
        this.range.setText("Cargando historial…");
        this.summary = view.node("summary");
        this.events = view.node("events");
        this.empty = view.node("empty");
        this.empty.getChildren().add(infoBox("Activa el escáner persistente en Configuración para guardar la latencia y los eventos"
                + " mientras NeXus trabaja en segundo plano."));
        StackPane holder = view.node("chart");
        holder.getChildren().add(this.chart);
        this.chart.hover(text -> this.summary.setText(text == null ? this.totals : text));
        FlowPane legend = view.node("legend");
        legend.getChildren().addAll(swatch("nx-legend-line", "Promedio"), swatch("nx-legend-band", "Mín. a máx."),
                swatch("nx-legend-outage", "Sin respuesta"), swatch("nx-legend-loss", "Pérdida"), mark("▲", Tone.WARN, "Pico de latencia"),
                mark("◆", Tone.INFO, "Cambio de ruta"), mark("●", Tone.BAD, "Caída"));
        this.data = List.of(holder, legend, view.node("eventsScroll"));
        this.previous.setId("history-previous");
        this.next.setId("history-next");
        this.refresh.setId("history-refresh");
        HBox navigation = new HBox(2, this.previous, this.next, this.refresh);
        navigation.setAlignment(Pos.CENTER_RIGHT);
        for (final Button button: List.of(this.previous, this.next, this.refresh)) button.getStyleClass().add("nx-history-nav");
        this.previous.setDisable(true);
        this.next.setDisable(true);
        this.node = info(card(view.root(), I_HISTORY, "Historial", null, navigation), "Latencia por minuto y eventos que registró"
                + " el escáner persistente, en ventanas de 12 horas: caídas, picos de latencia, pérdidas y cambios de ruta del"
                + " traceroute. Pasa el puntero por la gráfica para leer cada minuto.");
        this.node.setId("tools-history");
    }

    /** Nodo de la tarjeta. */
    public VBox node() {
        return this.node;
    }

    /** Fija quién carga una ventana [desde, hasta) fuera del hilo de JavaFX y responde con show. */
    public void loader(BiConsumer<Long, Long> loader) {
        this.loader = loader == null ? (from, to) -> {} : loader;
        this.loading = false;
    }

    /** Avisa si la tarjeta está a la vista y al aparecer recarga su ventana. */
    public void shown(boolean on) {
        this.visible = on;
        if (on) this.refresh();
    }

    /** Recarga las últimas 12 horas cada minuto mientras la tarjeta está a la vista y sigue lo último. */
    public void tick(long now) {
        if (this.visible && this.end < 0 && !this.loading && now - this.loadedAt >= REFRESH_MS) this.refresh();
    }

    /** Pide la ventana vigente: las últimas 12 horas o la que se eligió con las flechas. */
    public void refresh() {
        if (this.loading) return;
        long to = this.end >= 0 ? this.end : (System.currentTimeMillis() / MINUTE_MS + 1) * MINUTE_MS;
        this.loading = true;
        this.loader.accept(to - WINDOW_MS, to);
    }

    /** Muestra una ventana cargada y el intervalo total con datos. */
    public void show(History.Span span, History history) {
        this.loading = false;
        this.loadedAt = System.currentTimeMillis();
        boolean none = span.from() == 0 && span.to() == 0;
        Components.show(this.empty, none);
        for (final Node part: this.data) Components.show(part, !none);
        this.range.setText(this.format(history.from()) + " – " + this.format(history.to() - 1));
        this.previous.setDisable(none || span.from() >= history.from());
        this.next.setDisable(this.end < 0);
        this.chart.data(history);
        // RESUMEN DE LA VENTANA: PROMEDIO DE LOS MINUTOS CON RESPUESTA, PERDIDA TOTAL Y EVENTOS
        double sum = 0;
        int answered = 0, sent = 0, lost = 0;
        for (final History.Bucket bucket: history.buckets()) {
            sent += bucket.sent();
            lost += bucket.lost();
            if (bucket.avg() < 0) continue;
            sum += bucket.avg();
            answered++;
        }
        List<String> parts = new ArrayList<>(3);
        if (answered > 0) parts.add(String.format(Locale.ROOT, "Promedio %.1f ms", sum / answered));
        if (sent > 0) parts.add(String.format(Locale.ROOT, "pérdida %.1f %%", 100.0 * lost / sent));
        parts.add(history.events().size() == 1 ? "1 evento" : history.events().size() + " eventos");
        this.totals = String.join(" · ", parts);
        this.summary.setText(this.totals);
        if (this.shown == null || !this.shown.events().equals(history.events())) this.list(history.events());
        this.shown = history;
    }

    // EVENTOS DE LA VENTANA DEL MAS NUEVO AL MAS VIEJO, AGRUPADOS POR FECHA
    private void list(List<History.Event> happened) {
        List<Node> rows = new ArrayList<>();
        LocalDate day = null;
        for (int i = happened.size() - 1, listed = 0; i >= 0 && listed < EVENT_LIMIT; i--, listed++) {
            History.Event event = happened.get(i);
            ZonedDateTime at = Instant.ofEpochMilli(event.at()).atZone(this.zone);
            if (!at.toLocalDate().equals(day)) {
                day = at.toLocalDate();
                Label header = styled((DAYS[at.getDayOfWeek().getValue() - 1] + " " + at.getDayOfMonth() + " "
                        + MONTHS[at.getMonthValue() - 1]).toUpperCase(Locale.ROOT), "nx-kicker");
                header.setPadding(new Insets(rows.isEmpty() ? 0 : 6, 0, 2, 0));
                rows.add(header);
            }
            Label time = styled(String.format(Locale.ROOT, "%02d:%02d", at.getHour(), at.getMinute()), "nx-history-time");
            time.setMinWidth(44);
            Region badge = pill(event.state(), word(event.kind()), event.text());
            badge.setMinWidth(Region.USE_PREF_SIZE);
            Label text = colored(event.text(), SCALE_LABEL, Tone.SOFT);
            text.setWrapText(true);
            text.setMinWidth(0);
            text.setMinHeight(Region.USE_PREF_SIZE);
            HBox.setHgrow(text, Priority.ALWAYS);
            HBox row = new HBox(10, time, badge, text);
            row.setAlignment(Pos.CENTER_LEFT);
            row.getStyleClass().add("nx-history-event");
            rows.add(row);
        }
        if (happened.size() > EVENT_LIMIT) rows.add(hint("Se muestran los " + EVENT_LIMIT + " eventos más recientes de " + happened.size() + "."));
        if (happened.isEmpty()) rows.add(hint("Sin eventos en este intervalo."));
        this.events.getChildren().setAll(rows);
    }

    private void earlier() {
        if (this.shown == null) return;
        this.end = this.shown.from();
        this.refresh();
    }

    private void later() {
        if (this.shown == null || this.end < 0) return;
        this.end = this.shown.to() + WINDOW_MS >= System.currentTimeMillis() ? -1 : this.shown.to() + WINDOW_MS;
        this.refresh();
    }

    private String format(long at) {
        ZonedDateTime time = Instant.ofEpochMilli(at).atZone(this.zone);
        return String.format(Locale.ROOT, "%d %s %02d:%02d", time.getDayOfMonth(), MONTHS[time.getMonthValue() - 1], time.getHour(), time.getMinute());
    }

    // UTILITY

    // ETIQUETA CORTA DE CADA CLASE DE EVENTO PARA SU PILDORA
    private static String word(History.Kind kind) {
        return switch (kind) {
            case INTERNET_LOST -> "Sin internet";
            case INTERNET_RESTORED -> "Internet";
            case GATEWAY_LOST -> "Puerta caída";
            case GATEWAY_RESTORED -> "Puerta";
            case NETWORK_LOST -> "Sin red";
            case NETWORK_RESTORED -> "Red";
            case ADAPTER_CHANGED -> "Adaptador";
            case IP_CHANGED -> "Cambio de IP";
            case GATEWAY_CHANGED -> "Puerta nueva";
            case DNS_FAILURE -> "Falla DNS";
            case DNS_RESTORED -> "DNS";
            case LATENCY_SPIKE -> "Pico";
            case PACKET_LOSS -> "Pérdida";
            case ROUTE_CHANGED -> "Ruta";
            case WINDOWS_ERROR -> "Windows";
            case SCANNER_STARTED -> "Inicio";
            case SCANNER_STOPPED -> "Pausa";
        };
    }

    private static HBox swatch(String style, String text) {
        Region sample = new Region();
        sample.getStyleClass().addAll("nx-legend", style);
        HBox item = new HBox(6, sample, styled(text, "nx-micro"));
        item.setAlignment(Pos.CENTER_LEFT);
        return item;
    }

    private static HBox mark(String symbol, Tone tone, String text) {
        HBox item = new HBox(6, colored(symbol, SCALE_MICRO, tone), styled(text, "nx-micro"));
        item.setAlignment(Pos.CENTER_LEFT);
        return item;
    }
}
