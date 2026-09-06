package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.EventLog;
import com.nexus.diagnosis.data.EventLog.Entry;
import com.nexus.diagnosis.report.State;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.layout.*;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Consumer;

import static com.nexus.diagnosis.ui.Fluent.*;

// PANEL DE HISTORIAL SUPERPUESTO DENTRO DE LA ESCENA PRINCIPAL, CON FILAS VIRTUALIZADAS.
final class EventLogView {
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("dd/MM/yyyy · HH:mm:ss")
            .withZone(ZoneId.systemDefault());
    private final ObservableList<Entry> entries = FXCollections.observableArrayList();
    private final ListView<Entry> list = new ListView<>(entries);
    private final Label count = styled("", "nx-sub");
    private final Label status = styled("", "nx-sub");
    private final Label errors = styled("0 errores", "nx-state-badge");
    private final Label warnings = styled("0 avisos", "nx-state-badge");
    private final Label resolved = styled("0 resueltos", "nx-state-badge");
    private final Runnable dismiss;
    private long revision = -1;
    private boolean showing = true;

    EventLogView(StackPane root, Consumer<Button> export) {
        Button save = iconButton(I_SAVE, "Guardar reporte en PDF", () -> {});
        save.setId("report-button");
        save.setOnAction(event -> export.accept(save));
        Button close = button("Cerrar", null, false);
        close.setId("event-log-close");
        Label heading = styled("Registro de eventos", "nx-card-title-lg");
        HBox title = new HBox(12, iconChip(I_STREAM), heading, hgrow(), save, close);
        title.setAlignment(Pos.CENTER_LEFT);
        Label subtitle = styled("Cambios de conexión, incidencias y recuperaciones. Los síntomas relacionados se reúnen en un solo evento.", "nx-sub");
        subtitle.setWrapText(true);
        subtitle.setMinHeight(Region.USE_PREF_SIZE);
        badgeState(errors, State.BAD);
        badgeState(warnings, State.AMBER);
        badgeState(resolved, State.GOOD);
        HBox legend = new HBox(8, errors, warnings, resolved);
        legend.setAlignment(Pos.CENTER_LEFT);
        VBox empty = new VBox(12, icon(I_STREAM, 32, ACCENT_300), styled("Todavía no hay eventos", "nx-card-title"),
                styled("Los cambios aparecerán aquí durante el diagnóstico.", "nx-sub"));
        empty.setAlignment(Pos.CENTER);
        list.setPlaceholder(empty);
        list.setId("event-log-list");
        list.getStyleClass().add("nx-event-list");
        list.setCellFactory(ignored -> new EventCell());
        list.setMinHeight(90);
        VBox.setVgrow(list, Priority.ALWAYS);
        count.setWrapText(true);
        count.setMinHeight(Region.USE_PREF_SIZE);
        status.setWrapText(true);
        status.setMinHeight(Region.USE_PREF_SIZE);
        VBox card = new VBox(14, title, subtitle, legend, list, count, status);
        card.getStyleClass().addAll("nx-card", "nx-dialog");
        card.setId("event-log-dialog");
        dismiss = popup(root, card, 900, 660, () -> showing = false);
        card.getParent().setId("event-log-overlay");
        close.setOnAction(event -> dismiss.run());
        close.requestFocus();
    }

    boolean showing() {
        return showing;
    }

    void refresh(EventLog log, boolean paused) {
        status.setText(paused ? "Diagnóstico en pausa. Se conserva el historial; no se asumen recuperaciones."
                : "En vivo · Los eventos se marcan como resueltos tras confirmarlos con las sondas afectadas.");
        if (revision == log.revision()) return;
        revision = log.revision();
        List<Entry> updated = log.entries();
        // CONSERVA LA POSICIÓN DE LAS FILAS QUE SOLO CAMBIAN SUS CONTADORES.
        for (int i = 0; i < updated.size(); i++) {
            Entry entry = updated.get(i);
            if (i < entries.size() && entries.get(i).id() == entry.id()) {
                if (!entries.get(i).equals(entry)) entries.set(i, entry);
            } else {
                entries.removeIf(old -> old.id() == entry.id());
                entries.add(i, entry);
            }
        }
        if (entries.size() > updated.size()) entries.remove(updated.size(), entries.size());
        long bad = updated.stream().filter(entry -> entry.state() == State.BAD).count();
        long warn = updated.stream().filter(entry -> entry.state() == State.AMBER).count();
        long good = updated.stream().filter(entry -> entry.state() == State.GOOD).count();
        errors.setText(bad + (bad == 1 ? " error" : " errores"));
        warnings.setText(warn + (warn == 1 ? " aviso" : " avisos"));
        resolved.setText(good + (good == 1 ? " resuelto" : " resueltos"));
        count.setText(updated.size() + " eventos · Más recientes primero · Últimos " + EventLog.LIMIT + " de esta sesión");
    }

    private static final class EventCell extends ListCell<Entry> {
        @Override
        protected void updateItem(Entry entry, boolean empty) {
            super.updateItem(entry, empty);
            setText(null);
            if (empty || entry == null) {
                setGraphic(null);
                return;
            }
            String kind = switch (entry.state()) {
                case BAD -> "ERROR";
                case AMBER -> "AVISO";
                case GOOD -> "RESUELTO";
                default -> "EVENTO";
            };
            Label badge = styled(kind, "nx-state-badge");
            badge.setGraphic(statusIcon(entry.state(), kind));
            badgeState(badge, entry.state());
            Label date = styled("#" + entry.id() + " · " + DATE.format(Instant.ofEpochMilli(entry.at())), "nx-event-date");
            HBox meta = new HBox(10, badge, date);
            meta.setAlignment(Pos.CENTER_LEFT);
            Label title = styled(entry.title(), "nx-value-title");
            title.setWrapText(true);
            Label detail = styled(entry.detail(), "nx-sub");
            detail.setWrapText(true);
            String grouped = entry.symptoms() > 1 ? entry.symptoms() + " señales agrupadas · " : "";
            Label state = styled(grouped + (entry.active() ? "En seguimiento · Última evidencia " + DATE.format(Instant.ofEpochMilli(entry.updatedAt()))
                    : entry.state() == State.GOOD ? "Recuperación confirmada" : "Observación finalizada"), "nx-event-date");
            state.setWrapText(true);
            VBox row = new VBox(9, meta, title, detail, state);
            row.getStyleClass().addAll("nx-event-row", stateSurfaceClass(entry.state()));
            row.prefWidthProperty().bind(widthProperty().subtract(20));
            row.setMaxWidth(Region.USE_PREF_SIZE);
            setGraphic(row);
        }
    }
}
