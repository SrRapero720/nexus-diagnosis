package mx.nexus.diagnosis.ui.dialogs;

import mx.nexus.diagnosis.backend.result.EventLog;
import mx.nexus.diagnosis.backend.result.EventLog.Entry;
import mx.nexus.diagnosis.report.State;
import mx.nexus.diagnosis.ui.components.FxmlView;
import java.time.format.DateTimeFormatter;
import java.time.Instant;
import java.time.ZoneId;
import java.util.function.Consumer;
import java.util.List;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.layout.*;

import static mx.nexus.diagnosis.ui.components.Components.*;

// PANEL DE HISTORIAL SUPERPUESTO DENTRO DE LA ESCENA PRINCIPAL, CON FILAS VIRTUALIZADAS.
public final class EventLogDialog {
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("dd/MM/yyyy · HH:mm:ss")
            .withZone(ZoneId.systemDefault());
    private final ObservableList<Entry> entries = FXCollections.observableArrayList();
    private final ListView<Entry> list;
    private final Label count;
    private final Label status;
    private final Label errors;
    private final Label warnings;
    private final Label resolved;
    private final Runnable dismiss;
    private long revision = -1;
    private boolean showing = true;

    public EventLogDialog(StackPane root, Consumer<Button> export) {
        // CABECERA Y ACCIONES DEL DIÁLOGO
        Button save = iconButton(I_SAVE, "Guardar reporte en PDF", () -> {});
        save.setId("report-button");
        save.setOnAction(event -> export.accept(save));
        Button close = button("Cerrar", null, false);
        close.setId("event-log-close");

        // CUERPO: RESUMEN E HISTORIAL VIRTUALIZADO
        FxmlView view = new FxmlView("/ui/dialogs/event-log.fxml");
        errors = view.node("errors");
        warnings = view.node("warnings");
        resolved = view.node("resolved");
        count = view.node("count");
        status = view.node("status");
        list = view.node("list");
        list.setItems(entries);
        list.setCellFactory(ignored -> new EventCell());
        badgeState(errors, State.BAD);
        badgeState(warnings, State.AMBER);
        badgeState(resolved, State.GOOD);
        VBox panel = dialogPanel(I_STREAM, "Registro de eventos",
                "Cambios de conexión, incidencias y recuperaciones. Los síntomas relacionados se reúnen en un solo evento.",
                view.root(), save, close);
        panel.setId("event-log-dialog");
        dismiss = popup(root, panel, 900, 660, () -> showing = false);
        panel.getParent().setId("event-log-overlay");
        close.setOnAction(event -> dismiss.run());
        close.requestFocus();
    }

    public boolean showing() {
        return showing;
    }

    public void refresh(EventLog log, boolean paused) {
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

    // CELDAS REUTILIZABLES: ACTUALIZAR UN EVENTO NO RECONSTRUYE SU ÁRBOL DE NODOS.
    private static final class EventCell extends ListCell<Entry> {
        private final VBox row;
        private final Label badge;
        private final Label date;
        private final Label title;
        private final Label detail;
        private final Label state;
        private final Label stateIcon = glyph(stateGlyph(State.NEUTRAL), 18);

        EventCell() {
            FxmlView view = new FxmlView("/ui/components/event-row.fxml");
            row = view.root();
            badge = view.node("badge");
            date = view.node("date");
            title = view.node("title");
            detail = view.node("detail");
            state = view.node("state");
            badge.setGraphic(stateIcon);
            row.prefWidthProperty().bind(widthProperty().subtract(20));
        }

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
            badge.setText(kind);
            badgeState(badge, entry.state());
            stateIcon.setText(stateGlyph(entry.state()));
            stateIcon.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
            stateIcon.getStyleClass().add(stateClass(entry.state()));
            date.setText("#" + entry.id() + " · " + DATE.format(Instant.ofEpochMilli(entry.at())));
            title.setText(entry.title());
            detail.setText(entry.detail());
            String grouped = entry.symptoms() > 1 ? entry.symptoms() + " señales agrupadas · " : "";
            state.setText(grouped + (entry.active() ? "En seguimiento · Última evidencia " + DATE.format(Instant.ofEpochMilli(entry.updatedAt()))
                    : entry.state() == State.GOOD ? "Recuperación confirmada" : "Observación finalizada"));
            row.getStyleClass().removeAll("nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral");
            row.getStyleClass().add(stateSurfaceClass(entry.state()));
            setGraphic(row);
        }
    }
}
