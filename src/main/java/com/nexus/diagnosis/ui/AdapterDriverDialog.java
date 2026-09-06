package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.win.AdapterDriver;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.util.StringConverter;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

import static com.nexus.diagnosis.ui.Fluent.*;

// LOS CONTROLES NACEN DE LOS METADATOS DEL DRIVER; LA CAPTURA Y APLICACIÓN OCURREN FUERA DEL HILO DE UI.
final class AdapterDriverDialog {
    private static final DateTimeFormatter CAPTURE_TIME = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private AdapterDriverDialog() {}

    static void settings(StackPane owner, AdapterDriver.Snapshot snapshot, Consumer<AdapterDriver.Edit> onApply,
                         Runnable onClose) {
        TextField filter = new TextField();
        filter.setId("adapter-driver-settings-filter");
        filter.setPromptText("Buscar ajuste del controlador");
        VBox rows = new VBox(8);
        List<SettingField> fields = new ArrayList<>();
        for (AdapterDriver.Setting setting: snapshot.settings()) {
            SettingField field = new SettingField(setting);
            fields.add(field);
            rows.getChildren().add(field.row);
        }
        Label empty = styled(fields.isEmpty() ? "El controlador no publica ajustes disponibles."
                : "No hay ajustes que coincidan con la búsqueda.", "nx-sub");
        empty.setWrapText(true);
        empty.setVisible(fields.isEmpty());
        empty.managedProperty().bind(empty.visibleProperty());
        rows.getChildren().add(empty);
        filter.textProperty().addListener((o, before, after) -> {
            String search = after.strip().toLowerCase(Locale.ROOT);
            boolean visible = false;
            for (SettingField field: fields) {
                boolean match = (field.setting.label() + ' ' + field.setting.key() + ' ' + field.setting.note())
                        .toLowerCase(Locale.ROOT).contains(search);
                field.row.setVisible(match);
                visible |= match;
            }
            empty.setVisible(!visible);
        });
        ScrollPane scroll = new ScrollPane(rows);
        scroll.setId("adapter-driver-settings-scroll");
        scroll.setFitToWidth(true);
        scroll.setMinSize(0, 0);
        scroll.getStyleClass().add("nx-edge-scroll");
        VBox.setVgrow(scroll, Priority.ALWAYS);
        CheckBox restart = new CheckBox("Reiniciar el adaptador al aplicar");
        restart.setId("adapter-driver-restart");
        restart.setSelected(true);
        Label restartNote = styled("Reiniciar el adaptador interrumpe temporalmente la conexión.", "nx-sub");
        restartNote.setWrapText(true);
        restartNote.setMinHeight(Region.USE_PREF_SIZE);
        Label error = colored("", SCALE_LABEL, RED);
        error.setId("adapter-driver-settings-error");
        error.setWrapText(true);
        error.setMinHeight(Region.USE_PREF_SIZE);
        error.visibleProperty().bind(error.textProperty().isNotEmpty());
        error.managedProperty().bind(error.visibleProperty());
        Button apply = button("Aplicar ajustes", null, true);
        apply.setId("adapter-driver-settings-apply");
        apply.setDisable(true);
        Runnable edited = () -> apply.setDisable(fields.stream().noneMatch(SettingField::changed));
        for (SettingField field: fields) field.onEdit = edited;
        Button cancel = button("Cancelar", null, false);
        cancel.setId("adapter-driver-settings-cancel");
        VBox body = new VBox(10, filter, scroll);
        if (!snapshot.notes().isEmpty()) {
            Label notes = styled(String.join("\n", snapshot.notes()), "nx-sub");
            notes.setWrapText(true);
            notes.setMinHeight(Region.USE_PREF_SIZE);
            rows.getChildren().add(notes);
        }
        body.getChildren().addAll(restart, restartNote, error);
        VBox panel = dialogPanel(I_SETTING, "Ajustes del adaptador", snapshot.name()
                + " · Opciones publicadas por el controlador; sólo se aplican los valores modificados.",
                body, cancel, apply);
        panel.setId("adapter-driver-settings-popup");
        Runnable dismiss = popup(owner, panel, 820, 760, onClose);
        cancel.setOnAction(event -> dismiss.run());
        apply.setOnAction(event -> {
            List<AdapterDriver.Change> changes = new ArrayList<>();
            for (SettingField field: fields) if (field.changed())
                changes.add(new AdapterDriver.Change(field.setting.key(), field.setting.values(), field.values.get()));
            AdapterDriver.Edit edit = new AdapterDriver.Edit(snapshot.target(), snapshot.deviceId(), changes,
                    restart.isSelected());
            String problem = AdapterDriver.validate(edit, snapshot);
            if (!problem.isBlank()) {
                error.setText(problem);
                return;
            }
            dismiss.run();
            onApply.accept(edit);
        });
        filter.requestFocus();
    }

    static void report(StackPane owner, AdapterDriver.Snapshot snapshot, Runnable onClose) {
        List<AdapterDriver.Value> captured = new ArrayList<>(snapshot.values());
        for (int i = 0; i < snapshot.notes().size(); i++)
            captured.add(new AdapterDriver.Value("Captura", "Observación " + (i + 1), "Aviso", snapshot.notes().get(i)));
        FilteredList<AdapterDriver.Value> filtered = new FilteredList<>(FXCollections.observableArrayList(captured));
        SortedList<AdapterDriver.Value> sorted = new SortedList<>(filtered);
        TableView<AdapterDriver.Value> table = new TableView<>(sorted);
        table.setId("adapter-driver-report-table");
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setFixedCellSize(32);
        table.setMinSize(0, 120);
        table.setPlaceholder(styled("Sin valores que mostrar.", "nx-sub"));
        sorted.comparatorProperty().bind(table.comparatorProperty());
        table.getColumns().add(column("Origen", 180, AdapterDriver.Value::section));
        table.getColumns().add(column("Propiedad", 220, AdapterDriver.Value::name));
        table.getColumns().add(column("Tipo", 110, AdapterDriver.Value::type));
        table.getColumns().add(column("Valor", 370, AdapterDriver.Value::value));
        VBox.setVgrow(table, Priority.ALWAYS);
        TextField filter = new TextField();
        filter.setId("adapter-driver-report-filter");
        filter.setPromptText("Filtrar por origen, propiedad, tipo o valor");
        filter.setMinWidth(0);
        HBox.setHgrow(filter, Priority.ALWAYS);
        Label count = styled(captured.size() + " valores", "nx-sub");
        count.setMinWidth(Region.USE_PREF_SIZE);
        filter.textProperty().addListener((o, before, after) -> {
            String search = after.strip().toLowerCase(Locale.ROOT);
            filtered.setPredicate(value -> (display(value.section()) + '\n' + display(value.name()) + '\n'
                    + display(value.type()) + '\n' + display(value.value())).toLowerCase(Locale.ROOT).contains(search));
            count.setText(filtered.size() + " / " + captured.size() + " valores");
        });
        HBox search = new HBox(10, filter, count);
        search.setAlignment(Pos.CENTER_LEFT);
        TextArea detail = new TextArea();
        detail.setId("adapter-driver-report-detail");
        detail.setEditable(false);
        detail.setWrapText(true);
        detail.setPromptText("Selecciona una propiedad para consultar y copiar el valor completo.");
        detail.setPrefRowCount(3);
        detail.setMinHeight(70);
        detail.setMaxHeight(110);
        Button copy = button("Copiar valor", null, false);
        copy.setId("adapter-driver-report-copy");
        copy.setDisable(true);
        table.getSelectionModel().selectedItemProperty().addListener((o, before, selected) -> {
            detail.setText(selected == null ? "" : display(selected.value()));
            copy.setDisable(selected == null);
        });
        copy.setOnAction(event -> {
            AdapterDriver.Value selected = table.getSelectionModel().getSelectedItem();
            if (selected == null) return;
            ClipboardContent content = new ClipboardContent();
            content.putString(selected.value() == null ? "(nulo)" : selected.value());
            Clipboard.getSystemClipboard().setContent(content);
        });
        Button close = button("Cerrar", null, false);
        close.setId("adapter-driver-report-close");
        VBox body = new VBox(10, search, table, detail);
        VBox panel = dialogPanel(I_STREAM, "Informe del adaptador", snapshot.name() + " · Captura "
                + CAPTURE_TIME.format(Instant.ofEpochMilli(snapshot.capturedAt())), body, copy, close);
        panel.setId("adapter-driver-report-popup");
        Runnable dismiss = popup(owner, panel, 1100, 760, onClose);
        close.setOnAction(event -> dismiss.run());
        filter.requestFocus();
    }

    private static TableColumn<AdapterDriver.Value, String> column(String title, double width,
                                                                  Function<AdapterDriver.Value, String> value) {
        TableColumn<AdapterDriver.Value, String> column = new TableColumn<>(title);
        column.setPrefWidth(width);
        column.setMinWidth(65);
        column.setCellValueFactory(cell -> new ReadOnlyStringWrapper(display(value.apply(cell.getValue()))));
        column.setCellFactory(ignored -> new TableCell<>() {
            @Override protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty ? null : item);
                setTooltip(empty || item == null ? null : new Tooltip(item));
            }
        });
        return column;
    }

    private static String display(String value) {
        return value == null ? "(nulo)" : value.isEmpty() ? "(vacío)" : value;
    }

    private static final class SettingField {
        final AdapterDriver.Setting setting;
        final GridPane row = new GridPane();
        final Supplier<List<String>> values;
        Runnable onEdit = () -> {};

        SettingField(AdapterDriver.Setting setting) {
            this.setting = setting;
            Label title = styled(setting.label().isBlank() ? setting.key() : setting.label(), "nx-body");
            title.setWrapText(true);
            title.setMinWidth(0);
            title.setMaxWidth(Double.MAX_VALUE);
            title.setMinHeight(Region.USE_PREF_SIZE);
            title.setTooltip(new Tooltip(setting.key()));
            HBox heading = new HBox(8, title);
            heading.setAlignment(Pos.CENTER_LEFT);
            heading.setMinWidth(0);
            VBox caption = new VBox(4, heading);
            caption.setMinWidth(0);
            String limits = setting.kind() == AdapterDriver.Kind.NUMBER && setting.min() != null && setting.max() != null
                    ? "Rango " + setting.min() + " a "
                    + setting.max() + (setting.step() == null ? "" : " · paso " + setting.step())
                    : setting.kind() == AdapterDriver.Kind.TEXT && setting.maxLength() != null
                    ? "Hasta " + setting.maxLength() + " caracteres" : "";
            if (setting.kind() == AdapterDriver.Kind.TEXT) {
                if (!setting.optional()) limits += (limits.isEmpty() ? "" : " · ") + "No puede quedar vacío";
                if (setting.uppercase()) limits += (limits.isEmpty() ? "" : " · ") + "Sólo mayúsculas";
            }
            String note = (setting.note() == null ? "" : setting.note())
                    + (limits.isEmpty() ? "" : (setting.note() == null || setting.note().isBlank() ? "" : "\n") + limits);
            if (!note.isBlank()) {
                Label help = styled(note, "nx-sub");
                help.setId("adapter-driver-setting-help");
                help.setUserData(setting.key());
                help.setWrapText(true);
                help.setMinHeight(Region.USE_PREF_SIZE);
                caption.getChildren().add(help);
            }
            Node editor;
            if (setting.kind() == AdapterDriver.Kind.CHOICE && setting.values().size() == 1
                    && !setting.choices().isEmpty()) {
                ComboBox<AdapterDriver.Choice> choice = new ComboBox<>(FXCollections.observableArrayList(setting.choices()));
                choice.setConverter(new StringConverter<>() {
                    @Override public String toString(AdapterDriver.Choice item) {
                        return item == null ? "" : item.label();
                    }
                    @Override public AdapterDriver.Choice fromString(String text) { return null; }
                });
                String current = setting.values().getFirst();
                AdapterDriver.Choice selected = setting.choices().stream()
                        .filter(item -> item.value().equals(current)).findFirst()
                        .orElse(new AdapterDriver.Choice(current, current + " (actual)"));
                choice.setValue(selected);
                choice.setMaxWidth(Double.MAX_VALUE);
                choice.setMinWidth(0);
                choice.valueProperty().addListener((o, before, after) -> onEdit.run());
                values = () -> choice.getValue() == null ? List.of() : List.of(choice.getValue().value());
                editor = choice;
            } else if ((setting.kind() == AdapterDriver.Kind.NUMBER && setting.min() != null && setting.max() != null
                    && setting.min() <= setting.max() && setting.step() != null && setting.step() > 0
                    || setting.kind() == AdapterDriver.Kind.TEXT && setting.maxLength() != null && setting.maxLength() > 0)
                    && setting.values().size() == 1) {
                TextField field = new TextField(setting.values().getFirst());
                field.setMinWidth(0);
                field.setMaxWidth(Double.MAX_VALUE);
                field.setAccessibleText(setting.label());
                field.textProperty().addListener((o, before, after) -> onEdit.run());
                values = () -> List.of(field.getText());
                editor = field;
            } else {
                TextField current = new TextField(setting.values().isEmpty() ? "(sin valor)"
                        : String.join(" · ", setting.values()));
                current.setEditable(false);
                current.setMinWidth(0);
                current.setTooltip(new Tooltip("Sólo lectura\n" + current.getText()));
                Label readOnly = badge("Sólo lectura", BadgeVariant.AMBER);
                readOnly.setId("adapter-driver-readonly");
                readOnly.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
                heading.getChildren().add(readOnly);
                values = setting::values;
                editor = current;
            }
            editor.setId("adapter-driver-setting");
            editor.setUserData(setting.key());
            row.setHgap(16);
            row.setAlignment(Pos.CENTER_LEFT);
            row.setMinWidth(0);
            row.getStyleClass().add("adapter-driver-setting-row");
            ColumnConstraints left = new ColumnConstraints();
            left.setPercentWidth(50);
            ColumnConstraints right = new ColumnConstraints();
            right.setPercentWidth(50);
            row.getColumnConstraints().setAll(left, right);
            row.add(caption, 0, 0);
            row.add(editor, 1, 0);
            GridPane.setHgrow(editor, Priority.ALWAYS);
            row.managedProperty().bind(row.visibleProperty());
        }

        boolean changed() { return !setting.values().equals(values.get()); }
    }
}
