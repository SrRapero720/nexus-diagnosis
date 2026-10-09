package mx.nexus.diagnosis.ui.dialogs;

import mx.nexus.diagnosis.ui.components.FxmlView;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import java.time.format.DateTimeFormatter;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.List;
import java.util.Locale;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.Node;
import javafx.util.StringConverter;

import static mx.nexus.diagnosis.ui.components.Components.*;

// LOS CONTROLES NACEN DE LOS METADATOS DEL DRIVER; LA CAPTURA Y APLICACIÓN OCURREN FUERA DEL HILO DE UI.
public final class AdapterDriverDialog {
    private static final DateTimeFormatter CAPTURE_TIME = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private AdapterDriverDialog() {}

    public static void settings(StackPane owner, AdapterDriver.Snapshot snapshot, Consumer<AdapterDriver.Edit> onApply,
                                Runnable onClose) {
        // CUERPO: FILTRO, OPCIONES DEL CONTROLADOR Y REINICIO
        FxmlView view = new FxmlView("/ui/dialogs/adapter-settings.fxml");
        TextField filter = view.node("filter");
        VBox rows = view.node("rows");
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
        CheckBox restart = view.node("restart");
        Label error = view.node("error");
        error.visibleProperty().bind(error.textProperty().isNotEmpty());
        error.managedProperty().bind(error.visibleProperty());
        Button apply = button("Aplicar ajustes", null, true);
        apply.setId("adapter-driver-settings-apply");
        apply.setDisable(true);
        Runnable edited = () -> apply.setDisable(fields.stream().noneMatch(SettingField::changed));
        for (SettingField field: fields) field.onEdit = edited;
        Button cancel = button("Cancelar", null, false);
        cancel.setId("adapter-driver-settings-cancel");
        // CABECERA Y ACCIONES DEL DIÁLOGO
        if (!snapshot.notes().isEmpty()) {
            Label notes = styled(String.join("\n", snapshot.notes()), "nx-sub");
            notes.setWrapText(true);
            notes.setMinHeight(Region.USE_PREF_SIZE);
            rows.getChildren().add(notes);
        }
        VBox panel = dialogPanel(I_SETTING, "Ajustes del adaptador", snapshot.name()
                + " · Opciones publicadas por el controlador; sólo se aplican los valores modificados.",
                view.root(), cancel, apply);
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

    public static void report(StackPane owner, AdapterDriver.Snapshot snapshot, Runnable onClose) {
        // CUERPO: CAPTURA FILTRABLE CON FILAS VIRTUALIZADAS
        FxmlView view = new FxmlView("/ui/dialogs/adapter-report.fxml");
        List<AdapterDriver.Value> captured = new ArrayList<>(snapshot.values());
        for (int i = 0; i < snapshot.notes().size(); i++)
            captured.add(new AdapterDriver.Value("Captura", "Observación " + (i + 1), "Aviso", snapshot.notes().get(i)));
        FilteredList<AdapterDriver.Value> filtered = new FilteredList<>(FXCollections.observableArrayList(captured));
        SortedList<AdapterDriver.Value> sorted = new SortedList<>(filtered);
        TableView<AdapterDriver.Value> table = view.node("table");
        table.setItems(sorted);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        sorted.comparatorProperty().bind(table.comparatorProperty());
        table.getColumns().add(column("Origen", 180, AdapterDriver.Value::section));
        table.getColumns().add(column("Propiedad", 220, AdapterDriver.Value::name));
        table.getColumns().add(column("Tipo", 110, AdapterDriver.Value::type));
        table.getColumns().add(column("Valor", 370, AdapterDriver.Value::value));
        TextField filter = view.node("filter");
        Label count = view.node("count");
        count.setText(captured.size() + " valores");
        filter.textProperty().addListener((o, before, after) -> {
            String search = after.strip().toLowerCase(Locale.ROOT);
            filtered.setPredicate(value -> (display(value.section()) + '\n' + display(value.name()) + '\n'
                    + display(value.type()) + '\n' + display(value.value())).toLowerCase(Locale.ROOT).contains(search));
            count.setText(filtered.size() + " / " + captured.size() + " valores");
        });
        TextArea detail = view.node("detail");

        // CABECERA Y ACCIONES DEL DIÁLOGO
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
        VBox panel = dialogPanel(I_STREAM, "Informe del adaptador", snapshot.name() + " · Captura "
                + CAPTURE_TIME.format(Instant.ofEpochMilli(snapshot.capturedAt())), view.root(), copy, close);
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
            private final Tooltip tip = tooltip();
            @Override protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty ? null : item);
                tip.setText(empty || item == null ? "" : item);
                setTooltip(empty || item == null ? null : tip);
            }
        });
        return column;
    }

    private static String display(String value) {
        return value == null ? "(nulo)" : value.isEmpty() ? "(vacío)" : value;
    }

    private static final class SettingField {
        final AdapterDriver.Setting setting;
        final GridPane row;
        final Supplier<List<String>> values;
        Runnable onEdit = () -> {};

        SettingField(AdapterDriver.Setting setting) {
            this.setting = setting;
            FxmlView view = new FxmlView("/ui/components/adapter-setting-row.fxml");
            row = view.root();
            Label title = view.node("title");
            title.setText(setting.label().isBlank() ? setting.key() : setting.label());
            title.setTooltip(tooltip(setting.key()));
            HBox heading = view.node("heading");
            VBox caption = view.node("caption");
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
                current.setTooltip(tooltip("Sólo lectura\n" + current.getText()));
                Label readOnly = badge("Sólo lectura", BadgeVariant.AMBER);
                readOnly.setId("adapter-driver-readonly");
                readOnly.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
                heading.getChildren().add(readOnly);
                values = setting::values;
                editor = current;
            }
            editor.setId("adapter-driver-setting");
            editor.setUserData(setting.key());
            row.add(editor, 1, 0);
            GridPane.setHgrow(editor, Priority.ALWAYS);
            row.managedProperty().bind(row.visibleProperty());
        }

        boolean changed() { return !setting.values().equals(values.get()); }
    }
}
