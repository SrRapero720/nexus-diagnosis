package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.backend.HotVisor;
import mx.nexus.diagnosis.backend.Text;
import java.util.ArrayList;
import java.util.List;
import javafx.beans.property.DoubleProperty;
import javafx.beans.property.SimpleDoubleProperty;
import javafx.css.PseudoClass;
import javafx.scene.Node;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Barras de latencia añadida por salto; actualiza solo los nodos cuyo valor cambió entre rondas. */
public final class HotVisorPane extends VBox {
    private static final PseudoClass PEAK = PseudoClass.getPseudoClass("peak");
    private static final String SILENT_TIP = "Este salto no responde a ping directo. Muchos routers limitan o ignoran ICMP "
            + "al tráfico que no cruza por ellos; no es prueba de una falla.";

    private record Key(int leg, String label, int n, String ip) {}

    private final List<Key> keys = new ArrayList<>();
    private final List<Entry> entries = new ArrayList<>();
    private String hint;

    /** Color de la barra: del acento morado al rojo según la proporción de impacto (0 a 1). */
    public static Color heat(double ratio) {
        return C_ACCENT.interpolate(C_RED, Math.max(0, Math.min(1, ratio)));
    }

    public HotVisorPane() {
        setMinWidth(0);
    }

    /** Sustituye las filas por un mensaje; no hace nada si ya se muestra. */
    public void hint(String text) {
        if (text.equals(hint)) return;
        hint = text;
        keys.clear();
        entries.clear();
        getChildren().setAll(Components.hint(text));
    }

    /** Actualiza las filas; solo reconstruye cuando cambian los saltos medidos. */
    public void update(List<HotVisor.Row> rows) {
        List<Key> next = new ArrayList<>(rows.size());
        for (HotVisor.Row row: rows) {
            HotVisor.Target target = row.target();
            next.add(new Key(target.leg(), target.label(), target.n(), target.ip()));
        }
        if (hint != null || !next.equals(keys)) {
            hint = null;
            keys.clear();
            keys.addAll(next);
            entries.clear();
            List<Node> nodes = new ArrayList<>();
            String label = null;
            for (HotVisor.Row row: rows) {
                HotVisor.Target target = row.target();
                if (!target.label().isEmpty() && !target.label().equals(label)) {
                    Label header = colored(target.label(), SCALE_LABEL, ACCENT_300);
                    header.getStyleClass().add("nx-bold");
                    header.setPadding(new Insets(10, 0, 4, 2));
                    nodes.add(header);
                }
                label = target.label();
                Entry entry = new Entry(target);
                entries.add(entry);
                nodes.add(entry.row);
            }
            getChildren().setAll(nodes);
        }
        for (int index = 0; index < rows.size(); index++) entries.get(index).apply(rows.get(index));
    }

    private static final class Entry {
        final HBox row;
        private final Label added = new Label(), mean = new Label();
        private final Region bar = new Region();
        private final StackPane track = new StackPane(bar);
        private final Label warn = icon(I_WARN, 16, AMBER);
        private final DoubleProperty ratio = new SimpleDoubleProperty();
        private String addedText = "", meanText = "", color = "";
        private boolean silent, peak, first = true;

        Entry(HotVisor.Target target) {
            Label num = colored(Integer.toString(target.n()), SCALE_LABEL, ACCENT_300);
            num.setMinWidth(36);
            num.setAlignment(Pos.CENTER_RIGHT);
            num.getStyleClass().add("nx-bold");
            VBox names = new VBox(copyCell(target.ip(), SCALE_LABEL, TEXT));
            if (!target.host().isBlank()) names.getChildren().add(styled(target.host(), "nx-sub"));
            names.setMinWidth(0);
            HBox.setHgrow(names, Priority.ALWAYS);
            track.getStyleClass().add("nx-hot-track");
            track.setMinWidth(60);
            track.setPrefWidth(150);
            track.setMaxWidth(260);
            bar.getStyleClass().add("nx-hot-bar");
            StackPane.setAlignment(bar, Pos.CENTER_LEFT);
            bar.maxWidthProperty().bind(track.widthProperty().multiply(ratio));
            Tooltip.install(warn, tooltip(SILENT_TIP));
            warn.setAccessibleText(SILENT_TIP);
            StackPane slot = new StackPane(track, warn);
            slot.setAlignment(Pos.CENTER_LEFT);
            slot.setMinWidth(60);
            slot.setPrefWidth(150);
            slot.setMaxWidth(260);
            added.setMinWidth(78);
            added.setAlignment(Pos.CENTER_RIGHT);
            added.getStyleClass().add("nx-bold");
            mean.setMinWidth(78);
            mean.setAlignment(Pos.CENTER_RIGHT);
            mean.getStyleClass().add("nx-sub");
            row = new HBox(12, num, names, slot, added, mean);
            row.setAlignment(Pos.CENTER_LEFT);
            row.setPadding(new Insets(8, 6, 8, 0));
            row.getStyleClass().addAll("nx-row-rule", "nx-hot-row");
        }

        void apply(HotVisor.Row data) {
            boolean quiet = data.silent();
            if (first || quiet != silent) {
                silent = quiet;
                track.setVisible(!quiet);
                warn.setVisible(quiet);
            }
            String addedNow = quiet ? "—" : "+" + Text.ms(data.added()), meanNow = quiet ? "sin eco" : Text.ms(data.mean());
            String colorNow = toHex(heat(data.ratio()));
            if (!quiet && ratio.get() != data.ratio()) ratio.set(data.ratio());
            if (first || !colorNow.equals(color)) {
                color = colorNow;
                bar.setStyle("-fx-background-color: " + colorNow + ";");
                added.setStyle("-fx-text-fill: " + colorNow + ";");
            }
            if (quiet && ratio.get() != 0) ratio.set(0);
            if (!addedNow.equals(addedText)) added.setText(addedText = addedNow);
            if (!meanNow.equals(meanText)) mean.setText(meanText = meanNow);
            if (first || data.peak() != peak) row.pseudoClassStateChanged(PEAK, peak = data.peak());
            first = false;
        }
    }

    private static String toHex(Color color) {
        return String.format("#%02X%02X%02X", Math.round(color.getRed() * 255), Math.round(color.getGreen() * 255),
                Math.round(color.getBlue() * 255));
    }
}
