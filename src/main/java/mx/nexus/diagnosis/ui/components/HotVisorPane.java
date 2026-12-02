package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.HotVisor;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Text;
import java.util.ArrayList;
import java.util.List;
import javafx.beans.property.DoubleProperty;
import javafx.beans.property.SimpleDoubleProperty;
import javafx.css.PseudoClass;
import javafx.scene.Node;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Barras de latencia añadida por salto. Actualiza solo los nodos cuyo valor cambió entre rondas. */
public final class HotVisorPane extends VBox {
    private static final PseudoClass PEAK = PseudoClass.getPseudoClass("peak");
    private static final String RESTRICTED_TIP = "Este salto no responde a ping directo: restringe o limita el ICMP dirigido a él. "
            + "Su latencia se mide con sondas TTL, como en la traza. No es prueba de una falla.";
    private static final String CHANGED_TIP = "La sonda TTL de este salto respondió desde otra dirección: balanceo por sonda "
            + "o cambio de ruta. Si persiste, vuelve a analizar para medir el trayecto actual.";

    private record Key(int leg, int n, Ip ip) {}

    private final List<Key> keys = new ArrayList<>();
    private final List<Entry> entries = new ArrayList<>();
    private String hint;

    /** Color de la barra: del acento morado al rojo según la proporción de impacto (0 a 1). */
    public static Color heat(double ratio) {
        return C_ACCENT.interpolate(C_RED, Math.max(0, Math.min(1, ratio)));
    }

    /** Crea el panel. */
    public HotVisorPane() {
        setMinWidth(0);
    }

    /** Sustituye las filas por un mensaje. No hace nada si ya se muestra. */
    public void hint(String text) {
        if (text.equals(hint)) return;
        hint = text;
        keys.clear();
        entries.clear();
        getChildren().setAll(Components.hint(text));
    }

    /** Actualiza las filas. Solo reconstruye cuando cambian los saltos medidos. */
    public void update(List<HotVisor.Row> rows) {
        List<Key> next = new ArrayList<>(rows.size());
        for (HotVisor.Row row: rows) {
            HotVisor.Target target = row.target();
            next.add(new Key(target.leg(), target.hop().n(), target.hop().ip()));
        }
        if (hint != null || !next.equals(keys)) {
            hint = null;
            keys.clear();
            keys.addAll(next);
            entries.clear();
            List<Node> nodes = new ArrayList<>();
            // EL TRAYECTO ES UNO SOLO: EL NUMERO VISIBLE ES LA POSICION, NO EL TTL DE CADA TRAMO
            for (int index = 0; index < rows.size(); index++) {
                Entry entry = new Entry(rows.get(index).target(), index + 1);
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
        private final Label warn = icon(I_WARN, 16, Tone.WARN);
        private final DoubleProperty ratio = new SimpleDoubleProperty();
        private String addedText = "", meanText = "", color = "";
        private boolean silent, restricted, changed, peak, first = true;

        Entry(HotVisor.Target target, int position) {
            Label num = colored(Integer.toString(position), SCALE_LABEL, Tone.ACCENT);
            num.setMinWidth(36);
            num.setAlignment(Pos.CENTER_RIGHT);
            num.getStyleClass().add("nx-bold");
            VBox names = new VBox(copyCell(target.hop().ip().text(), SCALE_LABEL, Tone.TEXT));
            if (!target.hop().host().isBlank()) names.getChildren().add(styled(target.hop().host(), "nx-sub"));
            names.setMinWidth(0);
            HBox.setHgrow(names, Priority.ALWAYS);
            track.getStyleClass().add("nx-hot-track");
            track.setMinWidth(60);
            track.setPrefWidth(150);
            track.setMaxWidth(260);
            bar.getStyleClass().add("nx-hot-bar");
            StackPane.setAlignment(bar, Pos.CENTER_LEFT);
            bar.maxWidthProperty().bind(track.widthProperty().multiply(ratio));
            // EL AVISO DE RESTRICCION CONSERVA SU HUECO: LAS BARRAS DE TODAS LAS FILAS QUEDAN ALINEADAS
            tip(warn, RESTRICTED_TIP);
            warn.setMinWidth(20);
            warn.setVisible(false);
            added.setMinWidth(78);
            added.setAlignment(Pos.CENTER_RIGHT);
            added.getStyleClass().add("nx-bold");
            mean.setMinWidth(78);
            mean.setAlignment(Pos.CENTER_RIGHT);
            mean.getStyleClass().add("nx-sub");
            row = new HBox(12, num, names, warn, track, added, mean);
            row.setAlignment(Pos.CENTER_LEFT);
            row.setPadding(new Insets(8, 6, 8, 0));
            row.getStyleClass().addAll("nx-row-rule", "nx-hot-row");
        }

        void apply(HotVisor.Row data) {
            boolean quiet = data.silent();
            if (first || quiet != silent) {
                silent = quiet;
                track.setVisible(!quiet);
            }
            if (first || data.visible() == restricted) {
                restricted = !data.visible();
                warn.setVisible(restricted);
            }
            if (first || data.changed() != changed) {
                changed = data.changed();
                tip(mean, changed ? CHANGED_TIP : "Media de las sondas TTL que respondieron desde este salto en la ronda");
            }
            String addedNow = quiet ? "-" : "+" + Text.ms(data.added());
            String meanNow = quiet ? changed ? "otra IP" : "sin eco" : Text.ms(data.mean());
            Color heat = heat(data.ratio());
            String colorNow = String.format("#%02X%02X%02X", Math.round(heat.getRed() * 255), Math.round(heat.getGreen() * 255),
                    Math.round(heat.getBlue() * 255));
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
}
