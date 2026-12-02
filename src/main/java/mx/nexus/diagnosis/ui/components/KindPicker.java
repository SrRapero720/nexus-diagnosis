package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.DeviceKind;
import java.util.Locale;
import java.util.function.Consumer;
import javafx.application.Platform;
import javafx.css.PseudoClass;
import javafx.geometry.Bounds;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.TilePane;
import javafx.scene.layout.VBox;
import javafx.stage.Popup;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Selector del tipo de un dispositivo: una rejilla con cada tipo y su glifo más la opción automática. */
public final class KindPicker {
    // OPCION AUTOMATICA (magic) Y ANCHO DE CADA OPCION DE LA REJILLA
    private static final String I_AUTO = "";
    private static final double OPTION_W = 156;
    private static final PseudoClass CURRENT = PseudoClass.getPseudoClass("current");

    private KindPicker() {}

    /** Abre el selector bajo el ancla con la opción vigente enfocada. Elegir lo cierra y entrega el tipo (null es automático). */
    public static void show(Node anchor, DeviceKind current, boolean chosen, Consumer<DeviceKind> choice) {
        if (anchor.getScene() == null || anchor.getScene().getWindow() == null) return;
        Popup popup = new Popup();
        popup.setAutoHide(true);
        popup.setHideOnEscape(true);
        popup.setAutoFix(true);
        VBox panel = panel(current, chosen, kind -> {
            popup.hide();
            choice.accept(kind);
        });
        popup.getContent().add(panel);
        Bounds bounds = anchor.localToScreen(anchor.getBoundsInLocal());
        popup.show(anchor, bounds.getMinX(), bounds.getMaxY() + 4);
        // LAS FLECHAS RECORREN LA REJILLA, INTRO O ESPACIO ELIGEN Y ESC CIERRA SIN CAMBIOS
        Node focus = panel.lookupAll(".nx-kind-option").stream().filter(option -> option.getPseudoClassStates().contains(CURRENT))
                .findFirst().orElse(panel.lookup(".nx-kind-option"));
        Platform.runLater(focus::requestFocus);
    }

    /** Arma el panel con la opción vigente marcada. choice recibe el tipo elegido o null para volver al automático. */
    public static VBox panel(DeviceKind current, boolean chosen, Consumer<DeviceKind> choice) {
        Label title = styled("TIPO DE DISPOSITIVO", "nx-kicker");
        Button automatic = option("Automático", I_AUTO, !chosen, () -> choice.accept(null));
        automatic.setId("kind-auto");
        tip(automatic, "Vuelve al tipo que detecta NeXus");
        automatic.setMaxWidth(Double.MAX_VALUE);
        TilePane grid = new TilePane(4, 4);
        grid.setPrefColumns(2);
        grid.setPrefTileWidth(OPTION_W);
        for (final DeviceKind kind: DeviceKind.values()) {
            Button option = option(kind.label(), glyphFor(kind), chosen && kind == current, () -> choice.accept(kind));
            option.setId("kind-" + kind.name().toLowerCase(Locale.ROOT).replace('_', '-'));
            option.setMaxWidth(Double.MAX_VALUE);
            grid.getChildren().add(option);
        }
        VBox panel = new VBox(6, title, automatic, grid);
        panel.getStyleClass().add("nx-kind-picker");
        panel.setPrefWidth(OPTION_W * 2 + 4 + 16);
        return panel;
    }

    private static Button option(String text, String glyph, boolean current, Runnable action) {
        Button option = new Button(text, glyph(glyph, 14));
        option.getStyleClass().add("nx-kind-option");
        option.setAlignment(Pos.CENTER_LEFT);
        option.pseudoClassStateChanged(CURRENT, current);
        option.setOnAction(event -> action.run());
        return option;
    }
}
