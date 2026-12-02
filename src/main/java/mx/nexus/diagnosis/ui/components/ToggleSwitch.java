package mx.nexus.diagnosis.ui.components;

import javafx.animation.TranslateTransition;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.ToggleButton;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.util.Duration;

/** Interruptor de encendido y apagado: el texto a la izquierda y la pista con su pulgar a la derecha. */
public final class ToggleSwitch extends ToggleButton {
    // GEOMETRIA: BORDE CSS DE 1 px MAS 2 px DE RELLENO DEJAN EL PULGAR A 3 px DEL BORDE EXTERIOR
    private static final double TRACK_W_PX = 36, TRACK_H_PX = 20, THUMB_PX = 14, PAD_PX = 2;
    private static final double TRAVEL_PX = TRACK_W_PX - 2 * (PAD_PX + 1) - THUMB_PX;
    private static final Duration SLIDE = Duration.millis(140);

    private final Region thumb = new Region();
    private final TranslateTransition slide = new TranslateTransition(SLIDE, this.thumb);

    /** Interruptor sin texto, apagado. */
    public ToggleSwitch() {
        this("");
    }

    /** Interruptor con su texto, apagado. */
    public ToggleSwitch(final String text) {
        super(text);
        // SIN LA CLASE toggle-button: MODENA NO LE PINTA FONDO NI BORDE DE BOTON
        this.getStyleClass().setAll("nx-switch");
        this.thumb.getStyleClass().add("nx-switch-thumb");
        this.thumb.setMinSize(THUMB_PX, THUMB_PX);
        this.thumb.setPrefSize(THUMB_PX, THUMB_PX);
        this.thumb.setMaxSize(THUMB_PX, THUMB_PX);
        final StackPane track = new StackPane(this.thumb);
        track.getStyleClass().add("nx-switch-track");
        track.setAlignment(Pos.CENTER_LEFT);
        track.setPadding(new Insets(PAD_PX));
        track.setMinSize(TRACK_W_PX, TRACK_H_PX);
        track.setPrefSize(TRACK_W_PX, TRACK_H_PX);
        track.setMaxSize(TRACK_W_PX, TRACK_H_PX);
        this.setGraphic(track);
        this.setContentDisplay(ContentDisplay.RIGHT);
        this.setMnemonicParsing(false);
        // EL PULGAR SE DESLIZA SOLO CON LA VENTANA A LA VISTA: AL ABRIR O FIJAR EL VALOR DESDE CODIGO QUEDA EN SU SITIO
        this.selectedProperty().addListener((observable, before, on) -> {
            final double target = on ? TRAVEL_PX : 0;
            this.slide.stop();
            if (this.getScene() == null || this.getScene().getWindow() == null || !this.getScene().getWindow().isShowing()) {
                this.thumb.setTranslateX(target);
                return;
            }
            this.slide.setToX(target);
            this.slide.playFromStart();
        });
        // ESPACIO YA CONMUTA COMO BOTON E INTRO TAMBIEN, COMO EN LOS INTERRUPTORES DE WINDOWS
        this.addEventHandler(KeyEvent.KEY_PRESSED, event -> {
            if (event.getCode() != KeyCode.ENTER) return;
            event.consume();
            this.fire();
        });
    }
}
