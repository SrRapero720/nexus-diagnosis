package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.bridge.WindowChrome;
import javafx.animation.PauseTransition;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.stage.Stage;
import javafx.util.Duration;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.net.URL;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.NexusDiagnosis.NAME;

/**
 * Aplicacion JavaFX: monta la ventana principal por codigo y aplica la hoja de estilos Fluent y la paleta -nx- empaquetadas.
 */
public final class DiagnosisApp extends Application {
    private static final Marker IT = MarkerManager.getMarker(DiagnosisApp.class.getSimpleName());
    private static final String THEME = "/ui/nexus.css";

    @Override
    public void start(Stage stage) {
        // EL TEMA VIAJA DENTRO DEL ARTEFACTO: SI FALTA, EL EMPAQUETADO ESTA ROTO
        URL theme = DiagnosisApp.class.getResource(THEME);
        if (theme == null) {
            LOGGER.fatal(IT, "Bundled UI theme is missing ({}); the artifact is incomplete", THEME);
            throw new IllegalStateException("Missing bundled UI resource");
        }

        MainController controller = new MainController();
        StackPane root = controller.node();
        // LA PALETA -nx-* SE INYECTA UNA VEZ EN LA RAIZ: TODA REGLA CSS RESUELVE ESOS COLORES BUSCABLES
        root.setStyle(Fluent.tokens());
        // NEXUS_W/NEXUS_H PERMITEN DIMENSIONAR LA VENTANA PARA CAPTURAS DE VERIFICACION/SOPORTE
        Scene scene = new Scene(root, envDim("NEXUS_W", 1320), envDim("NEXUS_H", 860), Color.web(Fluent.BG_3));
        scene.getStylesheets().add(theme.toExternalForm());

        stage.setTitle(NAME);
        stage.setScene(scene);
        // MINIMOS BAJOS: LA UI ES RESPONSIVE Y SE REACOMODA AL ENCOGERLA
        stage.setMinWidth(560);
        stage.setMinHeight(520);
        stage.show();
        LOGGER.info(IT, "UI ready");

        applyDarkChrome(0);
        maybeSnapshot(scene);
    }

    // TINTA LA BARRA DE TITULO EN OSCURO; REINTENTA POR SI EL HWND AUN NO EXISTE JUSTO TRAS show()
    private void applyDarkChrome(int attempt) {
        if (WindowChrome.applyDark(NAME) || attempt >= 5) return;
        PauseTransition retry = new PauseTransition(Duration.millis(120));
        retry.setOnFinished(e -> applyDarkChrome(attempt + 1));
        retry.play();
    }

    private static double envDim(String var, double fallback) {
        try {
            String v = System.getenv(var);
            if (v != null) return Double.parseDouble(v);
        } catch (NumberFormatException ignored) {
            // VALOR POR DEFECTO
        }
        return fallback;
    }

    // SMOKE TEST / SOPORTE: NEXUS_SHOT CAPTURA LA ESCENA A PNG Y SALE (VALIDA EL RENDER, INCLUIDO EL .exe NATIVO)
    private void maybeSnapshot(Scene scene) {
        String target = System.getenv("NEXUS_SHOT");
        if (target == null || target.isBlank()) return;

        String delay = System.getenv("NEXUS_SHOT_MS");
        PauseTransition wait = new PauseTransition(Duration.millis(delay == null ? 1600 : Double.parseDouble(delay)));
        wait.setOnFinished(e -> {
            try {
                WritableImage img = scene.snapshot(null);
                PixelReader pr = img.getPixelReader();
                int w = (int) img.getWidth(), h = (int) img.getHeight();
                BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
                for (int y = 0; y < h; y++)
                    for (int x = 0; x < w; x++) out.setRGB(x, y, pr.getArgb(x, y));
                ImageIO.write(out, "png", new File(target));
                LOGGER.info(IT, "Scene snapshot written to {}", target);
            } catch (IOException ex) {
                LOGGER.error(IT, "Snapshot to {} failed", target, ex);
            }
            Platform.exit();
        });
        wait.play();
    }
}
