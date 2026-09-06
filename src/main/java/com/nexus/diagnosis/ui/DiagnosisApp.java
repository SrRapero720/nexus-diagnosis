package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.boot.CrashReporter;
import com.nexus.diagnosis.win.WindowChrome;
import javafx.animation.PauseTransition;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.image.Image;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.stage.Stage;
import javafx.util.Duration;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.NexusDiagnosis.NAME;

// APLICACIÓN JAVAFX: CONSTRUYE LA VENTANA PRINCIPAL Y APLICA EL TEMA FLUENT Y LA PALETA EMPAQUETADOS.
public final class DiagnosisApp extends Application {
    private static final Marker IT = MarkerManager.getMarker(DiagnosisApp.class.getSimpleName());
    private static final String THEME = "/ui/nexus.css";
    private static final String ICON = "/ui/icon.png";
    private MainController controller;

    @Override
    public void start(Stage stage) {
        CrashReporter.attach();
        // EL TEMA VIAJA DENTRO DEL ARTEFACTO: SI FALTA, EL EMPAQUETADO ESTA ROTO
        URL theme = DiagnosisApp.class.getResource(THEME);
        if (theme == null) {
            LOGGER.fatal(IT, "Bundled UI theme is missing ({}); the artifact is incomplete", THEME);
            throw new IllegalStateException("Missing bundled UI resource");
        }

        controller = new MainController();
        StackPane root = controller.node();
        // NEXUS_W/NEXUS_H PERMITEN DIMENSIONAR LA VENTANA PARA CAPTURAS DE VERIFICACION/SOPORTE
        Scene scene = new Scene(root, envDim("NEXUS_W", 1320), envDim("NEXUS_H", 860), Color.web(Fluent.SIDE));
        // LA PALETA -nx-* VIAJA COMO HOJA data: ANTES DEL TEMA, NO INLINE: UN LOOKED-UP COLOR INLINE NO CONVIERTE A Paint
        // EN UNA REGLA DE HOJA (EL -fx-background-color DEL .root TIRABA ClassCastException). ASI SON COLORES TIPADOS
        String palette = ".root {" + Fluent.tokens() + "}";
        scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
        scene.getStylesheets().add(theme.toExternalForm());

        stage.setTitle(NAME);
        URL icon = DiagnosisApp.class.getResource(ICON);
        if (icon == null) throw new IllegalStateException("Missing bundled application icon: " + ICON);
        for (int size: new int[]{16, 24, 32, 48, 64, 128, 256}) {
            Image image = new Image(icon.toExternalForm(), size, size, true, true);
            if (image.isError())
                throw new IllegalStateException("Cannot load bundled application icon", image.getException());
            stage.getIcons().add(image);
        }
        stage.setScene(scene);
        // MINIMOS BAJOS: LA UI ES RESPONSIVE Y SE REACOMODA AL ENCOGERLA
        stage.setMinWidth(560);
        stage.setMinHeight(520);
        stage.show();
        controller.startDeepDiagnosis();
        LOGGER.info(IT, "UI ready");

        applyDarkChrome(0);
        maybeSnapshot(scene);
    }

    @Override
    public void stop() {
        if (controller != null) controller.close();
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
            } catch (Throwable ex) {
                // EL .exe DE UN SOLO ARCHIVO NO EMBEBE LAS DLL DE AWT (SOLO ESTE HOOK LAS USA): DEGRADA SIN TUMBAR LA UI
                LOGGER.error(IT, "Snapshot to {} failed", target, ex);
            }
            Platform.exit();
        });
        wait.play();
    }
}
