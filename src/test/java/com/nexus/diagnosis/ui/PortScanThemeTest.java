package com.nexus.diagnosis.ui;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.TextArea;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.paint.Paint;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/** Comprueba el fondo temático de todas las capas internas del resultado de puertos. */
class PortScanThemeTest {

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
        }
    }

    @Test
    void textAreaSkinUsesThePaletteInsteadOfAWhiteViewport() throws Exception {
        runFx(() -> {
            TextArea results = new TextArea();
            results.setId("port-scan-results");
            StackPane root = new StackPane(results);
            Scene scene = new Scene(root, 640, 420);
            String palette = ".root {" + Fluent.tokens() + "}";
            scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder()
                    .encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
            scene.getStylesheets().add(Fluent.class.getResource("/ui/nexus.css").toExternalForm());
            root.applyCss();
            root.layout();

            Paint expected = fill(results);
            assertNotNull(expected);
            assertNotEquals(Color.WHITE, expected);
            for (String selector: new String[]{".scroll-pane", ".viewport", ".content"}) {
                Node child = results.lookup(selector);
                assertNotNull(child, selector);
                assertEquals(expected, fill(child), selector);
            }
            return null;
        });
    }

    private static Paint fill(Node node) {
        if (!(node instanceof Region region) || region.getBackground() == null
                || region.getBackground().getFills().isEmpty()) return null;
        return region.getBackground().getFills().getFirst().getFill();
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
