package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.ui.components.Components;
import com.nexus.diagnosis.ui.components.FxmlView;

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

// COMPRUEBA EL FONDO TEMÁTICO DE TODAS LAS CAPAS INTERNAS DEL RESULTADO DE PUERTOS.
class PortScanThemeTest {

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}
    }

    @Test
    void textAreaSkinUsesThePaletteInsteadOfAWhiteViewport() throws Exception {
        runFx(() -> {
            FxmlView view = new FxmlView("/ui/dialogs/port-scan.fxml");
            TextArea results = view.node("openPorts");
            StackPane root = new StackPane(view.root());
            Scene scene = new Scene(root, 640, 420);
            String palette = ".root {" + Components.tokens() + "}";
            scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder()
                    .encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
            scene.getStylesheets().add(Components.class.getResource("/ui/nexus.css").toExternalForm());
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
