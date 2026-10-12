package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.screens.DashboardScreen;

import mx.nexus.diagnosis.ui.components.Components;

import mx.nexus.diagnosis.data.State;
import javafx.application.Platform;
import javafx.css.PseudoClass;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class HighlightLayoutTest {
    @Test
    void warningAppearanceSeverityAndDismissalKeepTheDashboardAndViewSelectorInPlace() throws Exception {
        runFx(() -> {
            for (int width: new int[]{1320, 800, 560}) {
                DashboardScreen dashboard = new DashboardScreen();
                dashboard.overviewCompact(width < 800);
                HBox toolbar = Components.toolbar(dashboard.header(),
                        Components.iconButton(Components.I_SAVE, "Report", () -> {}),
                        Components.iconButton(Components.I_NETWORK, "Nexus", () -> {}),
                        Components.iconButton(Components.I_SHIELD, "Diagnosis", () -> {}),
                        Components.iconButton(Components.I_STREAM, "Events", () -> {}),
                        Components.iconButton(Components.I_SETTING, "Settings", () -> {}));
                VBox frame = new VBox(toolbar, dashboard.node());
                VBox.setVgrow(dashboard.node(), Priority.ALWAYS);
                StackPane root = new StackPane(frame);
                root.getStyleClass().add("nx-app-bg");
                scene(root, width);
                assertEquals(Color.web("#1a1a1a"), root.getBackground().getFills().getFirst().getFill());
                assertEquals(Color.web("#202020"), toolbar.getBackground().getFills().getFirst().getFill());
                dashboard.updatePing(10, 10, 10, 10, 0, 0, new double[]{10, 10});
                root.applyCss();
                root.layout();
                Bounds original = dashboard.node().localToScene(dashboard.node().getLayoutBounds());
                Node selector = toolbar.lookup("#dashboard-view");
                Bounds selectorBounds = selector.localToScene(selector.getLayoutBounds());
                double toolbarHeight = toolbar.getHeight();
                for (int loss: new int[]{1, 10, 0}) {
                    dashboard.updatePing(10, 10, 10, 10, 0, loss, new double[]{10, 10});
                    root.applyCss();
                    root.layout();
                    assertEquals(toolbarHeight, toolbar.getHeight(), 0.01, "Header changed at " + width + "px / loss " + loss);
                    assertEquals(original, dashboard.node().localToScene(dashboard.node().getLayoutBounds()));
                    assertEquals(selectorBounds, selector.localToScene(selector.getLayoutBounds()), "View selector moved at " + width + "px");
                    assertEquals(loss == 0, !dashboard.overviewNode().isVisible());
                }
            }
        });
    }

    @Test
    void cardHighlightsAndCopyFocusDoNotChangeContentInsets() throws Exception {
        runFx(() -> {
            Label value = Components.copyCell("192.0.2.10", 15, Components.Tone.TEXT);
            VBox card = Components.card(12, new VBox(value));
            StackPane root = new StackPane(card);
            scene(root, 560);
            var insets = card.getInsets();
            Bounds original = value.localToScene(value.getLayoutBounds());
            for (State state: State.values()) {
                Components.boxState(card, state);
                card.getStyleClass().add("nx-jump-target");
                root.applyCss();
                root.layout();
                assertEquals(insets, card.getInsets());
                assertEquals(original, value.localToScene(value.getLayoutBounds()));
                card.getStyleClass().remove("nx-jump-target");
                root.applyCss();
                root.layout();
            }
            double height = value.prefHeight(-1);
            value.pseudoClassStateChanged(PseudoClass.getPseudoClass("focused"), true);
            root.applyCss();
            root.layout();
            assertEquals(height, value.prefHeight(-1), 0.01, "Copy focus changed the row height");
            assertEquals(original, value.localToScene(value.getLayoutBounds()));
        });
    }

    private static void scene(StackPane root, int width) {
        Scene scene = new Scene(root, width, 860);
        String palette = ".root {" + Components.tokens() + "}";
        scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
        scene.getStylesheets().add(Components.class.getResource("/ui/nexus.css").toExternalForm());
        root.applyCss();
        root.layout();
    }

    private static void runFx(Runnable action) throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> { action.run(); return null; });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }
}
