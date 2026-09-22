package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.ui.components.Components;

import com.nexus.diagnosis.report.State;
import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.Test;

import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static com.nexus.diagnosis.ui.components.Components.ACCENT_300;
import static com.nexus.diagnosis.ui.components.Components.ACCENT_900;
import static com.nexus.diagnosis.ui.components.Components.I_SETTING;
import static com.nexus.diagnosis.ui.components.Components.I_SHIELD;
import static org.junit.jupiter.api.Assertions.*;

class PopupTest {
    @Test
    void longDialogHeadingsKeepTheirPurpleIconAndFooterVisibleAtBothWindowWidths() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            String title = "Configuración avanzada de las conexiones y los adaptadores de red seleccionados";
            for (int width: new int[]{560, 1100}) {
                for (boolean error: new boolean[]{false, true}) {
                    StackPane root = new StackPane(new Button("Abrir ajustes"));
                    if (error) {
                        Components.message(root, I_SHIELD, State.BAD, title,
                                "El controlador no confirmó la configuración. Consulta el informe del adaptador para revisar su estado. ".repeat(8));
                    } else {
                        VBox fields = new VBox(10, new Label("Servidor DNS IPv4"), new TextField("1.1.1.1"),
                                new Label("Servidor DNS IPv6"), new TextField("2606:4700:4700::1111"));
                        ScrollPane body = new ScrollPane(fields);
                        body.setFitToWidth(true);
                        body.getStyleClass().add("nx-edge-scroll");
                        Button close = Components.button("Cerrar", null, false);
                        VBox panel = Components.dialogPanel(I_SETTING, title,
                                "Consulta los valores disponibles antes de aplicar la configuración al adaptador.", body, close);
                        Runnable dismiss = Components.popup(root, panel, 980, 600, () -> {});
                        close.setOnAction(event -> dismiss.run());
                    }
                    Scene scene = ThemeTest.scene(root, width, 760);
                    VBox panel = (VBox) root.lookup(".nx-dialog");
                    HBox heading = (HBox) panel.lookup(".nx-dialog-heading");
                    StackPane chip = (StackPane) heading.lookup(".nx-icon-chip");
                    Label glyph = (Label) chip.getChildren().getFirst();
                    Label name = (Label) heading.lookup(".nx-card-title-lg");
                    HBox footer = (HBox) panel.lookup(".nx-dialog-actions");
                    Button close = (Button) footer.getChildren().getLast();
                    Bounds panelBounds = panel.localToScene(panel.getBoundsInLocal());
                    Bounds chipBounds = chip.localToScene(chip.getBoundsInLocal());
                    Bounds titleBounds = name.localToScene(name.getBoundsInLocal());
                    Bounds footerBounds = footer.localToScene(footer.getBoundsInLocal());
                    assertEquals(40, chip.getWidth(), 0.5);
                    assertEquals(40, chip.getHeight(), 0.5);
                    assertTrue(chipBounds.getMinX() >= panelBounds.getMinX());
                    assertTrue(chipBounds.getMinY() >= panelBounds.getMinY());
                    assertTrue(chipBounds.getMaxY() <= footerBounds.getMinY());
                    assertTrue(chipBounds.getMaxX() < titleBounds.getMinX());
                    assertEquals(error ? I_SHIELD : I_SETTING, glyph.getText());
                    assertEquals(Color.web(ACCENT_300), glyph.getTextFill());
                    assertEquals(Color.web(ACCENT_900), chip.getBackground().getFills().getFirst().getFill());
                    assertEquals(title, name.getText());
                    assertTrue(name.getHeight() >= name.prefHeight(name.getWidth()) - 0.5, "the complete wrapped title must fit");
                    assertTrue(titleBounds.getMaxX() <= panelBounds.getMaxX());
                    assertTrue(titleBounds.getMaxY() < footerBounds.getMinY());
                    assertTrue(footerBounds.getMinX() >= panelBounds.getMinX());
                    assertTrue(footerBounds.getMaxX() <= panelBounds.getMaxX());
                    assertTrue(footerBounds.getMaxY() <= panelBounds.getMaxY());
                    assertTrue(close.getWidth() >= close.prefWidth(-1) - 0.5);
                    assertTrue(close.getHeight() > 0);
                    assertFalse(close.isDisabled());
                    if (error) assertTrue(panel.getStyleClass().contains("nx-box-bad"));
                    ThemeTest.snapshot(scene, "dialog-header-" + (error ? "message-" : "config-") + width);
                    close.fire();
                    assertEquals(1, root.getChildren().size());
                    assertFalse(root.getChildren().getFirst().isDisabled());
                }
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void asynchronousCloseKeepsTheTopDialogModalAndRestoresOriginalState() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            for (boolean topFirst: new boolean[]{true, false}) {
                Button opener = new Button("Open");
                StackPane frame = new StackPane(opener);
                Button disabled = new Button("Already disabled");
                disabled.setDisable(true);
                StackPane root = new StackPane(frame, disabled);
                Scene scene = new Scene(root, 800, 600);
                opener.requestFocus();
                int[] closed = {0};
                VBox first = new VBox(new Button("First"));
                Runnable closeFirst = Components.popup(root, first, 400, 300, () -> closed[0]++);
                Button focused = (Button) first.getChildren().getFirst();
                focused.requestFocus();
                VBox second = new VBox(new Button("Second"));
                Runnable closeSecond = Components.popup(root, second, 400, 300, () -> closed[0]++);
                assertTrue(frame.isDisabled());
                assertTrue(first.isDisabled());
                assertFalse(second.isDisabled());
                if (topFirst) {
                    closeSecond.run();
                    assertTrue(frame.isDisabled());
                    assertFalse(first.isDisabled());
                    assertSame(focused, scene.getFocusOwner());
                    closeFirst.run();
                } else {
                    closeFirst.run();
                    assertTrue(frame.isDisabled());
                    assertFalse(second.isDisabled());
                    closeSecond.run();
                }
                closeFirst.run();
                closeSecond.run();
                assertEquals(2, closed[0]);
                assertFalse(frame.isDisabled());
                assertTrue(disabled.isDisabled());
                assertSame(opener, scene.getFocusOwner());
                assertEquals(2, root.getChildren().size());
            }
            return null;
        });
        Platform.runLater(task);
        task.get(10, TimeUnit.SECONDS);
    }
}
