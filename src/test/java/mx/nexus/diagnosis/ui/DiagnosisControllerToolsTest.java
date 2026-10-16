package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.components.Components;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

// LA VISTA HERRAMIENTAS SUSTITUYE AL BOTON CON EL LOGO: EL SELECTOR DE LA CABECERA Y EL MCP LA ELIGEN POR SU NOMBRE
class DiagnosisControllerToolsTest {
    @Test
    void toolsViewReplacesTheNexusToolsButtonAndItsDialog() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        DiagnosisController controller = fx(DiagnosisController::new);
        try {
            fx(() -> {
                StackPane root = controller.node();
                ThemeTest.scene(root, 1100, 800);
                assertNull(root.lookup("#nexus-tools-button"), "the NeXus logo button is gone");
                assertTrue(root.lookupAll(".nx-dialog").isEmpty());
                HBox selector = (HBox) root.lookup("#dashboard-view");
                ToggleButton tools = (ToggleButton) selector.getChildren().get(1);
                assertEquals("Herramientas", tools.getText());
                assertEquals(Components.I_TOOLS, ((Label) tools.getGraphic()).getText());
                assertEquals("network", controller.view());
                tools.fire();
                root.applyCss(); root.layout();
                assertEquals("tools", controller.view());
                ScrollPane page = (ScrollPane) root.lookup("#toolsView");
                assertTrue(page.isVisible() && page.isManaged());
                Node card = page.lookup("#tools-card");
                List<String> labels = card.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
                assertTrue(labels.containsAll(List.of("Herramientas NeXus", "Utilidades de red local", "Sin herramientas disponibles por ahora")), labels.toString());
                assertTrue(root.lookupAll(".nx-dialog").isEmpty(), "the tools live in the view, not in a dialog");
                // EL MCP CAMBIA LA VISTA POR SU NOMBRE EN MINUSCULAS
                controller.view("network");
                assertEquals("network", controller.view());
                assertFalse(page.isVisible() || page.isManaged());
                assertThrows(IllegalArgumentException.class, () -> controller.view("security"), "the security view no longer exists");
                return null;
            });
        } finally { fx(() -> { controller.close(); return null; }); }
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(20, TimeUnit.SECONDS);
    }
}
