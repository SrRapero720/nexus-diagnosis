package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.ui.components.Components;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import java.util.List;
import java.util.Map;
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
                for (String id: List.of("#tools-history", "#tools-netfix", "#tools-printer")) assertNotNull(page.lookup(id), id);
                List<String> titles = page.lookupAll(".nx-card-title").stream().map(Label.class::cast).map(Label::getText).toList();
                assertTrue(titles.containsAll(List.of("Historial", "Netfix", "Diagnóstico de impresoras")), titles.toString());
                assertTrue(root.lookupAll(".nx-dialog").isEmpty(), "the tools live in the view, not in a dialog");
                // NETFIX PIDE CONFIRMACION ANTES DE TOCAR WINDOWS Y CANCELAR NO EJECUTA NADA
                ((Button) page.lookup("#netfix-run")).fire();
                Node confirmation = root.lookup("#netfix-confirmation");
                assertNotNull(confirmation);
                List<String> effects = confirmation.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
                assertTrue(effects.stream().anyMatch(text -> text != null && text.contains("Winsock") && text.contains("reiniciar")), effects.toString());
                confirmation.lookupAll(".button").stream().map(Button.class::cast).filter(button -> "Cancelar".equals(button.getText()))
                        .findFirst().orElseThrow().fire();
                assertNull(root.lookup("#netfix-confirmation"));
                assertEquals("Ejecutar", ((Button) page.lookup("#netfix-run")).getText(), "nothing runs after cancelling");
                // EL MCP CAMBIA LA VISTA POR SU NOMBRE EN MINUSCULAS
                controller.view("network");
                assertEquals("network", controller.view());
                assertFalse(page.isVisible() || page.isManaged());
                assertThrows(IllegalArgumentException.class, () -> controller.view("security"), "the security view no longer exists");
                // TERCERA VISTA: EL ARBOL DE PRUEBAS, CON SU OPCION EN EL SELECTOR Y SU NOMBRE PARA EL MCP
                assertEquals("Árbol", ((ToggleButton) selector.getChildren().get(2)).getText());
                controller.view("tree");
                assertEquals("tree", controller.view());
                assertTrue(root.lookup("#treeView").isVisible());
                controller.view("network");
                return null;
            });
            // MOSTRAR HERRAMIENTAS CARGA LA VENTANA DEL HISTORIAL FUERA DEL HILO FX Y LA ROTULA CON SUS FECHAS
            fx(() -> { controller.view("tools"); return null; });
            boolean loaded = false;
            for (int attempt = 0; attempt < 50 && !loaded; attempt++) {
                Thread.sleep(100);
                loaded = fx(() -> !"Cargando historial…".equals(((Label) controller.node().lookup("#history-range")).getText()));
            }
            assertTrue(loaded, "the history window arrives from its background job");
            assertTrue(fx(() -> ((Label) controller.node().lookup("#history-range")).getText().contains(" – ")), "the window shows its date range");
            // LA FOTO DEL ARBOL SE LEE DESDE CUALQUIER HILO Y CUBRE CADA PRUEBA
            Map<Check, CheckStatus> checks = controller.checks();
            assertEquals(Check.values().length, checks.size());
            assertThrows(UnsupportedOperationException.class, () -> checks.remove(Check.DNS));
        } finally { fx(() -> { controller.close(); return null; }); }
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(20, TimeUnit.SECONDS);
    }
}
