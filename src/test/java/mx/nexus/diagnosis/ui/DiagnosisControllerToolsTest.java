package mx.nexus.diagnosis.ui;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class DiagnosisControllerToolsTest {
    @Test
    void toolsButtonOpensTheEmptyDialogAndCancelClosesIt() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        DiagnosisController controller = fx(DiagnosisController::new);
        try {
            fx(() -> {
                StackPane root = controller.node();
                ThemeTest.scene(root, 1100, 800);
                assertTrue(root.lookupAll(".nx-dialog").isEmpty());
                ((Button) root.lookup("#nexus-tools-button")).fire();
                root.applyCss(); root.layout();
                Node panel = root.lookupAll(".nx-dialog").stream().findFirst().orElseThrow();
                List<String> labels = panel.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
                assertTrue(labels.contains("Herramientas NeXus"), labels.toString());
                assertTrue(labels.contains("Utilidades de red local"), labels.toString());
                assertTrue(labels.contains("Sin herramientas disponibles por ahora"), labels.toString());
                List<Button> buttons = panel.lookupAll(".button").stream().map(Button.class::cast).toList();
                assertEquals(List.of("Cancelar"), buttons.stream().map(Button::getText).toList());
                buttons.getFirst().fire();
                assertTrue(root.lookupAll(".nx-dialog").isEmpty());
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
