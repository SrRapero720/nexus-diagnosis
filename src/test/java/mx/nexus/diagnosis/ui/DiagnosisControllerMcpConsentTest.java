package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.components.Components;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class DiagnosisControllerMcpConsentTest {
    @Test
    void agentRequestsOpenTheDialogAndEveryAnswerIsDeliveredOnce() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        DiagnosisController controller = fx(DiagnosisController::new);
        try {
            fx(() -> ThemeTest.scene(controller.node(), 1100, 800));
            List<Boolean> decisions = Collections.synchronizedList(new ArrayList<>());
            // LA PETICION LLEGA DESDE EL HILO DEL MCP; EL DIALOGO APARECE EN EL HILO FX ANTES DE LA SIGUIENTE TAREA ENCOLADA
            controller.authorizeAgent("Claude Code", "Claude 5", "A:\\dev\\nexus", "claude-code 2.1", decisions::add);
            fx(() -> {
                StackPane root = controller.node();
                Node panel = root.lookup("#mcp-consent-dialog");
                assertNotNull(panel);
                List<String> labels = labels(panel);
                assertTrue(labels.contains("El agente \"Claude 5\" de \"Claude Code\" quiere acceder al MCP de Nexus en el workspace \"A:\\dev\\nexus\""), labels.toString());
                assertTrue(labels.contains("Cliente MCP: claude-code 2.1"), labels.toString());
                root.applyCss(); root.layout();
                ThemeTest.snapshot(panel, "mcp-consent");
                button(panel, "Aceptar").fire();
                assertNull(root.lookup("#mcp-consent-dialog"));
                return null;
            });
            assertEquals(List.of(true), decisions);
            controller.authorizeAgent("Codex", "gpt-5", "C:\\work", "", decisions::add);
            fx(() -> {
                Node panel = controller.node().lookup("#mcp-consent-dialog");
                assertTrue(labels(panel).contains("Cliente MCP sin identificar"));
                button(panel, "Rechazar").fire();
                assertNull(controller.node().lookup("#mcp-consent-dialog"));
                return null;
            });
            assertEquals(List.of(true, false), decisions);
            // CERRAR EL DIALOGO SIN PULSAR NADA TAMBIEN RECHAZA, Y SOLO UNA VEZ
            controller.authorizeAgent("Codex", "gpt-5", "C:\\work", "", decisions::add);
            fx(() -> { Components.dismissPopups(controller.node()); return null; });
            assertEquals(List.of(true, false, false), decisions);
        } finally { fx(() -> { controller.close(); return null; }); }
    }

    private static List<String> labels(Node panel) {
        return panel.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
    }

    private static Button button(Node panel, String text) {
        return panel.lookupAll(".button").stream().map(Button.class::cast).filter(button -> text.equals(button.getText())).findFirst().orElseThrow();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(20, TimeUnit.SECONDS);
    }
}
