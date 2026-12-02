package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.config.NexusConfig.Draft;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.config.NexusConfig.BACKGROUND;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el aviso del MCP que no arrancó, la revocación de accesos y quién puede pedir la tarea de inicio de sesión. */
@DisplayName("Segundo plano y MCP en la ventana")
public class DiagnosisControllerBackgroundTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) { }
    }

    @Test
    @DisplayName("El puerto ocupado avisa en el cajón y el aviso explica el motivo")
    void mcpFailureIsAnnounced() throws Exception {
        DiagnosisController controller = fx(DiagnosisController::new);
        try {
            String reason = fx(() -> {
                ThemeTest.scene(controller.node(), 1100, 800);
                controller.mcp(null, "Otro programa ocupa el puerto 1032: los agentes de IA no hablan con NeXus.");
                Button notice = (Button) controller.node().lookupAll(".nx-overview-notice").stream()
                        .filter(node -> node instanceof Button button && "MCP no disponible".equals(button.getText())).findFirst().orElse(null);
                assertNotNull(notice, "the drawer lists the MCP failure");
                notice.fire();
                return texts(controller.node()).stream().filter(text -> text.contains("puerto 1032")).findFirst().orElse("");
            });
            assertTrue(reason.contains("no hablan con NeXus"), "choosing the notice explains it: " + reason);
            // SIN MCP REVOCAR SOLO LO EXPLICA
            assertTrue(fx(() -> { controller.revokeMcp(); return texts(controller.node()); }).stream().anyMatch(text -> text.contains("no está disponible")));
        } finally { fx(() -> { controller.close(); return null; }); }
    }

    @Test
    @DisplayName("Revocar llama al MCP y confirma cuántos agentes perdieron el acceso")
    void revokeCountsTheGrants() throws Exception {
        DiagnosisController controller = fx(DiagnosisController::new);
        try {
            List<String> shown = fx(() -> {
                ThemeTest.scene(controller.node(), 1100, 800);
                controller.mcp(() -> 2, null);
                controller.revokeMcp();
                return texts(controller.node());
            });
            assertTrue(shown.stream().anyMatch(text -> text.contains("Se revocó el acceso de 2 agentes")), shown.toString());
        } finally { fx(() -> { controller.close(); return null; }); }
    }

    @Test
    @DisplayName("Un cambio de segundo plano que no viene del diálogo nunca puede crear la tarea de inicio de sesión")
    void onlyTheDialogMayCreateTheLogonTask() throws Exception {
        DiagnosisController controller = fx(DiagnosisController::new);
        Draft original = Draft.current();
        List<Boolean> origins = new CopyOnWriteArrayList<>();
        try {
            fx(() -> {
                controller.backgroundAction(origins::add);
                Draft changed = Draft.current();
                changed.background().scanner = !BACKGROUND.scanner;
                controller.configure(changed, false);
                return null;
            });
            assertEquals(List.of(false), origins, "MCP and code paths report a change that may only delete the task");
        } finally {
            fx(() -> {
                controller.backgroundAction(user -> { });
                controller.configure(original, false);
                controller.close();
                return null;
            });
        }
    }

    // TEXTOS VISIBLES DE LA ESCENA (ETIQUETAS), PARA ENCONTRAR LOS MENSAJES ABIERTOS SOBRE LA VENTANA
    private static List<String> texts(Node root) {
        // LOS MENSAJES VIVEN EN UN ScrollPane: SU CONTENIDO SOLO ES ALCANZABLE CUANDO LA PIEL YA EXISTE
        root.applyCss();
        if (root instanceof Parent parent) parent.layout();
        return root.lookupAll(".label").stream().filter(Label.class::isInstance).map(node -> ((Label) node).getText()).filter(text -> text != null).toList();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }
}
