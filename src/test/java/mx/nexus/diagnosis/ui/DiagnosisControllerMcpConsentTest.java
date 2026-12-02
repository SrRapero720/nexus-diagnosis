package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.components.Components;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el consentimiento de agentes MCP y la confirmación de escritorio de los cambios del sistema sobre la ventana principal. */
@DisplayName("Consentimiento y confirmación MCP en la ventana")
public class DiagnosisControllerMcpConsentTest {
    @Nested
    @DisplayName("Consentimiento")
    class Consent {
        @Test
        @DisplayName("Muestra el proceso, Aceptar arranca deshabilitado y la casilla decide entre lectura y control")
        void scopeAndProcess() throws Exception {
            DiagnosisController controller = open();
            try {
                List<DiagnosisController.Access> decisions = Collections.synchronizedList(new ArrayList<>());
                controller.authorizeAgent("Claude Code", "Claude 5", "A:\\dev\\nexus", "claude-code 2.1", "C:\\tools\\claude.exe (PID 42)", true, decisions::add);
                fx(() -> {
                    Node panel = controller.node().lookup("#mcp-consent-dialog");
                    assertNotNull(panel);
                    List<String> labels = labels(panel);
                    assertTrue(labels.contains("El agente \"Claude 5\" de \"Claude Code\" quiere acceder al MCP de Nexus en el workspace \"A:\\dev\\nexus\""), labels.toString());
                    assertTrue(labels.contains("Cliente MCP: claude-code 2.1"), labels.toString());
                    assertTrue(labels.contains("Proceso: C:\\tools\\claude.exe (PID 42)"), labels.toString());
                    Button accept = button(panel, "Aceptar");
                    // ENTER O ESPACIO MIENTRAS EL USUARIO ESCRIBE NUNCA ACEPTAN: SIN FOCO Y DESHABILITADO AL ABRIR
                    assertTrue(accept.isDisabled());
                    assertFalse(accept.isFocusTraversable());
                    assertTrue(((CheckBox) panel.lookup("#mcp-consent-control")).isSelected(), "the visible window starts with the requested control");
                    return null;
                });
                armed(controller, "#mcp-consent-dialog", "Aceptar");
                fx(() -> { button(controller.node().lookup("#mcp-consent-dialog"), "Aceptar").fire(); return null; });
                assertEquals(List.of(DiagnosisController.Access.CONTROL), decisions);
                controller.authorizeAgent("Codex", "gpt-5", "C:\\work", "", "", true, decisions::add);
                armed(controller, "#mcp-consent-dialog", "Aceptar");
                fx(() -> {
                    Node panel = controller.node().lookup("#mcp-consent-dialog");
                    assertTrue(labels(panel).contains("Cliente MCP sin identificar"));
                    assertTrue(labels(panel).contains("Proceso no verificado"));
                    ((CheckBox) panel.lookup("#mcp-consent-control")).setSelected(false);
                    button(panel, "Aceptar").fire();
                    return null;
                });
                assertEquals(List.of(DiagnosisController.Access.CONTROL, DiagnosisController.Access.READ), decisions);
                controller.authorizeAgent("Codex", "gpt-5", "C:\\work", "", "", false, decisions::add);
                fx(() -> { button(controller.node().lookup("#mcp-consent-dialog"), "Rechazar").fire(); return null; });
                // CERRAR EL DIALOGO SIN ELEGIR TAMBIEN RECHAZA, Y SOLO UNA VEZ
                controller.authorizeAgent("Codex", "gpt-5", "C:\\work", "", "", false, decisions::add);
                fx(() -> { Components.dismissPopups(controller.node()); return null; });
                assertEquals(List.of(DiagnosisController.Access.CONTROL, DiagnosisController.Access.READ, DiagnosisController.Access.DENIED,
                        DiagnosisController.Access.DENIED), decisions);
            } finally { fx(() -> { controller.close(); return null; }); }
        }
    }

    @Nested
    @DisplayName("Confirmación de cambios")
    class Change {
        @Test
        @DisplayName("Lista los cambios, exige el secreto obligatorio y entrega secretos y la opción solo al aplicar")
        void secretsAndForce() throws Exception {
            DiagnosisController controller = open();
            try {
                CompletableFuture<DiagnosisController.Confirmation> answer = new CompletableFuture<>();
                controller.confirmChange("Claude 5 (Claude Code)", "Unirse a una red Wi-Fi", List.of("Unirse a la red Wi-Fi Casa."),
                        List.of(new DiagnosisController.Secret("passphrase", "Contraseña de la red Casa", true)), "Cortar la única conexión", answer::complete);
                armed(controller, "#mcp-change-dialog", "Aplicar");
                fx(() -> {
                    // EL CUERPO VA EN UN ScrollPane: SUS NODOS EXISTEN EN EL GRAFO TRAS APLICAR CSS Y DISEÑO
                    controller.node().applyCss();
                    controller.node().layout();
                    Node panel = controller.node().lookup("#mcp-change-dialog");
                    assertTrue(labels(panel).contains("• Unirse a la red Wi-Fi Casa."), labels(panel).toString());
                    // SIN LA CONTRASEÑA OBLIGATORIA APLICAR NO HACE NADA
                    button(panel, "Aplicar").fire();
                    assertNotNull(controller.node().lookup("#mcp-change-dialog"));
                    ((PasswordField) panel.lookup("#mcp-change-passphrase")).setText("correct horse");
                    ((CheckBox) panel.lookup("#mcp-change-option")).setSelected(true);
                    button(panel, "Aplicar").fire();
                    assertNull(controller.node().lookup("#mcp-change-dialog"));
                    return null;
                });
                DiagnosisController.Confirmation confirmation = answer.get(5, TimeUnit.SECONDS);
                assertEquals(Map.of("passphrase", "correct horse"), confirmation.secrets());
                assertTrue(confirmation.option());
            } finally { fx(() -> { controller.close(); return null; }); }
        }

        @Test
        @DisplayName("Rechazar o retirar la solicitud entrega null y cierra el diálogo")
        void rejectAndWithdraw() throws Exception {
            DiagnosisController controller = open();
            try {
                CompletableFuture<DiagnosisController.Confirmation> rejected = new CompletableFuture<>();
                controller.confirmChange("Agent", "Cambiar proxy", List.of("Conexión directa, sin proxy."), List.of(), null, rejected::complete);
                fx(() -> {
                    controller.node().applyCss();
                    controller.node().layout();
                    Node panel = controller.node().lookup("#mcp-change-dialog");
                    assertNull(panel.lookup("#mcp-change-option"));
                    button(panel, "Rechazar").fire();
                    return null;
                });
                assertNull(rejected.get(5, TimeUnit.SECONDS));
                CompletableFuture<DiagnosisController.Confirmation> withdrawn = new CompletableFuture<>();
                Runnable withdraw = controller.confirmChange("Agent", "Cambiar proxy", List.of("Conexión directa, sin proxy."), List.of(), null, withdrawn::complete);
                fx(() -> { assertNotNull(controller.node().lookup("#mcp-change-dialog")); return null; });
                withdraw.run();
                assertNull(withdrawn.get(5, TimeUnit.SECONDS));
                fx(() -> { assertNull(controller.node().lookup("#mcp-change-dialog")); return null; });
            } finally { fx(() -> { controller.close(); return null; }); }
        }
    }

    private static DiagnosisController open() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        DiagnosisController controller = fx(DiagnosisController::new);
        fx(() -> ThemeTest.scene(controller.node(), 1100, 800));
        return controller;
    }

    // EL BOTON QUE CONFIRMA SE HABILITA UN SEGUNDO DESPUES DE ABRIR LA SOLICITUD
    private static void armed(DiagnosisController controller, String panel, String text) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (true) {
            Boolean disabled = fx(() -> {
                StackPane root = controller.node();
                Node found = root.lookup(panel);
                return found == null ? null : button(found, text).isDisabled();
            });
            if (Boolean.FALSE.equals(disabled)) return;
            if (System.nanoTime() > deadline) throw new AssertionError(text + " never became enabled");
            Thread.sleep(50);
        }
    }

    private static List<String> labels(Node panel) {
        return panel.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast).map(Label::getText).toList();
    }

    private static Button button(Node panel, String text) {
        return panel.lookupAll(".button").stream().filter(Button.class::isInstance).map(Button.class::cast)
                .filter(button -> text.equals(button.getText())).findFirst().orElseThrow();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(20, TimeUnit.SECONDS);
    }
}
