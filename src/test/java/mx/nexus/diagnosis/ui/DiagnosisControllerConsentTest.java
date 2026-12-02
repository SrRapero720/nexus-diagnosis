package mx.nexus.diagnosis.ui;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica que la solicitud de acceso MCP va sola en una ventana propia cuando la principal está oculta. */
@DisplayName("Consentimiento MCP con la ventana oculta")
public class DiagnosisControllerConsentTest {
    @Test
    @DisplayName("Una ventana pequeña pide permiso, Esc y Rechazar niegan, Aceptar concede y siempre se cierra")
    void standaloneConsent() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        // LA VENTANA DE CONSENTIMIENTO ES LA UNICA VISIBLE: AL CERRARSE NO DEBE APAGAR JAVAFX PARA LAS DEMAS PRUEBAS
        Platform.setImplicitExit(false);
        final DiagnosisController controller = fx(() -> new DiagnosisController((settings, ipv6, progress) -> List.of()));
        final Stage main = fx(() -> {
            final Stage stage = new Stage();
            stage.setScene(new Scene(controller.node(), 900, 600));
            return stage;
        });
        try {
            final CompletableFuture<DiagnosisController.Access> escape = new CompletableFuture<>();
            controller.authorizeAgent("Codex", "gpt", "repo", "cliente", "", true, escape::complete);
            final Stage first = consent();
            fx(() -> {
                assertFalse(main.isShowing(), "the hidden main window stays hidden");
                assertNull(controller.node().lookup("#mcp-consent-dialog"), "the request does not land in the hidden window");
                assertTrue(first.isAlwaysOnTop());
                final Node overlay = first.getScene().lookup("#mcp-consent-dialog").getParent();
                overlay.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ESCAPE, false, false, false, false));
                return null;
            });
            assertEquals(DiagnosisController.Access.DENIED, escape.get(5, TimeUnit.SECONDS));
            assertFalse(fx(first::isShowing));

            // CON LA VENTANA PRINCIPAL OCULTA EL ACCESO EMPIEZA EN SOLO LECTURA AUNQUE EL AGENTE PIDA CONTROL
            final CompletableFuture<DiagnosisController.Access> accepted = new CompletableFuture<>();
            controller.authorizeAgent("Codex", "gpt", "repo", "", "", true, accepted::complete);
            final Stage second = consent();
            armed(second);
            fx(() -> { button(second, "Aceptar").fire(); return null; });
            assertEquals(DiagnosisController.Access.READ, accepted.get(5, TimeUnit.SECONDS));
            assertFalse(fx(second::isShowing));

            final CompletableFuture<DiagnosisController.Access> rejected = new CompletableFuture<>();
            controller.authorizeAgent("Codex", "gpt", "repo", "", "", false, rejected::complete);
            final Stage third = consent();
            fx(() -> { button(third, "Rechazar").fire(); return null; });
            assertEquals(DiagnosisController.Access.DENIED, rejected.get(5, TimeUnit.SECONDS));
            assertFalse(fx(third::isShowing));
            assertEquals(0, (int) fx(() -> (int) Window.getWindows().stream().filter(Window::isShowing)
                    .filter(window -> window.getScene() != null && window.getScene().lookup("#mcp-consent-dialog") != null).count()));
        } finally {
            fx(() -> { controller.close(); return null; });
        }
    }

    // ESPERA A QUE LA VENTANA PROPIA DEL CONSENTIMIENTO ESTE VISIBLE
    private static Stage consent() throws Exception {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            final Stage found = fx(() -> Window.getWindows().stream().filter(Window::isShowing)
                    .filter(window -> window.getScene() != null && window.getScene().lookup("#mcp-consent-dialog") != null)
                    .map(Stage.class::cast).findFirst().orElse(null));
            if (found != null) return found;
            Thread.sleep(20);
        }
        throw new AssertionError("the consent window never appeared");
    }

    // ACEPTAR SE HABILITA UN SEGUNDO DESPUES DE ABRIR LA SOLICITUD
    private static void armed(final Stage stage) throws Exception {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (fx(() -> button(stage, "Aceptar").isDisabled())) {
            if (System.nanoTime() > deadline) throw new AssertionError("Accept never became enabled");
            Thread.sleep(50);
        }
    }

    private static Button button(final Stage stage, final String text) {
        final Button button = stage.getScene().getRoot().lookupAll(".button").stream().map(Button.class::cast)
                .filter(candidate -> text.equals(candidate.getText())).findFirst().orElse(null);
        assertNotNull(button, text);
        return button;
    }

    private static <T> T fx(final Callable<T> action) throws Exception {
        final FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(10, TimeUnit.SECONDS);
    }
}
