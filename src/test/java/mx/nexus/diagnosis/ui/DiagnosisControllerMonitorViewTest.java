package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.orchestrator.Orchestrator;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import java.lang.reflect.Field;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static mx.nexus.diagnosis.config.NexusConfig.DNS;
import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static org.junit.jupiter.api.Assertions.*;

// LO QUE LA MONITORIZACION PUBLICA EN EL DASHBOARD: DESTINO DEL PING CON SU BOTON LIMPIAR Y LA CELDA LATENCIA/DNSSEC.
class DiagnosisControllerMonitorViewTest {
    private DiagnosisController controller;
    private Monitoring monitoring;
    private DashboardScreen dashboard;
    private StackPane root;

    @BeforeEach
    void prepare() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        controller = fx(DiagnosisController::new);
        monitoring = (Monitoring) field(DiagnosisController.class, "monitoring").get(controller);
        dashboard = (DashboardScreen) field(DiagnosisController.class, "dashboard").get(controller);
        // SIN SONDAS: SOLO SE OBSERVA LO QUE LA MONITORIZACION ENTREGA A LA VISTA
        for (Field task: Monitoring.class.getDeclaredFields())
            if (task.getType() == Orchestrator.Task.class) {
                task.setAccessible(true);
                ((Orchestrator.Task) task.get(monitoring)).close();
            }
        root = fx(() -> {
            StackPane node = controller.node();
            ThemeTest.scene(node, 1320, 860);
            return node;
        });
    }

    @AfterEach
    void close() throws Exception {
        if (controller != null) fx(() -> { controller.close(); return null; });
    }

    @Test
    void clearReturnsADevicePingToTheConfiguredTarget() throws Exception {
        Button clear = dashboard.pingClear;
        fx(() -> {
            assertFalse(clear.isVisible(), "the configured target offers nothing to clear");
            monitoring.pingDevice("192.0.2.7", 7, "{nexus-test}");
            return null;
        });
        fx(() -> {
            assertTrue(clear.isVisible() && !clear.isDisabled(), "a device target can be cleared");
            assertTrue(subtitle("→ 192.0.2.7 · interfaz 7"));
            clear.fire();
            return null;
        });
        fx(() -> {
            assertFalse(clear.isVisible() || clear.isManaged());
            assertTrue(clear.isDisabled());
            assertTrue(subtitle("→ " + PING.host), "Limpiar restarts the ping to the configured target");
            return null;
        });
    }

    @Test
    void resolverCellJoinsAverageAndDnssecLatencyWithTheResolverTone() throws Exception {
        Monitoring.View view = (Monitoring.View) field(Monitoring.class, "view").get(monitoring);
        Ip server = DNS.resolvers.getFirst().servers().getFirst();
        fx(() -> {
            Label cell = (Label) root.lookup("#dns-check-card").lookup(".nx-dns-ms");
            view.resolver(server, new DnsAggregate(3, 3, 21, 9.4, true, false));
            assertEquals("7ms/9ms", cell.getText());
            assertTrue(cell.getStyleClass().contains("nx-good"));
            view.resolver(server, new DnsAggregate(2, 3, 14, -1, false, false));
            assertEquals("7ms/-", cell.getText());
            assertTrue(cell.getStyleClass().contains("nx-warn"), "a failed record type degrades the resolver");
            view.resolver(server, new DnsAggregate(0, 3, 0, 9, false, false));
            assertEquals("-/9ms", cell.getText());
            assertTrue(cell.getStyleClass().contains("nx-bad"));
            view.resolver(server, null);
            assertEquals("-/-", cell.getText());
            assertTrue(cell.getStyleClass().contains("nx-neutral"));
            return null;
        });
    }

    private boolean subtitle(String text) {
        return root.lookupAll(".nx-sub").stream().map(Label.class::cast).anyMatch(label -> text.equals(label.getText()));
    }

    private static Field field(Class<?> owner, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(20, TimeUnit.SECONDS);
    }
}
