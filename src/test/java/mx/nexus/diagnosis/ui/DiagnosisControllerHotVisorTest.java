package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.orchestrator.Orchestrator;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.ui.components.TraceMode;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.HBox;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

// HOT VISOR: LA TRAZA COMPLETA LO ARMA, EL MODO LO ACTIVA Y CUALQUIER INVALIDACION REANUDA EL PING.
class DiagnosisControllerHotVisorTest {
    private Draft previous;
    private DiagnosisController controller;
    private Monitoring monitoring;
    private DashboardScreen dashboard;

    @BeforeEach
    void prepare() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        previous = Draft.current();
        Draft config = previous.copy();
        config.trace().host = "127.0.0.1";
        config.trace().resolve = false;
        config.dns().resolvers = List.of(Dns.of("Local test", List.of(Ip.LOOPBACK)));
        config.apply(false);
        controller = fx(() -> new DiagnosisController((settings, ipv6, progress) -> {
            progress.accept(result());
            return result();
        }));
        monitoring = (Monitoring) controllerField("monitoring").get(controller);
        // LAS SONDAS PERIODICAS NO INTERVIENEN: SOLO SE OBSERVA LA COMPUERTA DEL HOT VISOR Y LA RETENCION DEL PING
        for (Field field: Monitoring.class.getDeclaredFields())
            if (field.getType() == Orchestrator.Task.class) {
                field.setAccessible(true);
                ((Orchestrator.Task) field.get(monitoring)).close();
            }
        dashboard = (DashboardScreen) controllerField("dashboard").get(controller);
    }

    @AfterEach
    void close() throws Exception {
        try { if (controller != null) fx(() -> { controller.close(); return null; }); }
        finally { previous.apply(false); }
    }

    @Test
    void modeSwitchPausesAndResumesThePingChartOnceATraceHasCompleted() throws Exception {
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        fx(() -> {
            assertFalse(active(), "Ruta mode never probes");
            assertFalse(pingHeld());
            dashboard.traceMode(TraceMode.HOT_VISOR);
            assertTrue(active());
            assertTrue(dashboard.pingChart.isDisable(), "the ping chart must look disabled while Hot visor probes");
            assertTrue(pingHeld(), "the orchestrator holds the ping task while Hot visor probes the same path");
            dashboard.traceMode(TraceMode.ROUTE);
            assertFalse(active());
            assertFalse(dashboard.pingChart.isDisable());
            assertFalse(pingHeld());
            return null;
        });
    }

    @Test
    void withoutACompletedTraceHotVisorWaitsAndLeavesThePingRunning() throws Exception {
        fx(() -> {
            dashboard.traceMode(TraceMode.HOT_VISOR);
            assertFalse(active());
            assertFalse(dashboard.pingChart.isDisable());
            return null;
        });
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        fx(() -> {
            assertTrue(active(), "the completed trace arms the mode that was already selected");
            return null;
        });
    }

    @Test
    void bandwidthToolsAndTraceInvalidationSuspendHotVisorAndResumeThePing() throws Exception {
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        fx(() -> {
            dashboard.traceMode(TraceMode.HOT_VISOR);
            assertTrue(active());
            monitoring.exclusive(Exclusive.BANDWIDTH, true);
            assertFalse(active());
            assertFalse(dashboard.pingChart.isDisable());
            monitoring.exclusive(Exclusive.BANDWIDTH, false);
            assertTrue(active(), "a completed trace survives the bandwidth test and arms Hot visor again");
            monitoring.exclusive(Exclusive.TOOL, true);
            assertFalse(active());
            monitoring.exclusive(Exclusive.TOOL, false);
            assertTrue(active());
            Method invalidate = Monitoring.class.getDeclaredMethod("invalidateTrace");
            invalidate.setAccessible(true);
            invalidate.invoke(monitoring);
            assertFalse(active(), "a re-run trace has no hops to probe");
            assertFalse(dashboard.pingChart.isDisable());
            assertFalse(pingHeld());
            return null;
        });
    }

    @Test
    void segmentedButtonsSwitchTheModeAndNeverLeaveTheCardWithoutOne() throws Exception {
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        fx(() -> {
            // EL CONTENIDO DE UN ScrollPane SOLO ES HIJO TRAS CREAR SU SKIN: ESCENA Y PASADA CSS ANTES DE BUSCAR
            Parent root = controller.node();
            if (root.getScene() == null) new Scene(root);
            root.applyCss();
            HBox selector = (HBox) root.lookup("#trace-mode");
            assertNotNull(selector, "the Traceroute header carries the mode selector");
            ToggleButton route = (ToggleButton) selector.getChildren().get(0), hot = (ToggleButton) selector.getChildren().get(1);
            assertTrue(route.isSelected());
            hot.fire();
            assertTrue(hot.isSelected() && !route.isSelected());
            assertTrue(active(), "the Hot visor button arms the probes");
            hot.fire();
            assertTrue(hot.isSelected(), "pressing the active mode keeps it selected");
            assertTrue(active());
            dashboard.traceMode(TraceMode.ROUTE);
            assertTrue(route.isSelected(), "a programmatic mode change updates the selector");
            assertFalse(active());
            return null;
        });
    }

    private boolean active() throws Exception { return field("hotActive").getBoolean(monitoring); }

    private boolean pingHeld() throws Exception {
        Object ping = field("ping").get(monitoring);
        Field held = Orchestrator.Task.class.getDeclaredField("held");
        held.setAccessible(true);
        synchronized (ping) { return held.getBoolean(ping); }
    }

    private void awaitTrace() throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (fx(() -> field("tracing").getBoolean(monitoring)) && System.nanoTime() < deadline) Thread.sleep(10);
        assertFalse(fx(() -> field("tracing").getBoolean(monitoring)), "trace must reach a terminal state");
    }

    private static List<Traceroute.Leg> result() {
        return List.of(new Traceroute.Leg("direct", "Origen → destino", Ip.LOOPBACK, -1, null,
                List.of(new Hop(1, Ip.LOOPBACK, "", "1 ms")), ""));
    }

    private static Field field(String name) throws Exception {
        Field field = Monitoring.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static Field controllerField(String name) throws Exception {
        Field field = DiagnosisController.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(5, TimeUnit.SECONDS);
    }
}
