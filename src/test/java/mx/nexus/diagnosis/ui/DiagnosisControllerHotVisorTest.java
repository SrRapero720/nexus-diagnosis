package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.ProbeLoop;
import mx.nexus.diagnosis.backend.Traceroute;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.ui.components.TraceMode;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

// HOT VISOR: LA TRAZA COMPLETA LO ARMA, EL MODO LO ACTIVA Y CUALQUIER INVALIDACION REANUDA EL PING.
class DiagnosisControllerHotVisorTest {
    private Settings previous;
    private DiagnosisController controller;
    private DashboardScreen dashboard;

    @BeforeEach
    void prepare() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        previous = Settings.get();
        Settings config = previous.copy();
        config.bwConsent = false;
        config.traceHost = "127.0.0.1";
        config.traceResolve = false;
        config.resolvers.clear();
        config.resolvers.add(new Settings.Resolver("Local test", "127.0.0.1"));
        assertTrue(Settings.install(config));
        controller = fx(() -> {
            DiagnosisController created = new DiagnosisController((settings, ipv6, progress) -> {
                progress.accept(result());
                return result();
            });
            for (Field field: DiagnosisController.class.getDeclaredFields()) if (field.getType() == ProbeLoop.class) {
                field.setAccessible(true);
                ((ProbeLoop) field.get(created)).close();
            }
            return created;
        });
        dashboard = (DashboardScreen) field("dashboard").get(controller);
    }

    @AfterEach
    void close() throws Exception {
        try { if (controller != null) fx(() -> { controller.close(); return null; }); }
        finally { Settings.install(previous); }
    }

    @Test
    void modeSwitchPausesAndResumesThePingChartOnceATraceHasCompleted() throws Exception {
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        fx(() -> {
            assertFalse(active(), "Ruta mode never probes");
            dashboard.traceMode(TraceMode.HOT_VISOR);
            assertTrue(active());
            assertTrue(dashboard.pingChart.isDisable(), "the ping chart must look disabled while Hot visor probes");
            // LA COMPUERTA DEVUELVE ANTES DE TOCAR LA RONDA, ASI QUE UNA CORRIDA NULA BASTA PARA PROBARLA
            assertDoesNotThrow(() -> pingSample());
            dashboard.traceMode(TraceMode.ROUTE);
            assertFalse(active());
            assertFalse(dashboard.pingChart.isDisable());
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
            field("bandwidthRunning").setBoolean(controller, true);
            invoke("syncHotVisor");
            assertFalse(active());
            assertFalse(dashboard.pingChart.isDisable());
            field("bandwidthRunning").setBoolean(controller, false);
            invoke("syncHotVisor");
            assertTrue(active());
            field("toolMode").setBoolean(controller, true);
            invoke("syncHotVisor");
            assertFalse(active());
            field("toolMode").setBoolean(controller, false);
            invoke("syncHotVisor");
            assertTrue(active());
            invoke("invalidateTrace");
            assertFalse(active(), "a re-run trace has no hops to probe");
            assertFalse(dashboard.pingChart.isDisable());
            return null;
        });
    }

    private boolean active() throws Exception { return field("hotActive").getBoolean(controller); }

    private void pingSample() throws Exception {
        Method method = DiagnosisController.class.getDeclaredMethod("samplePing", ProbeLoop.Run.class, Settings.class,
                Deque.class, int.class, String.class);
        method.setAccessible(true);
        method.invoke(controller, null, Settings.get(), null, -1, "");
    }

    private void awaitTrace() throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (fx(() -> field("tracing").getBoolean(controller)) && System.nanoTime() < deadline) Thread.sleep(10);
        assertFalse(fx(() -> field("tracing").getBoolean(controller)), "trace must reach a terminal state");
    }

    private static List<Traceroute.Leg> result() {
        return List.of(new Traceroute.Leg("direct", "Origen → destino", "127.0.0.1", -1, "",
                List.of(new Traceroute.Hop(1, "127.0.0.1", "", true, "1 ms")), ""));
    }

    private static Field field(String name) throws Exception {
        Field field = DiagnosisController.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private void invoke(String name) throws Exception {
        Method method = DiagnosisController.class.getDeclaredMethod(name);
        method.setAccessible(true);
        method.invoke(controller);
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(5, TimeUnit.SECONDS);
    }
}
