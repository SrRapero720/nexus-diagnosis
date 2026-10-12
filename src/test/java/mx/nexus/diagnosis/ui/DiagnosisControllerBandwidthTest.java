package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.BandwidthResult;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;

import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import javafx.application.Platform;
import javafx.scene.control.Label;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;

class DiagnosisControllerBandwidthTest {
    @Test
    void stopClosesAStalledControlSocketAndReleasesTheProbeGate() throws Exception {
        BANDWIDTH_TIMING.bloatTimeoutMs = 100;
        BANDWIDTH_TIMING.bloatBaselineMs = 1000;
        BANDWIDTH_TIMING.controlMs = 60_000;
        NexusConfig.Bandwidth config = BANDWIDTH.copy();
        config.protocol = Protocol.IPERF;
        config.host = "127.0.0.1";
        config.family = NexusConfig.Family.IPv4;
        Method measure = DiagnosisController.class.getDeclaredMethod("runBandwidth", NexusConfig.Bandwidth.class);
        measure.setAccessible(true);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.ofLiteral("127.0.0.1"))) {
            server.setSoTimeout(8000);
            config.port = server.getLocalPort();
            Thread worker = Threads.virtual("bandwidth-test", () -> {
                try {
                    measure.invoke(controller, config);
                } catch (Throwable error) { failure.set(error); }
            });
            fx(() -> {
                field(controller, "bandwidthWorker").set(controller, worker);
                monitoring.exclusive(Exclusive.TOOL, false);
                DashboardScreen dashboard = (DashboardScreen) field(controller, "dashboard").get(controller);
                dashboard.bwRefresh.setDisable(true);
                dashboard.bwCancel.setDisable(false);
                return null;
            });
            worker.start();
            try (var socket = server.accept()) {
                socket.setSoTimeout(2000);
                assertEquals(37, socket.getInputStream().readNBytes(37).length);
                fx(() -> {
                    ((DashboardScreen) field(controller, "dashboard").get(controller)).bwCancel.fire();
                    return null;
                });
                worker.join(2000);
                assertFalse(worker.isAlive());
                assertEquals(-1, socket.getInputStream().read());
                assertEquals(null, failure.get());
                fx(() -> {
                    assertFalse(controller.bandwidthRunning());
                    assertFalse(monitoring.orchestrator().exclusive(), "cancelling releases the exclusivity gate");
                    DashboardScreen dashboard = (DashboardScreen) field(controller, "dashboard").get(controller);
                    assertFalse(dashboard.bwRefresh.isDisabled());
                    assertTrue(dashboard.bwCancel.isDisabled());
                    assertEquals("Cancelado", ((BandwidthResult) field(controller, "lastBandwidth").get(controller)).reason());
                    return null;
                });
            } finally { worker.interrupt(); worker.join(2000); }
        }
    }

    private Draft previous;
    private DiagnosisController controller;
    private Monitoring monitoring;
    private Method completed;

    @BeforeEach
    void createController() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        previous = Draft.current();
        controller = fx(DiagnosisController::new);
        monitoring = (Monitoring) field(controller, "monitoring").get(controller);
        completed = DiagnosisController.class.getDeclaredMethod("onBandwidthDone");
        completed.setAccessible(true);
        fx(() -> {
            // LA HERRAMIENTA MANTIENE LAS SONDAS SUSPENDIDAS; EL ANCHO DE BANDA ESTA EN CURSO
            monitoring.exclusive(Exclusive.TOOL, true);
            monitoring.exclusive(Exclusive.BANDWIDTH, true);
            ((DashboardScreen) field(controller, "dashboard").get(controller)).bandwidthRunning(true);
            return null;
        });
    }

    @AfterEach
    void closeController() throws Exception {
        try {
            if (controller != null) fx(() -> { controller.close(); return null; });
        } finally {
            if (previous != null) previous.apply(false);
        }
    }

    @Test
    void workerCompletionReleasesTheGateOnFx() throws Exception {
        AtomicReference<Boolean> changedOnFx = new AtomicReference<>();
        fx(() -> {
            DashboardScreen dashboard = (DashboardScreen) field(controller, "dashboard").get(controller);
            dashboard.bwRefresh.disableProperty().addListener((property, before, after) -> {
                if (!after) changedOnFx.set(Platform.isFxApplicationThread());
            });
            return null;
        });

        assertFalse(Platform.isFxApplicationThread());
        completed.invoke(controller);
        fx(() -> {
            assertEquals(Boolean.TRUE, changedOnFx.get(), "releasing the gate must update controls on FX");
            assertFalse(controller.bandwidthRunning());
            assertTrue(monitoring.orchestrator().exclusive(Exclusive.TOOL), "the load tool keeps its own pause");
            return null;
        });
    }

    @Test
    void activeAdapterConfigurationBlocksManualBandwidthWithoutChangingSettings() throws Exception {
        Method run = DiagnosisController.class.getDeclaredMethod("runBandwidth");
        run.setAccessible(true);
        fx(() -> {
            Draft installed = Draft.current();
            monitoring.exclusive(Exclusive.TOOL, false);
            monitoring.exclusive(Exclusive.BANDWIDTH, false);
            field(controller, "configInFlight").setBoolean(controller, true);
            run.invoke(controller);
            assertFalse(controller.bandwidthRunning());
            assertFalse(field(monitoring, "started").getBoolean(monitoring));
            assertTrue(field(controller, "configInFlight").getBoolean(controller));
            assertEquals(installed, Draft.current());
            return null;
        });
    }

    @Test
    void startShowsAnUnmeasuredGaugeWithoutStartingABandwidthTest() throws Exception {
        fx(() -> {
            monitoring.exclusive(Exclusive.BANDWIDTH, false);
            controller.start();
            DashboardScreen dashboard = (DashboardScreen) field(controller, "dashboard").get(controller);
            assertEquals("SIN MEDIR", ((Label) field(dashboard, "bwCenterLabel").get(dashboard)).getText());
            assertFalse(controller.bandwidthRunning(), "only the user or MCP can start a bandwidth test");
            assertTrue(field(monitoring, "started").getBoolean(monitoring));
            return null;
        });
    }

    @Test
    void completionAfterCloseCannotTouchTheDashboard() throws Exception {
        fx(() -> { controller.close(); return null; });
        completed.invoke(controller);
        fx(() -> {
            assertFalse(field(monitoring, "started").getBoolean(monitoring));
            assertTrue(controller.bandwidthRunning(), "a closed controller ignores the late completion");
            return null;
        });
    }

    @Test
    void completionQueuedBeforeCloseIsDiscarded() throws Exception {
        fx(() -> {
            FutureTask<Void> worker = new FutureTask<>(() -> {
                completed.invoke(controller);
                return null;
            });
            Threads.factory("bandwidth-completion-test").newThread(worker).start();
            worker.get(2, TimeUnit.SECONDS);
            controller.close();
            return null;
        });
        fx(() -> {
            assertFalse(field(monitoring, "started").getBoolean(monitoring));
            assertTrue(controller.bandwidthRunning(), "the completion queued before close never runs");
            return null;
        });
    }

    private static Field field(Object owner, String name) throws Exception {
        Field field = owner.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(10, TimeUnit.SECONDS);
    }
}
