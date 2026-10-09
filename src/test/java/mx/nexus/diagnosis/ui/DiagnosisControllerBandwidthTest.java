package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.screens.DashboardScreen;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.ThreadTool;
import mx.nexus.diagnosis.backend.Bandwidth;
import mx.nexus.diagnosis.backend.result.BandwidthResult;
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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static mx.nexus.diagnosis.config.Timing.*;

class DiagnosisControllerBandwidthTest {
    @Test
    void stopClosesAStalledControlSocketAndReleasesTheProbeGate() throws Exception {
        Settings config = previous.copy();
        config.timing(BLOAT_TIMEOUT, 100);
        config.timing(BLOAT_BASELINE, 1000);
        config.timing(BW_CONTROL_TIMEOUT, 60_000);
        Method measure = DiagnosisController.class.getDeclaredMethod("runBandwidth", Bandwidth.Target.class, boolean.class, Settings.class);
        measure.setAccessible(true);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.ofLiteral("127.0.0.1"))) {
            server.setSoTimeout(8000);
            Thread worker = Thread.ofVirtual().unstarted(() -> {
                try {
                    measure.invoke(controller, new Bandwidth.Target(Bandwidth.Mode.IPERF, "127.0.0.1", server.getLocalPort()), false, config);
                } catch (Throwable error) { failure.set(error); }
            });
            fx(() -> {
                field(controller, "bandwidthWorker").set(controller, worker);
                field(controller, "started").setBoolean(controller, true);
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
                    assertFalse(field(controller, "bandwidthRunning").getBoolean(controller));
                    assertFalse(field(controller, "measuring").getBoolean(controller));
                    DashboardScreen dashboard = (DashboardScreen) field(controller, "dashboard").get(controller);
                    assertFalse(dashboard.bwRefresh.isDisabled());
                    assertTrue(dashboard.bwCancel.isDisabled());
                    assertEquals("Cancelado", ((BandwidthResult) field(controller, "lastBandwidth").get(controller)).reason());
                    return null;
                });
            } finally { worker.interrupt(); worker.join(2000); }
        }
    }

    private Settings previous;
    private DiagnosisController controller;
    private Method completed;

    @BeforeEach
    void createController() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        previous = Settings.get();
        Settings config = previous.copy();
        config.bwConsent = false;
        Settings.install(config);
        controller = fx(() -> {
            DiagnosisController created = new DiagnosisController();
            field(created, "toolMode").setBoolean(created, true);
            return created;
        });
        completed = DiagnosisController.class.getDeclaredMethod("onBandwidthDone");
        completed.setAccessible(true);
        fx(() -> {
            field(controller, "started").setBoolean(controller, false);
            field(controller, "measuring").setBoolean(controller, true);
            field(controller, "bandwidthRunning").setBoolean(controller, true);
            field(controller, "pingOverride").set(controller, "192.0.2.123");
            return null;
        });
    }

    @AfterEach
    void closeController() throws Exception {
        try {
            if (controller != null) fx(() -> { controller.close(); return null; });
        } finally {
            if (previous != null) Settings.install(previous);
        }
    }

    @Test
    void workerCompletionResumesTheDashboardOnFx() throws Exception {
        AtomicReference<Boolean> changedOnFx = new AtomicReference<>();
        fx(() -> {
            DashboardScreen dashboard = (DashboardScreen) field(controller, "dashboard").get(controller);
            Label subtitle = (Label) field(dashboard, "pingSub").get(dashboard);
            subtitle.textProperty().addListener((property, before, after) -> {
                if (after.equals("→ 192.0.2.123")) changedOnFx.set(Platform.isFxApplicationThread());
            });
            return null;
        });

        assertFalse(Platform.isFxApplicationThread());
        completed.invoke(controller);
        fx(() -> {
            assertEquals(Boolean.TRUE, changedOnFx.get(), "resuming probes must update controls on FX");
            assertTrue(field(controller, "started").getBoolean(controller));
            assertFalse(field(controller, "measuring").getBoolean(controller));
            assertFalse(field(controller, "bandwidthRunning").getBoolean(controller));
            return null;
        });
    }

    @Test
    void activeAdapterConfigurationBlocksManualBandwidthWithoutChangingConsent() throws Exception {
        Method run = DiagnosisController.class.getDeclaredMethod("runBandwidth");
        run.setAccessible(true);
        fx(() -> {
            Settings installed = Settings.get();
            Settings active = (Settings) field(controller, "settings").get(controller);
            long lastRun = active.bwLastRunAt;
            assertFalse(active.bwConsent);
            field(controller, "toolMode").setBoolean(controller, false);
            field(controller, "measuring").setBoolean(controller, false);
            field(controller, "bandwidthRunning").setBoolean(controller, false);
            field(controller, "configInFlight").setBoolean(controller, true);
            try {
                run.invoke(controller);
                assertFalse(field(controller, "measuring").getBoolean(controller));
                assertFalse(field(controller, "bandwidthRunning").getBoolean(controller));
                assertFalse(field(controller, "started").getBoolean(controller));
                assertTrue(field(controller, "configInFlight").getBoolean(controller));
                assertSame(installed, Settings.get());
                assertSame(active, field(controller, "settings").get(controller));
                assertFalse(Settings.get().bwConsent);
                assertEquals(lastRun, active.bwLastRunAt);
            } finally {
                field(controller, "toolMode").setBoolean(controller, true);
            }
            return null;
        });
    }

    @Test
    void completionAfterCloseCannotRestartProbes() throws Exception {
        fx(() -> { controller.close(); return null; });
        completed.invoke(controller);
        fx(() -> {
            assertFalse(field(controller, "started").getBoolean(controller));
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
            ThreadTool.daemon("bandwidth-completion-test").newThread(worker).start();
            worker.get(2, TimeUnit.SECONDS);
            controller.close();
            return null;
        });
        fx(() -> {
            assertFalse(field(controller, "started").getBoolean(controller));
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
