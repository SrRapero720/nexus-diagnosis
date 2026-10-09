package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.ProbeLoop;
import mx.nexus.diagnosis.backend.Traceroute;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Labeled;
import javafx.scene.layout.Pane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class DiagnosisControllerStartupTraceTest {
    private Settings previous;
    private DiagnosisController controller;

    @BeforeEach
    void prepare() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        previous = Settings.get();
        Settings config = previous.copy();
        config.bwConsent = false;
        config.traceHost = "127.0.0.1";
        config.traceResolve = false;
        config.resolvers.clear();
        config.resolvers.add(new Settings.Resolver("Local test", "127.0.0.1"));
        assertTrue(Settings.install(config));
    }

    @AfterEach
    void close() throws Exception {
        try { if (controller != null) fx(() -> { controller.close(); return null; }); }
        finally { Settings.install(previous); }
    }

    @Test
    void startupTracesWithoutClickDespiteBusyInventoryAndItsInitialPublication() throws Exception {
        CountDownLatch measured = new CountDownLatch(1), release = new CountDownLatch(1), occupied = new CountDownLatch(4);
        AtomicInteger calls = new AtomicInteger();
        create((config, ipv6, progress) -> {
            calls.incrementAndGet();
            measured.countDown();
            release.await();
            List<Traceroute.Leg> result = result();
            progress.accept(result);
            return result;
        });
        assertEquals(0, calls.get(), "construction must not start traffic before the window is shown");
        ExecutorService pool = (ExecutorService) field("pool").get(controller);
        for (int i = 0; i < 4; i++) pool.submit(() -> {
            occupied.countDown();
            try { release.await(); } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        });
        assertTrue(occupied.await(2, TimeUnit.SECONDS));
        try {
            fx(() -> { controller.start(); controller.start(); return null; });
            assertTrue(measured.await(2, TimeUnit.SECONDS), "the initial traceroute must not wait behind device scans");
            fx(() -> {
                field("topologySource").set(controller, new DiagnosisController.TopologySource("initial inventory publication", 1));
                return null;
            });
        } finally { release.countDown(); }
        awaitTrace();
        fx(() -> {
            assertEquals(1, calls.get());
            assertEquals(result(), field("lastTraceLegs").get(controller));
            assertTrue(traceStatus().contains("traza completada"));
            return null;
        });
    }

    @Test
    void nativeFailureEndsAnalyzingAndAllowsANewTrace() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        create((config, ipv6, progress) -> {
            if (calls.incrementAndGet() == 1) throw new LinkageError("ICMP test unavailable");
            progress.accept(result());
            return result();
        });
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        fx(() -> {
            assertTrue(traceStatus().contains("error: ICMP test unavailable"));
            assertFalse(((DashboardScreen) field("dashboard").get(controller)).traceRefresh.isDisabled());
            invoke("runTrace");
            return null;
        });
        awaitTrace();
        assertEquals(2, calls.get());
    }

    @Test
    void deferredTraceResumesAutomaticallyWhenBandwidthReleasesItsGate() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        create((config, ipv6, progress) -> {
            calls.incrementAndGet(); progress.accept(result()); return result();
        });
        fx(() -> {
            field("started").setBoolean(controller, true);
            field("bandwidthRunning").setBoolean(controller, true);
            invoke("runTrace");
            assertTrue(field("tracePending").getBoolean(controller));
            assertEquals(0, calls.get());
            invoke("onBandwidthDone");
            return null;
        });
        awaitTrace();
        assertEquals(1, calls.get());
    }

    @Test
    void returningFromAnotherModeRestartsTheInterruptedTraceWithoutAClick() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        create((config, ipv6, progress) -> {
            if (calls.incrementAndGet() == 1) {
                entered.countDown();
                new CountDownLatch(1).await();
            }
            progress.accept(result());
            return result();
        });
        fx(() -> { controller.start(); return null; });
        assertTrue(entered.await(2, TimeUnit.SECONDS));
        fx(() -> {
            Method mode = DiagnosisController.class.getDeclaredMethod("showTool", Node.class, Runnable.class);
            mode.setAccessible(true);
            mode.invoke(controller, new Pane(), (Runnable) () -> {});
            return null;
        });
        awaitTrace();
        assertEquals(1, calls.get());
        fx(() -> { invoke("closeTool"); return null; });
        awaitTrace();
        assertEquals(2, calls.get());
    }

    @Test
    void newTraceSettingsCancelTheOldTargetWithoutLosingTheDevicePingInterface() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        List<String> targets = new CopyOnWriteArrayList<>();
        create((config, ipv6, progress) -> {
            targets.add(config.traceHost);
            if (targets.size() == 1) {
                entered.countDown();
                new CountDownLatch(1).await();
            }
            progress.accept(result());
            return result();
        });
        fx(() -> { controller.start(); return null; });
        assertTrue(entered.await(2, TimeUnit.SECONDS));
        fx(() -> {
            field("pingOverride").set(controller, "127.0.0.5");
            field("pingInterface").setInt(controller, 9);
            field("pingGuid").set(controller, "selected-device-interface");
            Settings changed = Settings.get().copy();
            changed.traceHost = "127.0.0.2";
            controller.configure(changed, false);
            assertEquals(9, field("pingInterface").getInt(controller));
            assertEquals("selected-device-interface", field("pingGuid").get(controller));
            return null;
        });
        awaitTrace();
        assertEquals(List.of("127.0.0.1", "127.0.0.2"), targets);
    }

    @Test
    void reportDropsOldTargetOnDeferredChangeAndRetainsAnEmptyCompletedMeasurement() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        create((config, ipv6, progress) -> {
            int attempt = calls.incrementAndGet();
            if (attempt == 1) { progress.accept(result()); return result(); }
            if (attempt == 2) throw new IOException("target resolution failed");
            return List.of();
        });
        fx(() -> { controller.start(); return null; });
        awaitTrace();
        assertEquals("127.0.0.1", controller.buildReport().trace().host());
        fx(() -> {
            field("bandwidthRunning").setBoolean(controller, true);
            Settings changed = Settings.get().copy();
            changed.traceHost = "127.0.0.2";
            controller.configure(changed, false);
            return null;
        });
        assertNull(controller.buildReport().trace(), "the old route cannot be attributed to the newly configured target");
        fx(() -> { invoke("onBandwidthDone"); return null; });
        awaitTrace();
        assertNull(controller.buildReport().trace(), "failure before the first callback is unmeasured");
        fx(() -> { invoke("runTrace"); return null; });
        awaitTrace();
        var completed = controller.buildReport().trace();
        assertNotNull(completed, "an empty successful return is a measured result even without callbacks");
        assertEquals("127.0.0.2", completed.host());
        assertTrue(completed.hops().isEmpty());
        assertTrue(completed.legs().isEmpty());
        assertTrue(completed.at() > 0);
    }

    private void create(DiagnosisController.Trace trace) throws Exception {
        controller = fx(() -> {
            DiagnosisController created = new DiagnosisController(trace);
            // LAS DEMÁS SONDAS SE CIERRAN; LA TRAZA USA SU CICLO REAL Y UN TRANSPORTE DETERMINISTA.
            for (Field field: DiagnosisController.class.getDeclaredFields()) if (field.getType() == ProbeLoop.class) {
                field.setAccessible(true);
                ((ProbeLoop) field.get(created)).close();
            }
            return created;
        });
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

    private String traceStatus() throws Exception {
        Field subtitle = DashboardScreen.class.getDeclaredField("traceSub");
        subtitle.setAccessible(true);
        return ((Labeled) subtitle.get(field("dashboard").get(controller))).getText();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(5, TimeUnit.SECONDS);
    }
}
