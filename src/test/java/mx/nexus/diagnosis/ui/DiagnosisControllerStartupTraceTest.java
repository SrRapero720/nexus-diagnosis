package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.orchestrator.Orchestrator;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Labeled;
import javafx.scene.layout.Pane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class DiagnosisControllerStartupTraceTest {
    // TOPE DEL POOL PESADO DEL ORQUESTADOR
    private static final int HEAVY_THREADS = 12;
    private Draft previous;
    private DiagnosisController controller;
    private Monitoring monitoring;

    @BeforeEach
    void prepare() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        previous = Draft.current();
        Draft config = previous.copy();
        config.trace().host = "127.0.0.1";
        config.trace().resolve = false;
        config.dns().resolvers = List.of(Dns.of("Local test", List.of(Ip.LOOPBACK)));
        config.apply(false);
    }

    @AfterEach
    void close() throws Exception {
        try { if (controller != null) fx(() -> { controller.close(); return null; }); }
        finally { previous.apply(false); }
    }

    @Test
    void startupTracesWithoutClickDespiteBusyInventoryAndItsInitialPublication() throws Exception {
        CountDownLatch measured = new CountDownLatch(1), release = new CountDownLatch(1), occupied = new CountDownLatch(HEAVY_THREADS);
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
        // RONDAS PESADAS BLOQUEADAS OCUPAN TODO EL POOL, COMO UN INVENTARIO LENTO; LA TRAZA TIENE SU PROPIO HILO
        Orchestrator orchestrator = monitoring.orchestrator();
        for (int i = 0; i < HEAVY_THREADS; i++) orchestrator.task("busy inventory " + i, Orchestrator.Impact.HEAVY, 0, () -> 60_000, run -> {
            occupied.countDown();
            release.await();
        }).restart();
        assertTrue(occupied.await(2, TimeUnit.SECONDS), "every heavy worker must be busy");
        try {
            fx(() -> { controller.start(); controller.start(); return null; });
            assertTrue(measured.await(2, TimeUnit.SECONDS), "the initial traceroute must not wait behind device scans");
            fx(() -> {
                Class<?> type = Class.forName(Monitoring.class.getName() + "$TopologySource");
                Constructor<?> source = type.getDeclaredConstructor(String.class, long.class);
                source.setAccessible(true);
                field("topologySource").set(monitoring, source.newInstance("initial inventory publication", 1L));
                return null;
            });
        } finally { release.countDown(); }
        awaitTrace();
        fx(() -> {
            assertEquals(1, calls.get());
            assertEquals(result(), field("lastTraceLegs").get(monitoring));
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
            assertFalse(((DashboardScreen) controllerField("dashboard").get(controller)).traceRefresh.isDisabled());
            monitoring.runTrace();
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
            // ARRANCADO SIN TRAZA INICIAL: SOLO INTERESA LA TRAZA QUE EL ANCHO DE BANDA DIFIERE
            field("started").setBoolean(monitoring, true);
            monitoring.exclusive(Exclusive.BANDWIDTH, true);
            monitoring.runTrace();
            assertTrue(field("tracePending").getBoolean(monitoring));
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
            targets.add(config.host);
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
            field("pingOverride").set(monitoring, "127.0.0.5");
            field("pingInterface").setInt(monitoring, 9);
            field("pingGuid").set(monitoring, "selected-device-interface");
            Draft changed = Draft.current();
            changed.trace().host = "127.0.0.2";
            controller.configure(changed, false);
            assertEquals(9, field("pingInterface").getInt(monitoring));
            assertEquals("selected-device-interface", field("pingGuid").get(monitoring));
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
            monitoring.exclusive(Exclusive.BANDWIDTH, true);
            Draft changed = Draft.current();
            changed.trace().host = "127.0.0.2";
            controller.configure(changed, false);
            return null;
        });
        assertNull(controller.buildReport().trace(), "the old route cannot be attributed to the newly configured target");
        fx(() -> { invoke("onBandwidthDone"); return null; });
        awaitTrace();
        assertNull(controller.buildReport().trace(), "failure before the first callback is unmeasured");
        fx(() -> { monitoring.runTrace(); return null; });
        awaitTrace();
        var completed = controller.buildReport().trace();
        assertNotNull(completed, "an empty successful return is a measured result even without callbacks");
        assertEquals("127.0.0.2", completed.host());
        assertTrue(completed.hops().isEmpty());
        assertTrue(completed.legs().isEmpty());
        assertTrue(completed.at() > 0);
    }

    private void create(Monitoring.Trace trace) throws Exception {
        controller = fx(() -> {
            DiagnosisController created = new DiagnosisController(trace);
            // LAS DEMÁS SONDAS SE CIERRAN; LA TRAZA USA SU CICLO REAL Y UN TRANSPORTE DETERMINISTA.
            Monitoring owned = (Monitoring) controllerField("monitoring").get(created);
            for (Field field: Monitoring.class.getDeclaredFields()) if (field.getType() == Orchestrator.Task.class) {
                field.setAccessible(true);
                ((Orchestrator.Task) field.get(owned)).close();
            }
            return created;
        });
        monitoring = (Monitoring) controllerField("monitoring").get(controller);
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

    private void invoke(String name) throws Exception {
        Method method = DiagnosisController.class.getDeclaredMethod(name);
        method.setAccessible(true);
        method.invoke(controller);
    }

    private String traceStatus() throws Exception {
        Field subtitle = DashboardScreen.class.getDeclaredField("traceSub");
        subtitle.setAccessible(true);
        return ((Labeled) subtitle.get(controllerField("dashboard").get(controller))).getText();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(5, TimeUnit.SECONDS);
    }
}
