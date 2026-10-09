package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.ui.components.LatencyChart;
import mx.nexus.diagnosis.ui.components.NetworkPathPane;
import mx.nexus.diagnosis.ui.components.SpeedGauge;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.SnapshotParameters;
import javafx.scene.canvas.Canvas;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiagnosticComponentsTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void latencyIgnoresMissingValuesAndOwnsItsSampleSnapshot() throws Exception {
        runFx(() -> {
            LatencyChart expected = new LatencyChart();
            expected.resize(220, 100);
            expected.setSamples(new double[]{3, 9, 12});
            expected.layout();
            LatencyChart actual = new LatencyChart();
            actual.resize(220, 100);
            double[] samples = {3, Double.NaN, 9, Double.POSITIVE_INFINITY, -1, 12};
            actual.setSamples(samples);
            samples[0] = 10_000;
            actual.layout();
            SnapshotParameters parameters = new SnapshotParameters();
            parameters.setFill(Color.TRANSPARENT);
            WritableImage left = expected.snapshot(parameters, null);
            WritableImage right = actual.snapshot(parameters, null);
            for (int y = 0; y < 100; y++) {
                for (int x = 0; x < 220; x++)
                    assertEquals(left.getPixelReader().getArgb(x, y), right.getPixelReader().getArgb(x, y));
            }
            actual.setSamples(new double[]{Double.NaN, -1});
            actual.layout();
            Canvas canvas = (Canvas) actual.getChildren().getFirst();
            WritableImage empty = canvas.snapshot(parameters, null);
            for (int y = 0; y < 100; y++) {
                for (int x = 0; x < 220; x++) assertEquals(0, empty.getPixelReader().getArgb(x, y));
            }
            return null;
        });
    }

    @Test
    void gaugeSettlesDetachedTransitionsOnceAndReleasesItsCallbacks() throws Exception {
        runFx(() -> {
            SpeedGauge gauge = new SpeedGauge();
            List<Double> values = new ArrayList<>();
            gauge.setOnValue(values::add);
            gauge.setValue(1000, false);
            assertEquals(1000, values.getLast());
            StackPane root = new StackPane(gauge);
            new Scene(root, 380, 300);
            List<String> completed = new ArrayList<>();
            gauge.transitionToZero(true, () -> completed.add("finished"));
            assertTrue(completed.isEmpty());
            root.getChildren().clear();
            assertEquals(List.of("finished"), completed);
            assertEquals(0, values.getLast());
            gauge.setValue(Double.NaN, false);
            gauge.setValue(Double.POSITIVE_INFINITY, false);
            assertTrue(values.stream().allMatch(Double::isFinite));
            int emitted = values.size();
            gauge.close();
            gauge.setValue(80, false);
            assertEquals(emitted, values.size());
            assertEquals(List.of("finished"), completed);
            return null;
        });
    }

    @Test
    void adapterRowsSurviveTrafficUpdatesButRefreshVisibleErrors() throws Exception {
        runFx(() -> {
            AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "NIC", "AA", "{7}",
                    AdapterFacts.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1500, 10, 10,
                    true, "192.168.1.1", "", List.of(new IphlpUnicast("192.168.1.20", 24, 4, 0, 0)),
                    List.of(), List.of(), List.of(), "192.168.1.1", "", false, false);
            IphlpRoute route = new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false);
            AdapterFacts.Snapshot snapshot = new AdapterFacts.Snapshot(List.of(nic), nic, List.of(route));
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
            StackPane root = new StackPane(view.adaptersNode());
            new Scene(root, 1300, 900);
            view.updateRoutes(snapshot, List.of(stats(0, 0)), 1);
            Node first = root.lookup("#adapter-driver-settings");
            assertTrue(first != null);
            view.updateRoutes(snapshot, List.of(stats(5000, 0)), 2);
            assertSame(first, root.lookup("#adapter-driver-settings"));
            view.updateRoutes(snapshot, List.of(stats(6000, 2)), 3);
            assertNotSame(first, root.lookup("#adapter-driver-settings"));
            return null;
        });
    }

    private static Iphlp.IfStats stats(long octets, long errors) {
        return new Iphlp.IfStats(7, "alias-7", "description-7", 0, 0, 1, 2, 1, 0, 1000, 1000,
                octets, 0, 0, 0, 0, errors, 0, 0, octets, 0, 0, 0, 0, 0, 0);
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }
}
