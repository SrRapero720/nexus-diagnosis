package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.data.Ip;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class DnsEditorTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void missingIpv4DoesNotEraseAManualIpv6Draft() throws Exception {
        fx(() -> {
            try (DnsEditor editor = new DnsEditor(null, List.of(Ip.parse("2606:4700:4700::1111")))) {
                new Scene(editor.node(), 740, 800);
                editor.node().applyCss();
                editor.node().layout();
                assertFalse(editor.automatic().isSelected());
                assertEquals(List.of(Ip.parse("2606:4700:4700::1111")), editor.servers());
                assertEquals("", editor.problem());
                assertEquals(6, editor.presets().getChildren().size());
                assertEquals(6, editor.node().lookupAll(".nx-state-badge").size());
                assertTrue(editor.node().lookupAll(".nx-state-badge").stream()
                        .map(Label.class::cast).allMatch(label -> label.getText().equals("Sin medir")));
            }
            return null;
        });
    }

    @Test
    void aReplacementMeasurementRejectsUninterruptibleOldReplies() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch published = new CountDownLatch(6);
        List<String> results = new ArrayList<>();
        DnsEditor editor = fx(() -> {
            DnsEditor created = new DnsEditor(List.of(), List.of());
            new Scene(created.node(), 740, 800);
            created.node().applyCss();
            created.node().layout();
            for (var node: created.node().lookupAll(".nx-state-badge")) {
                Label badge = (Label) node;
                badge.textProperty().addListener((observable, before, after) -> {
                    if (!after.endsWith(" ms")) return;
                    results.add(after);
                    if (after.equals("7 ms")) published.countDown();
                });
            }
            created.measure(preset -> {
                started.countDown();
                boolean waiting = true;
                while (waiting) {
                    try { waiting = !release.await(5, TimeUnit.SECONDS); }
                    catch (InterruptedException ignored) {}
                }
                return new PingProbe.Result(Ip.parse("192.0.2.1"), 999, true, true);
            });
            return created;
        });
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS));
            fx(() -> {
                editor.measure(preset -> new PingProbe.Result(Ip.parse("192.0.2.2"), 7, true, true));
                return null;
            });
            release.countDown();
            assertTrue(published.await(5, TimeUnit.SECONDS));
            fx(() -> {
                assertEquals(List.of("7 ms", "7 ms", "7 ms", "7 ms", "7 ms", "7 ms"), results);
                editor.close();
                assertDoesNotThrow(() -> editor.measure(preset -> {
                    fail("A closed editor must not schedule a new probe");
                    return null;
                }));
                return null;
            });
        } finally {
            release.countDown();
            fx(() -> { editor.close(); return null; });
        }
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(10, TimeUnit.SECONDS);
    }
}
