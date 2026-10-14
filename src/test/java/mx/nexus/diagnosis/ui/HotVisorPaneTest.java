package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.HotVisor;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.components.HotVisorPane;
import mx.nexus.diagnosis.ui.components.TraceMode;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

// BARRAS DE HOT VISOR: COLOR POR PROPORCION, FILAS ESTABLES ENTRE RONDAS Y AVISO DE SALTOS MUDOS.
class HotVisorPaneTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    private static HotVisor.Row row(int n, double mean, double added, double ratio, boolean peak) {
        return row(n, mean, added, ratio, peak, true, false);
    }

    private static HotVisor.Row row(int n, double mean, double added, double ratio, boolean peak, boolean visible, boolean changed) {
        return new HotVisor.Row(new HotVisor.Target(0, new Hop(n, Ip.parse("192.0.2." + n), "", List.of(1.0)), Ip.parse("198.51.100.1"), 7, null),
                mean, added, ratio, peak, visible, changed);
    }

    @Test
    void colourRunsFromTheAccentToRedByRatio() {
        assertEquals(Components.C_ACCENT, HotVisorPane.heat(0));
        assertEquals(Components.C_RED, HotVisorPane.heat(1));
        assertEquals(Components.C_ACCENT.interpolate(Components.C_RED, 0.5), HotVisorPane.heat(0.5));
        assertEquals(Components.C_RED, HotVisorPane.heat(7), "ratio is clamped");
    }

    @Test
    void modesExposeTheirSpanishLabelsAndIconsInSelectorOrder() {
        assertEquals(List.of(TraceMode.ROUTE, TraceMode.HOT_VISOR), List.of(TraceMode.values()));
        assertEquals("Ruta", TraceMode.ROUTE.label());
        assertEquals("Hot visor", TraceMode.HOT_VISOR.label());
        assertEquals(Components.I_HOPS, TraceMode.ROUTE.glyph());
        assertEquals(Components.I_HOT, TraceMode.HOT_VISOR.glyph());
    }

    @Test
    void sameHopsKeepTheirNodesAndOnlyChangedTextsAreRewritten() throws Exception {
        fx(() -> {
            HotVisorPane pane = new HotVisorPane();
            pane.update(List.of(row(1, 2, 2, 0.2, false), row(2, 12, 10, 1, true)));
            List<Node> before = List.copyOf(pane.getChildren());
            Label added = (Label) find(before.get(1), "+10.0 ms");
            assertNotNull(added);
            pane.update(List.of(row(1, 2, 2, 0.2, false), row(2, 13, 11, 1, true)));
            assertEquals(before, pane.getChildren(), "rows must be updated in place");
            assertEquals("+11.0 ms", added.getText());
            pane.update(List.of(row(1, 2, 2, 0.2, false)));
            assertEquals(1, pane.getChildren().size(), "a different hop set rebuilds the list");
            return null;
        });
    }

    @Test
    void silentHopHidesTheBarAndRestrictedHopKeepsTheWarning() throws Exception {
        fx(() -> {
            HotVisorPane pane = new HotVisorPane();
            pane.update(List.of(row(1, Double.NaN, Double.NaN, 0, false, false, false)));
            Node row = pane.getChildren().getFirst();
            Label warn = (Label) find(row, Components.I_WARN);
            assertNotNull(warn);
            assertTrue(warn.isVisible(), "a hop without direct echo replies shows its ICMP restriction");
            assertNotNull(find(row, "sin eco"));
            pane.update(List.of(row(1, 4, 4, 1, true, false, false)));
            assertTrue(warn.isVisible(), "the TTL measurement does not clear the restriction mark");
            assertNotNull(find(row, "4.00 ms"), "a restricted hop is still measured through its TTL probes");
            pane.update(List.of(row(1, 4, 4, 1, true, true, false)));
            assertFalse(warn.isVisible());
            pane.update(List.of(row(1, Double.NaN, Double.NaN, 0, false, true, true)));
            assertNotNull(find(row, "otra IP"), "a reply from another address reports the route change");
            return null;
        });
    }

    @Test
    void vpnLegsAreNumberedAsOneTrajectoryWithoutHeaders() throws Exception {
        fx(() -> {
            HotVisorPane pane = new HotVisorPane();
            HotVisor.Row carrier = row(1, 2, 2, 0.5, false);
            HotVisor.Row tunnel = new HotVisor.Row(new HotVisor.Target(1, new Hop(1, Ip.parse("10.8.0.1"), "", List.of(1.0)), Ip.parse("1.1.1.1"), 9, null),
                    6, 4, 1, true, true, false);
            pane.update(List.of(carrier, tunnel));
            assertEquals(2, pane.getChildren().size(), "no header rows between legs");
            assertNotNull(find(pane.getChildren().get(1), "2"), "the tunnel hop continues the numbering");
            return null;
        });
    }

    @Test
    void hintReplacesRowsAndIsIdempotent() throws Exception {
        fx(() -> {
            HotVisorPane pane = new HotVisorPane();
            pane.update(List.of(row(1, 2, 2, 1, true)));
            pane.hint("Esperando");
            Node hint = pane.getChildren().getFirst();
            pane.hint("Esperando");
            assertSame(hint, pane.getChildren().getFirst());
            assertEquals(1, pane.getChildren().size());
            pane.update(List.of(row(1, 2, 2, 1, true)));
            assertNotSame(hint, pane.getChildren().getFirst());
            return null;
        });
    }

    private static Node find(Node node, String text) {
        if (node instanceof Label label && text.equals(label.getText())) return node;
        if (node instanceof Parent parent) for (Node child: parent.getChildrenUnmodifiable()) {
            Node found = find(child, text);
            if (found != null) return found;
        }
        return null;
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(5, TimeUnit.SECONDS);
    }
}
