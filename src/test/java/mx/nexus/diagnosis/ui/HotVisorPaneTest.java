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
        return new HotVisor.Row(new HotVisor.Target(0, "", new Hop(n, Ip.parse("192.0.2." + n), "", ""), 7, null), mean, added, ratio, peak);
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
    void silentHopShowsTheWarningWithoutABar() throws Exception {
        fx(() -> {
            HotVisorPane pane = new HotVisorPane();
            pane.update(List.of(row(1, Double.NaN, Double.NaN, 0, false)));
            Node row = pane.getChildren().getFirst();
            Label warn = (Label) find(row, Components.I_WARN);
            assertNotNull(warn);
            assertTrue(warn.isVisible());
            assertNotNull(find(row, "sin eco"));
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
