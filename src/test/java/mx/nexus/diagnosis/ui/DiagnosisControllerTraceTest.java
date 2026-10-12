package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.TraceRow;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Labeled;
import javafx.scene.control.TextInputControl;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

// VERIFICA LA COMPACTACIÓN VISUAL DE TTL SIN ALTERAR LA TRAZA CRUDA.
class DiagnosisControllerTraceTest {
    @Test
    void timeoutRunsAndTtlNumbersStayInsideTheirVpnLeg() {
        var rows = DiagnosisController.displayLegs(List.of(
                new Traceroute.Leg("carrier", "ONT → VPN", Ip.parse("203.0.113.1"), 20, Ip.parse("192.168.0.72"), List.of(timeout(1), timeout(2)), ""),
                new Traceroute.Leg("tunnel", "VPN → destino", Ip.parse("1.1.1.1"), 52, Ip.parse("192.168.0.81"), List.of(timeout(1), hop(2, "192.168.1.1")), "")), false);
        assertEquals(5, rows.size());
        assertEquals("1–2", rows.get(1).number());
        assertEquals("1", rows.get(3).number());
        assertTrue(rows.get(2).address().contains("VPN"));
    }

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}
    }

    @Test
    void consecutiveTimeoutsBecomeOneCountedRow() {
        List<Hop> hops = List.of(
                hop(1, "192.168.1.1"), timeout(2), timeout(3), timeout(4), hop(5, "203.0.113.5"));

        List<TraceRow> rows = DiagnosisController.displayHops(hops, false);

        assertEquals(3, rows.size());
        assertEquals("2–4", rows.get(1).number());
        assertEquals("sin respuesta x3", rows.get(1).detail());
        assertEquals(5, hops.size());
    }

    @Test
    void separatedAndSingleTimeoutsRemainDistinct() {
        List<TraceRow> rows = DiagnosisController.displayHops(List.of(
                timeout(1), hop(2, "192.0.2.2"), timeout(3), timeout(4), hop(5, "192.0.2.5")), false);

        assertEquals(4, rows.size());
        assertEquals("sin respuesta", rows.get(0).detail());
        assertEquals("3–4", rows.get(2).number());
        assertEquals("sin respuesta x2", rows.get(2).detail());
    }

    @Test
    void mappedIpv4OnlyChangesAnsweredRows() {
        List<TraceRow> rows = DiagnosisController.displayHops(List.of(hop(1, "192.0.2.1"), timeout(2)), true);

        assertEquals("::ffff:192.0.2.1", rows.get(0).address());
        assertEquals("· · ·", rows.get(1).address());
    }

    @Test
    void incrementalRenderingReplacesTheGrowingRunAndResetsCleanly() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            List<Hop> hops = List.of(hop(1, "192.0.2.1"));
            view.updateTrace(DiagnosisController.displayHops(hops, false), "traza");
            assertEquals(1, view.traceHops.getChildren().size());

            hops = List.of(hop(1, "192.0.2.1"), timeout(2));
            view.updateTrace(DiagnosisController.displayHops(hops, false), "traza");
            assertEquals(2, view.traceHops.getChildren().size());

            hops = List.of(hop(1, "192.0.2.1"), timeout(2), timeout(3));
            view.updateTrace(DiagnosisController.displayHops(hops, false), "traza");
            assertEquals(2, view.traceHops.getChildren().size());
            assertTrue(text(view.traceHops).contains("sin respuesta x2"));

            hops = List.of(hop(1, "192.0.2.1"), timeout(2), timeout(3), hop(4, "192.0.2.4"));
            view.updateTrace(DiagnosisController.displayHops(hops, false), "traza");
            assertEquals(3, view.traceHops.getChildren().size());

            view.updateTrace(List.of(), "reinicio");
            view.updateTrace(DiagnosisController.displayHops(List.of(timeout(1)), false), "traza nueva");
            assertEquals(1, view.traceHops.getChildren().size());
            assertFalse(text(view.traceHops).contains("192.0.2.1"));
            return null;
        });
    }

    private static Hop hop(int number, String ip) {
        return new Hop(number, Ip.parse(ip), "host-" + number, number + " ms");
    }

    private static Hop timeout(int number) {
        return new Hop(number, null, "", "");
    }

    private static String text(Node node) {
        StringBuilder out = new StringBuilder();
        if (node instanceof Labeled labeled) out.append(labeled.getText()).append('\n');
        if (node instanceof TextInputControl input) out.append(input.getText()).append('\n');
        if (node instanceof Parent parent)
            for (Node child: parent.getChildrenUnmodifiable()) out.append(text(child));
        return out.toString();
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
