package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.screens.DashboardScreen;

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

import mx.nexus.diagnosis.backend.Traceroute;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

// VERIFICA LA COMPACTACIÓN VISUAL DE TTL SIN ALTERAR LA TRAZA CRUDA.
class DiagnosisControllerTraceTest {
    @Test
    void timeoutRunsAndTtlNumbersStayInsideTheirVpnLeg() {
        var rows = DiagnosisController.displayLegs(List.of(
                new Traceroute.Leg("carrier", "ONT → VPN", "203.0.113.1", 20, "192.168.0.72", List.of(timeout(1), timeout(2)), ""),
                new Traceroute.Leg("tunnel", "VPN → destino", "1.1.1.1", 52, "192.168.0.81", List.of(timeout(1), hop(2, "192.168.1.1")), "")), false);
        assertEquals(5, rows.size());
        assertEquals("1–2", rows.get(1)[0]);
        assertEquals("1", rows.get(3)[0]);
        assertTrue(rows.get(2)[2].contains("VPN"));
    }

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}
    }

    @Test
    void consecutiveTimeoutsBecomeOneCountedRow() {
        List<Traceroute.Hop> hops = List.of(
                hop(1, "192.168.1.1"), timeout(2), timeout(3), timeout(4), hop(5, "203.0.113.5"));

        List<String[]> rows = DiagnosisController.displayHops(hops, false);

        assertEquals(3, rows.size());
        assertEquals("2–4", rows.get(1)[0]);
        assertEquals("sin respuesta x3", rows.get(1)[3]);
        assertEquals(5, hops.size());
    }

    @Test
    void separatedAndSingleTimeoutsRemainDistinct() {
        List<String[]> rows = DiagnosisController.displayHops(List.of(
                timeout(1), hop(2, "192.0.2.2"), timeout(3), timeout(4), hop(5, "192.0.2.5")), false);

        assertEquals(4, rows.size());
        assertEquals("sin respuesta", rows.get(0)[3]);
        assertEquals("3–4", rows.get(2)[0]);
        assertEquals("sin respuesta x2", rows.get(2)[3]);
    }

    @Test
    void mappedIpv4OnlyChangesAnsweredRows() {
        List<String[]> rows = DiagnosisController.displayHops(List.of(hop(1, "192.0.2.1"), timeout(2)), true);

        assertEquals("::ffff:192.0.2.1", rows.get(0)[2]);
        assertEquals("· · ·", rows.get(1)[2]);
    }

    @Test
    void incrementalRenderingReplacesTheGrowingRunAndResetsCleanly() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            List<Traceroute.Hop> hops = List.of(hop(1, "192.0.2.1"));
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

    private static Traceroute.Hop hop(int number, String ip) {
        return new Traceroute.Hop(number, ip, "host-" + number, true, number + " ms");
    }

    private static Traceroute.Hop timeout(int number) {
        return new Traceroute.Hop(number, "", "", false, "");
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
