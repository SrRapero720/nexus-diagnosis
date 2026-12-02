package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.Text;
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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

// VERIFICA LA COMPACTACIÓN VISUAL DE TTL, EL TRAYECTO ÚNICO Y LOS AVISOS POR SALTO SIN ALTERAR LA TRAZA CRUDA.
class DiagnosisControllerTraceTest {
    @Test
    void vpnLegsBecomeOneContinuouslyNumberedTrajectoryWithoutHeaders() {
        var rows = DiagnosisController.displayLegs(List.of(
                new Traceroute.Leg("carrier", "ONT → VPN", Ip.parse("203.0.113.1"), 20, Ip.parse("192.168.0.72"), List.of(timeout(1), timeout(2)), ""),
                new Traceroute.Leg("tunnel", "VPN → destino", Ip.parse("1.1.1.1"), 52, Ip.parse("192.168.0.81"), List.of(timeout(1), hop(2, "192.168.1.1")), "")), false);
        assertEquals(2, rows.size());
        assertEquals("1–3", rows.get(0).number(), "silent hops of both legs collapse into one run");
        assertEquals("4", rows.get(1).number(), "the tunnel hop continues the carrier numbering");
        assertEquals("192.168.1.1", rows.get(1).address());
    }

    @Test
    void mappedIpv4NeverTouchesTheCarrierLeg() {
        var rows = DiagnosisController.displayLegs(List.of(
                new Traceroute.Leg("carrier", "ONT → VPN", Ip.parse("203.0.113.1"), 20, Ip.parse("192.168.0.72"), List.of(hop(1, "192.168.0.1")), ""),
                new Traceroute.Leg("tunnel", "VPN → destino", Ip.parse("1.1.1.1"), 52, Ip.parse("192.168.0.81"), List.of(hop(1, "10.8.0.1")), "")), true);
        assertEquals("192.168.0.1", rows.get(0).address());
        assertEquals("::ffff:10.8.0.1", rows.get(1).address());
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

        List<TraceRow> rows = DiagnosisController.displayHops(hops, false, 0);

        assertEquals(3, rows.size());
        assertEquals("2–4", rows.get(1).number());
        assertEquals("sin respuesta x3", rows.get(1).detail());
        assertEquals(State.NEUTRAL, rows.get(1).state());
        assertEquals(5, hops.size());
    }

    @Test
    void separatedAndSingleTimeoutsRemainDistinct() {
        List<TraceRow> rows = DiagnosisController.displayHops(List.of(
                timeout(1), hop(2, "192.0.2.2"), timeout(3), timeout(4), hop(5, "192.0.2.5")), false, 0);

        assertEquals(4, rows.size());
        assertEquals("sin respuesta", rows.get(0).detail());
        assertEquals("3–4", rows.get(2).number());
        assertEquals("sin respuesta x2", rows.get(2).detail());
    }

    @Test
    void mappedIpv4OnlyChangesAnsweredRows() {
        List<TraceRow> rows = DiagnosisController.displayHops(List.of(hop(1, "192.0.2.1"), timeout(2)), true, 0);

        assertEquals("::ffff:192.0.2.1", rows.get(0).address());
        assertEquals("· · ·", rows.get(1).address());
    }

    @Test
    void hopsStillMeasuringShowTheirPartialTupleAndNeverCollapse() {
        List<TraceRow> rows = DiagnosisController.displayHops(List.of(
                hop(1, "192.0.2.1"), new Hop(2), new Hop(3, null, "", List.of(-1.0)),
                new Hop(4, Ip.parse("192.0.2.4"), "", List.of(2.0))), false, 0);

        assertEquals(4, rows.size());
        assertTrue(rows.get(1).pending());
        assertEquals("midiendo…", rows.get(1).address());
        assertEquals("… · … · …", rows.get(1).ms());
        assertEquals("3", rows.get(2).number(), "a hop with one lost probe is still measuring, not a silent run");
        assertEquals("* · … · …", rows.get(2).ms());
        assertEquals(State.NEUTRAL, rows.get(3).state(), "a partially measured hop has no verdict yet");
        assertEquals("2.00 ms · … · …", rows.get(3).ms());
    }

    @Test
    void oneReplyOutOfThreeWarnsAboutPacketLoss() {
        List<TraceRow> rows = DiagnosisController.displayHops(List.of(
                hop(1, "192.0.2.1"), new Hop(2, Ip.parse("192.0.2.2"), "isp", List.of(-1.0, 5.0, -1.0))), false, 0);

        assertEquals(State.AMBER, rows.get(1).state());
        assertEquals("isp · posible pérdida de paquetes", rows.get(1).detail());
        assertEquals(State.GOOD, rows.get(0).state());
    }

    @Test
    void latencySpikeWarnsOnlyWhenLaterHopsKeepIt() {
        List<Hop> persistent = List.of(hop(1, "192.0.2.1"), new Hop(2, Ip.parse("192.0.2.2"), "", List.of(150.0, 160.0, 155.0)),
                new Hop(3, Ip.parse("192.0.2.3"), "", List.of(158.0, 161.0, 157.0)));
        List<TraceRow> rows = DiagnosisController.displayHops(persistent, false, 0);
        assertEquals(State.AMBER, rows.get(1).state());
        assertTrue(rows.get(1).detail().startsWith("salto de latencia +"), rows.get(1).detail());
        assertEquals(State.GOOD, rows.get(2).state(), "the following hop only inherits the latency");

        List<Hop> deprioritized = List.of(hop(1, "192.0.2.1"), new Hop(2, Ip.parse("192.0.2.2"), "", List.of(150.0, 160.0, 155.0)),
                new Hop(3, Ip.parse("192.0.2.3"), "", List.of(3.0, 4.0, 3.0)));
        rows = DiagnosisController.displayHops(deprioritized, false, 0);
        assertEquals(State.GOOD, rows.get(1).state(), "a slow router that the next hop does not inherit only deprioritises ICMP");
    }

    @Test
    void liveRenderingRewritesOnlyChangedRowsAndMarksTheCard() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            List<Hop> hops = List.of(hop(1, "192.0.2.1"), new Hop(2));
            view.updateTrace(DiagnosisController.displayHops(hops, false, 0), "traza", false);
            assertEquals(2, view.traceHops.getChildren().size());
            Node first = view.traceHops.getChildren().getFirst();
            assertTrue(text(view.traceHops).contains("midiendo…"));

            hops = List.of(hop(1, "192.0.2.1"), timeout(2), timeout(3));
            view.updateTrace(DiagnosisController.displayHops(hops, false, 0), "traza", false);
            assertEquals(2, view.traceHops.getChildren().size());
            assertSame(first, view.traceHops.getChildren().getFirst(), "an unchanged row keeps its node");
            assertTrue(text(view.traceHops).contains("sin respuesta x2"));

            hops = List.of(hop(1, "192.0.2.1"), timeout(2), timeout(3), new Hop(4, Ip.parse("192.0.2.4"), "", List.of(-1.0, 7.0, -1.0)));
            view.updateTrace(DiagnosisController.displayHops(hops, false, 0), "traza", true);
            assertEquals(3, view.traceHops.getChildren().size());
            assertTrue(text(view.overviewNode()).contains("Traceroute"), "a lossy hop raises the Traceroute notice in the notice drawer");

            view.updateTrace(List.of(), "reinicio", false);
            view.updateTrace(DiagnosisController.displayHops(List.of(timeout(1)), false, 0), "traza nueva", false);
            assertEquals(1, view.traceHops.getChildren().size());
            assertFalse(text(view.traceHops).contains("192.0.2.1"));
            return null;
        });
    }

    @Test
    void rememberedHopShowsItsLastRouterGrayWithABadgeAndNeverJoinsTheSilentRun() {
        long seen = 1_700_000_000_000L;
        List<Hop> hops = List.of(hop(1, "192.0.2.1"), timeout(2).recalled(Ip.parse("198.51.100.2"), seen), timeout(3), timeout(4),
                hop(5, "203.0.113.5"));
        List<TraceRow> rows = DiagnosisController.displayHops(hops, false, 0);

        assertEquals(List.of("1", "2", "3–4", "5"), rows.stream().map(TraceRow::number).toList());
        TraceRow known = rows.get(1);
        assertEquals("198.51.100.2", known.address());
        assertEquals(Traceroute.REMEMBERED, known.detail());
        assertEquals(State.NEUTRAL, known.state(), "a remembered hop is no loss and never marks the card");
        assertEquals("* · * · *", known.ms());
        assertTrue(known.known().contains("198.51.100.2") && known.known().contains("ICMP")
                && known.known().contains(Text.human(seen)), known.known());
        assertEquals("sin respuesta x2", rows.get(2).detail(), "hops without memory keep the collapse rule");
        assertTrue(rows.get(2).known().isEmpty());
        assertEquals("::ffff:198.51.100.2", DiagnosisController.displayHops(hops, true, 0).get(1).address());
    }

    @Test
    void rememberedHopRendersItsWarningBadgeWithoutRaisingTheTraceNotice() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            List<Hop> hops = List.of(hop(1, "192.0.2.1"), timeout(2).recalled(Ip.parse("198.51.100.2"), 1_700_000_000_000L),
                    hop(3, "192.0.2.3"));
            view.updateTrace(DiagnosisController.displayHops(hops, false, 0), "traza", true);
            Node badge = view.traceHops.lookup(".nx-trace-known");
            assertTrue(badge instanceof Labeled label && label.getText().equals(Traceroute.REMEMBERED));
            assertTrue(badge.getStyleClass().contains("nx-badge"));
            assertTrue(badge.getAccessibleText().contains("198.51.100.2"), "the tooltip names the remembered router");
            assertFalse(text(view.overviewNode()).contains("Traceroute"), "a remembered hop raises no notice");
            return null;
        });
    }

    private static Hop hop(int number, String ip) {
        return new Hop(number, Ip.parse(ip), "host-" + number, List.of((double) number, (double) number, (double) number));
    }

    private static Hop timeout(int number) {
        return new Hop(number, null, "", List.of(-1.0, -1.0, -1.0));
    }

    private static String text(Node node) {
        StringBuilder sb = new StringBuilder();
        collect(node, sb);
        return sb.toString();
    }

    private static void collect(Node node, StringBuilder sb) {
        if (node instanceof Labeled labeled && labeled.getText() != null) sb.append(labeled.getText()).append('\n');
        if (node instanceof TextInputControl input && input.getText() != null) sb.append(input.getText()).append('\n');
        if (node instanceof Parent parent) for (Node child: parent.getChildrenUnmodifiable()) collect(child, sb);
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
