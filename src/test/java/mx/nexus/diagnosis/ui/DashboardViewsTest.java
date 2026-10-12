package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.TraceRow;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.View;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

// VERIFICA LAS VISTAS RED | SEGURIDAD: SELECTOR, DESPLAZAMIENTO PROPIO, AVISOS QUE CAMBIAN DE VISTA Y DNS SEPARADO.
class DashboardViewsTest {
    private static final Ip CLOUDFLARE = Ip.parse("1.1.1.1");

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void viewSelectorSwitchesPagesAndAlwaysKeepsOneSelected() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            StackPane root = frame(dashboard, 1320);
            ScrollPane network = (ScrollPane) root.lookup("#networkView"), security = (ScrollPane) root.lookup("#securityView");
            HBox selector = (HBox) root.lookup("#dashboard-view");
            ToggleButton networkButton = (ToggleButton) selector.getChildren().get(0);
            ToggleButton securityButton = (ToggleButton) selector.getChildren().get(1);
            assertEquals(View.NETWORK, dashboard.view());
            assertTrue(network.isVisible() && network.isManaged());
            assertFalse(security.isVisible() || security.isManaged());
            assertEquals("Seguridad", securityButton.getAccessibleText());

            securityButton.fire();
            assertEquals(View.SECURITY, dashboard.view());
            assertTrue(security.isVisible() && security.isManaged());
            assertFalse(network.isVisible() || network.isManaged());
            securityButton.fire();
            assertTrue(securityButton.isSelected(), "pressing the active view keeps it selected");
            assertEquals(View.SECURITY, dashboard.view());

            dashboard.view(View.NETWORK);
            assertTrue(networkButton.isSelected() && !securityButton.isSelected());
            assertTrue(network.isVisible());

            // TECLADO: SOLO LA OPCION ACTIVA ES PARADA DE TAB Y LAS FLECHAS CAMBIAN LA VISTA, DANDO LA VUELTA EN LOS EXTREMOS
            assertTrue(networkButton.isFocusTraversable() && !securityButton.isFocusTraversable());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.RIGHT, false, false, false, false));
            assertEquals(View.SECURITY, dashboard.view());
            assertTrue(securityButton.isFocusTraversable() && !networkButton.isFocusTraversable());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.RIGHT, false, false, false, false));
            assertEquals(View.NETWORK, dashboard.view());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.LEFT, false, false, false, false));
            assertEquals(View.SECURITY, dashboard.view());
        });
    }

    @Test
    void noticesSwitchToTheViewThatOwnsTheirCard() throws Exception {
        DashboardScreen[] holder = new DashboardScreen[1];
        StackPane[] roots = new StackPane[1];
        fx(() -> {
            holder[0] = new DashboardScreen();
            roots[0] = frame(holder[0], 1320);
            holder[0].security().updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, 5));
            assertTrue(holder[0].overviewNode().isVisible());
            notice(holder[0], "Diagnóstico profundo").fire();
        });
        fx(() -> {
            assertEquals(View.SECURITY, holder[0].view());
            Node deep = card(roots[0], "Diagnóstico profundo");
            assertTrue(deep.getStyleClass().contains("nx-jump-target"), "the revealed card pulses");
            holder[0].updatePing(10, 10, 10, 10, 0, 10, new double[]{10, 10});
            notice(holder[0], "Pérdida de paquetes").fire();
        });
        fx(() -> assertEquals(View.NETWORK, holder[0].view()));
    }

    @Test
    void dnsResolutionAndDnsSecurityRaiseSeparateNotices() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            StackPane root = frame(dashboard, 1320);
            dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE))));
            dashboard.updateResolver(CLOUDFLARE, "10 ms", "12 ms", DashboardScreen.DnsStatus.OK);
            dashboard.updateDnsHealth(List.of(new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false,
                    false, false, true, DnsHealth.Probe.UNSUPPORTED, DnsHealth.Probe.UNSUPPORTED, false, 1)));
            root.applyCss();
            VBox resolution = (VBox) root.lookup("#dns-check-card"), security = (VBox) root.lookup("#dns-security-card");
            assertTrue(resolution.getStyleClass().contains("nx-box-good"));
            assertTrue(security.getStyleClass().contains("nx-box-warn"));
            assertFalse(heads(resolution).contains("DoH"), "encryption columns moved to the security view");
            assertTrue(heads(security).containsAll(List.of("DoH", "DoT", "DNSSEC", "Canal")));
            assertTrue(heads(resolution).containsAll(List.of("Latencia", "Latencia (DNSSEC)", "Estado")));
            assertNotNull(notice(dashboard, "Seguridad DNS"));
            assertThrows(AssertionError.class, () -> notice(dashboard, "DNS"));
        });
    }

    @Test
    void populatedViewsFitWideAndNarrowWindows() throws Exception {
        for (int width: new int[]{1320, 560}) for (View view: View.values()) fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            populate(dashboard);
            dashboard.view(view);
            StackPane root = frame(dashboard, width);
            ScrollPane page = (ScrollPane) root.lookup(view == View.NETWORK ? "#networkView" : "#securityView");
            double viewport = page.getViewportBounds().getWidth();
            for (Node card: page.getContent().lookupAll(".nx-card")) {
                Bounds bounds = card.localToScene(card.getLayoutBounds());
                Bounds content = page.getContent().localToScene(page.getContent().getLayoutBounds());
                assertTrue(bounds.getMaxX() <= content.getMinX() + viewport + 0.5,
                        view + " card overflows at " + width + "px: " + bounds);
            }
            // LAS TABLAS DNS CABEN EN SU TARJETA: NINGUNA COLUMNA QUEDA OCULTA TRAS UN DESPLAZAMIENTO HORIZONTAL
            for (String id: List.of("#dns-check-card", "#dns-security-card")) {
                Node card = page.getContent().lookup(id);
                if (card == null) continue;
                ScrollPane table = (ScrollPane) card.lookup(".nx-inline-scroll");
                assertTrue(table.getContent().minWidth(-1) <= table.getViewportBounds().getWidth() + 0.5,
                        id + " needs horizontal scrolling at " + width + "px");
                ThemeTest.snapshot(card, id.substring(1) + "-" + width);
            }
            ThemeTest.snapshot(root.getScene(), "dashboard-" + view.name().toLowerCase() + "-" + width);
        });
    }

    // ===================== AUXILIARES =====================

    // MISMA COMPOSICION QUE LA VENTANA: BARRA DE TITULO CON EL ENCABEZADO DEL DASHBOARD Y LAS VISTAS DEBAJO
    private static StackPane frame(DashboardScreen dashboard, int width) {
        dashboard.overviewCompact(width < 800);
        HBox toolbar = Components.toolbar(dashboard.header(),
                Components.iconButton(Components.I_NETWORK, "Herramientas NeXus", () -> {}),
                Components.iconButton(Components.I_STREAM, "Registro de eventos", () -> {}),
                Components.iconButton(Components.I_SETTING, "Configuración", () -> {}));
        VBox frame = new VBox(toolbar, dashboard.node());
        VBox.setVgrow(dashboard.node(), Priority.ALWAYS);
        StackPane root = new StackPane(frame);
        root.getStyleClass().add("nx-app-bg");
        Scene scene = ThemeTest.scene(root, width, 860);
        root.applyCss();
        root.layout();
        assertNotNull(scene);
        return root;
    }

    private static Button notice(DashboardScreen dashboard, String title) {
        return ((HBox) dashboard.overviewNode().lookup(".nx-overview-notices")).getChildren().stream()
                .filter(Button.class::isInstance).map(Button.class::cast).filter(button -> title.equals(button.getText()))
                .findFirst().orElseThrow(() -> new AssertionError("missing notice " + title));
    }

    private static Node card(Node root, String title) {
        return root.lookupAll(".nx-card").stream().filter(card -> card.lookupAll(".nx-card-title").stream()
                .anyMatch(label -> title.equals(((Label) label).getText()))).findFirst().orElseThrow();
    }

    private static List<String> heads(Node card) {
        return card.lookupAll(".nx-table-head").stream().map(Label.class::cast).map(Label::getText).toList();
    }

    // DATOS DE MUESTRA PARA QUE AMBAS VISTAS SE DIBUJEN COMO EN UNA RED REAL
    private static void populate(DashboardScreen dashboard) {
        Ip google = Ip.parse("8.8.8.8");
        dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE)), Dns.of("Google", List.of(google))));
        dashboard.updateResolver(CLOUDFLARE, "9 ms", "14 ms", DashboardScreen.DnsStatus.OK);
        dashboard.updateResolver(google, "21 ms", "33 ms", DashboardScreen.DnsStatus.DEGRADED);
        dashboard.updateDnsHealth(List.of(
                new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false, true, true, true,
                        DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, false, 1),
                new DnsHealth("Google", google, false, false, true, true, true, false, true,
                        DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.TIMEOUT, false, 1)));
        dashboard.updatePing(12, 9, 12, 31, 3, 0, new double[]{10, 12, 9, 31, 11, 12});
        dashboard.updateTrace(List.of(new TraceRow("1", Components.Tone.GOOD, "192.168.1.1", "router.local", "1 ms"),
                new TraceRow("2–3", Components.Tone.SUBTLE, "· · ·", "sin respuesta x2", ""),
                new TraceRow("4", Components.Tone.GOOD, "1.1.1.1", "one.one.one.one", "9 ms")), "→ 1.1.1.1 · 4 saltos");
        dashboard.bandwidthResults("940 Mbps", "38 Mbps", "2 ms");
        BridgeAudit.Audit bridge = new BridgeAudit.Audit(BridgeAudit.Verdict.BRIDGE_RISK,
                true, true, true, true, true, true, false, true, false,
                List.of("Ethernet"), List.of("Wi-Fi"), List.of("{bridge}"), List.of(), List.of(),
                "Puente de Windows presente con Ethernet y Wi-Fi activos");
        dashboard.security().updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0,
                null, null, null, null, bridge));
        Instant now = Instant.now();
        TlsInspect.Chain clean = new TlsInspect.Chain("www.google.com", TlsInspect.State.CLEAN, "Cadena pública válida",
                "CN=www.google.com", "CN=WR2", "Google Trust Services", 3, "GTS Root R1", "GTS Root R1",
                now.minusSeconds(86_400), now.plusSeconds(86_400 * 60), "TLSv1.3", "TLS_AES_256_GCM_SHA384", "GTS Root R1");
        dashboard.security().updateInterference(new Interference(
                new TlsInspect.Verdict(List.of(clean), TlsInspect.State.CLEAN, List.of()),
                new RootStore.Audit(48, 2, List.of(), List.of(), List.of(), List.of(), 1),
                new ProxyConfig.ProxyState(List.of(new ProxyConfig.Proxy("WinINET", false, "", "", "", true),
                        new ProxyConfig.Proxy("WinHTTP", false, "", "", "", false)), false, ""),
                List.of(new NetServices.Service("BFE", "Motor de filtrado de base", 4, 2),
                        new NetServices.Service("Dnscache", "Cliente DNS", 4, 2),
                        new NetServices.Service("Dhcp", "Cliente DHCP", 4, 2)),
                new Etw.EtwCapability(true, "")), false);
    }

    private static void fx(Step action) throws Exception {
        FutureTask<Void> task = new FutureTask<>(() -> { action.run(); return null; });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @FunctionalInterface
    private interface Step {
        void run() throws Exception;
    }
}
