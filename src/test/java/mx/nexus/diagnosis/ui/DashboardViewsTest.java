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
import mx.nexus.diagnosis.ui.components.Components.Detail;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.Drawer;
import mx.nexus.diagnosis.support.ProbeFixtures;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.TraceRow;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.View;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.event.Event;
import javafx.event.EventType;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static org.junit.jupiter.api.Assertions.*;

// VERIFICA LAS VISTAS RED | HERRAMIENTAS | ARBOL: SELECTOR, DESPLAZAMIENTO PROPIO, AVISOS QUE VUELVEN A SU TARJETA, LA TARJETA
// DNS DE DOS CARAS Y EL DIAGNOSTICO PROFUNDO CON SUS PILDORAS BAJO EL TRACEROUTE.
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
            ScrollPane network = (ScrollPane) root.lookup("#networkView"), tools = (ScrollPane) root.lookup("#toolsView");
            HBox selector = (HBox) root.lookup("#dashboard-view");
            ToggleButton networkButton = (ToggleButton) selector.getChildren().get(0);
            ToggleButton toolsButton = (ToggleButton) selector.getChildren().get(1);
            ToggleButton treeButton = (ToggleButton) selector.getChildren().get(2);
            ScrollPane tree = (ScrollPane) root.lookup("#treeView");
            assertEquals(View.NETWORK, dashboard.view());
            assertTrue(network.isVisible() && network.isManaged());
            assertFalse(tools.isVisible() || tools.isManaged());
            assertFalse(tree.isVisible() || tree.isManaged());
            // CADA OPCION LLEVA SU ICONO Y SU TEXTO. LA VISTA DE SEGURIDAD Y EL BOTON DE HERRAMIENTAS NEXUS YA NO EXISTEN
            assertEquals(List.of("Red", "Herramientas", "Árbol"), List.of(networkButton.getText(), toolsButton.getText(), treeButton.getText()));
            assertEquals(Components.I_TOOLS, ((Label) toolsButton.getGraphic()).getText());
            assertEquals(Components.I_SITEMAP, ((Label) treeButton.getGraphic()).getText());
            assertNull(root.lookup("#securityView"));
            assertNull(root.lookup("#nexus-tools-button"));

            toolsButton.fire();
            assertEquals(View.TOOLS, dashboard.view());
            assertTrue(tools.isVisible() && tools.isManaged());
            assertFalse(network.isVisible() || network.isManaged());
            toolsButton.fire();
            assertTrue(toolsButton.isSelected(), "pressing the active view keeps it selected");
            assertEquals(View.TOOLS, dashboard.view());
            // HERRAMIENTAS: HISTORIAL, NETFIX Y DIAGNOSTICO DE IMPRESORAS, CADA UNO EN SU TARJETA
            assertSame(card(tools, "Historial"), tools.lookup("#tools-history"));
            assertSame(card(tools, "Netfix"), tools.lookup("#tools-netfix"));
            assertSame(card(tools, "Diagnóstico de impresoras"), tools.lookup("#tools-printer"));

            dashboard.view(View.NETWORK);
            assertTrue(networkButton.isSelected() && !toolsButton.isSelected());
            assertTrue(network.isVisible());

            // TECLADO: SOLO LA OPCION ACTIVA ES PARADA DE TAB Y LAS FLECHAS CAMBIAN LA VISTA, DANDO LA VUELTA EN LOS EXTREMOS
            assertTrue(networkButton.isFocusTraversable() && !toolsButton.isFocusTraversable());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.RIGHT, false, false, false, false));
            assertEquals(View.TOOLS, dashboard.view());
            assertTrue(toolsButton.isFocusTraversable() && !networkButton.isFocusTraversable());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.RIGHT, false, false, false, false));
            assertEquals(View.TREE, dashboard.view());
            assertTrue(tree.isVisible() && tree.isManaged());
            assertFalse(tools.isVisible() || network.isVisible());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.RIGHT, false, false, false, false));
            assertEquals(View.NETWORK, dashboard.view());
            selector.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.LEFT, false, false, false, false));
            assertEquals(View.TREE, dashboard.view());
        });
    }

    @Test
    void noticesReturnToTheNetworkViewAndRevealTheCardThatOwnsTheirTarget() throws Exception {
        DashboardScreen[] holder = new DashboardScreen[1];
        StackPane[] roots = new StackPane[1];
        fx(() -> {
            holder[0] = new DashboardScreen();
            roots[0] = frame(holder[0], 1320);
            holder[0].view(View.TOOLS);
            // UN BFE DETENIDO ES EL AVISO MAS GRAVE DE LOS SERVICIOS. SU PILDORA VIVE EN EL DIAGNOSTICO PROFUNDO
            holder[0].updateInterference(new Interference(null, null, null,
                    List.of(new NetServices.Service("BFE", "Motor de filtrado de base", 1, 2)), new Etw.EtwCapability(true, "")), false);
            assertTrue(holder[0].overviewNode().isVisible());
            notice(holder[0], "Servicios de red").fire();
        });
        fx(() -> {
            assertEquals(View.NETWORK, holder[0].view(), "the services badge lives in the network view");
            Node deep = card(roots[0], "Diagnóstico profundo");
            assertTrue(deep.getStyleClass().contains("nx-jump-target"), "the revealed card pulses");
            assertTrue(deep.getStyleClass().contains("nx-box-bad"), "a stopped BFE paints the deep diagnosis card");
            assertEquals("Servicios de red: 0/1", badge(deep, "deep-services").getText());
            assertThrows(NoSuchElementException.class, () -> card(roots[0], "Servicios de red"), "no separate services card remains");
            holder[0].updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, 5));
            notice(holder[0], "Diagnóstico profundo").fire();
        });
        fx(() -> {
            assertEquals(View.NETWORK, holder[0].view(), "deep diagnosis lives in the network view");
            assertTrue(card(roots[0], "Diagnóstico profundo").getStyleClass().contains("nx-jump-target"));
        });
    }

    @Test
    void deepCardHoldsTheServiceAndRootBadgesThatOpenTheirDetail() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            populate(dashboard);
            StackPane root = frame(dashboard, 1320);
            Node deep = card(root, "Diagnóstico profundo");
            Detail[] opened = new Detail[1];
            dashboard.detailAction(detail -> opened[0] = detail);
            // LOS DOS BLOQUES DE LA ANTIGUA VISTA DE SEGURIDAD SON AHORA PILDORAS "CLAVE: VALOR" EN SU PROPIA FILA
            assertThrows(NoSuchElementException.class, () -> card(root, "Almacén de raíces"));
            Label services = badge(deep, "deep-services"), rootsBadge = badge(deep, "deep-roots");
            assertEquals("Servicios de red: 3/3", services.getText());
            assertEquals("Almacén de raíces: Limpio", rootsBadge.getText());
            assertSame(services.getParent().getParent(), rootsBadge.getParent().getParent(), "both badges share one row");
            assertNotSame(services.getParent().getParent(), badge(deep, "deep-bridge").getParent().getParent(), "the probe badges form the other row");
            assertEquals("Puente / reenvío: Puente Ethernet + Wi-Fi", badge(deep, "deep-bridge").getText());
            assertEquals("Motor WFP: Abierto", badge(deep, "deep-engine").getText());
            assertFalse(deep.lookupAll(".nx-key").stream().anyMatch(Node::isVisible), "no key labels remain beside the badges");
            Event.fireEvent(services.getParent(), mouse(MouseEvent.MOUSE_CLICKED));
            assertEquals("Servicios de red", opened[0].title());
            // EL CUERPO ES UN DESPLAZAMIENTO AUN SIN SKIN: SE INSPECCIONA SU CONTENIDO
            Node body = ((ScrollPane) opened[0].body()).getContent();
            assertTrue(body.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).anyMatch("BFE"::equals));
            Event.fireEvent(rootsBadge.getParent(), mouse(MouseEvent.MOUSE_CLICKED));
            assertEquals("Almacén de raíces", opened[0].title());
            assertEquals(Components.I_CERT, opened[0].glyph());
        });
    }

    @Test
    void noticeDrawerHangsBelowTheHeaderAndOpensUnderThePointer() throws Exception {
        DashboardScreen[] holder = new DashboardScreen[1];
        StackPane[] roots = new StackPane[1];
        fx(() -> {
            holder[0] = new DashboardScreen();
            roots[0] = frame(holder[0], 1320);
            VBox drawer = (VBox) holder[0].overviewNode();
            StackPane host = (StackPane) drawer.getParent();
            Node toolbar = roots[0].lookup(".nx-toolbar");
            assertEquals(Drawer.HIDDEN, holder[0].drawer());
            assertFalse(drawer.isVisible());
            assertNotNull(host.getClip(), "the host clips the drawer behind the header");
            assertEquals(-drawer.getHeight(), drawer.getTranslateY(), 0.5, "hidden: the whole drawer sits behind the header");
            assertEquals(toolbar.localToScene(toolbar.getLayoutBounds()).getMaxY(), host.localToScene(host.getLayoutBounds()).getMinY(), 0.5,
                    "the drawer hangs from the bottom edge of the title bar");
            assertNull(toolbar.lookup(".nx-overview"), "the title bar no longer holds the warnings");
            holder[0].updatePing(10, 10, 10, 10, 0, 10, new double[]{10, 10});
            assertEquals(Drawer.PEEK, holder[0].drawer());
            assertTrue(drawer.isVisible());
        });
        Thread.sleep(500);
        fx(() -> {
            VBox drawer = (VBox) holder[0].overviewNode();
            Region edge = (Region) drawer.lookup(".nx-overview-edge");
            assertEquals(-edge.getLayoutY(), drawer.getTranslateY(), 0.5, "peek: only the edge shows below the header");
            ThemeTest.snapshot(roots[0].getScene(), "notice-drawer-peek");
            Event.fireEvent(drawer, mouse(MouseEvent.MOUSE_ENTERED));
            assertEquals(Drawer.OPEN, holder[0].drawer());
        });
        Thread.sleep(500);
        fx(() -> {
            VBox drawer = (VBox) holder[0].overviewNode();
            assertEquals(0, drawer.getTranslateY(), 0.5, "open: the whole strip is visible");
            ThemeTest.snapshot(roots[0].getScene(), "notice-drawer-open");
            Event.fireEvent(drawer, mouse(MouseEvent.MOUSE_EXITED));
            assertEquals(Drawer.PEEK, holder[0].drawer(), "leaving the drawer retracts it");
        });
        Thread.sleep(500);
        fx(() -> {
            VBox drawer = (VBox) holder[0].overviewNode();
            Event.fireEvent(drawer, mouse(MouseEvent.MOUSE_ENTERED));
            assertEquals(Drawer.OPEN, holder[0].drawer());
            notice(holder[0], "Pérdida de paquetes").fire();
            assertEquals(Drawer.PEEK, holder[0].drawer(), "activating a notice retracts the drawer");
            // EL BORDE PASA BAJO EL PUNTERO MIENTRAS SE RECOGE: NO VUELVE A ABRIRSE SOLO
            Event.fireEvent(drawer, mouse(MouseEvent.MOUSE_ENTERED));
            assertEquals(Drawer.PEEK, holder[0].drawer(), "re-entering while it retracts does not reopen it");
            holder[0].updatePing(10, 10, 10, 10, 0, 0, new double[]{10, 10});
            assertEquals(Drawer.HIDDEN, holder[0].drawer(), "a resolved warning hides the drawer");
        });
        Thread.sleep(500);
        fx(() -> {
            VBox drawer = (VBox) holder[0].overviewNode();
            assertFalse(drawer.isVisible());
            assertEquals(-drawer.getHeight(), drawer.getTranslateY(), 0.5);
        });
    }

    // LA TIRA MUESTRA DOS AVISOS Y "+N" ABRE UN MENU CON LOS DEMAS: NINGUN AVISO QUEDA INALCANZABLE
    @Test
    void overflowNoticesStayReachableThroughTheMoreMenu() throws Exception {
        DashboardScreen[] holder = new DashboardScreen[1];
        StackPane[] roots = new StackPane[1];
        fx(() -> {
            holder[0] = new DashboardScreen();
            roots[0] = frame(holder[0], 1320);
            DashboardScreen dashboard = holder[0];
            dashboard.updatePing(10, 10, 10, 10, 0, 10, new double[]{10, 10});
            dashboard.updateTrace(List.of(new TraceRow("1", State.AMBER, "192.168.1.1", "router.local", "9.00 ms · * · *", false)),
                    "→ 1.1.1.1 · 1 salto", true);
            dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE))));
            dashboard.updateResolver(CLOUDFLARE, "10ms/-", DashboardScreen.DnsStatus.DEGRADED);
            dashboard.updateDnsHealth(List.of(new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false,
                    true, true, true, DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, 1)));
            HBox strip = (HBox) dashboard.overviewNode().lookup(".nx-overview-notices");
            Button more = (Button) strip.lookup("#overview-more");
            assertNotNull(more, "four notices overflow the two-button strip");
            assertEquals("+2", more.getText());
            assertEquals(3, strip.getChildren().size());
            List<String> hidden = more.getContextMenu().getItems().stream().map(item -> item.getText()).toList();
            assertEquals(2, hidden.size());
            assertTrue(hidden.contains("Traceroute"), hidden.toString());
            more.getContextMenu().getItems().get(hidden.indexOf("Traceroute")).fire();
            assertEquals(Drawer.PEEK, dashboard.drawer(), "choosing a hidden notice retracts the drawer");
            dashboard.updatePing(10, 10, 10, 10, 0, 0, new double[]{10, 10});
            assertEquals("+1", more.getText(), "the counter follows the remaining notices");
            assertEquals(1, more.getContextMenu().getItems().size());
        });
        fx(() -> {
            Node trace = card(roots[0], "Traceroute");
            assertTrue(trace.getStyleClass().contains("nx-jump-target"), "the menu entry revealed its card");
        });
    }

    @Test
    void dnsResolutionAndDnsSecurityShareOneCardButRaiseSeparateNotices() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            StackPane root = frame(dashboard, 1320);
            dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE))));
            dashboard.updateResolver(CLOUDFLARE, "10ms/12ms", DashboardScreen.DnsStatus.OK);
            root.applyCss();
            VBox card = (VBox) root.lookup("#dns-check-card");
            assertNull(root.lookup("#dns-security-card"), "the security view no longer has its own DNS table");
            assertEquals(List.of("Servidor", "Latencia/DNSSEC", "Estado", "DoH", "DoT", "DNSSEC", "Canal"), heads(card));
            assertTrue(card.getStyleClass().contains("nx-box-good"), "resolution alone paints the card");
            // SIN DoH, DoT NI DNSSEC ES INFORMATIVO: NI TIÑE LA TARJETA NI ENTRA AL CAJON
            dashboard.updateDnsHealth(List.of(new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false,
                    false, false, true, DnsHealth.Probe.UNSUPPORTED, DnsHealth.Probe.UNSUPPORTED, false, 1)));
            assertTrue(card.getStyleClass().contains("nx-box-good"), "missing encryption is informational");
            assertThrows(AssertionError.class, () -> notice(dashboard, "Seguridad DNS"));
            assertEquals("DoH: no compatible", card.lookupAll(".nx-status-glyph").stream()
                    .map(Node::getAccessibleText).filter(text -> text != null && text.startsWith("DoH")).findFirst().orElseThrow());
            // UN CANAL REALMENTE ALTERADO (HOSTS SOMBREANDO EL NOMBRE) SI AVISA
            dashboard.updateDnsHealth(List.of(new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false,
                    false, false, true, DnsHealth.Probe.UNSUPPORTED, DnsHealth.Probe.UNSUPPORTED, true, 2)));
            assertTrue(card.getStyleClass().contains("nx-box-warn"), "a shadowed name turns the shared card amber");
            Label latency = (Label) card.lookup(".nx-dns-ms");
            assertEquals("10ms/12ms", latency.getText(), "average and DNSSEC latency share one cell");
            assertTrue(latency.getStyleClass().contains("nx-good"), "the cell keeps the resolver tone");
            assertNotNull(notice(dashboard, "Seguridad DNS"));
            assertThrows(AssertionError.class, () -> notice(dashboard, "DNS"));
            dashboard.updateResolver(CLOUDFLARE, "10ms/-", DashboardScreen.DnsStatus.DEGRADED);
            assertEquals("10ms/-", latency.getText());
            assertTrue(latency.getStyleClass().contains("nx-warn") && !latency.getStyleClass().contains("nx-good"));
            assertNotNull(notice(dashboard, "DNS"), "a degraded resolver raises the resolution notice");
            dashboard.updateResolver(CLOUDFLARE, "-/-", DashboardScreen.DnsStatus.ERROR);
            assertTrue(card.getStyleClass().contains("nx-box-bad"), "a failed resolution outranks the security warning");
        });
    }

    @Test
    void dnsCardFlipsToTheTlsFaceAndATlsNoticeRevealsIt() throws Exception {
        DashboardScreen[] holder = new DashboardScreen[1];
        StackPane[] roots = new StackPane[1];
        fx(() -> {
            holder[0] = new DashboardScreen();
            populate(holder[0]);
            roots[0] = frame(holder[0], 1320);
            VBox card = (VBox) roots[0].lookup("#dns-check-card");
            HBox faces = (HBox) card.lookup("#dns-facet");
            ToggleButton network = (ToggleButton) faces.getChildren().get(0), security = (ToggleButton) faces.getChildren().get(1);
            // MISMO SELECTOR QUE TUVO LA CABECERA: SOLO ICONOS CON SU TOOLTIP Y RED ELEGIDA. LA VISTA DE SEGURIDAD YA NO TIENE TLS
            assertTrue(network.isSelected() && network.getText().isEmpty() && security.getText().isEmpty());
            assertEquals(List.of("Red", "Seguridad"), List.of(network.getTooltip().getText(), security.getTooltip().getText()));
            assertEquals("Comprobación DNS", title(card));
            Node host = card.lookupAll(".label").stream().filter(label -> "www.google.com".equals(((Label) label).getText())).findFirst().orElseThrow();
            assertTrue(shown(card.lookup(".nx-dns-ms")) && !shown(host), "the DNS face is visible and the TLS face hidden");
            assertEquals(List.of("Servidor", "Latencia/DNSSEC", "Estado", "DoH", "DoT", "DNSSEC", "Canal"), heads(card));
            security.fire();
            assertEquals("Interceptación TLS", title(card));
            assertTrue(shown(host) && !shown(card.lookup(".nx-dns-ms")), "the TLS face replaces the DNS face");
            assertEquals(List.of("Host", "Estado", "Emisor hoja", "Protocolo"), heads(card));
            // LA CAPTURA DESPLAZA LA PAGINA HASTA LA TARJETA PARA MOSTRAR LA CARA TLS EN SU SITIO
            ScrollPane page = (ScrollPane) roots[0].lookup("#networkView");
            roots[0].applyCss();
            roots[0].layout();
            Node content = page.getContent();
            double top = content.sceneToLocal(card.localToScene(card.getBoundsInLocal())).getMinY();
            page.setVvalue(Math.clamp((top - 24) / Math.max(1, content.getBoundsInLocal().getHeight() - page.getViewportBounds().getHeight()), 0, 1));
            roots[0].layout();
            ThemeTest.snapshot(roots[0].getScene(), "dns-card-tls-face");
            network.fire();
            assertEquals("Comprobación DNS", title(card));
            // UNA INTERCEPTACION TIÑE LA TARJETA AUNQUE SU CARA ESTE OCULTA Y SU AVISO LA ABRE
            TlsInspect.Chain intercepted = new TlsInspect.Chain("www.google.com", TlsInspect.State.INTERCEPTED, "Raíz local",
                    "CN=www.google.com", "CN=Proxy CA", "Proxy Corp", 2, "Proxy CA", "Proxy CA", Instant.now().minusSeconds(86_400),
                    Instant.now().plusSeconds(86_400), "TLSv1.3", "TLS_AES_256_GCM_SHA384", "Proxy CA");
            holder[0].updateInterference(new Interference(new TlsInspect.Verdict(List.of(intercepted), TlsInspect.State.INTERCEPTED,
                    List.of("www.google.com")), null, null, List.of(), new Etw.EtwCapability(true, "")), false);
            assertTrue(card.getStyleClass().contains("nx-box-bad"), "the hidden TLS face still paints the card");
            notice(holder[0], "Interceptación TLS").fire();
        });
        fx(() -> {
            VBox card = (VBox) roots[0].lookup("#dns-check-card");
            assertEquals(View.NETWORK, holder[0].view());
            assertEquals("Interceptación TLS", title(card), "the notice opens the face that holds its target");
            assertTrue(((ToggleButton) ((HBox) card.lookup("#dns-facet")).getChildren().get(1)).isSelected());
            assertTrue(card.getStyleClass().contains("nx-jump-target"));
        });
    }

    @Test
    void backgroundEtwCapabilityDoesNotOverwriteTheDeepDiagnosisResult() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            StackPane root = frame(dashboard, 1320);
            dashboard.updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, 5));
            Node deep = card(root, "Diagnóstico profundo");
            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            dashboard.updateInterference(new Interference(null, null, null, List.of(), new Etw.EtwCapability(true, "")), false);
            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            assertFalse(deep.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> "Capacidad ETW".equals(label.getText())));
        });
    }

    @Test
    void deepDiagnosisShowsBridgeRiskBadgeAndEscalatesItsCard() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            StackPane root = frame(dashboard, 1320);
            BridgeAudit.Audit bridge = new BridgeAudit.Audit(BridgeAudit.Verdict.BRIDGE_RISK,
                    true, true, true, true, true, true, false, true, false,
                    List.of("Ethernet"), List.of("Wi-Fi"), List.of("{bridge}"), List.of(), List.of(),
                    "Puente de Windows presente con Ethernet y Wi-Fi activos · Ethernet=Ethernet [if=7]"
                            + " · Wi-Fi=Wi-Fi [if=8] · puente={bridge}");
            dashboard.updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0, null, null, null, null, bridge));
            Node deep = card(root, "Diagnóstico profundo");
            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            // LA PILDORA RESUME EL VEREDICTO Y SU TOOLTIP CONSERVA LA EVIDENCIA LINEA A LINEA
            Label badge = badge(deep, "deep-bridge");
            assertEquals("Puente / reenvío: Puente Ethernet + Wi-Fi", badge.getText());
            Region pill = (Region) badge.getParent();
            assertTrue(pill.getStyleClass().contains("nx-state-bad"));
            assertTrue(pill.getAccessibleText().contains("Puente activo con Ethernet y Wi-Fi"));
            assertTrue(pill.getAccessibleText().contains("\nEthernet=Ethernet [if=7]"));
            assertTrue(pill.getAccessibleText().contains("\nWi-Fi=Wi-Fi [if=8]"));
        });
    }

    @Test
    void oneMosaicPutsTracerouteOverDeepDiagnosisAndDualStackBesideDns() throws Exception {
        // CUARTETOS DE COLUMNA, FILA, ANCHO Y ALTO EN EL ORDEN DE titles. 1500 Y 1010 SON LOS ANCHOS MINIMOS DE SU DISPOSICION
        List<String> titles = List.of("Ping", "Ancho de banda", "Traceroute", "Diagnóstico profundo", "Comprobación DNS",
                "Doble pila / IPv6", "Wi-Fi", "Router y NAT", "Equipo y enlace");
        Map<Integer, int[]> layouts = Map.of(
                1500, new int[]{0, 0, 2, 1, 2, 0, 2, 1, 4, 0, 2, 2, 4, 2, 2, 1, 0, 1, 2, 1, 2, 1, 2, 1, 0, 2, 4, 1, 0, 3, 4, 1, 4, 3, 2, 1},
                1010, new int[]{0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 2, 1, 0, 2, 2, 1, 0, 3, 1, 1, 1, 3, 1, 1, 0, 4, 2, 1, 0, 5, 1, 1, 1, 5, 1, 1},
                800, new int[]{0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 2, 1, 0, 2, 1, 1, 0, 3, 2, 1, 1, 2, 1, 1, 0, 4, 2, 1, 0, 5, 1, 1, 1, 5, 1, 1},
                560, new int[]{0, 0, 1, 1, 0, 1, 1, 1, 0, 2, 1, 1, 0, 3, 1, 1, 0, 4, 1, 1, 0, 5, 1, 1, 0, 6, 1, 1, 0, 7, 1, 1, 0, 8, 1, 1});
        for (Map.Entry<Integer, int[]> layout: layouts.entrySet()) fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            populate(dashboard);
            populateProbes(dashboard);
            StackPane root = frame(dashboard, layout.getKey());
            GridPane mosaic = (GridPane) root.lookup("#dns-check-card").getParent();
            VBox content = (VBox) ((ScrollPane) root.lookup("#networkView")).getContent();
            assertEquals(3, content.getChildren().size(), "adapters, the mosaic and devices");
            assertSame(mosaic, content.getChildren().get(1));
            assertEquals(titles.size(), mosaic.getChildren().size());
            int[] spans = layout.getValue();
            for (int i = 0; i < titles.size(); i++) {
                Node card = card(mosaic, titles.get(i));
                assertSame(mosaic, card.getParent());
                assertEquals(List.of(spans[4 * i], spans[4 * i + 1], spans[4 * i + 2], spans[4 * i + 3]),
                        List.of(GridPane.getColumnIndex(card), GridPane.getRowIndex(card), GridPane.getColumnSpan(card), GridPane.getRowSpan(card)),
                        titles.get(i) + " at " + layout.getKey() + "px");
            }
            ThemeTest.snapshot(root.getScene(), "dashboard-mosaic-" + layout.getKey());
            if (layout.getKey() < 1000) return;
            // DESDE 1010 LA TABLA DNS DE SIETE COLUMNAS CABE JUNTO A DOBLE PILA SIN DESPLAZAMIENTO HORIZONTAL
            ScrollPane dns = (ScrollPane) root.lookup("#dns-check-card").lookup(".nx-inline-scroll");
            assertTrue(dns.getContent().minWidth(-1) <= dns.getViewportBounds().getWidth() + 0.5,
                    "DNS fits beside the dual stack at " + layout.getKey() + "px");
            Bounds ping = card(mosaic, "Ping").getBoundsInParent(), bw = card(mosaic, "Ancho de banda").getBoundsInParent(),
                    trace = card(mosaic, "Traceroute").getBoundsInParent(), deep = card(mosaic, "Diagnóstico profundo").getBoundsInParent(),
                    check = card(mosaic, "Comprobación DNS").getBoundsInParent(), dual = card(mosaic, "Doble pila / IPv6").getBoundsInParent(),
                    wifi = card(mosaic, "Wi-Fi").getBoundsInParent(), router = card(mosaic, "Router y NAT").getBoundsInParent(),
                    link = card(mosaic, "Equipo y enlace").getBoundsInParent();
            assertEquals(check.getMinY(), dual.getMinY(), 0.5, "Dual stack shares the row of the DNS check");
            assertTrue(dual.getMinY() > bw.getMaxY() && dual.getMinX() >= bw.getMinX() - 0.5 && dual.getMaxX() <= bw.getMaxX() + 0.5,
                    "Dual stack sits below Ancho de banda");
            assertTrue(deep.getMinY() > trace.getMaxY(), "Deep diagnosis sits right below Traceroute");
            // ROUTER Y NAT JUNTO A EQUIPO Y ENLACE CIERRAN EL MOSAICO BAJO WI-FI
            assertEquals(router.getMinY(), link.getMinY(), 0.5, "Router y NAT shares its row with Equipo y enlace");
            assertTrue(router.getMinY() > wifi.getMaxY() && router.getMinX() == wifi.getMinX(), "Router y NAT sits below Wi-Fi");
            if (layout.getKey() < 1490) return;
            assertEquals(ping.getMinY(), trace.getMinY(), 0.5, "Traceroute starts with the first row");
            assertEquals(dual.getMaxY(), trace.getMaxY(), 0.5, "Traceroute spans the first two rows instead of reaching the devices");
            assertEquals(trace.getMinX(), deep.getMinX(), 0.5, "Deep diagnosis shares the Traceroute column");
            assertEquals(wifi.getMinY(), deep.getMinY(), 0.5, "Wi-Fi and the deep diagnosis share a row");
            assertEquals(deep.getMinX(), link.getMinX(), 0.5, "Equipo y enlace sits below the deep diagnosis");
            assertEquals(wifi.getWidth(), router.getWidth(), 0.5, "Router y NAT keeps the Wi-Fi proportion");
        });
    }

    @Test
    void clearButtonOnlyShowsWhileADeviceOverridesThePingTarget() throws Exception {
        fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            StackPane root = frame(dashboard, 1320);
            Button clear = dashboard.pingClear;
            assertSame(clear, card(root, "Ping").lookup("#ping-clear"), "Limpiar lives in the Ping header");
            assertEquals("Limpiar", clear.getText());
            assertFalse(clear.isVisible() || clear.isManaged());
            assertTrue(clear.isDisabled());
            dashboard.pingTarget("1.2.3.4 · interfaz 7", true);
            assertTrue(clear.isVisible() && clear.isManaged() && !clear.isDisabled());
            dashboard.pingTarget(PING.host, false);
            assertFalse(clear.isVisible() || clear.isManaged());
            assertTrue(clear.isDisabled());
        });
    }

    @Test
    void populatedViewsFitWideAndNarrowWindows() throws Exception {
        for (int width: new int[]{1500, 1010, 560}) for (View view: View.values()) fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            populate(dashboard);
            populateProbes(dashboard);
            dashboard.view(view);
            StackPane root = frame(dashboard, width);
            ScrollPane page = (ScrollPane) root.lookup("#" + view.name().toLowerCase() + "View");
            double viewport = page.getViewportBounds().getWidth();
            for (Node card: page.getContent().lookupAll(".nx-card")) {
                Bounds bounds = card.localToScene(card.getLayoutBounds());
                Bounds content = page.getContent().localToScene(page.getContent().getLayoutBounds());
                assertTrue(bounds.getMaxX() <= content.getMinX() + viewport + 0.5,
                        view + " card overflows at " + width + "px: " + bounds);
            }
            // LA TABLA DNS CABE EN SU TARJETA: NINGUNA COLUMNA QUEDA OCULTA TRAS UN DESPLAZAMIENTO HORIZONTAL
            if (view == View.NETWORK) {
                Node card = page.getContent().lookup("#dns-check-card");
                ScrollPane table = (ScrollPane) card.lookup(".nx-inline-scroll");
                assertTrue(table.getContent().minWidth(-1) <= table.getViewportBounds().getWidth() + 0.5,
                        "the DNS table needs horizontal scrolling at " + width + "px");
                ThemeTest.snapshot(card, "dns-check-card-" + width);
            }
            ThemeTest.snapshot(root.getScene(), "dashboard-" + view.name().toLowerCase() + "-" + width);
            // LA CAPTURA DE LA ESCENA SOLO CUBRE LA VENTANA. EL CONTENIDO COMPLETO MUESTRA EL MOSAICO HASTA LOS DISPOSITIVOS
            ThemeTest.snapshot(page.getContent(), "dashboard-" + view.name().toLowerCase() + "-" + width + "-full");
        });
    }

    // ===================== AUXILIARES =====================

    // MISMA COMPOSICION QUE LA VENTANA: BARRA DE TITULO CON EL SELECTOR DEL DASHBOARD Y LAS VISTAS DEBAJO
    private static StackPane frame(DashboardScreen dashboard, int width) {
        StackPane toolbar = Components.toolbar(dashboard.header(),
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

    // ETIQUETA DE TEXTO DE UNA PILDORA CLICABLE DEL DIAGNOSTICO PROFUNDO. SU PADRE ES LA PILDORA QUE RECIBE EL CLIC
    private static Label badge(Node card, String id) {
        return (Label) card.lookup("#" + id).lookup(".nx-verdict-val");
    }

    private static MouseEvent mouse(EventType<MouseEvent> type) {
        return new MouseEvent(type, 0, 0, 0, 0, MouseButton.NONE, 0, false, false, false, false, false, false, false, false, false, false, null);
    }

    // SOLO LAS CABECERAS DE LA CARA VISIBLE: LA TABLA DE LA OTRA CARA SIGUE EN EL ARBOL, OCULTA
    private static List<String> heads(Node card) {
        return card.lookupAll(".nx-table-head").stream().filter(DashboardViewsTest::shown).map(Label.class::cast).map(Label::getText).toList();
    }

    private static boolean shown(Node node) {
        for (Node step = node; step != null; step = step.getParent()) if (!step.isVisible()) return false;
        return true;
    }

    private static String title(Node card) {
        return ((Label) card.lookup(".nx-card-title")).getText();
    }

    // DATOS DE MUESTRA PARA QUE AMBAS VISTAS SE DIBUJEN COMO EN UNA RED REAL
    private static void populate(DashboardScreen dashboard) {
        Ip google = Ip.parse("8.8.8.8");
        dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE)), Dns.of("Google", List.of(google))));
        dashboard.updateResolver(CLOUDFLARE, "9ms/14ms", DashboardScreen.DnsStatus.OK);
        dashboard.updateResolver(google, "21ms/-", DashboardScreen.DnsStatus.DEGRADED);
        dashboard.updateDnsHealth(List.of(
                new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false, true, true, true,
                        DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, false, 1),
                new DnsHealth("Google", google, false, false, true, true, true, false, true,
                        DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.TIMEOUT, false, 1)));
        dashboard.updatePing(12, 9, 12, 31, 3, 0, new double[]{10, 12, 9, 31, 11, 12});
        dashboard.updateTrace(List.of(new TraceRow("1", State.GOOD, "192.168.1.1", "router.local", "1.00 ms · 1.10 ms · 1.00 ms", false),
                new TraceRow("2", State.NEUTRAL, "10.0.0.1", "último salto conocido", "* · * · *", false,
                        "Último salto conocido: 10.0.0.1"),
                new TraceRow("3", State.NEUTRAL, "· · ·", "sin respuesta", "", false),
                new TraceRow("4", State.AMBER, "1.1.1.1", "one.one.one.one · posible pérdida de paquetes", "9.00 ms · * · *", false)),
                "→ 1.1.1.1 · 4 saltos", true);
        dashboard.bandwidthResults("940 Mbps", "38 Mbps", "2 ms");
        BridgeAudit.Audit bridge = new BridgeAudit.Audit(BridgeAudit.Verdict.BRIDGE_RISK,
                true, true, true, true, true, true, false, true, false,
                List.of("Ethernet"), List.of("Wi-Fi"), List.of("{bridge}"), List.of(), List.of(),
                "Puente de Windows presente con Ethernet y Wi-Fi activos");
        dashboard.updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0, null, null, null, null, bridge));
        Instant now = Instant.now();
        TlsInspect.Chain clean = new TlsInspect.Chain("www.google.com", TlsInspect.State.CLEAN, "Cadena pública válida",
                "CN=www.google.com", "CN=WR2", "Google Trust Services", 3, "GTS Root R1", "GTS Root R1",
                now.minusSeconds(86_400), now.plusSeconds(86_400 * 60), "TLSv1.3", "TLS_AES_256_GCM_SHA384", "GTS Root R1");
        dashboard.updateInterference(new Interference(
                new TlsInspect.Verdict(List.of(clean), TlsInspect.State.CLEAN, List.of()),
                new RootStore.Audit(48, 2, List.of(), List.of(), List.of(), List.of(), 1),
                new ProxyConfig.ProxyState(List.of(new ProxyConfig.Proxy("WinINET", false, "", "", "", true),
                        new ProxyConfig.Proxy("WinHTTP", false, "", "", "", false)), false, ""),
                List.of(new NetServices.Service("BFE", "Motor de filtrado de base", 4, 2),
                        new NetServices.Service("Dnscache", "Cliente DNS", 4, 2),
                        new NetServices.Service("Dhcp", "Cliente DHCP", 4, 2)),
                new Etw.EtwCapability(true, "")), false);
    }

    // ROUTER Y NAT, EQUIPO Y ENLACE CON LOS MISMOS RESULTADOS SINTETICOS DEL REPORTE: APARTE PORQUE SUS AVISOS LLENAN EL CAJON
    private static void populateProbes(DashboardScreen dashboard) {
        long at = System.currentTimeMillis();
        dashboard.routerPane().updateRouter(ProbeFixtures.upnp(), ProbeFixtures.tr064(), ProbeFixtures.router());
        dashboard.routerPane().updateNat(ProbeFixtures.nat(), ProbeFixtures.sipAlg());
        dashboard.linkPane().updateLink(ProbeFixtures.link(at));
        dashboard.linkPane().updateTcp(ProbeFixtures.tcp(at));
        dashboard.linkPane().updateEvents(ProbeFixtures.events(at));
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
