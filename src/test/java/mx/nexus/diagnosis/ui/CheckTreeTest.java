package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.ui.components.CheckBoard;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.TraceRow;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.View;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.css.PseudoClass;
import javafx.event.Event;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el árbol de pruebas en la UI: tablero, grises por prerrequisito, cajón filtrado y la pestaña Árbol. */
@DisplayName("Árbol de pruebas en la interfaz")
public class CheckTreeTest {
    private static final Ip CLOUDFLARE = Ip.parse("1.1.1.1");
    private static final PseudoClass CAUSE = PseudoClass.getPseudoClass("cause");

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Nested
    @DisplayName("Tablero")
    class Board {
        @Test
        @DisplayName("Un fallo deshabilita a sus descendientes, se marca como causa y la foto es inmutable")
        void failureBecomesTheCauseAndTheSnapshotIsImmutable() {
            CheckBoard board = new CheckBoard();
            assertTrue(board.put(Check.GATEWAY, State.BAD, true, "Sin respuesta ARP"));
            Map<Check, CheckStatus> resolved = board.resolved();
            assertEquals(State.DISABLED, resolved.get(Check.DNS).state());
            assertSame(Check.GATEWAY, resolved.get(Check.TLS).cause());
            assertEquals("Requiere Puerta de enlace", resolved.get(Check.PING).summary());
            assertTrue(board.cause(Check.GATEWAY));
            assertFalse(board.cause(Check.DNS));
            assertThrows(UnsupportedOperationException.class, () -> resolved.put(Check.DNS, CheckStatus.pending(Check.DNS)));
            assertFalse(board.put(Check.GATEWAY, State.BAD, true, "Sin respuesta ARP"), "the same notice changes nothing");
        }

        @Test
        @DisplayName("Un aviso sin medir nunca bloquea y un DISABLED medido es una prueba que no aplica")
        void unmeasuredNeverBlocksAndMeasuredDisabledIsNotApplicable() {
            CheckBoard board = new CheckBoard();
            board.put(Check.GATEWAY, State.BAD, false, "");
            assertEquals(State.NEUTRAL, board.resolved().get(Check.GATEWAY).state());
            assertEquals("Sin medir", board.resolved().get(Check.GATEWAY).summary());
            assertEquals(State.NEUTRAL, board.resolved().get(Check.DNS).state());
            board.put(Check.IPV6, State.DISABLED, true, "La red no ofrece IPv6");
            CheckStatus ipv6 = board.resolved().get(Check.IPV6);
            assertEquals(State.DISABLED, ipv6.state());
            assertFalse(ipv6.blocked());
            assertSame(Check.IPV6, board.resolved().get(Check.EYEBALLS).cause());
            assertFalse(board.cause(Check.IPV6), "a check that does not apply disables its children but is no failure");
            assertFalse(board.cause(Check.GATEWAY));
            board.put(Check.PING, State.GOOD, true, null);
            assertEquals("Correcto", board.resolved().get(Check.PING).summary(), "a bare state gets a default summary");
        }
    }

    @Nested
    @DisplayName("Retención gris")
    class Hold {
        @Test
        @DisplayName("Una tarjeta retenida guarda el estado de su dueño y lo recupera al liberarse")
        void heldCardKeepsItsOwnerStateUntilReleased() throws Exception {
            fx(() -> {
                VBox card = Components.card(8, new Label("Contenido"));
                Components.boxState(card, State.BAD);
                Components.hold(card, "Requiere Puerta de enlace");
                assertTrue(card.getStyleClass().contains("nx-box-disabled") && !card.getStyleClass().contains("nx-box-bad"));
                assertEquals("Requiere Puerta de enlace", card.getAccessibleText());
                // EL DUEÑO SIGUE PUBLICANDO MIENTRAS DURA LA RETENCION: EL GRIS SE MANTIENE
                Components.boxState(card, State.AMBER);
                assertTrue(card.getStyleClass().contains("nx-box-disabled") && !card.getStyleClass().contains("nx-box-warn"));
                Components.hold(card, null);
                assertTrue(card.getStyleClass().contains("nx-box-warn") && !card.getStyleClass().contains("nx-box-disabled"));
                assertNull(card.getAccessibleText(), "the prerequisite tooltip leaves with the hold");
            });
        }

        @Test
        @DisplayName("Una píldora retenida conserva su tooltip propio para cuando se libera")
        void heldPillRestoresItsOwnTooltip() throws Exception {
            fx(() -> {
                Components.VerdictRow pill = Components.verdictRow();
                Components.updateVerdict(pill, State.BAD, "Happy Eyeballs", "Happy Eyeballs: IPv6 sin conexión");
                Components.hold(pill.pill().node, "Requiere IPv6");
                Components.updateVerdict(pill, State.GOOD, "Happy Eyeballs", "Happy Eyeballs: Óptima");
                assertEquals("Requiere IPv6", pill.pill().node.getAccessibleText());
                assertTrue(pill.pill().node.getStyleClass().contains("nx-box-disabled"));
                Components.hold(pill.pill().node, null);
                assertEquals("Happy Eyeballs: Óptima", pill.pill().node.getAccessibleText());
                assertFalse(pill.pill().node.getStyleClass().stream().anyMatch(style -> style.startsWith("nx-box-")));
            });
        }
    }

    @Nested
    @DisplayName("Embudo de avisos")
    class Funnel {
        @Test
        @DisplayName("Una puerta de enlace caída deja en gris DNS, TLS y ping y solo ella avisa")
        void gatewayFailureGraysItsDependentsAndLeadsTheDrawer() throws Exception {
            fx(() -> {
                DashboardScreen dashboard = new DashboardScreen();
                StackPane root = frame(dashboard, 1320);
                dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE))));
                dashboard.updateResolver(CLOUDFLARE, "-/-", DashboardScreen.DnsStatus.ERROR);
                dashboard.updatePing(0, 0, 0, 0, 0, 100, new double[]{0});
                dashboard.updateInterference(new Interference(new TlsInspect.Verdict(List.of(intercepted()), TlsInspect.State.INTERCEPTED,
                        List.of("www.google.com")), null, null, List.of(), new Etw.EtwCapability(true, "")), false);
                Node dns = root.lookup("#dns-check-card"), ping = card(root, "Ping");
                assertTrue(dns.getStyleClass().contains("nx-box-bad"));
                // TLS DEPENDE DE LA RESOLUCION: CON EL DNS CAIDO SE DESHABILITA Y EL DNS AVISA PRIMERO COMO SU CAUSA
                assertEquals(List.of("DNS", "Pérdida de paquetes"), notices(dashboard));
                assertNull(dashboard.overviewNode().lookup("#overview-more"));
                Node tls = dns.lookupAll(".nx-inline-scroll").stream().filter(node -> !node.isVisible()).findFirst().orElseThrow();
                assertEquals("Requiere Resolución DNS", tls.getAccessibleText());

                dashboard.path().updateLan(lan(1, LanAnomalies.Level.DANGER));
                assertEquals(List.of("Puerta de enlace"), notices(dashboard), "the dependent failures leave the drawer");
                assertNull(dashboard.overviewNode().lookup("#overview-more"));
                for (Node blocked: List.of(dns, ping)) {
                    assertTrue(blocked.getStyleClass().contains("nx-box-disabled"), blocked.getId() + " turns gray");
                    assertEquals("Requiere Puerta de enlace", blocked.getAccessibleText());
                }
                assertTrue(tls.getStyleClass().contains("nx-box-disabled"), "the hidden TLS face is gray too");
                assertEquals("Requiere Puerta de enlace", tls.getAccessibleText(), "the root cause replaces the nearer one");
                assertFalse(card(root, "Conexión y adaptadores").getStyleClass().contains("nx-box-disabled"), "the cause keeps its color");
                Map<Check, CheckStatus> checks = dashboard.checks();
                assertEquals(State.BAD, checks.get(Check.GATEWAY).state());
                assertSame(Check.GATEWAY, checks.get(Check.DNS).cause());

                // AL RECUPERARSE LA PUERTA DE ENLACE CADA TARJETA VUELVE A SU PROPIO ESTADO Y SUS AVISOS REGRESAN
                dashboard.path().updateLan(lan(2, LanAnomalies.Level.GOOD));
                assertTrue(dns.getStyleClass().contains("nx-box-bad") && !dns.getStyleClass().contains("nx-box-disabled"));
                assertTrue(ping.getStyleClass().contains("nx-box-bad"));
                assertNull(dns.getAccessibleText());
                assertEquals(List.of("DNS", "Pérdida de paquetes"), notices(dashboard));
                assertEquals("Requiere Resolución DNS", tls.getAccessibleText(), "TLS still waits for the resolution");
            });
        }

        @Test
        @DisplayName("Sin IPv6 en la red Happy Eyeballs queda gris con su causa y nada avisa")
        void missingIpv6GraysHappyEyeballsWithoutAnError() throws Exception {
            fx(() -> {
                DashboardScreen dashboard = new DashboardScreen();
                StackPane root = frame(dashboard, 1320);
                ipv4Only(dashboard);
                Region pill = root.lookupAll(".nx-state-badge").stream().map(Region.class::cast)
                        .filter(badge -> badge.lookupAll(".label").stream().map(Label.class::cast)
                                .anyMatch(label -> "Happy Eyeballs".equals(label.getText()))).findFirst().orElseThrow();
                assertTrue(pill.getStyleClass().contains("nx-state-disabled"));
                assertTrue(pill.getAccessibleText().endsWith("Requiere IPv6"), pill.getAccessibleText());
                assertTrue(card(root, "Doble pila / IPv6").getStyleClass().contains("nx-box-disabled"));
                assertFalse(dashboard.overviewNode().isVisible(), "a network without IPv6 raises no notice");
                Map<Check, CheckStatus> checks = dashboard.checks();
                assertEquals(State.GOOD, checks.get(Check.INTERNET).state());
                assertEquals("La red no ofrece IPv6", checks.get(Check.IPV6).summary());
                assertFalse(checks.get(Check.IPV6).blocked());
                assertSame(Check.IPV6, checks.get(Check.EYEBALLS).cause());
                assertEquals(State.DISABLED, checks.get(Check.WIFI).state(), "a wired-only computer has no Wi-Fi to test");
                Node ipv6 = root.lookup("#tree-node-ipv6");
                assertTrue(ipv6.getStyleClass().contains("nx-state-disabled") && !ipv6.getPseudoClassStates().contains(CAUSE),
                        "the tree grays IPv6 without blaming it");
            });
        }
    }

    @Nested
    @DisplayName("Pestaña Árbol")
    class Tab {
        @Test
        @DisplayName("Dibuja cada prueba una vez, sin cajas encimadas y con una arista por prueba")
        void drawsEveryCheckOnceWithoutOverlaps() throws Exception {
            fx(() -> {
                DashboardScreen dashboard = new DashboardScreen();
                dashboard.view(View.TREE);
                StackPane root = frame(dashboard, 1320);
                Node card = root.lookup("#tree-card");
                assertTrue(root.lookup("#treeView").isVisible());
                assertNotNull(card.lookup("#tree-root"));
                List<Bounds> boxes = new ArrayList<>();
                for (Check check: Check.values()) {
                    Node node = card.lookup("#tree-node-" + check.id());
                    assertNotNull(node, check.id());
                    assertEquals(!check.group(), node.isFocusTraversable(), check.id());
                    Bounds bounds = node.getBoundsInParent();
                    for (Bounds other: boxes) assertFalse(bounds.intersects(other), check.id() + " overlaps another node");
                    boxes.add(bounds);
                }
                assertEquals(Check.values().length, card.lookupAll(".nx-tree-edge").size());
            });
        }

        @Test
        @DisplayName("Intro abre la tarjeta de su prueba y un nodo bloqueado lleva a la causa")
        void activatingANodeRevealsItsCardOrTheCause() throws Exception {
            DashboardScreen[] holder = new DashboardScreen[1];
            StackPane[] roots = new StackPane[1];
            fx(() -> {
                holder[0] = new DashboardScreen();
                roots[0] = frame(holder[0], 1320);
                holder[0].updatePing(10, 10, 10, 10, 0, 10, new double[]{10, 10});
                holder[0].view(View.TREE);
                Node node = roots[0].lookup("#tree-node-ping");
                Event.fireEvent(node, new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ENTER, false, false, false, false));
                assertEquals(View.NETWORK, holder[0].view());
            });
            fx(() -> {
                assertTrue(card(roots[0], "Ping").getStyleClass().contains("nx-jump-target"));
                holder[0].path().updateLan(lan(1, LanAnomalies.Level.DANGER));
                holder[0].view(View.TREE);
                Node ping = roots[0].lookup("#tree-node-ping"), gateway = roots[0].lookup("#tree-node-connection-gateway");
                assertTrue(ping.getStyleClass().contains("nx-state-disabled"));
                assertTrue(gateway.getPseudoClassStates().contains(CAUSE), "the gateway is the marked cause");
                assertEquals("Requiere Puerta de enlace", ((Label) ping.lookup(".nx-tree-sub")).getText());
                Event.fireEvent(ping, new MouseEvent(MouseEvent.MOUSE_CLICKED, 0, 0, 0, 0, MouseButton.PRIMARY, 1,
                        false, false, false, false, true, false, false, true, false, true, null));
                assertEquals(View.NETWORK, holder[0].view());
            });
            fx(() -> assertTrue(card(roots[0], "Conexión y adaptadores").getStyleClass().contains("nx-jump-target"),
                    "a blocked node reveals the card of its cause"));
        }

        @Test
        @DisplayName("Una prueba cuyo destino es una píldora hace pulsar la píldora junto con su tarjeta")
        void pillTargetPulsesWithItsCard() throws Exception {
            DashboardScreen[] holder = new DashboardScreen[1];
            StackPane[] roots = new StackPane[1];
            fx(() -> {
                holder[0] = new DashboardScreen();
                roots[0] = frame(holder[0], 1320);
                holder[0].path().updateDualStack(new DualStack.Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true,
                        Eyeballs.Verdict.V6_SLOW), new Eyeballs.Report(List.of(), Eyeballs.Verdict.V6_SLOW, 12, 85, 3, 3, 3, true), 1);
                holder[0].view(View.TREE);
                Event.fireEvent(roots[0].lookup("#tree-node-eyeballs"),
                        new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.SPACE, false, false, false, false));
            });
            fx(() -> {
                Node card = card(roots[0], "Doble pila / IPv6");
                Node pill = card.lookupAll(".nx-state-badge").stream().filter(badge -> badge.lookupAll(".label").stream()
                        .anyMatch(label -> "Happy Eyeballs".equals(((Label) label).getText()))).findFirst().orElseThrow();
                assertEquals(View.NETWORK, holder[0].view());
                assertTrue(card.getStyleClass().contains("nx-jump-target") && pill.getStyleClass().contains("nx-jump-target"));
                assertTrue(pill.getStyleClass().contains("nx-state-warn"), "a slow IPv6 keeps its own amber verdict");
            });
        }

        @Test
        @DisplayName("La pestaña cabe en 1320 y 560 px con el árbol desplazable dentro de su tarjeta")
        void treeTabFitsWideAndNarrowWindows() throws Exception {
            for (int width: new int[]{1320, 560}) for (boolean failing: new boolean[]{false, true}) fx(() -> {
                DashboardScreen dashboard = new DashboardScreen();
                populate(dashboard, failing);
                dashboard.view(View.TREE);
                StackPane root = frame(dashboard, width);
                ScrollPane page = (ScrollPane) root.lookup("#treeView");
                Node card = page.getContent().lookup("#tree-card");
                Bounds bounds = card.localToScene(card.getLayoutBounds());
                Bounds content = page.getContent().localToScene(page.getContent().getLayoutBounds());
                assertTrue(bounds.getMaxX() <= content.getMinX() + page.getViewportBounds().getWidth() + 0.5,
                        "the tree card overflows at " + width + "px: " + bounds);
                if (failing) {
                    // LA CAUSA QUEDA DENTRO DEL AREA VISIBLE DEL ARBOL AUNQUE ESTE NO QUEPA A LO ANCHO
                    Node scroll = card.lookup("#tree-scroll"), cause = card.lookup("#tree-node-connection-gateway");
                    Bounds visible = scroll.localToScene(scroll.getLayoutBounds()), box = cause.localToScene(cause.getLayoutBounds());
                    assertTrue(box.getMinX() >= visible.getMinX() - 0.5 && box.getMaxX() <= visible.getMaxX() + 0.5,
                            "the cause is out of view at " + width + "px: " + box + " in " + visible);
                }
                String name = "tree-" + (failing ? "cause-" : "ok-") + width;
                ThemeTest.snapshot(root.getScene(), name);
                ThemeTest.snapshot(card, name + "-card");
                // LA VISTA RED CON LAS TARJETAS EN GRIS QUE DEPENDEN DE LA CAUSA
                dashboard.view(View.NETWORK);
                root.applyCss();
                root.layout();
                ScrollPane network = (ScrollPane) root.lookup("#networkView");
                Node dns = network.getContent().lookup("#dns-check-card");
                double top = network.getContent().sceneToLocal(dns.localToScene(dns.getBoundsInLocal())).getMinY();
                network.setVvalue(Math.clamp((top - 24) / Math.max(1, network.getContent().getBoundsInLocal().getHeight()
                        - network.getViewportBounds().getHeight()), 0, 1));
                root.layout();
                ThemeTest.snapshot(root.getScene(), name + "-network");
            });
        }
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
        Scene scene = ThemeTest.scene(root, width, 900);
        root.applyCss();
        root.layout();
        assertNotNull(scene);
        return root;
    }

    private static List<String> notices(DashboardScreen dashboard) {
        return ((HBox) dashboard.overviewNode().lookup(".nx-overview-notices")).getChildren().stream()
                .filter(node -> node instanceof Button button && !"overview-more".equals(button.getId()))
                .map(node -> ((Button) node).getText()).toList();
    }

    private static Node card(Node root, String title) {
        return root.lookupAll(".nx-card").stream().filter(card -> card.lookupAll(".nx-card-title").stream()
                .anyMatch(label -> title.equals(((Label) label).getText()))).findFirst().orElseThrow();
    }

    private static LanAnomalies lan(long at, LanAnomalies.Level gateway) {
        Ip router = Ip.parse("192.168.1.1");
        return new LanAnomalies(at, List.of(new LanAnomalies.Access(7, "Ethernet", "ETHERNET", true, true, Ip.parse("192.168.1.20"),
                router, router, at, LanAnomalies.Level.GOOD, "", gateway, gateway == LanAnomalies.Level.GOOD ? "" : "Sin respuesta ARP")),
                null, List.of(), LanAnomalies.Level.GOOD, "", List.of());
    }

    private static TlsInspect.Chain intercepted() {
        return new TlsInspect.Chain("www.google.com", TlsInspect.State.INTERCEPTED, "Raíz local", "CN=www.google.com", "CN=Proxy CA",
                "Proxy Corp", 2, "Proxy CA", "Proxy CA", Instant.now().minusSeconds(86_400), Instant.now().plusSeconds(86_400),
                "TLSv1.3", "TLS_AES_256_GCM_SHA384", "Proxy CA");
    }

    // RED SOLO IPv4 EN UN EQUIPO CABLEADO: LA SALIDA IPv4 CONECTA Y NO HAY DIRECCION GLOBAL IPv6 NI ADAPTADOR WI-FI
    private static void ipv4Only(DashboardScreen dashboard) {
        Eyeballs.Leg v4 = new Eyeballs.Leg(true, Ip.parse("142.250.0.1"), true, 12, true, 30, false);
        Eyeballs.Leg none = new Eyeballs.Leg(false, null, false, -1, false, -1, false);
        Eyeballs.Report eye = new Eyeballs.Report(List.of(new Eyeballs.Race("www.google.com", v4, none)), Eyeballs.Verdict.NO_V6,
                12, -1, 1, 0, 0, false);
        dashboard.path().updateDualStack(new DualStack.Assessment(DualStack.Verdict.V4_ONLY, false, false, false, false,
                Eyeballs.Verdict.NO_V6), eye, 1);
        dashboard.path().updateWifi(new WifiState(false, false, null, List.of()), 1);
    }

    // RED DE MUESTRA PARA LAS CAPTURAS: SANA SALVO EL DNS DEGRADADO, O CON LA PUERTA DE ENLACE CAIDA COMO CAUSA
    private static void populate(DashboardScreen dashboard, boolean failing) {
        Ip google = Ip.parse("8.8.8.8");
        dashboard.path().updateLan(lan(1, failing ? LanAnomalies.Level.DANGER : LanAnomalies.Level.GOOD));
        dashboard.resolvers(List.of(Dns.of("Cloudflare", List.of(CLOUDFLARE)), Dns.of("Google", List.of(google))));
        dashboard.updateResolver(CLOUDFLARE, "9ms/14ms", DashboardScreen.DnsStatus.OK);
        dashboard.updateResolver(google, "21ms/-", DashboardScreen.DnsStatus.DEGRADED);
        dashboard.updateDnsHealth(List.of(
                new DnsHealth("Cloudflare", CLOUDFLARE, false, false, false, false, true, true, true,
                        DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, false, 1),
                new DnsHealth("Google", google, false, false, true, true, true, false, true,
                        DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.TIMEOUT, false, 1)));
        dashboard.updatePing(12, 9, 12, 31, 3, 0, new double[]{10, 12, 9, 31, 11, 12});
        dashboard.updateTrace(List.of(new TraceRow("1", State.GOOD, "192.168.1.1", "router.local", "1.00 ms · 1.10 ms · 1.00 ms", false)),
                "→ 1.1.1.1 · 1 salto", true);
        Instant now = Instant.now();
        TlsInspect.Chain clean = new TlsInspect.Chain("www.google.com", TlsInspect.State.CLEAN, "Cadena pública válida",
                "CN=www.google.com", "CN=WR2", "Google Trust Services", 3, "GTS Root R1", "GTS Root R1",
                now.minusSeconds(86_400), now.plusSeconds(86_400 * 60), "TLSv1.3", "TLS_AES_256_GCM_SHA384", "GTS Root R1");
        dashboard.updateInterference(new Interference(
                new TlsInspect.Verdict(List.of(clean), TlsInspect.State.CLEAN, List.of()),
                new RootStore.Audit(48, 2, List.of(), List.of(), List.of(), List.of(), 1),
                new ProxyConfig.ProxyState(List.of(new ProxyConfig.Proxy("WinINET", false, "", "", "", true)), false, ""),
                List.of(new NetServices.Service("BFE", "Motor de filtrado de base", 4, 2),
                        new NetServices.Service("Dnscache", "Cliente DNS", 4, 2)),
                new Etw.EtwCapability(true, "")), false);
        ipv4Only(dashboard);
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
