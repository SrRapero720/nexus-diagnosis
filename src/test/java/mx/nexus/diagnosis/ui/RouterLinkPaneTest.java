package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.support.ProbeFixtures;
import mx.nexus.diagnosis.ui.components.Components.Detail;
import mx.nexus.diagnosis.ui.components.Components.NoticeSink;
import mx.nexus.diagnosis.ui.components.LinkPane;
import mx.nexus.diagnosis.ui.components.RouterPane;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Label;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static mx.nexus.diagnosis.ui.components.Components.DETAIL_HINT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica las tarjetas "Router y NAT" y "Equipo y enlace": insignias, avisos por id de prueba, tinte y detalles. */
@DisplayName("Tarjetas de router y de enlace")
public class RouterLinkPaneTest {
    private static final long NOW = 1_700_000_000_000L;

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Nested
    @DisplayName("Router y NAT")
    class Router {
        @Test
        @DisplayName("Sin medir: cinco insignias neutrales y avisos no medidos")
        void freshCardIsNeutralAndUnmeasured() throws Exception {
            fx(() -> {
                Fixture<RouterPane> fixture = router();
                RouterPane pane = fixture.pane();
                List<String> ids = List.of("router-fingerprint", "router-upnp", "router-tr064", "router-nat", "router-sip");
                List<String> texts = List.of("Router: Sin medir", "UPnP: Sin medir", "TR-064: Sin medir", "NAT: Sin medir", "SIP ALG: Sin medir");
                for (int i = 0; i < ids.size(); i++) {
                    Node badge = fixture.root().lookup("#" + ids.get(i));
                    assertTrue(badge.getStyleClass().containsAll(List.of("nx-clickable", "nx-state-neutral")), ids.get(i));
                    assertTrue(badge.getAccessibleText().endsWith(DETAIL_HINT));
                    assertEquals(texts.get(i), text(fixture, ids.get(i)));
                }
                assertEquals(List.of("router", "upnp", "tr064", "nat", "sip-alg"), List.copyOf(fixture.notices().keySet()));
                for (Notice notice: fixture.notices().values()) assertFalse(notice.measured());
                assertTrue(pane.node().getStyleClass().contains("nx-box-neutral"));
                for (String id: ids) assertFalse(texts(open(fixture, id).body()).isEmpty(), id);
                return null;
            });
        }

        @Test
        @DisplayName("Telnet abierto es malo, el doble NAT es ámbar y la NAT moderada solo informa")
        void verdictsFollowTheirFindings() throws Exception {
            fx(() -> {
                Fixture<RouterPane> fixture = router();
                RouterPane pane = fixture.pane();
                pane.updateRouter(ProbeFixtures.upnp(), ProbeFixtures.tr064(), ProbeFixtures.router());
                pane.updateNat(ProbeFixtures.nat(), ProbeFixtures.sipAlg());
                assertEquals(new Notice("Huella del router", State.BAD, true, fixture.root().lookup("#router-fingerprint"),
                        "Huawei · 90 %"), fixture.notices().get("router"));
                assertEquals(State.AMBER, fixture.notices().get("upnp").state(), "double NAT is a warning");
                assertEquals("Doble NAT", fixture.notices().get("upnp").summary());
                assertEquals(State.NEUTRAL, fixture.notices().get("tr064").state());
                assertTrue(fixture.notices().get("tr064").measured());
                Notice nat = fixture.notices().get("nat");
                assertEquals(State.NEUTRAL, nat.state(), "a moderate NAT never raises a drawer warning");
                assertTrue(nat.measured());
                assertEquals("NAT: Moderada", text(fixture, "router-nat"));
                assertTrue(fixture.root().lookup("#router-nat").getAccessibleText().contains("Cono restringido por puerto"));
                assertEquals(State.BAD, fixture.notices().get("sip-alg").state());
                assertEquals("SIP ALG: Detectado", text(fixture, "router-sip"));
                assertTrue(pane.node().getStyleClass().contains("nx-box-bad"));
                // CON CGNAT LA NAT MODERADA SI AVISA: ABRIR PUERTOS EN EL ROUTER YA NO SIRVE
                NatResult moderate = ProbeFixtures.nat();
                pane.updateNat(new NatResult(moderate.mapping(), moderate.filtering(), moderate.hairpin(), moderate.classic(),
                        moderate.gaming(), moderate.localIp(), moderate.localPort(), moderate.publicIp(), moderate.publicPort(), true,
                        false, moderate.server(), State.AMBER, moderate.summary(), moderate.at()), null);
                assertEquals(State.AMBER, fixture.notices().get("nat").state());
                assertFalse(fixture.notices().get("sip-alg").measured());
                ThemeTest.snapshot(fixture.root(), "router-card");
                return null;
            });
        }

        @Test
        @DisplayName("El detalle de UPnP lista las redirecciones y el del router sus observaciones")
        void detailsCarryMappingsAndFindings() throws Exception {
            fx(() -> {
                Fixture<RouterPane> fixture = router();
                fixture.pane().updateRouter(ProbeFixtures.upnp(), ProbeFixtures.tr064(), ProbeFixtures.router());
                Detail upnp = open(fixture, "router-upnp");
                List<String> texts = texts(upnp.body());
                assertTrue(texts.contains("UDP 3074"), texts.toString());
                assertTrue(texts.contains("192.168.1.20:3074"));
                assertTrue(texts.contains("Permanente"));
                assertTrue(texts.contains("Doble NAT"));
                assertTrue(texts(open(fixture, "router-fingerprint").body()).contains("Telnet abierto en el router"));
                return null;
            });
        }

        @Test
        @DisplayName("Un null borra lo medido de una prueba")
        void nullClearsTheResults() throws Exception {
            fx(() -> {
                Fixture<RouterPane> fixture = router();
                RouterPane pane = fixture.pane();
                pane.updateRouter(ProbeFixtures.upnp(), ProbeFixtures.tr064(), ProbeFixtures.router());
                pane.updateRouter(null, null, null);
                assertEquals("Router: Sin medir", text(fixture, "router-fingerprint"));
                assertFalse(fixture.notices().get("router").measured());
                assertTrue(pane.node().getStyleClass().contains("nx-box-neutral"));
                return null;
            });
        }
    }

    @Nested
    @DisplayName("Equipo y enlace")
    class Link {
        @Test
        @DisplayName("Half duplex es malo, la retransmisión moderada ámbar y sin elevación TCP queda deshabilitada")
        void verdictsAndSummaries() throws Exception {
            fx(() -> {
                Fixture<LinkPane> fixture = link();
                LinkPane pane = fixture.pane();
                assertEquals(List.of("link", "tcp", "events"), List.copyOf(fixture.notices().keySet()));
                pane.updateLink(ProbeFixtures.link(NOW));
                pane.updateTcp(ProbeFixtures.tcp(NOW));
                pane.updateEvents(ProbeFixtures.events(NOW));
                assertEquals("Enlace L1/L2: 100 Mbps half", text(fixture, "link-layer"));
                assertEquals(State.BAD, fixture.notices().get("link").state());
                assertEquals("TCP: 3.0 % retr · 24 ms", text(fixture, "link-tcp"));
                assertEquals(State.AMBER, fixture.notices().get("tcp").state());
                assertEquals("Eventos de Windows: 2 incidentes", text(fixture, "link-events"));
                assertEquals("2 incidentes", fixture.notices().get("events").summary());
                assertSame(fixture.root().lookup("#link-events"), fixture.notices().get("events").target());
                assertTrue(pane.node().getStyleClass().contains("nx-box-bad"));
                ThemeTest.snapshot(fixture.root(), "link-card");
                pane.updateTcp(ProbeFixtures.tcpNotElevated(NOW));
                assertEquals("TCP: Requiere administrador", text(fixture, "link-tcp"));
                assertEquals(State.DISABLED, fixture.notices().get("tcp").state(), "no elevation is gray, never an error");
                assertTrue(fixture.root().lookup("#link-tcp").getStyleClass().contains("nx-state-disabled"));
                return null;
            });
        }

        @Test
        @DisplayName("El detalle de eventos muestra los canales deshabilitados en gris y los eventos recientes")
        void eventsDetailGraysDisabledChannels() throws Exception {
            fx(() -> {
                Fixture<LinkPane> fixture = link();
                fixture.pane().updateEvents(ProbeFixtures.events(NOW));
                Detail detail = open(fixture, "link-events");
                List<String> texts = texts(detail.body());
                assertTrue(texts.contains("Deshabilitado"), texts.toString());
                assertTrue(texts.stream().anyMatch(text -> text.startsWith("El servidor DHCP rechazó la concesión")), texts.toString());
                Node disabled = nodes(detail.body()).stream().filter(node -> node.getStyleClass().contains("nx-status-glyph-sm")
                        && node.getStyleClass().contains("nx-state-disabled")).findFirst().orElse(null);
                assertNotNull(disabled, "the disabled channel keeps a gray glyph");
                assertFalse(texts(open(fixture, "link-layer").body()).isEmpty());
                assertFalse(texts(open(fixture, "link-tcp").body()).isEmpty());
                return null;
            });
        }
    }

    // CADA TARJETA VIVE EN UNA ESCENA CON EL TEMA Y SU EMBUDO DE AVISOS CONSERVA EL RESUMEN PARA EL ARBOL
    private static Fixture<RouterPane> router() {
        Map<String, Notice> notices = new LinkedHashMap<>();
        List<Detail> details = new ArrayList<>();
        RouterPane pane = new RouterPane(sink(notices));
        pane.detailAction(details::add);
        return new Fixture<>(pane, scene(pane.node(), 900), notices, details);
    }

    private static Fixture<LinkPane> link() {
        Map<String, Notice> notices = new LinkedHashMap<>();
        List<Detail> details = new ArrayList<>();
        LinkPane pane = new LinkPane(sink(notices));
        pane.detailAction(details::add);
        return new Fixture<>(pane, scene(pane.node(), 460), notices, details);
    }

    private static NoticeSink sink(Map<String, Notice> notices) {
        return new NoticeSink() {
            @Override
            public void update(String id, String title, State state, boolean measured, Node target) {
                update(id, title, state, measured, target, "");
            }

            @Override
            public void update(String id, String title, State state, boolean measured, Node target, String summary) {
                notices.put(id, new Notice(title, state, measured, target, summary));
            }
        };
    }

    private static StackPane scene(VBox card, int width) {
        StackPane root = new StackPane(card);
        ThemeTest.scene(root, width, 320);
        return root;
    }

    // LOS DESPLAZAMIENTOS SIN SKIN NO EXPONEN SU CONTENIDO COMO HIJO: SE RECORRE A MANO, TABLAS ANIDADAS INCLUIDAS
    private static List<Node> nodes(Node root) {
        List<Node> found = new ArrayList<>();
        found.add(root);
        if (root instanceof ScrollPane scroll && scroll.getContent() != null) found.addAll(nodes(scroll.getContent()));
        if (root instanceof Parent parent) for (Node child: parent.getChildrenUnmodifiable()) found.addAll(nodes(child));
        return found;
    }

    private static List<String> texts(Region body) {
        return nodes(body).stream().filter(Label.class::isInstance).map(node -> ((Label) node).getText()).toList();
    }

    private static String text(Fixture<?> fixture, String id) {
        return ((Label) fixture.root().lookup("#" + id).lookup(".nx-verdict-val")).getText();
    }

    private static Detail open(Fixture<?> fixture, String id) {
        int before = fixture.details().size();
        fixture.root().lookup("#" + id).fireEvent(new MouseEvent(MouseEvent.MOUSE_CLICKED, 0, 0, 0, 0, MouseButton.PRIMARY, 1,
                false, false, false, false, false, false, false, false, false, true, null));
        assertEquals(before + 1, fixture.details().size(), id);
        return fixture.details().getLast();
    }

    private static void fx(Callable<Void> action) throws Exception {
        FutureTask<Void> task = new FutureTask<>(action);
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    private record Notice(String title, State state, boolean measured, Node target, String summary) {}

    private record Fixture<T>(T pane, StackPane root, Map<String, Notice> notices, List<Detail> details) {}
}
