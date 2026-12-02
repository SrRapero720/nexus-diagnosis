package mx.nexus.diagnosis.ui;


import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Segment;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DashboardTopologyTest {
    @Test
    void publishedRowsReplaceThePreviousFrameWithoutLocalPresenceState() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            try {
                for (String ip: List.of("192.168.1.20", "192.168.1.40")) {
                    String host = ip.equals("192.168.1.20") ? "Known laptop" : "";
                    var row = new Device("", Ip.parse(ip), Mac.parse("02:11:22:33:44:55"), false, null, null, List.of(),
                            host.isEmpty() ? ip : host, null, host, "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
                    view.devices().subnets(List.of(subnet("lan", "", "192.168.1.0/24", "Router",
                            Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(row))));
                }
                var root = new StackPane(view.node());
                ThemeTest.scene(root, 1300, 900);
                view.devices().select("lan");
                assertEquals(1, view.devices().rows().getChildren().size());
                assertFalse(hasLabel(view.devices().rows(), "Known laptop"));
                assertTrue(hasLabel(view.devices().rows(), "192.168.1.40"));
                assertFalse(hasLabel(view.devices().rows(), "192.168.1.20"));
                view.devices().subnets(List.of(subnet("lan", "", "192.168.1.0/24", "Router",
                        Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of())));
                assertTrue(view.devices().rows().getChildren().isEmpty());
            } finally { view.close(); }
            return null;
        });
    }

    private static final String ROUTER = "lan:7:192.168.1.0/24";
    private static final String SHARED = "edge:7:192.168.5.1";

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void overlappingBranchesKeepSelectionRowsAndEnrichmentIsolated() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            try {
                view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.0.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                        subnet("wan-a", ROUTER, "192.168.0.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 1, List.of(device("Alpha", "192.168.0.10"))),
                        subnet("wan-b", ROUTER, "192.168.0.0/24", "WAN1", Segment.Kind.WAN, Segment.Layout.BRANCH, 2, List.of(device("Bravo", "192.168.0.10")))));
                StackPane root = new StackPane(view.node());
                ThemeTest.scene(root, 1300, 900);
                view.devices().select("wan-b");
                Node savedRow = view.devices().rows().getChildren().getFirst();
                Node savedTab = tab(root, "wan-b");
                assertTrue(hasLabel(view.devices().rows(), "Bravo"));
                view.devices().select("wan-a");
                assertTrue(hasLabel(view.devices().rows(), "Alpha"));
                view.devices().select("wan-b");
                assertSame(savedRow, view.devices().rows().getChildren().getFirst());

                view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.0.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                        subnet("wan-a", ROUTER, "192.168.0.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 8, List.of(device("Alpha", "192.168.0.10"))),
                        subnet("wan-b", ROUTER, "192.168.0.0/24", "WAN1", Segment.Kind.WAN, Segment.Layout.BRANCH, 2, List.of(device("Bravo", "192.168.0.10")))));
                assertEquals("wan-b", view.devices().selected());
                assertSame(savedTab, tab(root, "wan-b"));
                view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.0.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                        subnet("wan-a", ROUTER, "192.168.0.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 8, List.of(device("Alpha resolved", "192.168.0.10"))),
                        subnet("wan-b", ROUTER, "192.168.0.0/24", "WAN1", Segment.Kind.WAN, Segment.Layout.BRANCH, 2, List.of(device("Bravo", "192.168.0.10")))));
                assertTrue(hasLabel(view.devices().rows(), "Bravo"));
                view.devices().select("wan-a");
                assertTrue(hasLabel(view.devices().rows(), "Alpha resolved"));

                view.devices().select("wan-b");
                view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.0.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                        subnet("wan-a", ROUTER, "192.168.0.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 8, List.of(device("Alpha resolved", "192.168.0.10")))));
                assertEquals(ROUTER, view.devices().selected());
                assertTrue(root.lookupAll("#topology-node").stream().noneMatch(node -> "wan-b".equals(node.getUserData())));
                assertNotNull(tab(root, "wan-a"));
            } finally {
                view.close();
            }
            return null;
        });
    }

    @Test
    void alternativeRoutesShareTheNextColumnAndLinearRoutesStayHorizontal() throws Exception {
        runFx(() -> {
            for (int width: new int[]{1300, 560}) {
                DashboardScreen view = new DashboardScreen();
                try {
                    view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                            subnet(SHARED, ROUTER, "192.168.5.0/24", "Router 2", Segment.Kind.UPSTREAM_ROUTER, Segment.Layout.CHAIN, 1, List.of()),
                            subnet("wan-a", SHARED, "192.168.2.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 2, List.of(device("Alpha", "192.168.2.10"))),
                            subnet("wan-b", SHARED, "192.168.3.0/24", "WAN1", Segment.Kind.WAN, Segment.Layout.BRANCH, 3, List.of(device("Bravo", "192.168.3.10"))),
                            subnet("wan-c", SHARED, "192.168.4.0/24", "WAN2", Segment.Kind.WAN, Segment.Layout.BRANCH, 4, List.of(device("Charlie", "192.168.4.10")))));
                    view.devices().select("wan-b");
                    StackPane original = new StackPane(view.node());
                    ThemeTest.scene(original, width, 900);
                    VBox card = original.lookupAll(".nx-card").stream().filter(node -> node.lookup("#topology") != null)
                            .map(VBox.class::cast).findFirst().orElseThrow();
                    ScrollPane scroll = new ScrollPane(card);
                    scroll.setFitToWidth(true);
                    StackPane root = new StackPane(scroll);
                    Scene scene = ThemeTest.scene(root, width, 700);
                    Node router = tab(root, ROUTER), shared = tab(root, SHARED);
                    Node first = tab(root, "wan-a"), second = tab(root, "wan-b"), third = tab(root, "wan-c");
                    Parent branch = first.getParent();
                    while (branch != null && !branch.getStyleClass().contains("nx-route-branches")) branch = branch.getParent();
                    assertNotNull(branch);
                    assertEquals(SHARED, branch.getUserData());
                    assertTrue(shared.localToScene(shared.getBoundsInLocal()).getMinX()
                            > router.localToScene(router.getBoundsInLocal()).getMinX());
                    assertEquals(first.localToScene(first.getBoundsInLocal()).getMinY(),
                            shared.localToScene(shared.getBoundsInLocal()).getMinY(), .1);
                    assertEquals(first.localToScene(first.getBoundsInLocal()).getMinX(),
                            second.localToScene(second.getBoundsInLocal()).getMinX(), .1);
                    assertTrue(second.localToScene(second.getBoundsInLocal()).getMinY()
                            > first.localToScene(first.getBoundsInLocal()).getMinY());
                    assertTrue(third.localToScene(third.getBoundsInLocal()).getMinY()
                            > second.localToScene(second.getBoundsInLocal()).getMinY());
                    ThemeTest.snapshot(scene, "wan-routes-" + width);

                    view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                            subnet(SHARED, ROUTER, "192.168.5.0/24", "ONT", Segment.Kind.ONT, Segment.Layout.CHAIN, 1, List.of())));
                    root.applyCss();
                    root.layout();
                    assertTrue(root.lookupAll(".nx-route-branches").stream().map(VBox.class::cast)
                            .allMatch(routes -> routes.getChildren().size() == 1));
                    assertTrue(root.lookupAll(".label").stream().map(Label.class::cast).noneMatch(label -> label.getText().startsWith("Ruta en horizontal")
                            || label.getText().contains("Rutas WAN observadas")), "the card shows no description or coverage text");
                    // UNA ESCENA NUEVA DA UNA CAPTURA INDEPENDIENTE DEL ARBOL ANTERIOR SIN ESPERAR PULSOS EN EL HILO FX.
                    DashboardScreen single = new DashboardScreen();
                    try {
                        single.devices().subnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                                subnet(SHARED, ROUTER, "192.168.5.0/24", "ONT", Segment.Kind.ONT, Segment.Layout.CHAIN, 1, List.of())));
                        StackPane source = new StackPane(single.node());
                        ThemeTest.scene(source, width, 900);
                        VBox singleCard = source.lookupAll(".nx-card").stream().filter(node -> node.lookup("#topology") != null)
                                .map(VBox.class::cast).findFirst().orElseThrow();
                        ScrollPane singleScroll = new ScrollPane(singleCard);
                        singleScroll.setFitToWidth(true);
                        Scene singleScene = ThemeTest.scene(new StackPane(singleScroll), width, 700);
                        ThemeTest.snapshot(singleScene, "single-wan-route-" + width);
                    } finally {
                        single.close();
                    }
                } finally {
                    view.close();
                }
            }
            return null;
        });
    }



    @Test
    void activeTopologyNodeKeepsItsTitleInTheBaseTextColor() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            try {
                view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                        subnet("wan-a", ROUTER, "192.168.2.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.BRANCH, 1, List.of())));
                StackPane root = new StackPane(view.node());
                ThemeTest.scene(root, 1300, 900);
                view.devices().select("wan-a");
                root.applyCss();
                assertEquals(Color.web(Components.TEXT), title(tab(root, "wan-a"), "WAN0").getTextFill());
                assertEquals(Color.web(Components.TEXT), title(tab(root, ROUTER), "Router").getTextFill());
            } finally {
                view.close();
            }
            return null;
        });
    }

    @Test
    void thisPcIsTheFixedOriginOfEveryRouteAndOfThePlaceholder() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            try {
                StackPane root = new StackPane(view.node());
                ThemeTest.scene(root, 1300, 900);
                Node origin = root.lookup("#topology-origin");
                assertTrue(origin.isMouseTransparent());
                assertFalse(origin.isFocusTraversable());
                assertTrue(origin.getStyleClass().containsAll(List.of("nx-subnet-tab", "nx-subnet-tab-origin")));
                assertTrue(hasLabel(origin, "Esta PC"));
                assertTrue(origin.lookupAll(".nx-tag").stream().noneMatch(Node::isVisible), "the origin has no count tag");
                assertEquals(1, routes(root).getChildren().size());
                assertTrue(x(tab(root, "Buscando…")) > x(origin), "the placeholder hangs from this PC");

                view.devices().subnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of()),
                        subnet("wifi", "", "10.0.0.0/24", "Wi-Fi", Segment.Kind.SECONDARY_ROUTER, Segment.Layout.BRANCH, 1, List.of()),
                        subnet("wan-a", ROUTER, "192.168.2.0/24", "WAN0", Segment.Kind.WAN, Segment.Layout.CHAIN, 2, List.of())));
                root.applyCss();
                root.layout();
                VBox routes = routes(root);
                assertEquals(2, routes.getChildren().size(), "every root path is a branch of this PC");
                assertTrue(((StackPane) routes.getParent()).getChildren().getFirst().getStyleClass().contains("nx-topology-spine"));
                assertEquals(x(tab(root, ROUTER)), x(tab(root, "wifi")), .1);
                assertTrue(y(tab(root, "wifi")) > y(tab(root, ROUTER)));
                assertTrue(x(tab(root, ROUTER)) > x(origin));
                assertEquals(y(origin), y(tab(root, ROUTER)), .1);
                view.devices().select("pc");
                assertEquals(ROUTER, view.devices().selected(), "this PC is never a selectable network");
            } finally {
                view.close();
            }
            return null;
        });
    }

    private static VBox routes(Node root) {
        return root.lookupAll(".nx-route-branches").stream().filter(node -> "pc".equals(node.getUserData())).map(VBox.class::cast)
                .findFirst().orElseThrow();
    }

    private static double x(Node node) { return node.localToScene(node.getBoundsInLocal()).getMinX(); }

    private static double y(Node node) { return node.localToScene(node.getBoundsInLocal()).getMinY(); }

    private static Label title(Node tab, String text) {
        return tab.lookupAll(".label").stream().map(Label.class::cast).filter(label -> text.equals(label.getText())).findFirst().orElseThrow();
    }

    private static Segment subnet(String id, String parent, String cidr, String label, Segment.Kind kind,
                                  Segment.Layout layout, int order, List<Device> devices) {
        return new Segment(id, parent, Prefix.parse(cidr), label, kind, layout, order, devices,
                "Rutas WAN observadas; descubrimiento incompleto.", cidr);
    }

    private static Device device(String name, String address) {
        return new Device("", Ip.parse(address), null, false, null, null, List.of(), name, null, name, "", HostEvidence.NONE,
                Device.Presence.OBSERVED, 0, 0);
    }

    private static Node tab(Node root, String id) {
        return root.lookupAll("#topology-node").stream().filter(node -> id.equals(node.getUserData())).findFirst().orElseThrow();
    }

    private static boolean hasLabel(Node root, String text) {
        return root.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> text.equals(label.getText()));
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }
}
