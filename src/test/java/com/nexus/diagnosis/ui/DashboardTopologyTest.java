package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.ServiceInfo;

import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.net.TopologySubnet;
import com.nexus.diagnosis.ui.components.Components;
import com.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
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
    void dhcpMoveKeepsOneNamedRowAndAnIsolatedMissDoesNotDisconnectIt() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            try {
                for (String ip: List.of("192.168.1.20", "192.168.1.40")) {
                    var row = new DashboardScreen.DeviceRow(Components.I_PC, Components.N300,
                            ip.equals("192.168.1.20") ? "Known laptop" : ip, "Dispositivo", "—", ip, "—", "—",
                            "02:11:22:33:44:55", "Conectado", Components.GREEN, "HOST");
                    view.upsertSubnet("lan", "", "192.168.1.0/24", "Router", Components.I_ROUTE,
                            Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(row), "", "", true);
                }
                var root = new StackPane(view.node());
                ThemeTest.scene(root, 1300, 900);
                view.selectSubnet("lan");
                assertEquals(1, view.deviceRows.getChildren().size());
                assertTrue(hasLabel(view.deviceRows, "Known laptop"));
                assertTrue(hasLabel(view.deviceRows, "192.168.1.40"));
                assertFalse(hasLabel(view.deviceRows, "192.168.1.20"));
                view.upsertSubnet("lan", "", "192.168.1.0/24", "Router", Components.I_ROUTE,
                        Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), "", "", true);
                assertTrue(hasLabel(view.deviceRows, "Conectado"));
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
                view.setSubnets(List.of(subnet(ROUTER, "", "192.168.0.0/24", "Router", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of()),
                        subnet("wan-a", ROUTER, "192.168.0.0/24", "WAN0", Topology.Kind.WAN, Topology.Layout.BRANCH, 1, List.of(device("Alpha", "192.168.0.10"))),
                        subnet("wan-b", ROUTER, "192.168.0.0/24", "WAN1", Topology.Kind.WAN, Topology.Layout.BRANCH, 2, List.of(device("Bravo", "192.168.0.10")))));
                StackPane root = new StackPane(view.node());
                ThemeTest.scene(root, 1300, 900);
                view.selectSubnet("wan-b");
                Node savedRow = view.deviceRows.getChildren().getFirst();
                Node savedTab = tab(root, "wan-b");
                assertTrue(hasLabel(view.deviceRows, "Bravo"));
                view.selectSubnet("wan-a");
                assertTrue(hasLabel(view.deviceRows, "Alpha"));
                view.selectSubnet("wan-b");
                assertSame(savedRow, view.deviceRows.getChildren().getFirst());

                view.upsertSubnet("wan-a", ROUTER, "192.168.0.0/24", "WAN0", Components.I_ROUTE,
                        Topology.Kind.WAN, Topology.Layout.BRANCH, 8, List.of(device("Alpha", "192.168.0.10")), "Observed route", "192.168.0.0/24", true);
                assertEquals("wan-b", view.selectedSubnetId());
                assertSame(savedTab, tab(root, "wan-b"));
                view.updateDeviceRows("wan-a", List.of(new DashboardScreen.DeviceFacts("192.168.0.10", "",
                        Components.I_PC, Components.N300, "Alpha resolved", "Dispositivo", "—", "ALPHA", ServiceInfo.NONE)));
                assertTrue(hasLabel(view.deviceRows, "Bravo"));
                view.selectSubnet("wan-a");
                assertTrue(hasLabel(view.deviceRows, "Alpha resolved"));

                view.selectSubnet("wan-b");
                view.reconcileSubnets(Set.of(ROUTER, "wan-a"), false);
                assertEquals("wan-b", view.selectedSubnetId());
                for (int localRound = 0; localRound < 8; localRound++)
                    view.reconcileSubnets(Set.of(ROUTER, "wan-a"), true);
                assertEquals("wan-b", view.selectedSubnetId());
                assertNotNull(tab(root, "wan-b"));
                view.reconcileSubnets(Set.of(ROUTER, "wan-a"), false);
                assertEquals(ROUTER, view.selectedSubnetId());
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
                    view.setSubnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of()),
                            subnet(SHARED, ROUTER, "192.168.5.0/24", "Router 2", Topology.Kind.UPSTREAM_ROUTER, Topology.Layout.CHAIN, 1, List.of()),
                            subnet("wan-a", SHARED, "192.168.2.0/24", "WAN0", Topology.Kind.WAN, Topology.Layout.BRANCH, 2, List.of(device("Alpha", "192.168.2.10"))),
                            subnet("wan-b", SHARED, "192.168.3.0/24", "WAN1", Topology.Kind.WAN, Topology.Layout.BRANCH, 3, List.of(device("Bravo", "192.168.3.10"))),
                            subnet("wan-c", SHARED, "192.168.4.0/24", "WAN2", Topology.Kind.WAN, Topology.Layout.BRANCH, 4, List.of(device("Charlie", "192.168.4.10")))));
                    view.selectSubnet("wan-b");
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

                    view.setSubnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of()),
                            subnet(SHARED, ROUTER, "192.168.5.0/24", "ONT", Topology.Kind.ONT, Topology.Layout.CHAIN, 1, List.of())));
                    root.applyCss();
                    root.layout();
                    assertTrue(root.lookupAll(".nx-route-branches").stream().map(VBox.class::cast)
                            .allMatch(routes -> routes.getChildren().size() == 1));
                    assertFalse(root.lookup("#caption").isVisible());
                    // UNA ESCENA NUEVA DA UNA CAPTURA INDEPENDIENTE DEL ARBOL ANTERIOR SIN ESPERAR PULSOS EN EL HILO FX.
                    DashboardScreen single = new DashboardScreen();
                    try {
                        single.setSubnets(List.of(subnet(ROUTER, "", "192.168.1.0/24", "Router", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of()),
                                subnet(SHARED, ROUTER, "192.168.5.0/24", "ONT", Topology.Kind.ONT, Topology.Layout.CHAIN, 1, List.of())));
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
    void returningToTheSameAddressesCannotReviveAnEarlierCallback() {
        AtomicReference<DiagnosisController.TopologySource> current = new AtomicReference<>(
                new DiagnosisController.TopologySource("adapter A", 1));
        DiagnosisController.TopologySource captured = current.get();
        BooleanSupplier delayedCallback = () -> current.get() == captured;
        assertTrue(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter A"));
        assertTrue(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter B"));
        assertFalse(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter A"));
        assertEquals("adapter A", current.get().key());
        assertEquals(3, current.get().generation());
        assertFalse(delayedCallback.getAsBoolean());
    }

    @Test
    void identicalRemoteAddressesNeverAcquireTheLocalComputerIdentity() {
        TopologySubnet local = new TopologySubnet(ROUTER, "", "192.168.1.0/24", "Router",
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), "", "");
        TopologySubnet remote = new TopologySubnet("wan-a", ROUTER, "192.168.1.0/24", "WAN0",
                Topology.Kind.WAN, Topology.Layout.BRANCH, 1, List.of(), "", "");
        assertTrue(DiagnosisController.localHost(local, "192.168.1.20", 7, "192.168.1.20"));
        assertFalse(DiagnosisController.localHost(remote, "192.168.1.20", 7, "192.168.1.20"));
        assertFalse(DiagnosisController.localHost(local, "192.168.1.20", 8, "192.168.1.20"));
    }

    private static DashboardScreen.Subnet subnet(String id, String parent, String cidr, String label, Topology.Kind kind,
                                                 Topology.Layout layout, int order, List<DashboardScreen.DeviceRow> devices) {
        return new DashboardScreen.Subnet(id, parent, cidr, label, Components.I_ROUTE, kind,
                layout, order, devices, "Rutas WAN observadas; descubrimiento incompleto.", cidr);
    }

    private static DashboardScreen.DeviceRow device(String name, String address) {
        return new DashboardScreen.DeviceRow(Components.I_PC, Components.N300, name, "Dispositivo", "—",
                address, "—", "—", "", "Conectado", Components.GREEN, "");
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
