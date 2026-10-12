package mx.nexus.diagnosis.ui;


import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.CachedMtu;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiScan;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.ui.components.SecurityPane;

import mx.nexus.diagnosis.ui.components.AdapterHeaderModel;

import mx.nexus.diagnosis.ui.components.NetworkPathPane;

import mx.nexus.diagnosis.ui.components.Components;

import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.Test;
import javafx.application.Platform;
import javafx.animation.PauseTransition;
import javafx.util.Duration;
import java.util.concurrent.CompletableFuture;
import javafx.geometry.Bounds;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.Button;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.Node;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.LinearGradient;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.ui.components.Components.I_EYE;
import static mx.nexus.diagnosis.ui.components.Components.I_EYE_SLASH;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

// VERIFICA QUE LAS FILAS PÚBLICA Y LOCAL DEL ADAPTADOR NUNCA INTERCAMBIEN SUS ALCANCES IPV6.
class NetworkPathPaneTest {
    @Test
    void multiWanBadgeCountsValidatedPublicIpsAndPrivateRoutesWithTheirValidationTime() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            AdapterHeaderModel.Row row = adapter(7, "192.168.1.20", "192.168.1.1", true);
            Adapter.Snapshot snap = new Adapter.Snapshot(List.of(row.health().nic()), row.health().nic(), row.routes());
            Wan.Connection connection = connection(row.health().nic());
            long validated = 1_700_000_000_000L;
            List<Wan> wans = List.of(new Wan(connection, Ip.parse("192.168.2.1"), "path:7:a", Ip.parse("8.8.8.8"), 6, 3, validated),
                    new Wan(connection, Ip.parse("192.168.3.1"), "path:7:b", Ip.parse("9.9.9.9"), 5, 1, validated),
                    new Wan(connection, null, "", Ip.parse("1.1.1.1"), 2, 4, validated));
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            view.reflow(1320);
            view.updateRoutes(snap, List.of(), 1);
            view.updateNetwork(snapshot(row.health().nic(), new WanPath(connection, wans, 24, 13, 3)));
            StackPane root = new StackPane(new ScrollPane(view.adaptersNode()));
            ThemeTest.scene(root, 1320, 860);
            List<Label> labels = root.lookupAll(".label").stream().map(Label.class::cast).toList();
            Label badge = labels.stream().filter(label -> label.getText().startsWith("MultiWAN")).findFirst().orElseThrow();
            assertEquals("MultiWAN 3 IP públicas · 2 rutas privadas", badge.getText());
            assertTrue(labels.stream().noneMatch(label -> label.getText().contains("HISTÓRICA") || label.getText().contains("histórico")));
            Label field = root.lookupAll(".nx-ipv4-public").stream().map(HBox.class::cast)
                    .map(line -> (Label) line.getChildren().getFirst()).filter(label -> label.getText().startsWith("8.8.8.8"))
                    .findFirst().orElseThrow();
            assertTrue(field.getTooltip().getText().contains("Ruta privada 192.168.2.1 · validada " + Text.human(validated)),
                    field.getTooltip().getText());
            Label branchless = root.lookupAll(".nx-ipv4-public").stream().map(HBox.class::cast)
                    .map(line -> (Label) line.getChildren().getFirst()).filter(label -> label.getText().startsWith("1.1.1.1"))
                    .findFirst().orElseThrow();
            assertTrue(branchless.getTooltip().getText().contains("Ruta privada no observada · validada"));

            view.updateNetwork(snapshot(row.health().nic(), new WanPath(connection, List.of(), 24, 3, 1)));
            assertTrue(root.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> label.getText().equals("MultiWAN inconcluso")));
            view.updateNetwork(snapshot(row.health().nic(), new WanPath(new Wan.Connection("NIC", row.health().nic().guid(), 7, Ip.parse("192.168.1.21"),
                    Ip.parse("192.168.1.1")), wans, 24, 24, 3)));
            assertTrue(root.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> label.getText().equals("MultiWAN comprobando…")),
                    "WANs of another source address never belong to this row");
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }
    @Test
    void selectedTestAdapterRendersAfterTheFxPulse() throws Exception {
        if (System.getenv("NEXUS_THEME_TEST_SHOT") == null) return;
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        CompletableFuture<Void> rendered = new CompletableFuture<>();
        Platform.runLater(() -> {
            try {
                Adapter first = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
                Adapter second = adapter(8, "192.168.2.20", "192.168.2.1", false).health().nic();
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(), 1);
                ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                scroll.getStyleClass().add("nx-edge-scroll");
                StackPane root = new StackPane(scroll);
                Scene scene = ThemeTest.scene(root, 1320, 1000);
                view.updateTestAdapter(second.guid());
                // EL PULSO ACTUALIZA LOS PEERS DE RENDER ANTES DE CAPTURAR EL ESTADO SELECCIONADO.
                PauseTransition wide = new PauseTransition(Duration.millis(100));
                wide.setOnFinished(event -> {
                    try {
                        root.applyCss();
                        root.layout();
                        ThemeTest.snapshot(root, "adapter-latch-selected-1320");
                        view.reflow(560);
                        scene.setRoot(new StackPane());
                        ThemeTest.scene(root, 560, 1000);
                        scroll.setVvalue(1);
                        PauseTransition narrow = new PauseTransition(Duration.millis(100));
                        narrow.setOnFinished(done -> {
                            try {
                                root.applyCss();
                                root.layout();
                                ThemeTest.snapshot(root, "adapter-latch-selected-560");
                                rendered.complete(null);
                            } catch (Throwable failure) { rendered.completeExceptionally(failure); }
                        });
                        narrow.play();
                    } catch (Throwable failure) { rendered.completeExceptionally(failure); }
                });
                wide.play();
            } catch (Throwable failure) { rendered.completeExceptionally(failure); }
        });
        rendered.get(30, TimeUnit.SECONDS);
    }

    @Test
    void testEgressLatchStartsAutomaticSwitchesExclusivelyAndSurvivesReflow() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter first = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
            Adapter second = adapter(8, "192.168.2.20", "192.168.2.1", false).health().nic();
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            List<Adapter> choices = new ArrayList<>();
            view.testAdapterAction(nic -> {
                choices.add(nic);
                view.updateTestAdapter(nic == null ? "" : nic.guid());
            });
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(), 1);
            ScrollPane scroll = new ScrollPane(view.adaptersNode());
            scroll.setFitToWidth(true);
            scroll.getStyleClass().add("nx-edge-scroll");
            StackPane root = new StackPane(scroll);
            Scene scene = ThemeTest.scene(root, 1320, 1000);
            ThemeTest.snapshot(root, "adapter-latch-auto-1320");
            for (Node node: root.lookupAll("#adapter-test-egress")) {
                assertFalse(((ToggleButton) node).isSelected());
                assertFalse(node.isDisabled());
            }
            ToggleButton firstButton = root.lookupAll("#adapter-test-egress").stream()
                    .filter(node -> first.equals(node.getUserData())).map(ToggleButton.class::cast).findFirst().orElseThrow();
            ToggleButton secondButton = root.lookupAll("#adapter-test-egress").stream()
                    .filter(node -> second.equals(node.getUserData())).map(ToggleButton.class::cast).findFirst().orElseThrow();
            firstButton.fire();
            assertTrue(firstButton.isSelected());
            assertFalse(secondButton.isSelected());
            secondButton.fire();
            root.applyCss();
            root.layout();
            assertEquals(Components.C_ACCENT_300, ((Label) secondButton.getGraphic()).getTextFill());
            assertFalse(firstButton.isSelected());
            assertTrue(secondButton.isSelected());
            view.reflow(560);
            ToggleButton retained = root.lookupAll("#adapter-test-egress").stream()
                    .filter(node -> second.equals(node.getUserData())).map(ToggleButton.class::cast).findFirst().orElseThrow();
            assertTrue(retained.isSelected());
            scene.setRoot(new StackPane());
            scene = ThemeTest.scene(root, 560, 1000);
            scroll.setVvalue(1);
            root.layout();
            root.applyCss();
            root.layout();
            assertEquals(Components.C_ACCENT_300, ((Label) retained.getGraphic()).getTextFill());
            retained.fire();
            for (Node node: root.lookupAll("#adapter-test-egress")) assertFalse(((ToggleButton) node).isSelected());
            assertEquals(first, choices.get(0));
            assertEquals(second, choices.get(1));
            assertNull(choices.get(2));
            view.updateTestAdapter(second.guid());
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(stats(8, 2)), 2);
            assertEquals(2, root.lookupAll("#adapter-test-egress").size());
            view.updateRoutes(new Adapter.Snapshot(List.of(first), first, List.of()), List.of(), 3);
            Button automatic = (Button) root.lookup("#adapter-test-auto");
            assertTrue(automatic.isVisible());
            automatic.fire();
            assertFalse(automatic.isVisible());
            assertNull(choices.get(3));
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void driverActionsStayBoundToTheirAdapterIncludingDisconnectedInterfaces() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
            Adapter wifi = new Adapter("Wi-Fi", "Wi-Fi", null, "wifi",
                    Adapter.Category.WIFI, false, 71, 8, 80, 0, 0, 1500, 1500, 10, 10,
                    true, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
            Adapter.Snapshot snapshot = new Adapter.Snapshot(List.of(ethernet, wifi), ethernet, List.of());
            for (int width: new int[]{1320, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                view.reflow(width);
                List<Adapter> edited = new ArrayList<>(), reported = new ArrayList<>();
                view.adapterActions(edited::add, reported::add);
                view.updateRoutes(snapshot, List.of(), 1);
                ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                scroll.getStyleClass().add("nx-edge-scroll");
                StackPane root = new StackPane(scroll);
                Scene scene = ThemeTest.scene(root, width, 1000);
                assertEquals(1, root.lookupAll("#adapter-driver-settings").size());
                assertEquals(1, root.lookupAll("#adapter-driver-report").size());
                assertEquals(ethernet, root.lookup("#adapter-driver-settings").getUserData());
                Button visibility = (Button) root.lookup("#adapter-visibility");
                assertFalse(visibility.isDisabled());
                assertEquals("Mostrar adaptadores desconectados", visibility.getTooltip().getText());
                assertEquals(visibility.getTooltip().getText(), visibility.getAccessibleText());
                assertEquals(I_EYE_SLASH, ((Label) visibility.getGraphic()).getText());
                ThemeTest.snapshot(scene, "adapter-visibility-hidden-" + width);

                visibility.fire();
                assertEquals(2, root.lookupAll("#adapter-driver-settings").size());
                assertEquals(2, root.lookupAll("#adapter-driver-report").size());
                assertEquals("Ocultar adaptadores desconectados", visibility.getTooltip().getText());
                assertEquals(visibility.getTooltip().getText(), visibility.getAccessibleText());
                assertEquals(I_EYE, ((Label) visibility.getGraphic()).getText());
                for (Node node: root.lookupAll("#adapter-driver-settings")) {
                    Button settings = (Button) node;
                    assertFalse(settings.isDisabled());
                    settings.fire();
                    assertEquals(settings.getUserData(), edited.getLast());
                    HBox actions = (HBox) settings.getParent();
                    HBox heading = (HBox) actions.getParent();
                    assertEquals("Adaptador", ((Label) heading.getChildren().getFirst()).getText());
                    assertEquals(heading.getChildren().getLast(), actions);
                    Button report = (Button) actions.getChildren().getLast();
                    report.fire();
                    assertEquals(settings.getUserData(), reported.getLast());
                }
                assertTrue(edited.containsAll(List.of(ethernet, wifi)));
                assertTrue(reported.containsAll(List.of(ethernet, wifi)));
                NetworkPathPane shown = new NetworkPathPane((id, title, state, measured, target) -> {});
                shown.reflow(width);
                shown.updateRoutes(snapshot, List.of(), 1);
                ((Button) shown.adaptersNode().lookup("#adapter-visibility")).fire();
                ScrollPane shownScroll = new ScrollPane(shown.adaptersNode());
                shownScroll.setFitToWidth(true);
                shownScroll.getStyleClass().add("nx-edge-scroll");
                StackPane shownRoot = new StackPane(shownScroll);
                Scene shownScene = ThemeTest.scene(shownRoot, width, 1000);
                assertEquals(2, shownRoot.lookupAll("#adapter-driver-settings").size());
                assertEquals(I_EYE, ((Label) ((Button) shownRoot.lookup("#adapter-visibility")).getGraphic()).getText());
                ThemeTest.snapshot(shownScene, "adapter-visibility-shown-" + width);

                view.updateRoutes(snapshot, List.of(), 2);
                assertEquals(2, root.lookupAll("#adapter-driver-settings").size());
                assertEquals(2, root.lookupAll("#adapter-driver-report").size());
                assertEquals("Ocultar adaptadores desconectados", visibility.getTooltip().getText());
                assertEquals(I_EYE, ((Label) visibility.getGraphic()).getText());
                visibility.fire();
                assertEquals(1, root.lookupAll("#adapter-driver-settings").size());
                assertEquals(1, root.lookupAll("#adapter-driver-report").size());
                assertEquals(ethernet, root.lookup("#adapter-driver-settings").getUserData());
                assertEquals("Mostrar adaptadores desconectados", visibility.getTooltip().getText());
                assertEquals(visibility.getTooltip().getText(), visibility.getAccessibleText());
                assertEquals(I_EYE_SLASH, ((Label) visibility.getGraphic()).getText());

                view.updateRoutes(snapshot, List.of(stats(7, 2), stats(8, 1)), 3);
                assertEquals(1, root.lookupAll("#adapter-driver-settings").size());
                assertEquals(wifi, root.lookup("#adapter-driver-settings").getUserData());
                view.updateRoutes(snapshot, List.of(stats(7, 0), stats(8, 0)), 4);
                assertEquals(1, root.lookupAll("#adapter-driver-settings").size());
                assertEquals(ethernet, root.lookup("#adapter-driver-settings").getUserData());
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void disconnectedOnlyInventoryExplainsTheEmptyStateAndCanRevealItsAdapter() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter wifi = new Adapter("Wi-Fi", "Wi-Fi", null, "wifi",
                    Adapter.Category.WIFI, false, 71, 8, 80, 0, 0, 1500, 1500, 10, 10,
                    true, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            view.updateRoutes(new Adapter.Snapshot(List.of(wifi), null, List.of()), List.of(), 1);
            StackPane root = new StackPane(view.adaptersNode());
            ThemeTest.scene(root, 1320, 600);
            assertEquals(0, root.lookupAll("#adapter-driver-settings").size());
            assertTrue(root.lookupAll(".label").stream().map(Label.class::cast)
                    .anyMatch(label -> "Sin adaptadores conectados. Usa el ojo para mostrar los desconectados.".equals(label.getText())));
            Button visibility = (Button) root.lookup("#adapter-visibility");
            assertFalse(visibility.isDisabled());
            visibility.fire();
            assertEquals(1, root.lookupAll("#adapter-driver-settings").size());
            assertEquals(wifi, root.lookup("#adapter-driver-settings").getUserData());
            assertEquals(wifi, root.lookup("#adapter-driver-report").getUserData());
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void wifiSelectionUsesFreshSamplesAndRejectsOlderSnapshots() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            WifiLink link = new WifiLink("Alpha", Mac.parse("AA:11:22:33:44:55"), "802.11ax", 60,
                    100000, 100000, "WPA2", "CCMP", 1, "2.4 GHz");
            WifiScan other = new WifiScan("Bravo", Mac.parse("CC:55:66:77:88:99"), -30, 36, "5 GHz");
            for (int width: new int[]{1320, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                view.reflow(width);
                StackPane root = new StackPane(view.node());
                Scene scene = ThemeTest.scene(root, width, 860);
                view.updateWifi(new WifiState(true, true, link, List.of(
                        new WifiScan("Alpha", link.bssid(), -70, 1, "2.4 GHz"), other)), 100);
                ToggleButton signal = root.lookupAll(".toggle-button").stream()
                        .map(ToggleButton.class::cast).filter(button -> button.getText().equals("Señal")).findFirst().orElseThrow();
                signal.fire();
                assertEquals("-70 dBm", ((Label) root.lookup(".nx-wifi-signal-dbm")).getText());
                view.updateWifi(new WifiState(true, true, link, List.of(
                        new WifiScan("Alpha", link.bssid(), -55, 1, "2.4 GHz"), other)), 200);
                assertEquals("-55 dBm", ((Label) root.lookup(".nx-wifi-signal-dbm")).getText());
                view.updateWifi(null, 150);
                assertEquals("-55 dBm", ((Label) root.lookup(".nx-wifi-signal-dbm")).getText());
                for (String tab: List.of("Lista de APs", "Ocupación por canal", "Señal")) {
                    root.lookupAll(".toggle-button").stream().map(ToggleButton.class::cast)
                            .filter(button -> button.getText().equals(tab)).findFirst().orElseThrow().fire();
                    root.applyCss();
                    root.layout();
                    ThemeTest.snapshot(scene, "wifi-" + width + '-' + tab.replace(' ', '-'));
                }
                view.updateWifi(null, 300);
                assertNull(root.lookup(".nx-wifi-signal-dbm"));
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void ipv6ListsKeepAllAddressesInTheirScopeAndDeduplicateEquivalentLiterals() {
        AssignedIp global = new AssignedIp(Ip.parse("2806:2f0:71c0:f527::20"), 64, 4, 4, 5);
        AssignedIp secondGlobal = new AssignedIp(Ip.parse("2806:2f0:71c0:f527::21"), 64, 4, 4, 5);
        AssignedIp linkLocal = new AssignedIp(Ip.parse("fe80::20"), 64, 4, 2, 4);
        AssignedIp secondLocal = new AssignedIp(Ip.parse("fe80::21"), 64, 4, 2, 4);
        AssignedIp ula = new AssignedIp(Ip.parse("fd00::20"), 64, 4, 4, 5);
        AssignedIp documentation = new AssignedIp(Ip.parse("2001:db8::20"), 64, 4, 1, 1);
        List<AssignedIp> addresses = List.of(global, linkLocal, secondGlobal, secondLocal, ula, documentation,
                new AssignedIp(Ip.parse("2806:2f0:71c0:f527:0:0:0:20"), 64, 4, 4, 5));

        // UNA IPV6 RESERVADA ASIGNADA (LABORATORIO, DOCUMENTACION) ES LOCAL, IGUAL QUE EN LA TABLA DE DISPOSITIVOS
        assertEquals(List.of(linkLocal, secondLocal, ula, documentation), NetworkPathPane.v6Addresses(addresses, false));
        assertEquals(List.of(global, secondGlobal), NetworkPathPane.v6Addresses(addresses, true));
    }

    @Test
    void localIpv6DoesNotFallBackToGlobalLoopbackOrIpv4Addresses() {
        List<AssignedIp> addresses = List.of(
                new AssignedIp(Ip.parse("2806:2f0:71c0:f527::20"), 64, 4, 4, 5),
                new AssignedIp(Ip.parse("::1"), 128, 4, 1, 1),
                new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3));

        assertEquals(List.of(), NetworkPathPane.v6Addresses(addresses, false));
    }

    @Test
    void adapterRowsRenderEveryAddressAndKeepIpv6EgressAndProvidersOnTheirOwnInterface() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter ethernet = new Adapter("Ethernet", "Ethernet", null, "ethernet",
                    Adapter.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1492, 10, 10,
                    true, Ip.parse("192.168.1.1"), "2806:100::/64",
                    List.of(new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3), new AssignedIp(Ip.parse("192.168.1.21"), 24, 4, 3, 3)),
                    List.of(new AssignedIp(Ip.parse("2806:100::20"), 64, 4, 4, 5), new AssignedIp(Ip.parse("2806:100::21"), 64, 4, 4, 5),
                            new AssignedIp(Ip.parse("fe80::20"), 64, 4, 2, 4), new AssignedIp(Ip.parse("fd00::20"), 64, 4, 1, 1)),
                    List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse("192.168.1.1"), null, false, false);
            Adapter wifi = new Adapter("Wi-Fi", "Wi-Fi", null, "wifi",
                    Adapter.Category.WIFI, true, 71, 8, 80, 1000, 1000, 1400, 1280, 10, 10,
                    true, Ip.parse("192.168.2.1"), "2806:200::/64", List.of(new AssignedIp(Ip.parse("192.168.2.20"), 24, 4, 3, 3)),
                    List.of(new AssignedIp(Ip.parse("2806:200::20"), 64, 4, 4, 5), new AssignedIp(Ip.parse("fe80::30"), 64, 4, 2, 4)),
                    List.of(), List.of(), Ip.parse("192.168.2.1"), Ip.parse("fe80::1"), false, false);
            Adapter.Snapshot snap = new Adapter.Snapshot(List.of(ethernet, wifi), ethernet, List.of(
                    new Route(Prefix.parse("0.0.0.0/0"), ethernet.gatewayV4(), 7, 10, false),
                    new Route(Prefix.parse("0.0.0.0/0"), wifi.gatewayV4(), 8, 30, false),
                    new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 80, 10, false)));
            Computer multi = new Computer(1, 1, List.of(
                    network(ethernet, path(ethernet, "8.8.8.8", "9.9.9.9", "1.1.1.1")), network(wifi, path(wifi, "1.0.0.1"))));
            Iphlp.PathSnapshot pathMtus = new Iphlp.PathSnapshot(true, List.of(
                    new Iphlp.IpPath(7, Ip.parse("192.168.1.20"), Ip.parse("1.1.1.1"), Ip.parse("192.168.1.1"), 1492, true),
                    new Iphlp.IpPath(7, Ip.parse("192.168.1.20"), Ip.parse("8.8.8.8"), Ip.parse("192.168.1.1"), 1500, true),
                    new Iphlp.IpPath(7, Ip.parse("2806:100::20"), Ip.parse("2606:4700:4700::1111"), Ip.parse("fe80::1"), 1480, true),
                    new Iphlp.IpPath(8, Ip.parse("192.168.2.20"), Ip.parse("9.9.9.9"), Ip.parse("192.168.2.1"), 1360, true),
                    new Iphlp.IpPath(80, Ip.parse("2806:200::20"), Ip.parse("2620:fe::fe"), Ip.parse("fe80::1"), 1280, true)));
            CachedMtu exactPmtu = Pmtu.cached(Ip.parse("192.168.1.20"), ethernet.ifIndex(), pathMtus);
            assertNotNull(exactPmtu);
            assertTrue(exactPmtu.exactSource());
            assertTrue(NetworkPathPane.pmtuTip(exactPmtu).contains("origen IP exacto"));
            for (int width: new int[]{1320, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                view.reflow(width);
                view.updateRoutes(snap, List.of(), 1);
                view.updatePathMtus(pathMtus);
                view.updateIdentity(new PublicIdentity(Ip.parse("8.8.8.8"), Ip.parse("2806:200::88"), null, null, "", ""), "ethernet", "wifi");
                view.updateNetwork(multi);
                view.updatePublicProviders(Map.of(Ip.parse("8.8.8.8"), new Asn(1, "Provider A", null, "MX"),
                        Ip.parse("2806:100:0:0:0:0:0:20"), new Asn(2, "Provider B", null, "MX")));
                view.updatePublicProviders(Map.of(Ip.parse("9.9.9.9"), new Asn(3, "Provider C", null, "MX"),
                        Ip.parse("2806:200::88"), new Asn(4, "Provider D", null, "MX")));
                ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                scroll.getStyleClass().add("nx-edge-scroll");
                StackPane root = new StackPane(scroll);
                Scene scene = ThemeTest.scene(root, width, 860);
                assertEquals(4, root.lookupAll(".nx-ipv4-public").size());
                assertEquals(4, root.lookupAll(".nx-ipv6-public").size());
                assertEquals(3, root.lookupAll(".nx-ipv4-local").size());
                assertEquals(3, root.lookupAll(".nx-ipv6-local").size());
                assertEquals(6, root.lookupAll(".nx-provider-row").size());
                Map<String, Integer> expectedMtu = Map.of("8.8.8.8", 1492, "9.9.9.9", 1492,
                        "2806:100::20", 1480, "2806:200::88", 1280, "1.1.1.1", 1492);
                for (Map.Entry<String, String> expected: Map.of("8.8.8.8", "Provider A", "9.9.9.9", "Provider C",
                        "2806:100::20", "Provider B", "2806:200::88", "Provider D",
                        "1.1.1.1", "ISP no identificado").entrySet()) {
                    String shown = expected.getKey() + " / PMTU " + expectedMtu.get(expected.getKey());
                    Label field = root.lookupAll(".nx-ip-value-row").stream().map(HBox.class::cast)
                            .map(line -> (Label) line.getChildren().getFirst()).filter(label -> shown.equals(label.getText()))
                            .findFirst().orElseThrow();
                    assertTrue(field.getTooltip().getText().contains(expected.getValue()), field.getTooltip().getText());
                    assertEquals("Copiar " + expected.getKey(), field.getAccessibleText());
                    if ("8.8.8.8".equals(expected.getKey())) {
                        assertTrue(field.getTooltip().getText().contains("rango 1492–1500"));
                        assertTrue(field.getTooltip().getText().contains("asociada solo por interfaz/familia"));
                    }
                }
                GridPane ethernetPanel = root.lookupAll(".nx-adapter-panel").stream().map(GridPane.class::cast)
                        .filter(panel -> panel.lookupAll(".nx-provider-row").stream()
                                .anyMatch(line -> ((List<?>) line.getUserData()).contains("9.9.9.9")))
                        .findFirst().orElseThrow();
                assertFalse(ethernetPanel.lookupAll(".nx-ipv6-public").stream().map(HBox.class::cast)
                        .map(line -> ((Label) line.getChildren().getFirst()).getText())
                        .anyMatch(text -> text.startsWith("2806:200::88 / PMTU ")));
                GridPane wifiPanel = root.lookupAll(".nx-adapter-panel").stream().map(GridPane.class::cast)
                        .filter(panel -> panel.lookupAll(".nx-provider-row").stream()
                                .anyMatch(line -> ((List<?>) line.getUserData()).contains("1.0.0.1")))
                        .findFirst().orElseThrow();
                assertAddressPmtu(ethernetPanel, ".nx-ipv4-public", 1492);
                assertAddressPmtu(ethernetPanel, ".nx-ipv4-local", 1492);
                assertAddressPmtu(ethernetPanel, ".nx-ipv6-public", 1480);
                assertAddressPmtu(ethernetPanel, ".nx-ipv6-local", 1480);
                assertAddressPmtu(wifiPanel, ".nx-ipv4-public", 1360);
                assertAddressPmtu(wifiPanel, ".nx-ipv4-local", 1360);
                assertAddressPmtu(wifiPanel, ".nx-ipv6-public", 1280);
                assertAddressPmtu(wifiPanel, ".nx-ipv6-local", 1280);
                assertEquals("wifi", AdapterFacts.effective(snap, List.of(), true).guid());
                assertEquals("ethernet", AdapterFacts.effective(snap, List.of(), false).guid());
                ThemeTest.snapshot(scene, "adapter-multiline-" + width);
                view.updateIdentity(new PublicIdentity(Ip.parse("8.8.8.8"), Ip.parse("2806:200:0:0:0:0:0:20"), null, null, "", ""), "ethernet", "wifi");
                assertEquals(3, root.lookupAll(".nx-ipv6-public").size());
                view.updateLan(new LanAnomalies(2, List.of(), new LanAnomalies.DhcpScan(2, true, "", false, List.of()),
                        List.of(), LanAnomalies.Level.GOOD, "", List.of()));
                assertDhcpInStatus(root, "0 Respondedores DHCP");
                if (width == 560) {
                    scroll.setVvalue(0.35);
                    root.applyCss();
                    root.layout();
                    ThemeTest.snapshot(scene, "adapter-status-560");
                }
                view.updateLan(new LanAnomalies(3, List.of(), new LanAnomalies.DhcpScan(3, true, "Acceso denegado", false, List.of()),
                        List.of(), LanAnomalies.Level.GOOD, "", List.of()));
                assertDhcpInStatus(root, "Respondedores DHCP inmedibles");
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void conflictsFillRemainingHeightAndSingleProviderGroupsBothFamilies() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            List<AssignedIp> localAddresses = new ArrayList<>();
            for (int suffix = 20; suffix < 28; suffix++)
                localAddresses.add(new AssignedIp(Ip.parse("192.168.1." + suffix), 24, 4, 3, 3));
            Adapter ethernet = new Adapter("Ethernet", "Ethernet", null, "ethernet",
                    Adapter.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1500, 10, 10,
                    true, Ip.parse("192.168.1.1"), "2806:100::/64", localAddresses,
                    List.of(new AssignedIp(Ip.parse("2806:100::20"), 64, 4, 4, 5), new AssignedIp(Ip.parse("fe80::20"), 64, 4, 2, 4)),
                    List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse("192.168.1.1"), Ip.parse("fe80::1"), false, false);
            Adapter.Snapshot snap = new Adapter.Snapshot(List.of(ethernet), ethernet, List.of(
                    new Route(Prefix.parse("0.0.0.0/0"), ethernet.gatewayV4(), 7, 10, false),
                    new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 7, 10, false)));
            for (int width: new int[]{1300, 1900}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                view.reflow(width);
                view.updateRoutes(snap, List.of(), 1);
                view.updateIdentity(new PublicIdentity(Ip.parse("8.8.8.8"), Ip.parse("2806:100::20"), null, null, "", ""), "ethernet", "ethernet");
                Asn provider = new Asn(17072, "Shared ISP", null, "MX");
                view.updatePublicProviders(Map.of(Ip.parse("8.8.8.8"), provider, Ip.parse("2806:100::20"), provider));
                view.updateLan(new LanAnomalies(2, List.of(), new LanAnomalies.DhcpScan(2, true, "", false, List.of()),
                        List.of(), LanAnomalies.Level.GOOD, "", List.of()));
                ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                scroll.getStyleClass().add("nx-edge-scroll");
                StackPane root = new StackPane(scroll);
                Scene scene = ThemeTest.scene(root, width, 860);
                assertEquals(1, root.lookupAll(".nx-provider-row").size());
                Label providerLabel = (Label) ((HBox) root.lookup(".nx-provider-row")).getChildren().getLast();
                for (String ip: List.of("8.8.8.8", "2806:100::20"))
                    assertTrue(providerLabel.getTooltip().getText().contains(ip));
                Map<String, VBox> tiles = new HashMap<>();
                for (Node node: root.lookupAll(".nx-adapter-metric")) {
                    VBox tile = (VBox) node;
                    tiles.put(((Label) ((HBox) tile.getChildren().getFirst()).getChildren().getFirst()).getText(), tile);
                }
                VBox conflicts = tiles.get("Conflictos IP / DAD / ARP"), state = tiles.get("Estado");
                Bounds leftBounds = tiles.get("IP").localToScene(tiles.get("IP").getBoundsInLocal());
                Bounds conflictsBounds = conflicts.localToScene(conflicts.getBoundsInLocal());
                Bounds stateBounds = state.localToScene(state.getBoundsInLocal());
                assertEquals(leftBounds.getMinY(), conflictsBounds.getMinY(), 1);
                assertEquals(leftBounds.getMaxY(), stateBounds.getMaxY(), 1);
                assertEquals(8, stateBounds.getMinY() - conflictsBounds.getMaxY(), 1);
                assertEquals(state.prefHeight(state.getWidth()), state.getHeight(), 1);
                assertTrue(conflicts.getHeight() > conflicts.prefHeight(conflicts.getWidth()));
                ThemeTest.snapshot(scene, "adapter-conflicts-filled-" + width);
                view.updatePublicProviders(Map.of(Ip.parse("2806:100::20"), new Asn(200, "Second ISP", null, "MX")));
                assertEquals(2, root.lookupAll(".nx-provider-row").size());
                Label ipv6 = (Label) ((HBox) root.lookup(".nx-ipv6-public")).getChildren().getFirst();
                assertTrue(ipv6.getTooltip().getText().contains("Second ISP"));
                Label ipv4 = (Label) ((HBox) root.lookup(".nx-ipv4-public")).getChildren().getFirst();
                assertTrue(ipv4.getTooltip().getText().contains("Shared ISP"));
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    private static void assertDhcpInStatus(Node root, String text) {
        List<VBox> tiles = root.lookupAll(".nx-adapter-metric").stream().map(VBox.class::cast)
                .filter(tile -> tile.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> text.equals(label.getText())))
                .toList();
        assertFalse(tiles.isEmpty(), text);
        for (VBox tile: tiles)
            assertEquals("Estado", ((Label) ((HBox) tile.getChildren().getFirst()).getChildren().getFirst()).getText());
    }

    private static void assertAddressPmtu(GridPane panel, String selector, int mtu) {
        List<String> values = panel.lookupAll(selector).stream().map(HBox.class::cast)
                .map(line -> ((Label) line.getChildren().getFirst()).getText()).filter(value -> !"—".equals(value)).toList();
        assertFalse(values.isEmpty(), selector);
        for (String value: values) assertTrue(value.endsWith(" / PMTU " + mtu), value);
    }

    @Test
    void combinedWifiBandBadgesKeepSingleBandColorsAndBlendOnlyAtBandBoundaries() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            List<String> bandNames = List.of("2.4 GHz", "5 GHz", "6 GHz");
            List<Components.BadgeVariant> variants = List.of(Components.BadgeVariant.AMBER, Components.BadgeVariant.GREEN, Components.BadgeVariant.BLUE);
            for (List<Integer> selection: List.of(List.of(0, 1), List.of(0, 1, 2), List.of(0, 2), List.of(1, 2))) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                List<WifiScan> bands = new ArrayList<>();
                List<Label> references = new ArrayList<>();
                for (int index: selection) {
                    bands.add(new WifiScan("Alpha", Mac.parse("AA:11:22:33:44:5" + index), -45, 1, bandNames.get(index)));
                    references.add(Components.badge(bandNames.get(index), variants.get(index)));
                }
                view.updateWifi(new WifiState(true, false, null, bands), 1);
                HBox referenceRow = new HBox(8);
                referenceRow.getChildren().addAll(references);
                StackPane root = new StackPane(new VBox(8, referenceRow, view.node()));
                Scene scene = ThemeTest.scene(root, 1320, 860);
                Label badge = root.lookupAll(".nx-badge").stream().map(Label.class::cast)
                        .filter(label -> label.getStyleClass().stream().anyMatch(style -> style.startsWith("nx-badge-wifi-")))
                        .findFirst().orElseThrow();
                LinearGradient text = assertInstanceOf(LinearGradient.class, badge.getTextFill());
                LinearGradient border = assertInstanceOf(LinearGradient.class, badge.getBorder().getStrokes().getFirst().getTopStroke());
                assertEquals(references.size() * 2, text.getStops().size());
                assertEquals(text.getStops().size(), border.getStops().size());
                for (int index = 0; index < references.size(); index++) {
                    Label reference = references.get(index);
                    assertEquals(reference.getBackground(), badge.getBackground());
                    assertEquals(reference.getOpacity(), badge.getOpacity());
                    for (int stop: new int[]{index * 2, index * 2 + 1}) {
                        assertEquals(reference.getTextFill(), text.getStops().get(stop).getColor());
                        assertEquals(reference.getBorder().getStrokes().getFirst().getTopStroke(), border.getStops().get(stop).getColor());
                        assertEquals(text.getStops().get(stop).getOffset(), border.getStops().get(stop).getOffset());
                    }
                    if (index == references.size() - 1) continue;
                    double start = border.getStops().get(index * 2 + 1).getOffset();
                    double end = border.getStops().get(index * 2 + 2).getOffset();
                    assertEquals((index + 1.0) / references.size(), (start + end) / 2, 0.0001);
                    assertEquals(0.1, end - start, 0.0001);
                }
                ThemeTest.snapshot(scene, "wifi-gradient-" + selection.toString().replaceAll("[^0-9]", ""));
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void backgroundEtwCapabilityDoesNotOverwriteTheDeepDiagnosisResult() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            SecurityPane view = new SecurityPane((id, title, state, measured, target) -> {});
            StackPane root = new StackPane(view.node());
            ThemeTest.scene(root, 1320, 860);
            view.updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, 5));
            VBox deep = root.lookupAll(".nx-card").stream().map(VBox.class::cast)
                    .filter(card -> card.lookupAll(".label").stream().map(Label.class::cast)
                            .anyMatch(label -> "Diagnóstico profundo".equals(label.getText()))).findFirst().orElseThrow();
            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            view.updateInterference(new Interference(null, null, null, List.of(), new Etw.EtwCapability(true, "")), false);
            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            assertFalse(deep.lookupAll(".label").stream().map(Label.class::cast)
                    .anyMatch(label -> "Capacidad ETW".equals(label.getText())));
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void deepDiagnosisShowsBridgeRiskBadgeAndEscalatesItsCard() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            SecurityPane view = new SecurityPane((id, title, state, measured, target) -> {});
            StackPane root = new StackPane(view.node());
            ThemeTest.scene(root, 1320, 860);
            BridgeAudit.Audit bridge = new BridgeAudit.Audit(BridgeAudit.Verdict.BRIDGE_RISK,
                    true, true, true, true, true, true, false, true, false,
                    List.of("Ethernet"), List.of("Wi-Fi"), List.of("{bridge}"), List.of(), List.of(),
                    "Puente de Windows presente con Ethernet y Wi-Fi activos · Ethernet=Ethernet [if=7]"
                            + " · Wi-Fi=Wi-Fi [if=8] · puente={bridge}");
            view.updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0,
                    null, null, null, null, bridge));
            VBox deep = root.lookupAll(".nx-card").stream().map(VBox.class::cast)
                    .filter(card -> card.lookupAll(".label").stream().map(Label.class::cast)
                            .anyMatch(label -> "Diagnóstico profundo".equals(label.getText()))).findFirst().orElseThrow();

            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            assertTrue(deep.lookupAll(".label").stream().map(Label.class::cast)
                    .anyMatch(label -> "Puente / reenvío".equals(label.getText())));
            assertTrue(deep.lookupAll(".label").stream().map(Label.class::cast)
                    .anyMatch(label -> "Puente activo con Ethernet y Wi-Fi".equals(label.getText())));
            Region bridgeBadge = deep.lookupAll(".nx-state-badge").stream().map(Region.class::cast)
                    .filter(badge -> badge.lookupAll(".label").stream().map(Label.class::cast)
                            .anyMatch(label -> "Puente activo con Ethernet y Wi-Fi".equals(label.getText())))
                    .findFirst().orElseThrow();
            assertTrue(bridgeBadge.getAccessibleText().contains("\nEthernet=Ethernet [if=7]"));
            assertTrue(bridgeBadge.getAccessibleText().contains("\nWi-Fi=Wi-Fi [if=8]"));
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    private static Wan.Connection connection(Adapter nic) {
        return new Wan.Connection(nic.friendly(), nic.guid(), nic.ifIndex(), nic.unicastV4().getFirst().ip(), nic.gatewayV4());
    }

    // UNA CONEXION CON WAN SIN RAMA PRIVADA: CADA IP PUBLICA VALIDADA SOLO PERTENECE A SU ADAPTADOR
    private static WanPath path(Adapter nic, String... publics) {
        Wan.Connection connection = connection(nic);
        return new WanPath(connection, List.of(publics).stream().map(ip -> new Wan(connection, null, "", Ip.parse(ip), 8, 1, 1)).toList(),
                24, 24, 3);
    }

    private static Computer.Link network(Adapter nic, WanPath path) {
        return new Computer.Link(nic, List.of(), List.of(path));
    }

    private static Computer snapshot(Adapter nic, WanPath path) {
        return new Computer(1, 1, List.of(network(nic, path)));
    }

    private static Iphlp.IfStats stats(int index, int media) {
        return new Iphlp.IfStats(index, "alias-" + index, "description-" + index, 0, 0,
                media, 2, 1, 0, 1_000, 1_000,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0);
    }

    private static AdapterHeaderModel.Row adapter(int index, String ip, String gateway, boolean preferred) {
        Adapter nic = new Adapter("NIC " + index, "NIC", null, "{" + index + "}",
                Adapter.Category.ETHERNET, true, 6, index, index, 1000, 1000, 1500, 1500, 10, 10,
                true, Ip.parse(gateway), "", List.of(new AssignedIp(Ip.parse(ip), 24, 4, 0, 0)), List.of(),
                List.of(), List.of(), Ip.parse(gateway), null, false, false);
        Route route = new Route(Prefix.parse("0.0.0.0/0"), Ip.parse(gateway), index, 10, false);
        return new AdapterHeaderModel.Row(new SystemInfo.NicHealth(nic, null, null, -1, -1, -1, -1), null, null, List.of(),
                List.of(route), Adapter.Category.ETHERNET, preferred, false);
    }
}
