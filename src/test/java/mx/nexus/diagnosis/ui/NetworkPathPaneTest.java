package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.model.IpAddress;
import mx.nexus.diagnosis.model.PathMtu;

import mx.nexus.diagnosis.ui.components.InterferencePane;

import mx.nexus.diagnosis.ui.components.AdapterHeaderModel;

import mx.nexus.diagnosis.ui.components.NetworkPathPane;

import mx.nexus.diagnosis.ui.components.Components;

import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.Asn;
import mx.nexus.diagnosis.backend.result.LanAnomalies;
import mx.nexus.diagnosis.backend.result.Interference;
import mx.nexus.diagnosis.backend.result.WifiLink;
import mx.nexus.diagnosis.backend.result.WifiScan;
import mx.nexus.diagnosis.backend.result.WifiState;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.DeepDiagnosis;
import mx.nexus.diagnosis.backend.MultiWan;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Iphlp;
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
    void multiWanSummaryReportsTheSameThreeExitsAndTwoConfirmationsAsTheList() {
        MultiWan.Candidate candidate = new MultiWan.Candidate("Ethernet", "{nic}", 7, "192.168.1.2", "192.168.1.1");
        MultiWan.Path path = new MultiWan.Path(candidate, List.of(
                new MultiWan.Exit("1.1.1.1", 8, 1, true),
                new MultiWan.Exit("8.8.8.8", 4, 1, true),
                new MultiWan.Exit("9.9.9.9", 1, 1, true)), 24, 13, 3);
        assertEquals("3 observadas · 2 confirmadas", NetworkPathPane.multiWanSummary(path));
        assertEquals(3, path.exits().size());
    }
    @Test
    void selectedTestAdapterRendersAfterTheFxPulse() throws Exception {
        if (System.getenv("NEXUS_THEME_TEST_SHOT") == null) return;
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        CompletableFuture<Void> rendered = new CompletableFuture<>();
        Platform.runLater(() -> {
            try {
                AdapterFacts.Nic first = adapter(7, "192.168.1.20", "192.168.1.1", true).nic();
                AdapterFacts.Nic second = adapter(8, "192.168.2.20", "192.168.2.1", false).nic();
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
                view.updateRoutes(new AdapterFacts.Snapshot(List.of(first, second), first, List.of()), List.of(), 1);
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
            AdapterFacts.Nic first = adapter(7, "192.168.1.20", "192.168.1.1", true).nic();
            AdapterFacts.Nic second = adapter(8, "192.168.2.20", "192.168.2.1", false).nic();
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
            List<AdapterFacts.Nic> choices = new ArrayList<>();
            view.setTestAdapterAction(nic -> {
                choices.add(nic);
                view.updateTestAdapter(nic == null ? "" : nic.guid());
            });
            view.updateRoutes(new AdapterFacts.Snapshot(List.of(first, second), first, List.of()), List.of(), 1);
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
            view.updateRoutes(new AdapterFacts.Snapshot(List.of(first, second), first, List.of()), List.of(stats(8, 2)), 2);
            assertEquals(2, root.lookupAll("#adapter-test-egress").size());
            view.updateRoutes(new AdapterFacts.Snapshot(List.of(first), first, List.of()), List.of(), 3);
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
            AdapterFacts.Nic ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true).nic();
            AdapterFacts.Nic wifi = new AdapterFacts.Nic("Wi-Fi", "Wi-Fi", "BB", "wifi",
                    AdapterFacts.Category.WIFI, false, 71, 8, 80, 0, 0, 1500, 1500, 10, 10,
                    true, "", "", List.of(), List.of(), List.of(), List.of(), "", "", false, false);
            AdapterFacts.Snapshot snapshot = new AdapterFacts.Snapshot(List.of(ethernet, wifi), ethernet, List.of());
            for (int width: new int[]{1320, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
                view.reflow(width);
                List<AdapterFacts.Nic> edited = new ArrayList<>(), reported = new ArrayList<>();
                view.setAdapterActions(edited::add, reported::add);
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
                NetworkPathPane shown = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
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
            AdapterFacts.Nic wifi = new AdapterFacts.Nic("Wi-Fi", "Wi-Fi", "BB", "wifi",
                    AdapterFacts.Category.WIFI, false, 71, 8, 80, 0, 0, 1500, 1500, 10, 10,
                    true, "", "", List.of(), List.of(), List.of(), List.of(), "", "", false, false);
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
            view.updateRoutes(new AdapterFacts.Snapshot(List.of(wifi), null, List.of()), List.of(), 1);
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
            WifiLink link = new WifiLink("Alpha", "AA:11:22:33:44:55", "802.11ax", 60,
                    100000, 100000, "WPA2", "CCMP", 1, "2.4 GHz");
            WifiScan other = new WifiScan("Bravo", "CC:55:66:77:88:99", -30, 36, "5 GHz");
            for (int width: new int[]{1320, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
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
        IphlpUnicast global = new IphlpUnicast("2806:2f0:71c0:f527::20", 64, 4, 4, 5);
        IphlpUnicast secondGlobal = new IphlpUnicast("2806:2f0:71c0:f527::21", 64, 4, 4, 5);
        IphlpUnicast linkLocal = new IphlpUnicast("fe80::20", 64, 4, 2, 4);
        IphlpUnicast secondLocal = new IphlpUnicast("fe80::21", 64, 4, 2, 4);
        IphlpUnicast ula = new IphlpUnicast("fd00::20", 64, 4, 4, 5);
        List<IphlpUnicast> addresses = List.of(global, linkLocal, secondGlobal, secondLocal, ula,
                new IphlpUnicast("2806:2f0:71c0:f527:0:0:0:20", 64, 4, 4, 5));

        assertEquals(List.of(linkLocal, secondLocal, ula), NetworkPathPane.v6Addresses(addresses, false));
        assertEquals(List.of(global, secondGlobal), NetworkPathPane.v6Addresses(addresses, true));
    }

    @Test
    void localIpv6DoesNotFallBackToGlobalOrInvalidAddresses() {
        List<IphlpUnicast> addresses = List.of(
                new IphlpUnicast("2806:2f0:71c0:f527::20", 64, 4, 4, 5),
                new IphlpUnicast("::1", 128, 4, 1, 1),
                new IphlpUnicast("bad-address", 64, 4, 4, 5));

        assertEquals(List.of(), NetworkPathPane.v6Addresses(addresses, false));
    }

    @Test
    void adapterRowsRenderEveryAddressAndKeepIpv6EgressAndProvidersOnTheirOwnInterface() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            AdapterFacts.Nic ethernet = new AdapterFacts.Nic("Ethernet", "Ethernet", "AA", "ethernet",
                    AdapterFacts.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1492, 10, 10,
                    true, "192.168.1.1", "2806:100::/64",
                    List.of(new IphlpUnicast("192.168.1.20", 24, 4, 3, 3), new IphlpUnicast("192.168.1.21", 24, 4, 3, 3)),
                    List.of(new IphlpUnicast("2806:100::20", 64, 4, 4, 5), new IphlpUnicast("2806:100::21", 64, 4, 4, 5),
                            new IphlpUnicast("fe80::20", 64, 4, 2, 4), new IphlpUnicast("fd00::20", 64, 4, 1, 1)),
                    List.of("1.1.1.1"), List.of(), "192.168.1.1", "", false, false);
            AdapterFacts.Nic wifi = new AdapterFacts.Nic("Wi-Fi", "Wi-Fi", "BB", "wifi",
                    AdapterFacts.Category.WIFI, true, 71, 8, 80, 1000, 1000, 1400, 1280, 10, 10,
                    true, "192.168.2.1", "2806:200::/64", List.of(new IphlpUnicast("192.168.2.20", 24, 4, 3, 3)),
                    List.of(new IphlpUnicast("2806:200::20", 64, 4, 4, 5), new IphlpUnicast("fe80::30", 64, 4, 2, 4)),
                    List.of(), List.of(), "192.168.2.1", "fe80::1", false, false);
            AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(ethernet, wifi), ethernet, List.of(
                    new IphlpRoute("0.0.0.0", 0, ethernet.gatewayV4(), 7, 10, false),
                    new IphlpRoute("0.0.0.0", 0, wifi.gatewayV4(), 8, 30, false),
                    new IphlpRoute("::", 0, "fe80::1", 80, 10, false)));
            List<AdapterHeaderModel.Adapter> rows = AdapterHeaderModel.map(snap, List.of(), List.of(), null, 1).adapters();
            MultiWan.Result multi = new MultiWan.Result(List.of(path(rows.getFirst(), List.of(
                    new MultiWan.Exit("8.8.8.8", 8, 1, true), new MultiWan.Exit("9.9.9.9", 8, 1, true), new MultiWan.Exit("1.1.1.1", 8, 1, true))),
                    path(rows.getLast(), List.of(new MultiWan.Exit("1.0.0.1", 24, 1, true)))));
            Iphlp.PathSnapshot pathMtus = new Iphlp.PathSnapshot(true, List.of(
                    new Iphlp.IpPath(7, "192.168.1.20", "1.1.1.1", "192.168.1.1", 1492, true),
                    new Iphlp.IpPath(7, "192.168.1.20", "8.8.8.8", "192.168.1.1", 1500, true),
                    new Iphlp.IpPath(7, "2806:100::20", "2606:4700:4700::1111", "fe80::1", 1480, true),
                    new Iphlp.IpPath(8, "192.168.2.20", "9.9.9.9", "192.168.2.1", 1360, true),
                    new Iphlp.IpPath(80, "2806:200::20", "2620:fe::fe", "fe80::1", 1280, true)));
            PathMtu exactPmtu = IpAddress.observed("192.168.1.20").pathMtu(rows.getFirst().nic().ifIndex(), pathMtus);
            assertNotNull(exactPmtu);
            assertTrue(exactPmtu.exactSource());
            assertTrue(NetworkPathPane.pmtuTip(exactPmtu).contains("origen IP exacto"));
            for (int width: new int[]{1320, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
                view.reflow(width);
                view.updateRoutes(snap, List.of(), 1);
                view.updatePathMtus(pathMtus);
                view.updateIdentity("8.8.8.8", "2806:200::88", "ethernet", "wifi");
                view.updateMultiWan(multi);
                view.updatePublicProviders(Map.of("8.8.8.8", new Asn(1, "Provider A", "", "MX"),
                        "2806:100:0:0:0:0:0:20", new Asn(2, "Provider B", "", "MX")));
                view.updatePublicProviders(Map.of("9.9.9.9", new Asn(3, "Provider C", "", "MX"),
                        "2806:200::88", new Asn(4, "Provider D", "", "MX")));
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
                assertEquals("wifi", AdapterHeaderModel.effectiveV6Guid(snap, List.of()));
                assertEquals("ethernet", AdapterHeaderModel.effectiveV4Guid(snap, List.of()));
                ThemeTest.snapshot(scene, "adapter-multiline-" + width);
                view.updateIdentity("8.8.8.8", "2806:200:0:0:0:0:0:20", "ethernet", "wifi");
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
            List<IphlpUnicast> localAddresses = new ArrayList<>();
            for (int suffix = 20; suffix < 28; suffix++)
                localAddresses.add(new IphlpUnicast("192.168.1." + suffix, 24, 4, 3, 3));
            AdapterFacts.Nic ethernet = new AdapterFacts.Nic("Ethernet", "Ethernet", "AA", "ethernet",
                    AdapterFacts.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1500, 10, 10,
                    true, "192.168.1.1", "2806:100::/64", localAddresses,
                    List.of(new IphlpUnicast("2806:100::20", 64, 4, 4, 5), new IphlpUnicast("fe80::20", 64, 4, 2, 4)),
                    List.of("1.1.1.1"), List.of(), "192.168.1.1", "fe80::1", false, false);
            AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(ethernet), ethernet, List.of(
                    new IphlpRoute("0.0.0.0", 0, ethernet.gatewayV4(), 7, 10, false),
                    new IphlpRoute("::", 0, "fe80::1", 7, 10, false)));
            for (int width: new int[]{1300, 1900}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
                view.reflow(width);
                view.updateRoutes(snap, List.of(), 1);
                view.updateIdentity("8.8.8.8", "2806:100::20", "ethernet", "ethernet");
                Asn provider = new Asn(17072, "Shared ISP", "", "MX");
                view.updatePublicProviders(Map.of("8.8.8.8", provider, "2806:100::20", provider));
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
                view.updatePublicProviders(Map.of("2806:100::20", new Asn(200, "Second ISP", "", "MX")));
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
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
                List<WifiScan> bands = new ArrayList<>();
                List<Label> references = new ArrayList<>();
                for (int index: selection) {
                    bands.add(new WifiScan("Alpha", "AA:11:22:33:44:5" + index, -45, 1, bandNames.get(index)));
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
            InterferencePane view = new InterferencePane((id, title, state, measured, target, reveal) -> {});
            StackPane root = new StackPane(view.node());
            ThemeTest.scene(root, 1320, 860);
            view.updateDeepDiagnosis(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, 5));
            VBox deep = root.lookupAll(".nx-card").stream().map(VBox.class::cast)
                    .filter(card -> card.lookupAll(".label").stream().map(Label.class::cast)
                            .anyMatch(label -> "Diagnóstico profundo".equals(label.getText()))).findFirst().orElseThrow();
            assertTrue(deep.getStyleClass().contains("nx-box-bad"));
            view.updateInterference(new Interference(null, null, null, List.of(), new Etw.EtwCapability(true, "")), false, 2);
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
            InterferencePane view = new InterferencePane((id, title, state, measured, target, reveal) -> {});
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

    @Test
    void multiWanEvidenceBelongsToEachAdapterIncludingTheNonPreferredOne() {
        AdapterHeaderModel.Adapter ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true);
        AdapterHeaderModel.Adapter wifi = adapter(8, "192.168.2.20", "192.168.2.1", false);
        MultiWan.Path one = path(ethernet, List.of(new MultiWan.Exit("8.8.8.8", 24, 1, true)));
        MultiWan.Path three = path(wifi, List.of(new MultiWan.Exit("8.8.8.9", 8, 1, true),
                new MultiWan.Exit("9.9.9.9", 8, 1, true), new MultiWan.Exit("1.1.1.1", 8, 1, true)));
        MultiWan.Result result = new MultiWan.Result(List.of(one, three));

        assertEquals(one, NetworkPathPane.multiWanPath(result, ethernet));
        assertFalse(NetworkPathPane.multiWanPath(result, ethernet).multipleEgress());
        assertEquals(three, NetworkPathPane.multiWanPath(result, wifi));
        assertTrue(NetworkPathPane.multiWanPath(result, wifi).multipleEgress());
    }

    @Test
    void multiWanEvidenceExpiresWhenTheAddressOrGatewayChanges() {
        AdapterHeaderModel.Adapter original = adapter(7, "192.168.1.20", "192.168.1.1", true);
        MultiWan.Result result = new MultiWan.Result(List.of(path(original, List.of(new MultiWan.Exit("8.8.8.8", 24, 1, true)))));

        assertNull(NetworkPathPane.multiWanPath(result, adapter(7, "192.168.1.21", "192.168.1.1", true)));
        assertNull(NetworkPathPane.multiWanPath(result, adapter(7, "192.168.1.20", "192.168.1.2", true)));
        assertNull(NetworkPathPane.multiWanPath(result, adapter(8, "192.168.1.20", "192.168.1.1", true)));
    }

    private static MultiWan.Path path(AdapterHeaderModel.Adapter row, List<MultiWan.Exit> exits) {
        AdapterFacts.Nic nic = row.nic();
        return new MultiWan.Path(new MultiWan.Candidate(nic.friendly(), nic.guid(), nic.ifIndex(),
                nic.unicastV4().getFirst().ip(), nic.gatewayV4()), exits, 24, 24, 3);
    }

    private static Iphlp.IfStats stats(int index, int media) {
        return new Iphlp.IfStats(index, "alias-" + index, "description-" + index, 0, 0,
                media, 2, 1, 0, 1_000, 1_000,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0);
    }

    private static AdapterHeaderModel.Adapter adapter(int index, String ip, String gateway, boolean preferred) {
        AdapterFacts.Nic nic = new AdapterFacts.Nic("NIC " + index, "NIC", "AA", "{" + index + "}",
                AdapterFacts.Category.ETHERNET, true, 6, index, index, 1000, 1000, 1500, 1500, 10, 10,
                true, gateway, "", List.of(new IphlpUnicast(ip, 24, 4, 0, 0)), List.of(),
                List.of(), List.of(), gateway, "", false, false);
        IphlpRoute route = new IphlpRoute("0.0.0.0", 0, gateway, index, 10, false);
        return new AdapterHeaderModel.Adapter(nic.guid(), nic, null, null, null, null, List.of(), List.of(route),
                AdapterHeaderModel.Category.ETHERNET, preferred, false, preferred ? route : null, null);
    }
}
