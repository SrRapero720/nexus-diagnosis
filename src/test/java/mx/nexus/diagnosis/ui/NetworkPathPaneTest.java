package mx.nexus.diagnosis.ui;


import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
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

import mx.nexus.diagnosis.ui.components.AdapterHeaderModel;

import mx.nexus.diagnosis.ui.components.NetworkPathPane;

import mx.nexus.diagnosis.ui.components.Components;

import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.DisplayName;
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
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.Node;
import javafx.scene.layout.FlowPane;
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
import java.util.Set;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.ui.components.Components.I_EYE;
import static mx.nexus.diagnosis.ui.components.Components.I_EYE_SLASH;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

// VERIFICA QUE LAS FILAS PÚBLICA Y LOCAL DEL ADAPTADOR NUNCA INTERCAMBIEN SUS ALCANCES IPV6.
class NetworkPathPaneTest {
    @Test
    void wanValidationDetailCountsValidatedPublicIpsAndPrivateRoutesWithTheirValidationTime() throws Exception {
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
            List<Region> bodies = new ArrayList<>();
            view.detailAction(detail -> bodies.add(detail.body()));
            view.reflow(1320);
            view.updateRoutes(snap, List.of(), List.of(), 1);
            view.updateNetwork(snapshot(row.health().nic(), new WanPath(connection, wans, 24, 13, 3)));
            StackPane root = new StackPane(new ScrollPane(view.adaptersNode()));
            ThemeTest.scene(root, 1320, 860);
            List<Label> labels = root.lookupAll(".label").stream().map(Label.class::cast).toList();
            assertTrue(labels.stream().noneMatch(label -> label.getText().contains("MultiWAN")), "the WAN pill moved into the detail");
            assertTrue(open(root, "#adapter-link", bodies).containsAll(List.of("3 IP públicas · 2 rutas privadas · salida múltiple",
                    "Ruta privada 192.168.2.1 → 8.8.8.8 · 6 flujos · validada " + Text.human(validated),
                    "Ruta privada no observada → 1.1.1.1 · 2 flujos · validada " + Text.human(validated),
                    "13/24 flujos estables · 3 destinos STUN")), VpnUiTest.texts(bodies.getLast()).toString());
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
            assertTrue(open(root, "#adapter-link", bodies).containsAll(List.of("Inconcluso", "Sin IP públicas validadas")));
            view.updateNetwork(snapshot(row.health().nic(), new WanPath(new Wan.Connection("NIC", row.health().nic().guid(), 7, Ip.parse("192.168.1.21"),
                    Ip.parse("192.168.1.1")), wans, 24, 24, 3)));
            assertTrue(open(root, "#adapter-link", bodies).contains("Comprobando: el validador WAN aún no mide esta conexión"),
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
                view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(), List.of(), 1);
                ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                scroll.getStyleClass().add("nx-edge-scroll");
                StackPane root = new StackPane(scroll);
                Scene scene = ThemeTest.scene(root, 1320, 1000);
                view.updateTestAdapter(second.guid());
                options(root).get(1).fire();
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
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(), List.of(), 1);
            ScrollPane scroll = new ScrollPane(view.adaptersNode());
            scroll.setFitToWidth(true);
            scroll.getStyleClass().add("nx-edge-scroll");
            StackPane root = new StackPane(scroll);
            Scene scene = ThemeTest.scene(root, 1320, 1000);
            ThemeTest.snapshot(root, "adapter-latch-auto-1320");
            // UN SOLO PANEL VISIBLE: EL BOTON DE SALIDA DE PRUEBAS PERTENECE AL ADAPTADOR ELEGIDO EN EL SELECTOR
            assertEquals(1, root.lookupAll("#adapter-test-egress").size());
            ToggleButton firstButton = (ToggleButton) root.lookup("#adapter-test-egress");
            assertEquals(first, firstButton.getUserData());
            assertFalse(firstButton.isSelected());
            assertFalse(firstButton.isDisabled());
            firstButton.fire();
            assertTrue(firstButton.isSelected());
            options(root).get(1).fire();
            ToggleButton secondButton = (ToggleButton) root.lookup("#adapter-test-egress");
            assertEquals(second, secondButton.getUserData());
            assertFalse(secondButton.isSelected());
            secondButton.fire();
            root.applyCss();
            root.layout();
            assertEquals(Components.C_ACCENT_300, ((Label) secondButton.getGraphic()).getTextFill());
            assertFalse(firstButton.isSelected());
            assertTrue(secondButton.isSelected());
            view.reflow(560);
            ToggleButton retained = (ToggleButton) root.lookup("#adapter-test-egress");
            assertEquals(second, retained.getUserData(), "the reflow keeps the selected adapter");
            assertTrue(retained.isSelected());
            scene.setRoot(new StackPane());
            scene = ThemeTest.scene(root, 560, 1000);
            scroll.setVvalue(1);
            root.layout();
            root.applyCss();
            root.layout();
            assertEquals(Components.C_ACCENT_300, ((Label) retained.getGraphic()).getTextFill());
            retained.fire();
            assertFalse(((ToggleButton) root.lookup("#adapter-test-egress")).isSelected());
            options(root).get(0).fire();
            assertFalse(((ToggleButton) root.lookup("#adapter-test-egress")).isSelected());
            assertEquals(first, choices.get(0));
            assertEquals(second, choices.get(1));
            assertNull(choices.get(2));
            view.updateTestAdapter(second.guid());
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(stats(8, 2)), List.of(), 2);
            assertEquals(2, options(root).size(), "a disconnected test adapter stays selectable");
            assertEquals(1, root.lookupAll("#adapter-test-egress").size());
            view.updateRoutes(new Adapter.Snapshot(List.of(first), first, List.of()), List.of(), List.of(), 3);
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
                view.updateRoutes(snapshot, List.of(), List.of(), 1);
                ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                scroll.getStyleClass().add("nx-edge-scroll");
                StackPane root = new StackPane(scroll);
                Scene scene = ThemeTest.scene(root, width, 1000);
                // EL FILTRO OCULTA DESCONECTADOS Y MARCADORES SIN ALTERAR EL CONTEO TOTAL
                Button visibility = (Button) root.lookup("#adapter-visibility");
                assertEquals(I_EYE_SLASH, ((Label) visibility.getGraphic()).getText());
                assertEquals("Mostrar adaptadores desconectados", visibility.getTooltip().getText());
                assertTrue(labels(root).contains("Adaptadores: 1 de 2 conectados"), labels(root).toString());
                assertEquals(List.of("NIC 7"), options(root).stream().map(ToggleButton::getText).toList());
                assertNull(options(root).getFirst().getGraphic());
                assertEquals("NIC 7", options(root).getFirst().getTooltip().getText());
                Node selector = root.lookup("#adapter-selector");
                assertFalse(selector.isVisible());
                assertFalse(selector.isManaged());
                VBox table = (VBox) selector.getParent();
                assertSame(selector, table.getChildren().getFirst());
                assertEquals(table.getInsets().getTop(), table.getChildren().getLast().getLayoutY(), 0.5,
                        "a hidden selector leaves no space above the adapter panel");
                ThemeTest.snapshot(scene, "adapter-selector-hidden-" + width);
                visibility.fire();
                assertEquals(I_EYE, ((Label) visibility.getGraphic()).getText());
                assertEquals("Ocultar adaptadores desconectados", visibility.getTooltip().getText());
                assertTrue(labels(root).contains("Adaptadores: 1 de 2 conectados"));
                List<ToggleButton> options = options(root);
                assertEquals(List.of("NIC 7", "Wi-Fi"), options.stream().map(ToggleButton::getText).toList());
                assertTrue(root.lookup("#adapter-selector").isVisible());
                assertTrue(root.lookup("#adapter-selector").isManaged());
                assertEquals(List.of("nx-seg-thumb-on", "nx-seg-thumb-off"), options.stream().map(NetworkPathPaneTest::thumb).toList());
                assertEquals(List.of("NIC 7 · conectado", "Wi-Fi · desconectado"),
                        options.stream().map(option -> option.getTooltip().getText()).toList());
                assertTrue(options.getFirst().isSelected(), "the effective IPv4 adapter sorts first and starts selected");
                ThemeTest.snapshot(scene, "adapter-selector-" + width);
                for (ToggleButton option: options) {
                    option.fire();
                    assertEquals(1, root.lookupAll(".nx-adapter-panel").size(), "one panel at a time");
                    Button settings = (Button) root.lookup("#adapter-driver-settings");
                    assertFalse(settings.isDisabled());
                    settings.fire();
                    assertEquals(settings.getUserData(), edited.getLast());
                    HBox actions = (HBox) settings.getParent();
                    HBox heading = (HBox) actions.getParent();
                    assertEquals("Adaptador", ((Label) heading.getChildren().getFirst()).getText());
                    assertEquals(heading.getChildren().getLast(), actions);
                    // LA TIRA DE ESTADO VA AL PIE DE LA DIVISION, ENCABEZADA POR LA PILDORA DE CONEXION
                    VBox division = (VBox) heading.getParent();
                    assertSame(heading, division.getChildren().getFirst());
                    assertEquals(List.of("adapter-link", "adapter-vpn", "adapter-dhcp", "adapter-conflicts"),
                            ((FlowPane) division.getChildren().getLast()).getChildren().stream().map(Node::getId).toList(),
                            "the status strip closes the Adaptador division");
                    Button report = (Button) actions.getChildren().getLast();
                    report.fire();
                    assertEquals(settings.getUserData(), reported.getLast());
                }
                assertEquals(List.of(ethernet, wifi), edited);
                assertEquals(List.of(ethernet, wifi), reported);

                visibility.fire();
                assertEquals(List.of("NIC 7"), options(root).stream().map(ToggleButton::getText).toList());
                assertFalse(root.lookup("#adapter-selector").isVisible());
                assertFalse(root.lookup("#adapter-selector").isManaged());
                assertTrue(options(root).getFirst().isSelected());
                assertNull(options(root).getFirst().getGraphic());
                assertEquals(ethernet, root.lookup("#adapter-driver-settings").getUserData());
                assertTrue(labels(root).contains("Adaptadores: 1 de 2 conectados"));
                visibility.fire();
                assertTrue(root.lookup("#adapter-selector").isVisible());
                assertTrue(root.lookup("#adapter-selector").isManaged());
                assertTrue(options(root).getFirst().isSelected());
                options(root).get(1).fire();

                // MISMAS CLAVES: EL SELECTOR Y SU SELECCION SE CONSERVAN Y SOLO CAMBIAN LOS MARCADORES Y EL CONTEO
                selector = root.lookup("#adapter-selector");
                view.updateRoutes(snapshot, List.of(stats(7, 2), stats(8, 1)), List.of(), 2);
                assertSame(selector, root.lookup("#adapter-selector"));
                assertEquals(wifi, root.lookup("#adapter-driver-settings").getUserData());
                assertEquals(List.of("nx-seg-thumb-off", "nx-seg-thumb-on"), options(root).stream().map(NetworkPathPaneTest::thumb).toList());
                assertTrue(labels(root).contains("Adaptadores: 1 de 2 conectados"));
                view.updateRoutes(snapshot, List.of(stats(7, 1), stats(8, 1)), List.of(), 3);
                assertTrue(labels(root).contains("Adaptadores: 2 de 2 conectados"));
                visibility.fire();
                assertSame(selector, root.lookup("#adapter-selector"));
                assertTrue(options(root).get(1).isSelected());
                assertTrue(selector.isVisible());
                assertTrue(selector.isManaged());
                for (ToggleButton option: options(root)) assertNull(option.getGraphic());
                view.updateRoutes(snapshot, List.of(stats(7, 1), stats(8, 1)), List.of(), 4);
                for (ToggleButton option: options(root)) assertNull(option.getGraphic());
                visibility.fire();
                assertSame(selector, root.lookup("#adapter-selector"));
                assertEquals(List.of("nx-seg-thumb-on", "nx-seg-thumb-on"), options(root).stream().map(NetworkPathPaneTest::thumb).toList());
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void disconnectedTestEgressStaysListedUntilAutomaticSelectionReturns() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
            Adapter wifi = new Adapter("Wi-Fi", "Wi-Fi", null, "wifi",
                    Adapter.Category.WIFI, false, 71, 8, 80, 0, 0, 1500, 1500, 10, 10,
                    true, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            Adapter.Snapshot snapshot = new Adapter.Snapshot(List.of(ethernet, wifi), ethernet, List.of());
            view.updateRoutes(snapshot, List.of(), List.of(), 1);
            StackPane root = new StackPane(view.adaptersNode());
            ThemeTest.scene(root, 1320, 900);
            assertEquals(1, options(root).size());
            assertFalse(root.lookup("#adapter-selector").isVisible());
            assertFalse(root.lookup("#adapter-selector").isManaged());
            view.updateTestAdapter("WIFI");
            assertEquals(List.of("NIC 7", "Wi-Fi"), options(root).stream().map(ToggleButton::getText).toList());
            assertTrue(root.lookup("#adapter-selector").isVisible());
            assertTrue(root.lookup("#adapter-selector").isManaged());
            assertEquals(List.of("nx-seg-thumb-on", "nx-seg-thumb-off"), options(root).stream().map(NetworkPathPaneTest::thumb).toList());
            assertEquals(I_EYE_SLASH, ((Label) ((Button) root.lookup("#adapter-visibility")).getGraphic()).getText());
            assertTrue(options(root).getFirst().isSelected());
            options(root).get(1).fire();
            assertTrue(((ToggleButton) root.lookup("#adapter-test-egress")).isSelected());
            Node selector = root.lookup("#adapter-selector");
            view.updateRoutes(snapshot, List.of(stats(8, 1)), List.of(), 2);
            assertSame(selector, root.lookup("#adapter-selector"));
            for (ToggleButton option: options(root)) assertNull(option.getGraphic());
            view.updateRoutes(snapshot, List.of(stats(8, 2)), List.of(), 3);
            assertSame(selector, root.lookup("#adapter-selector"));
            assertTrue(selector.isVisible());
            assertTrue(selector.isManaged());
            assertEquals("nx-seg-thumb-off", thumb(options(root).get(1)));
            view.updateTestAdapter("");
            assertEquals(List.of("NIC 7"), options(root).stream().map(ToggleButton::getText).toList());
            assertFalse(root.lookup("#adapter-selector").isVisible());
            assertFalse(root.lookup("#adapter-selector").isManaged());
            assertTrue(options(root).getFirst().isSelected());
            assertNull(options(root).getFirst().getGraphic());
            assertTrue(labels(root).contains("Adaptadores: 1 de 2 conectados"));
            assertEquals(ethernet, root.lookup("#adapter-driver-settings").getUserData());
            view.updateRoutes(snapshot, List.of(stats(8, 1)), List.of(), 4);
            assertEquals(List.of("NIC 7", "Wi-Fi"), options(root).stream().map(ToggleButton::getText).toList());
            assertTrue(root.lookup("#adapter-selector").isVisible());
            assertTrue(root.lookup("#adapter-selector").isManaged());
            assertTrue(options(root).getFirst().isSelected());
            assertTrue(labels(root).contains("Adaptadores: 2 de 2 conectados"));
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void disconnectedOnlyInventoryShowsItsAdapterWithAnAmberThumbAndDashesForMissingValues() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter wifi = new Adapter("Wi-Fi", "Wi-Fi", null, "wifi",
                    Adapter.Category.WIFI, false, 71, 8, 80, 0, 0, 1500, 1500, 10, 10,
                    true, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            view.updateRoutes(new Adapter.Snapshot(List.of(wifi), null, List.of()), List.of(), List.of(), 1);
            StackPane root = new StackPane(view.adaptersNode());
            ThemeTest.scene(root, 1320, 600);
            Node selector = root.lookup("#adapter-selector");
            assertFalse(selector.isVisible());
            assertFalse(selector.isManaged());
            assertTrue(labels(root).contains("Adaptadores: 0 de 1 conectados"));
            assertEquals(List.of("nx-seg-thumb-off"), options(root).stream().map(NetworkPathPaneTest::thumb).toList());
            assertEquals(wifi, root.lookup("#adapter-driver-settings").getUserData());
            assertEquals(wifi, root.lookup("#adapter-driver-report").getUserData());
            // CADA VALOR AUSENTE ES UN GUION CON SU EXPLICACION
            assertTrue(labels(root).stream().noneMatch("NO HAY"::equals), labels(root).toString());
            for (Map.Entry<String, String> missing: Map.of("MAC", "Sin MAC de 48 bits", "Puerta de enlace", "No existe puerta de enlace IPv4",
                    "Rutas por defecto", "No existe ruta por defecto IPv4", "Local", "No existe una dirección IPv4 asignada",
                    "DNS", "Sin servidores DNS IPv4").entrySet()) {
                Label dash = value(root, missing.getKey());
                assertEquals("-", dash.getText(), missing.getKey());
                assertEquals(missing.getValue(), dash.getTooltip().getText(), missing.getKey());
            }
            assertEquals("-", value(root, "Unicast / No unicast").getText());
            assertTrue(labels(root).containsAll(List.of("DHCP: -", "Conflictos IP / DAD / ARP: -", "VPN / Proxy: No")), labels(root).toString());
            Button visibility = (Button) root.lookup("#adapter-visibility");
            visibility.fire();
            assertSame(selector, root.lookup("#adapter-selector"));
            assertFalse(selector.isVisible());
            assertFalse(selector.isManaged());
            visibility.fire();
            assertSame(selector, root.lookup("#adapter-selector"));
            assertFalse(selector.isVisible());
            assertFalse(selector.isManaged());
            assertEquals("nx-seg-thumb-off", thumb(options(root).getFirst()));
            Adapter ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
            Adapter.Snapshot snapshot = new Adapter.Snapshot(List.of(ethernet, wifi), ethernet, List.of());
            view.updateRoutes(snapshot, List.of(stats(7, 2)), List.of(), 2);
            assertEquals(2, options(root).size(), "every adapter remains listed when none are connected");
            assertTrue(root.lookup("#adapter-selector").isVisible());
            assertTrue(root.lookup("#adapter-selector").isManaged());
            assertEquals(List.of("nx-seg-thumb-off", "nx-seg-thumb-off"), options(root).stream().map(NetworkPathPaneTest::thumb).toList());
            assertTrue(labels(root).contains("Adaptadores: 0 de 2 conectados"));
            view.updateRoutes(snapshot, List.of(stats(7, 1)), List.of(), 3);
            assertEquals(List.of("NIC 7"), options(root).stream().map(ToggleButton::getText).toList());
            assertFalse(root.lookup("#adapter-selector").isVisible());
            assertFalse(root.lookup("#adapter-selector").isManaged());
            assertNull(options(root).getFirst().getGraphic());
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void happyEyeballsClosesTheIpv6PillsAndOnlyItsStateAndTooltipCarryTheVerdict() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            StackPane root = new StackPane(view.dualNode());
            ThemeTest.scene(root, 1320, 860);
            Region pill = root.lookupAll(".nx-state-badge").stream().map(Region.class::cast)
                    .filter(badge -> badge.lookupAll(".label").stream().map(Label.class::cast)
                            .anyMatch(label -> "Happy Eyeballs".equals(label.getText()))).findFirst().orElseThrow();
            FlowPane signals = assertInstanceOf(FlowPane.class, pill.getParent());
            assertEquals("IPv6:", ((Label) signals.getChildren().getFirst()).getText());
            assertEquals(pill, signals.getChildren().getLast(), "Happy Eyeballs closes the IPv6 group");
            assertFalse(root.lookupAll(".nx-key").stream().map(Label.class::cast)
                    .anyMatch(label -> "Happy Eyeballs".equals(label.getText())), "the key row is gone");
            assertTrue(root.lookupAll(".nx-card-info").stream().map(Label.class::cast)
                    .anyMatch(label -> label.getText().startsWith("Salud de la IPv6")), "the IPv6 summary lives in the info box");
            assertEquals("Happy Eyeballs: Sin medir", pill.getAccessibleText());

            view.updateDualStack(new DualStack.Assessment(DualStack.Verdict.DUAL_OK, true, true, true, true, Eyeballs.Verdict.V6_SLOW),
                    new Eyeballs.Report(List.of(), Eyeballs.Verdict.V6_SLOW, 12, 85, 3, 3, 3, true), 1);
            assertTrue(pill.getStyleClass().contains("nx-state-warn"));
            assertTrue(pill.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> "Happy Eyeballs".equals(label.getText())));
            assertEquals("Happy Eyeballs: IPv6 lenta\nIPv4 12 ms · IPv6 85 ms (IPv4 correctas: 3 · IPv6 correctas: 3/3)",
                    pill.getAccessibleText());

            view.updateDualStack(null, null, 2);
            assertTrue(pill.getStyleClass().contains("nx-state-neutral"));
            assertEquals("Happy Eyeballs: Sin medir", pill.getAccessibleText());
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
                StackPane root = new StackPane(view.wifiNode());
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
                view.updateRoutes(snap, List.of(), List.of(), 1);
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
                // UN PANEL A LA VEZ: LOS CONTEOS SUMAN EL PANEL DE CADA OPCION DEL SELECTOR
                List<GridPane> panels = panels(root);
                assertEquals(4, count(panels, ".nx-ipv4-public"));
                assertEquals(4, count(panels, ".nx-ipv6-public"));
                assertEquals(3, count(panels, ".nx-ipv4-local"));
                assertEquals(3, count(panels, ".nx-ipv6-local"));
                assertEquals(6, count(panels, ".nx-provider-row"));
                Map<String, Integer> expectedMtu = Map.of("8.8.8.8", 1492, "9.9.9.9", 1492,
                        "2806:100::20", 1480, "2806:200::88", 1280, "1.1.1.1", 1492);
                for (Map.Entry<String, String> expected: Map.of("8.8.8.8", "Provider A · AS1", "9.9.9.9", "Provider C · AS3",
                        "2806:100::20", "Provider B · AS2", "2806:200::88", "Provider D · AS4",
                        "1.1.1.1", "ISP no identificado").entrySet()) {
                    String shown = expected.getKey() + " / PMTU " + expectedMtu.get(expected.getKey());
                    Label field = panels.stream().flatMap(panel -> panel.lookupAll(".nx-ip-value-row").stream()).map(HBox.class::cast)
                            .map(line -> (Label) line.getChildren().getFirst()).filter(label -> shown.equals(label.getText()))
                            .findFirst().orElseThrow();
                    assertTrue(field.getTooltip().getText().contains(expected.getValue()), field.getTooltip().getText());
                    assertEquals("Copiar " + expected.getKey(), field.getAccessibleText());
                    if ("8.8.8.8".equals(expected.getKey())) {
                        assertTrue(field.getTooltip().getText().contains("rango 1492–1500"));
                        assertTrue(field.getTooltip().getText().contains("asociada solo por interfaz/familia"));
                    }
                }
                // EL ISP MUESTRA SOLO EL NOMBRE. EL ASN QUEDA EN EL TOOLTIP
                List<String> providerNames = panels.stream().flatMap(panel -> panel.lookupAll(".nx-provider-row").stream())
                        .map(line -> ((Label) ((HBox) line).getChildren().getLast()).getText()).toList();
                assertTrue(providerNames.containsAll(List.of("Provider A", "Provider B", "Provider C", "Provider D", "ISP no identificado")),
                        providerNames.toString());
                assertTrue(providerNames.stream().noneMatch(name -> name.contains("AS")), providerNames.toString());
                GridPane ethernetPanel = panels.stream()
                        .filter(panel -> panel.lookupAll(".nx-provider-row").stream()
                                .anyMatch(line -> ((List<?>) line.getUserData()).contains("9.9.9.9")))
                        .findFirst().orElseThrow();
                assertFalse(ethernetPanel.lookupAll(".nx-ipv6-public").stream().map(HBox.class::cast)
                        .map(line -> ((Label) line.getChildren().getFirst()).getText())
                        .anyMatch(text -> text.startsWith("2806:200::88 / PMTU ")));
                GridPane wifiPanel = panels.stream()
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
                assertEquals(3, count(panels(root), ".nx-ipv6-public"));
                // LA AUDITORIA DHCP PERTENECE AL ADAPTADOR DE LA SALIDA IPv4 (ETHERNET, LA PRIMERA OPCION)
                options(root).getFirst().fire();
                view.updateLan(new LanAnomalies(2, List.of(), new LanAnomalies.DhcpScan(2, true, "", false, List.of()),
                        List.of(), LanAnomalies.Level.GOOD, "", List.of()));
                assertDhcpInAdapter(root, "DHCP: 0");
                if (width == 560) {
                    scroll.setVvalue(0.35);
                    root.applyCss();
                    root.layout();
                    ThemeTest.snapshot(scene, "adapter-status-560");
                }
                view.updateLan(new LanAnomalies(3, List.of(), new LanAnomalies.DhcpScan(3, true, "Acceso denegado", false, List.of()),
                        List.of(), LanAnomalies.Level.GOOD, "", List.of()));
                assertDhcpInAdapter(root, "DHCP: -");
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void divisionsReflowByWidthAndSingleProviderGroupsBothFamilies() throws Exception {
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
            for (int width: new int[]{1900, 1320, 900, 620, 619, 560}) {
                NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                List<Region> bodies = new ArrayList<>();
                view.detailAction(detail -> bodies.add(detail.body()));
                view.reflow(width);
                view.updateRoutes(snap, List.of(), List.of(), 1);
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
                // LA TIRA DE ESTADO TOMA SU ANCHO MEDIDO COMO LONGITUD DE AJUSTE EN EL SIGUIENTE PULSO
                root.layout();
                assertEquals(1, root.lookupAll(".nx-provider-row").size());
                Label providerLabel = (Label) ((HBox) root.lookup(".nx-provider-row")).getChildren().getLast();
                assertEquals("Shared ISP", providerLabel.getText());
                for (String text: List.of("8.8.8.8 · AS17072", "2806:100::20 · AS17072", "ISP: Shared ISP"))
                    assertTrue(providerLabel.getTooltip().getText().contains(text), providerLabel.getTooltip().getText());
                // DOS DIVISIONES: COMPARTEN FILA DESDE 620 PX Y SE APILAN POR DEBAJO
                Map<String, VBox> tiles = new HashMap<>();
                for (Node node: root.lookupAll(".nx-adapter-metric")) {
                    VBox tile = (VBox) node;
                    tiles.put(((Label) ((HBox) tile.getChildren().getFirst()).getChildren().getFirst()).getText(), tile);
                }
                assertEquals(Set.of("Adaptador", "IP"), tiles.keySet());
                Bounds adapterBounds = tiles.get("Adaptador").localToScene(tiles.get("Adaptador").getBoundsInLocal());
                Bounds ipBounds = tiles.get("IP").localToScene(tiles.get("IP").getBoundsInLocal());
                if (width >= 620) {
                    assertEquals(adapterBounds.getMinY(), ipBounds.getMinY(), 1);
                    assertTrue(ipBounds.getMinX() > adapterBounds.getMaxX());
                    assertEquals(adapterBounds.getWidth(), ipBounds.getWidth(), 1);
                    assertEquals(adapterBounds.getMaxY(), ipBounds.getMaxY(), 1);
                } else {
                    assertTrue(ipBounds.getMinY() > adapterBounds.getMaxY());
                    assertEquals(adapterBounds.getMinX(), ipBounds.getMinX(), 1);
                    assertEquals(adapterBounds.getMaxX(), ipBounds.getMaxX(), 1);
                }
                // LA LINEA DEL TITULO SOLO LLEVA EL TITULO Y LAS ACCIONES. LA TIRA DE ESTADO ENVUELVE AL PIE
                // DE LA DIVISION Y NINGUNA PILDORA PIERDE SU TEXTO
                HBox actions = (HBox) root.lookup("#adapter-driver-settings").getParent();
                HBox heading = (HBox) actions.getParent();
                VBox division = (VBox) heading.getParent();
                FlowPane pills = assertInstanceOf(FlowPane.class, division.getChildren().getLast());
                assertSame(pills, root.lookup("#adapter-link").getParent());
                Label title = (Label) heading.getChildren().getFirst();
                assertTrue(title.getWidth() >= title.prefWidth(-1) - 0.5, "the Adaptador title remains fully visible at " + width);
                assertEquals(List.of("adapter-link", "adapter-vpn", "adapter-dhcp", "adapter-conflicts"),
                        pills.getChildren().stream().map(Node::getId).toList());
                Bounds actionBounds = actions.localToScene(actions.getBoundsInLocal());
                Bounds pillBounds = pills.localToScene(pills.getBoundsInLocal());
                assertTrue(actionBounds.getMaxX() <= adapterBounds.getMaxX() + 0.5, "actions stay inside the division at " + width);
                if (width >= 620) {
                    assertEquals(division.localToScene(0, division.getHeight() - division.getInsets().getBottom()).getY(),
                            pillBounds.getMaxY(), 0.5, "status pills reach the bottom padding edge at " + width);
                } else {
                    VBox identity = assertInstanceOf(VBox.class, division.getChildren().get(1));
                    Region spacer = assertInstanceOf(Region.class, division.getChildren().get(2));
                    Bounds identityBounds = identity.localToScene(identity.getBoundsInLocal());
                    assertEquals(0, spacer.getHeight(), 0.5, "the spacer collapses in one column at " + width);
                    assertEquals(identityBounds.getMaxY() + 2 * division.getSpacing(), pillBounds.getMinY(), 0.5,
                            "status pills follow the identity rows with only the division spacing at " + width);
                }
                assertTrue(pillBounds.getMaxX() <= adapterBounds.getMaxX() + 0.5 && pillBounds.getMinX() >= adapterBounds.getMinX() - 0.5);
                for (Node pill: pills.getChildren()) {
                    Label text = (Label) ((HBox) pill).getChildren().getLast();
                    assertTrue(text.getWidth() >= text.prefWidth(-1) - 0.5, "no status pill truncates its text at " + width);
                }
                boolean wrapped = pills.getChildren().getLast().getLayoutY() > pills.getChildren().getFirst().getLayoutY();
                if (width >= 1320) assertFalse(wrapped, "status pills share one row at " + width);
                if (width == 620) assertTrue(wrapped, "status pills wrap in the narrow two-column panel");
                assertTrue(labels(root).containsAll(List.of("Conflictos IP / DAD / ARP: 0", "DHCP: 0", "VPN / Proxy: No")), labels(root).toString());
                assertTrue(open(root, "#adapter-conflicts", bodies).contains("Sin evidencia DAD, ARP o TCPIP 4199 en este adaptador"));
                ThemeTest.snapshot(scene, "adapter-divisions-" + width);
                view.updatePublicProviders(Map.of(Ip.parse("2806:100::20"), new Asn(200, "Second ISP", null, "MX")));
                assertEquals(2, root.lookupAll(".nx-provider-row").size());
                Label ipv6 = (Label) ((HBox) root.lookup(".nx-ipv6-public")).getChildren().getFirst();
                assertTrue(ipv6.getTooltip().getText().contains("Second ISP · AS200"));
                Label ipv4 = (Label) ((HBox) root.lookup(".nx-ipv4-public")).getChildren().getFirst();
                assertTrue(ipv4.getTooltip().getText().contains("Shared ISP · AS17072"));
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    @DisplayName("A rebuilt adapter panel keeps its height on its first layout pass")
    void rebuiltPanelKeepsItsHeightOnItsFirstLayoutPass() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            final Adapter nic = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
            for (final int width: new int[]{1900, 1320, 1100, 900, 760, 620, 560, 420}) {
                final NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
                view.reflow(width);
                view.updateRoutes(new Adapter.Snapshot(List.of(nic), nic, List.of()), List.of(), List.of(), 1);
                view.updateLan(new LanAnomalies(2, List.of(), new LanAnomalies.DhcpScan(2, true, "", false, List.of()),
                        List.of(), LanAnomalies.Level.GOOD, "", List.of()));
                final ScrollPane scroll = new ScrollPane(view.adaptersNode());
                scroll.setFitToWidth(true);
                final StackPane root = new StackPane(scroll);
                ThemeTest.scene(root, width, 860);
                root.layout();
                final Region card = (Region) view.adaptersNode();
                final double steady = card.getHeight();
                final Node panel = root.lookup(".nx-adapter-panel");
                // UNA CACHE PMTU DE OTRA INTERFAZ RECREA EL PANEL SIN CAMBIAR LO QUE MUESTRA
                view.updatePathMtus(new Iphlp.PathSnapshot(true, List.of(new Iphlp.IpPath(99, Ip.parse("10.0.0.2"),
                        Ip.parse("1.1.1.1"), Ip.parse("10.0.0.1"), 1400, true))));
                assertNotSame(panel, root.lookup(".nx-adapter-panel"), "the PMTU cache rebuilds the panel at " + width);
                root.applyCss();
                root.layout();
                assertEquals(steady, card.getHeight(), 0.5, "the rebuilt panel keeps its height on its first pulse at " + width);
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    private static void assertDhcpInAdapter(Node root, String text) {
        List<VBox> tiles = root.lookupAll(".nx-adapter-metric").stream().map(VBox.class::cast)
                .filter(tile -> tile.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> text.equals(label.getText())))
                .toList();
        assertFalse(tiles.isEmpty(), text);
        for (VBox tile: tiles)
            assertEquals("Adaptador", ((Label) ((HBox) tile.getChildren().getFirst()).getChildren().getFirst()).getText());
    }

    private static void assertAddressPmtu(GridPane panel, String selector, int mtu) {
        List<String> values = panel.lookupAll(selector).stream().map(HBox.class::cast)
                .map(line -> ((Label) line.getChildren().getFirst()).getText()).filter(value -> !"-".equals(value)).toList();
        assertFalse(values.isEmpty(), selector);
        for (String value: values) assertTrue(value.endsWith(" / PMTU " + mtu), value);
    }

    @Test
    void selectorIsRebuiltOnlyWhenItsKeysChangeAndPacketCountersRefreshInPlace() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Adapter first = adapter(7, "192.168.1.20", "192.168.1.1", true).health().nic();
            Adapter second = adapter(8, "192.168.2.20", "192.168.2.1", false).health().nic();
            Adapter third = adapter(9, "192.168.3.20", "192.168.3.1", false).health().nic();
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(packets(7, 0, 0), packets(8, 100, 10)),
                    List.of(), 1);
            StackPane root = new StackPane(view.adaptersNode());
            ThemeTest.scene(root, 1320, 900);
            HBox selector = (HBox) root.lookup("#adapter-selector");
            assertTrue(selector.isVisible());
            assertTrue(selector.isManaged());
            options(root).get(1).fire();
            Node panel = root.lookup(".nx-adapter-panel");
            assertEquals("entrada 100/10  salida 50/5", value(root, "Unicast / No unicast").getText());

            // LOS CONTADORES ACUMULADOS NO RECREAN EL PANEL NI EL SELECTOR: SOLO LA FILA UNICAST
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second), first, List.of()), List.of(packets(7, 0, 0), packets(8, 400, 30)),
                    List.of(), 2);
            assertSame(selector, root.lookup("#adapter-selector"));
            assertSame(panel, root.lookup(".nx-adapter-panel"));
            assertTrue(selector.isVisible());
            assertTrue(selector.isManaged());
            assertTrue(options(root).get(1).isSelected());
            assertEquals("entrada 400/30  salida 200/15", value(root, "Unicast / No unicast").getText());
            Label glyph = (Label) ((HBox) value(root, "Unicast / No unicast").getParent()).getChildren().getFirst();
            assertTrue(glyph.getStyleClass().containsAll(List.of("nx-status-glyph-sm", "nx-neutral")), glyph.getStyleClass().toString());

            // LA TORMENTA NO UNICAST DE LA VENTANA LAN COLOREA EL ICONO Y EXPLICA SUS TASAS
            view.updateLan(new LanAnomalies(4, List.of(), null, List.of(new LanAnomalies.Traffic(8, "NIC 8", 1_000,
                    1_000_000, 1_000, 900, 10, 0, 0, 0, 0, 0, 1.0, 0.0, false, false, false,
                    1_200_000, 0, 50_000, 0, 600, 0, 40.0, 30.0, 90.0, LanAnomalies.Level.WARNING, LanAnomalies.Level.WARNING,
                    "Tráfico broadcast entrante elevado (3/5 intervalos)")), LanAnomalies.Level.GOOD, "", List.of()));
            Label storm = (Label) ((HBox) value(root, "Unicast / No unicast").getParent()).getChildren().getFirst();
            assertTrue(storm.getStyleClass().contains("nx-warn"), storm.getStyleClass().toString());
            assertTrue(storm.getTooltip().getText().contains("No unicast ↓/↑ 600/0 pps · 40.0% de los paquetes"), storm.getTooltip().getText());
            Label errors = (Label) ((HBox) value(root, "Errores").getParent()).getChildren().getFirst();
            assertTrue(errors.getStyleClass().contains("nx-status-glyph-sm"));

            // UNA CLAVE NUEVA RECREA EL SELECTOR Y LA SELECCION SIGUE A SU CLAVE. SI DESAPARECE VUELVE A LA PRIMERA
            view.updateRoutes(new Adapter.Snapshot(List.of(first, second, third), first, List.of()), List.of(), List.of(), 3);
            assertNotSame(selector, root.lookup("#adapter-selector"));
            assertEquals(List.of("NIC 7", "NIC 8", "NIC 9"), options(root).stream().map(ToggleButton::getText).toList());
            assertTrue(root.lookup("#adapter-selector").isVisible());
            assertTrue(root.lookup("#adapter-selector").isManaged());
            assertTrue(options(root).get(1).isSelected());
            assertEquals(second, root.lookup("#adapter-driver-settings").getUserData());
            view.updateRoutes(new Adapter.Snapshot(List.of(first, third), first, List.of()), List.of(), List.of(), 4);
            assertTrue(options(root).getFirst().isSelected());
            assertEquals(first, root.lookup("#adapter-driver-settings").getUserData());
            assertEquals(1, root.lookupAll(".nx-adapter-panel").size());
            assertTrue(root.lookup("#adapter-selector").isVisible());
            assertTrue(root.lookup("#adapter-selector").isManaged());

            view.updateRoutes(new Adapter.Snapshot(List.of(first), first, List.of()), List.of(), List.of(), 5);
            selector = (HBox) root.lookup("#adapter-selector");
            panel = root.lookup(".nx-adapter-panel");
            assertEquals(List.of("NIC 7"), options(root).stream().map(ToggleButton::getText).toList());
            assertFalse(selector.isVisible());
            assertFalse(selector.isManaged());
            assertTrue(options(root).getFirst().isSelected());
            view.updateRoutes(new Adapter.Snapshot(List.of(first), first, List.of()), List.of(), List.of(), 6);
            assertSame(selector, root.lookup("#adapter-selector"));
            assertSame(panel, root.lookup(".nx-adapter-panel"));
            assertFalse(selector.isVisible());
            assertFalse(selector.isManaged());
            view.updateRoutes(new Adapter.Snapshot(List.of(first, third), first, List.of()), List.of(), List.of(), 7);
            assertNotSame(selector, root.lookup("#adapter-selector"));
            assertEquals(List.of("NIC 7", "NIC 9"), options(root).stream().map(ToggleButton::getText).toList());
            assertTrue(root.lookup("#adapter-selector").isVisible());
            assertTrue(root.lookup("#adapter-selector").isManaged());
            assertTrue(options(root).getFirst().isSelected());
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void systemProxyActivatesTheVpnPillAndDetailsShowDhcpAndConflicts() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            AdapterHeaderModel.Row row = adapter(7, "192.168.1.20", "192.168.1.1", true);
            Adapter nic = row.health().nic();
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            List<Region> bodies = new ArrayList<>();
            view.detailAction(detail -> bodies.add(detail.body()));
            view.updateRoutes(new Adapter.Snapshot(List.of(nic), nic, row.routes()), List.of(), List.of(), 1);
            StackPane root = new StackPane(new ScrollPane(view.adaptersNode()));
            ThemeTest.scene(root, 1320, 900);
            assertTrue(labels(root).contains("VPN / Proxy: No"));
            assertTrue(root.lookup("#adapter-vpn").getStyleClass().contains("nx-state-neutral"), "an unmeasured proxy is not a pass");
            view.updateProxy(new ProxyConfig.ProxyState(List.of(new ProxyConfig.Proxy("WinINET", false, "", "", null, false)), false, ""));
            assertTrue(root.lookup("#adapter-vpn").getStyleClass().contains("nx-state-good"));
            view.updateProxy(new ProxyConfig.ProxyState(List.of(new ProxyConfig.Proxy("WinINET", true, "proxy.corp:8080", "<local>",
                    "http://wpad/wpad.dat", true)), true, "alcanzable: HTTP 200, 512 bytes"));
            assertTrue(labels(root).contains("VPN / Proxy: Activo"));
            assertTrue(root.lookup("#adapter-vpn").getStyleClass().contains("nx-state-warn"));
            assertTrue(open(root, "#adapter-vpn", bodies).containsAll(List.of("Proxy WinINET", "Activo", "proxy.corp:8080", "<local>",
                    "http://wpad/wpad.dat", "Detección automática activa", "alcanzable: HTTP 200, 512 bytes")),
                    VpnUiTest.texts(bodies.getLast()).toString());

            LanAnomalies.DhcpServer server = new LanAnomalies.DhcpServer(Ip.parse("192.168.1.1"), Ip.parse("192.168.1.1"),
                    Ip.parse("192.168.1.50"), Ip.parse("255.255.255.0"), Ip.parse("192.168.1.1"), List.of(Ip.parse("1.1.1.1")),
                    "lan", "", "", List.of(), 86_400);
            LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(7, "NIC 7", Ip.parse("192.168.1.20"),
                    List.of(Mac.parse("00:11:22:33:44:55"), Mac.parse("66:77:88:99:AA:BB")), LanAnomalies.Level.DANGER,
                    "DAD de Windows marcó la dirección como duplicada");
            view.updateLan(new LanAnomalies(3, List.of(), new LanAnomalies.DhcpScan(3, true, "", false, List.of(server)), List.of(),
                    LanAnomalies.Level.DANGER, conflict.evidence(), List.of(conflict)));
            assertTrue(labels(root).containsAll(List.of("DHCP: 1", "Conflictos IP / DAD / ARP: 1")), labels(root).toString());
            assertTrue(root.lookup("#adapter-conflicts").getStyleClass().contains("nx-state-bad"));
            assertTrue(open(root, "#adapter-dhcp", bodies).containsAll(List.of("Una configuración DHCP observada", "192.168.1.50",
                    "255.255.255.0", "1.1.1.1", "lan", "86400 s")), VpnUiTest.texts(bodies.getLast()).toString());
            assertTrue(open(root, "#adapter-conflicts", bodies).containsAll(List.of("192.168.1.20", "00:11:22:33:44:55 / 66:77:88:99:AA:BB",
                    "DAD de Windows marcó la dirección como duplicada", "Peligro", "LAN con problema detectado")),
                    VpnUiTest.texts(bodies.getLast()).toString());
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    // ABRE EL DETALLE DE UNA PILDORA CON INTRO, COMO EL TECLADO, Y DEVUELVE LOS TEXTOS DE SU CUERPO
    private static List<String> open(Node root, String pill, List<Region> bodies) {
        int before = bodies.size();
        root.lookup(pill).fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ENTER, false, false, false, false));
        assertEquals(before + 1, bodies.size(), pill);
        return VpnUiTest.texts(bodies.getLast());
    }

    private static List<ToggleButton> options(Node root) {
        return ((HBox) root.lookup("#adapter-selector")).getChildren().stream().map(ToggleButton.class::cast).toList();
    }

    private static String thumb(ToggleButton option) {
        return option.getGraphic().getStyleClass().stream().filter(style -> style.startsWith("nx-seg-thumb-")).findFirst().orElse("");
    }

    private static List<String> labels(Node root) {
        return root.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
    }

    // PRIMER VALOR (NI CLAVE NI GLIFO) DE LA FILA CLAVE-VALOR CUYA CLAVE ES key
    private static Label value(Node root, String key) {
        Node row = root.lookupAll(".nx-key").stream().filter(label -> key.equals(((Label) label).getText())).findFirst().orElseThrow().getParent();
        return row.lookupAll(".label").stream().filter(node -> !node.getStyleClass().contains("nx-key") && !node.getStyleClass().contains("nx-glyph"))
                .map(Label.class::cast).findFirst().orElseThrow();
    }

    // RECORRE EL SELECTOR Y DEVUELVE EL PANEL DE CADA ADAPTADOR. SOLO UNO ESTA EN LA ESCENA A LA VEZ
    private static List<GridPane> panels(Node root) {
        List<GridPane> panels = new ArrayList<>();
        for (ToggleButton option: options(root)) {
            option.fire();
            assertEquals(1, root.lookupAll(".nx-adapter-panel").size());
            panels.add((GridPane) root.lookup(".nx-adapter-panel"));
        }
        return panels;
    }

    private static long count(List<GridPane> panels, String selector) {
        return panels.stream().mapToLong(panel -> panel.lookupAll(selector).size()).sum();
    }

    private static Iphlp.IfStats packets(int index, long unicast, long nonUnicast) {
        return new Iphlp.IfStats(index, "alias-" + index, "description-" + index, 0, 0,
                1, 1, 1, 0, 1_000, 1_000,
                0, unicast, nonUnicast, 0, 0, 0, 0, 0,
                0, unicast / 2, nonUnicast / 2, 0, 0, 0, 0);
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
                StackPane root = new StackPane(new VBox(8, referenceRow, view.wifiNode()));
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
                List.of(route), Adapter.Category.ETHERNET, preferred, false, List.of());
    }
}
