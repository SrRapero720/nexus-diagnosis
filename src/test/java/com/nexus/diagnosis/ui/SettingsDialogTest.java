package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.ui.dialogs.SettingsDialog;

import com.nexus.diagnosis.ui.components.Components;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.config.Timing;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Labeled;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputControl;
import javafx.scene.control.ToggleButton;
import javafx.scene.Scene;
import javafx.geometry.Bounds;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

// COMPRUEBA QUE LA PANTALLA EDITA UN BORRADOR COMPLETO Y NO TOCA LA CONFIGURACION ACTIVA.
class SettingsDialogTest {
    private static final AtomicBoolean FX_STARTED = new AtomicBoolean();

    @BeforeAll
    static void startFx() throws Exception {
        if (FX_STARTED.compareAndSet(false, true)) {
            try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        }
    }

    @Test
    void savePublishesEditedDraftAndCancelLeavesLiveSettingsUntouched() throws Exception {
        Settings live = Settings.get().copy();
        live.pingHost = "old.example";
        live.dnsRecords.add("CNAME");
        AtomicReference<Settings> published = new AtomicReference<>();
        AtomicReference<SettingsDialog> view = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(live, () -> {}, published::set, () -> {});
            view.set(config);
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            for (Timing timing: Timing.values()) field(config, "timing-" + timing.name()).setText(Integer.toString(timing.min()));
            field(config, "timing-DHCP_WINDOW").setText("1000");
            field(config, "timing-DHCP_RETRY").setText("200");
            field(config, "ping-host").setText("new.example");
            field(config, "ping-count").setText("7");
            field(config, "ping-interval").setText("1000");
            field(config, "ping-timeout").setText("900");
            ((ToggleButton) config.node().lookup("#ping-ipv6")).setSelected(true);
            field(config, "trace-host").setText("trace.example");
            field(config, "trace-max-hops").setText("12");
            ((CheckBox) config.node().lookup("#trace-resolve")).setSelected(true);
            ((ToggleButton) config.node().lookup("#trace-ipv6")).setSelected(true);
            @SuppressWarnings("unchecked") ComboBox<String> server = (ComboBox<String>) config.node().lookup("#bandwidth-server");
            server.getSelectionModel().select(Settings.BW_CUSTOM);
            ((ToggleButton) config.node().lookup("#bandwidth-ipv6")).setSelected(true);
            field(config, "bandwidth-duration").setText("8");
            field(config, "bandwidth-retries").setText("5");
            field(config, "bandwidth-custom-host").setText("speed.example");
            ((ToggleButton) config.node().lookup("#bandwidth-protocol-http")).setSelected(true);
            ((CheckBox) config.node().lookup("#bandwidth-consent")).setSelected(true);
            @SuppressWarnings("unchecked") ComboBox<Integer> wifi = (ComboBox<Integer>) config.node().lookup("#wifi-refresh");
            wifi.getSelectionModel().select(Integer.valueOf(3));
            field(config, "dns-hostname").setText("dns.example");
            List<TextField> names = fields(config, "dns-resolver-name"), ips = fields(config, "dns-resolver-ip");
            names.get(0).setText("Test"); ips.get(0).setText("192.0.2.53");
            click(config, "Guardar cambios");
            return null;
        });
        Settings draft = published.get();
        assertNotNull(draft);
        assertNotSame(live, draft);
        for (Timing timing: Timing.values()) {
            int expected = timing.min();
            if (timing == Timing.DHCP_WINDOW) expected = 1000;
            if (timing == Timing.DHCP_RETRY) expected = 200;
            assertEquals(expected, draft.timing(timing), timing.name());
        }
        assertEquals("new.example", draft.pingHost);
        assertEquals(7, draft.pingCount);
        assertEquals(1000, draft.pingIntervalMs);
        assertEquals(900, draft.pingTimeoutMs);
        assertEquals("IPv6", draft.pingFamily);
        assertEquals("trace.example", draft.traceHost);
        assertTrue(draft.traceResolve);
        assertEquals("IPv6", draft.traceFamily);
        assertEquals(Settings.BW_CUSTOM, draft.bwServer);
        assertEquals("IPv6", draft.bwFamily);
        assertEquals(8, draft.bwDurationSec);
        assertEquals(5, draft.bwRetries);
        assertEquals("HTTP", draft.bwCustomProtocol);
        assertTrue(draft.bwConsent);
        assertEquals(3, draft.wifiRefreshSeconds);
        assertEquals("dns.example", draft.dnsHostname);
        assertEquals("192.0.2.53", draft.resolvers.get(0).ip());
        assertTrue(draft.dnsRecords.contains("CNAME"));
        assertEquals("old.example", live.pingHost);
        assertTrue(live.dnsRecords.contains("CNAME"));

        AtomicReference<Settings> canceled = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(live, () -> {}, canceled::set, () -> {});
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            field(config, "ping-host").setText("discarded.example");
            click(config, "Cancelar");
            return null;
        });
        assertNull(canceled.get());
        assertEquals("old.example", live.pingHost);
    }

    @Test
    void dialogKeepsHeaderAndActionsOutsideTheSingleScrollableSettingsArea() throws Exception {
        runFx(() -> {
            for (int width: new int[]{1320, 560}) {
                SettingsDialog config = new SettingsDialog(Settings.get().copy(), () -> {}, ignored -> {}, () -> {});
                Button opener = new Button("Settings");
                StackPane root = new StackPane(opener);
                Scene scene = themedScene(root, width, width == 560 ? 520 : 860);
                opener.requestFocus();
                Runnable close = Components.popup(root, config.node(), 1100, 780, () -> {});
                root.applyCss();
                root.layout();
                VBox panel = config.node();
                Bounds panelBounds = panel.localToScene(panel.getLayoutBounds());
                assertTrue(panelBounds.getMinX() >= 20 && panelBounds.getMaxX() <= width - 20);
                assertTrue(panelBounds.getMinY() >= 20 && panelBounds.getMaxY() <= scene.getHeight() - 20);
                assertTrue(opener.isDisabled());
                Node heading = panel.getChildren().getFirst();
                Node actions = panel.getChildren().getLast();
                Bounds headerBounds = heading.localToScene(heading.getLayoutBounds());
                Bounds actionBounds = actions.localToScene(actions.getLayoutBounds());
                ScrollPane scroll = (ScrollPane) panel.lookup("#config-scroll");
                scroll.setVvalue(1);
                root.layout();
                assertEquals(headerBounds, heading.localToScene(heading.getLayoutBounds()));
                assertEquals(actionBounds, actions.localToScene(actions.getLayoutBounds()));
                Button save = (Button) panel.lookup("#config-save");
                Bounds saveBounds = save.localToScene(save.getLayoutBounds());
                assertTrue(saveBounds.getMaxX() <= panelBounds.getMaxX());
                assertTrue(saveBounds.getMaxY() <= panelBounds.getMaxY());
                assertEquals("Guardar cambios", save.getText());
                panel.getParent().fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ESCAPE, false, false, false, false));
                assertEquals(1, root.getChildren().size());
                assertFalse(opener.isDisabled());
                assertSame(opener, scene.getFocusOwner());
                close.run();
            }
            return null;
        });
    }

    @Test
    void cardsBalanceByManagedHeightAndReturnToOneColumnAtNarrowWidth() throws Exception {
        runFx(() -> {
            SettingsDialog wide = new SettingsDialog(Settings.get().copy(), () -> {}, ignored -> {}, () -> {});
            StackPane wideRoot = new StackPane();
            themedScene(wideRoot, 1320, 860);
            Runnable closeWide = Components.popup(wideRoot, wide.node(), 1100, 780, () -> {});
            wideRoot.applyCss();
            wideRoot.layout();

            ScrollPane scroll = (ScrollPane) wide.node().lookup("#config-scroll");
            HBox columns = (HBox) wide.node().lookup("#config-columns");
            VBox left = (VBox) wide.node().lookup("#config-column-left");
            VBox right = (VBox) wide.node().lookup("#config-column-right");
            assertNotNull(columns);
            assertFalse(left.getChildren().isEmpty());
            assertFalse(right.getChildren().isEmpty());
            assertEquals(left.getWidth(), right.getWidth(), 2);

            double cardWidth = (scroll.getViewportBounds().getWidth() - columns.getSpacing()) / 2;
            VBox[] cards = configCards(wide);
            double balanced = Math.abs(columnHeight(left.getChildren(), cardWidth, left.getSpacing())
                    - columnHeight(right.getChildren(), cardWidth, right.getSpacing()));
            List<Node> alternatingLeft = new ArrayList<>(), alternatingRight = new ArrayList<>();
            for (int index = 0; index < cards.length; index++)
                (index % 2 == 0 ? alternatingLeft : alternatingRight).add(cards[index]);
            double alternating = Math.abs(columnHeight(alternatingLeft, cardWidth, columns.getSpacing())
                    - columnHeight(alternatingRight, cardWidth, columns.getSpacing()));
            assertTrue(balanced < alternating, "balanced=" + balanced + ", alternating=" + alternating);
            closeWide.run();

            SettingsDialog narrow = new SettingsDialog(Settings.get().copy(), () -> {}, ignored -> {}, () -> {});
            StackPane narrowRoot = new StackPane();
            themedScene(narrowRoot, 560, 860);
            Runnable closeNarrow = Components.popup(narrowRoot, narrow.node(), 1100, 780, () -> {});
            narrowRoot.applyCss();
            narrowRoot.layout();
            VBox content = (VBox) narrow.node().lookup("#config-content");
            assertNull(narrow.node().lookup("#config-columns"));
            assertEquals(configCards(narrow).length, content.getChildren().size());
            closeNarrow.run();
            return null;
        });
    }

    @Test
    void collapsingTimingLimitsRestoresTheManagedScrollExtent() throws Exception {
        AtomicReference<StackPane> rootRef = new AtomicReference<>();
        AtomicReference<SettingsDialog> viewRef = new AtomicReference<>();
        AtomicReference<Button> toggleRef = new AtomicReference<>();
        AtomicReference<Runnable> closeRef = new AtomicReference<>();
        AtomicReference<List<Node>> collapsedLeftRef = new AtomicReference<>();
        AtomicReference<List<Node>> collapsedRightRef = new AtomicReference<>();
        double collapsed = runFx(() -> {
            SettingsDialog config = new SettingsDialog(Settings.get().copy(), () -> {}, ignored -> {}, () -> {});
            StackPane root = new StackPane();
            themedScene(root, 1320, 860);
            closeRef.set(Components.popup(root, config.node(), 1100, 780, () -> {}));
            root.applyCss();
            root.layout();
            rootRef.set(root);
            viewRef.set(config);
            VBox fields = (VBox) field(config, "timing-DNS_TIMEOUT").getParent().getParent();
            VBox timingCard = (VBox) fields.getParent();
            Button toggle = (Button) timingCard.getChildren().get(timingCard.getChildren().size() - 2);
            toggleRef.set(toggle);
            assertFalse(fields.isVisible());
            assertFalse(fields.isManaged());
            collapsedLeftRef.set(List.copyOf(((VBox) config.node().lookup("#config-column-left")).getChildren()));
            collapsedRightRef.set(List.copyOf(((VBox) config.node().lookup("#config-column-right")).getChildren()));
            return scrollExtent(config);
        });

        runFx(() -> {
            toggleRef.get().fire();
            return null;
        });
        double expanded = runFx(() -> {
            rootRef.get().applyCss();
            rootRef.get().layout();
            rootRef.get().layout();
            ScrollPane scroll = (ScrollPane) viewRef.get().node().lookup("#config-scroll");
            scroll.setVvalue(1);
            HBox columns = (HBox) viewRef.get().node().lookup("#config-columns");
            VBox left = (VBox) viewRef.get().node().lookup("#config-column-left");
            VBox right = (VBox) viewRef.get().node().lookup("#config-column-right");
            double width = (scroll.getViewportBounds().getWidth() - columns.getSpacing()) / 2;
            double balanced = Math.abs(columnHeight(left.getChildren(), width, left.getSpacing())
                    - columnHeight(right.getChildren(), width, right.getSpacing()));
            double stale = Math.abs(columnHeight(collapsedLeftRef.get(), width, left.getSpacing())
                    - columnHeight(collapsedRightRef.get(), width, right.getSpacing()));
            assertTrue(balanced < stale, "balanced=" + balanced + ", stale=" + stale);
            return scrollExtent(viewRef.get());
        });
        assertTrue(expanded > collapsed + 100, "collapsed=" + collapsed + ", expanded=" + expanded);

        runFx(() -> {
            toggleRef.get().fire();
            return null;
        });
        double collapsedAgain = runFx(() -> {
            rootRef.get().applyCss();
            rootRef.get().layout();
            rootRef.get().layout();
            return scrollExtent(viewRef.get());
        });
        assertEquals(collapsed, collapsedAgain, 2, "El área desplazable conservó la altura expandida");
        runFx(() -> {
            closeRef.get().run();
            return null;
        });
    }

    @Test
    void invalidDraftOpensTheNestedValidationPopupWithoutPublishing() throws Exception {
        AtomicReference<Settings> published = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(Settings.get().copy(), () -> {}, published::set, () -> {});
            StackPane root = new StackPane(new Button("Dashboard"));
            themedScene(root, 800, 600);
            Runnable close = Components.popup(root, config.node(), 1100, 780, () -> {});
            root.applyCss();
            field(config, "ping-count").setText("1");
            click(config, "Guardar cambios");
            assertNull(published.get());
            assertNotNull(root.lookup("#message-popup"));
            String message = visibleText(root);
            assertTrue(message.contains("Parámetro de análisis no válido"), message);
            assertFalse(message.contains("Invalid analysis setting"), message);
            assertEquals(3, root.getChildren().size());
            assertTrue(config.node().isDisabled());
            root.getChildren().getLast().fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ESCAPE, false, false, false, false));
            assertEquals(2, root.getChildren().size());
            assertFalse(config.node().isDisabled());
            close.run();
            return null;
        });
    }

    @Test
    void dnsRowsAndRecordsCannotBeSavedEmptyOrMalformed() throws Exception {
        for (int scenario = 0; scenario < 4; scenario++) {
            int selected = scenario;
            AtomicReference<Settings> published = new AtomicReference<>();
            runFx(() -> {
                Settings live = Settings.get().copy();
                if (selected == 3) live.dnsRecords.clear();
                SettingsDialog config = new SettingsDialog(live, () -> {}, published::set, () -> {});
                StackPane root = new StackPane(config.node());
                themedScene(root, 800, 600);
                root.applyCss();
                if (selected == 0)
                    for (Node row: List.copyOf(config.node().lookupAll("#dns-delete"))) ((Button) row).fire();
                else if (selected == 1) field(config, "dns-resolver-ip").setText("999.1.1.1");
                else if (selected == 2) field(config, "dns-resolver-ip").setText("");
                click(config, "Guardar cambios");
                assertNull(published.get());
                assertNotNull(root.lookup("#message-popup"));
                assertFalse(live.resolvers.isEmpty());
                return null;
            });
        }
    }

    @Test
    void additionalDualStackDestinationsKeepTheDefaultsAndRejectUrls() throws Exception {
        AtomicReference<Settings> published = new AtomicReference<>();
        runFx(() -> {
            Settings live = Settings.get().copy();
            live.ipv6Hosts.clear();
            SettingsDialog config = new SettingsDialog(live, () -> {}, published::set, () -> {});
            StackPane root = new StackPane(config.node());
            themedScene(root, 800, 600);
            root.applyCss();
            assertEquals(3, config.node().lookupAll("#ipv6-default-host").size());
            ((Button) config.node().lookup("#ipv6-add")).fire();
            field(config, "ipv6-host").setText("Example.COM");
            click(config, "Guardar cambios");
            assertNotNull(published.get());
            assertEquals(List.of("example.com"), published.get().ipv6Hosts);
            assertEquals(List.of("google.com", "cloudflare.com", "wikipedia.org", "example.com"), published.get().ipv6Targets());
            assertTrue(live.ipv6Hosts.isEmpty());

            published.set(null);
            field(config, "ipv6-host").setText("https://example.com");
            click(config, "Guardar cambios");
            assertNull(published.get());
            assertNotNull(root.lookup("#message-popup"));
            assertEquals(3, config.node().lookupAll("#ipv6-default-host").size());
            return null;
        });
    }

    @Test
    void bandwidthRetryInputAcceptsZeroAndRejectsInvalidLimits() throws Exception {
        runFx(() -> {
            for (String value: List.of("0", "-1", "6", "2147483648", "invalid", "")) {
                AtomicReference<Settings> published = new AtomicReference<>();
                SettingsDialog config = new SettingsDialog(Settings.get().copy(), () -> {}, published::set, () -> {});
                Scene scene = new Scene(new StackPane(config.node()));
                scene.getRoot().applyCss();
                field(config, "bandwidth-retries").setText(value);
                click(config, "Guardar cambios");
                if (value.equals("0")) {
                    assertNotNull(published.get());
                    assertEquals(0, published.get().bwRetries);
                } else assertNull(published.get(), "bandwidth-retries=" + value);
            }
            return null;
        });
    }

    @Test
    void negativeExcessiveAndNonNumericInputsNeverPublish() throws Exception {
        runFx(() -> {
            for (String id: List.of("ping-count", "ping-interval", "ping-timeout", "trace-max-hops", "bandwidth-duration", "timing-EYE_BUDGET")) {
                for (String value: List.of("-1", "0", "2147483648", "invalid", "")) {
                    AtomicReference<Settings> published = new AtomicReference<>();
                    SettingsDialog config = new SettingsDialog(Settings.get().copy(), () -> {}, published::set, () -> {});
                    Scene scene = new Scene(new StackPane(config.node()));
                    scene.getRoot().applyCss();
                    field(config, id).setText(value);
                    click(config, "Guardar cambios");
                    assertNull(published.get(), id + "=" + value);
                }
            }
            return null;
        });
    }

    @Test
    void visibleSettingsTextIsInSpanish() throws Exception {
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(Settings.get().copy(), () -> {}, ignored -> {}, () -> {});
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            String text = visibleText(config.node());
            assertTrue(text.contains("Monitorización"), text);
            assertTrue(text.contains("Comprobaciones automáticas de conexión"), text);
            assertTrue(text.contains("Tiempos de espera y ventanas de medición"), text);
            assertTrue(text.contains("Permitir pruebas automáticas después del intervalo configurado"), text);
            assertTrue(text.contains("Duración total (s; iPerf usa valores pares)"), text);
            assertTrue(text.contains("Comprobación DNS"), text);
            for (String english: List.of("Saved intervals", "Automatic connection checks", "Edit time limits",
                    "Timeouts and measurement windows", "Allow automatic tests", "Total duration",
                    "DNS Checkers", "Hostname a comprobar")) assertFalse(text.contains(english), text);
            return null;
        });
    }

    private static Scene themedScene(StackPane root, int width, int height) {
        Scene scene = new Scene(root, width, height);
        String palette = ".root {" + Components.tokens() + "}";
        scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
        scene.getStylesheets().add(Components.class.getResource("/ui/nexus.css").toExternalForm());
        return scene;
    }

    private static TextField field(SettingsDialog view, String id) {
        return (TextField) view.node().lookup("#" + id);
    }

    private static List<TextField> fields(SettingsDialog view, String id) {
        List<TextField> result = new ArrayList<>();
        for (Node node: view.node().lookupAll("#" + id)) result.add((TextField) node);
        return result;
    }

    private static VBox[] configCards(SettingsDialog view) throws ReflectiveOperationException {
        Field cards = SettingsDialog.class.getDeclaredField("cards");
        cards.setAccessible(true);
        return (VBox[]) cards.get(view);
    }

    private static double columnHeight(List<? extends Node> cards, double width, double spacing) {
        double height = Math.max(0, cards.size() - 1) * spacing;
        for (Node card: cards) height += ((VBox) card).prefHeight(width);
        return height;
    }

    private static double scrollExtent(SettingsDialog view) {
        ScrollPane scroll = (ScrollPane) view.node().lookup("#config-scroll");
        return Math.max(0, scroll.getContent().getLayoutBounds().getHeight() - scroll.getViewportBounds().getHeight());
    }

    private static void click(SettingsDialog view, String text) {
        for (Node node: view.node().lookupAll(".button"))
            if (node instanceof Button button && text.equals(button.getText())) { button.fire(); return; }
        fail("missing button " + text);
    }

    private static String visibleText(Node node) {
        StringBuilder text = new StringBuilder();
        if (node instanceof Labeled labeled && labeled.getText() != null) text.append(labeled.getText()).append('\n');
        if (node instanceof TextInputControl input && input.getPromptText() != null) text.append(input.getPromptText()).append('\n');
        if (node instanceof Parent parent) for (Node child: parent.getChildrenUnmodifiable()) text.append(visibleText(child));
        return text.toString();
    }

    private static <T> T runFx(java.util.concurrent.Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
