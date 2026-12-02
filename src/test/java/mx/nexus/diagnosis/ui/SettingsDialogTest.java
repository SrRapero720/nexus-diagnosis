package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.dialogs.SettingsDialog;

import mx.nexus.diagnosis.ui.components.Components;

import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Entry;
import mx.nexus.diagnosis.config.NexusConfig.Family;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Holder;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import mx.nexus.diagnosis.ui.components.ToggleSwitch;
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
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;
import static mx.nexus.diagnosis.config.NexusConfig.DEEP;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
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
        Draft live = Draft.current();
        live.ping().host = "old.example";
        live.dns().records = List.of("A", "AAAA", "NS", "CNAME");
        List<Holder> timings = List.of(MONITOR, TIMEOUTS, LAN, BANDWIDTH_TIMING, DEEP);
        AtomicReference<Draft> published = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(live, published::set, () -> {}, null);
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            for (Holder timing: timings)
                for (Entry entry: NexusConfig.group(timing.getClass()).entries())
                    field(config, "timing-" + entry.id().replace('.', '-')).setText(Integer.toString(entry.min()));
            field(config, "timing-deep-dhcpWindowMs").setText("1000");
            field(config, "timing-deep-dhcpRetryMs").setText("200");
            field(config, "ping-host").setText("new.example");
            field(config, "ping-count").setText("7");
            field(config, "ping-interval").setText("1000");
            field(config, "ping-timeout").setText("900");
            ((ToggleButton) config.node().lookup("#ping-ipv6")).setSelected(true);
            field(config, "trace-host").setText("trace.example");
            field(config, "trace-max-hops").setText("12");
            ((ToggleSwitch) config.node().lookup("#trace-resolve")).setSelected(true);
            ((ToggleButton) config.node().lookup("#trace-ipv6")).setSelected(true);
            @SuppressWarnings("unchecked") ComboBox<String> server = (ComboBox<String>) config.node().lookup("#bandwidth-server");
            server.getSelectionModel().select(Endpoint.IPERF_DALLAS.name());
            assertEquals(Endpoint.IPERF_DALLAS.host(), field(config, "bandwidth-host").getText());
            ((ToggleButton) config.node().lookup("#bandwidth-ipv6")).setSelected(true);
            field(config, "bandwidth-duration").setText("8");
            field(config, "bandwidth-retries").setText("5");
            field(config, "bandwidth-host").setText("speed.example");
            ((ToggleButton) config.node().lookup("#bandwidth-protocol-http")).setSelected(true);
            assertEquals("Personalizado", server.getValue());
            assertTrue(field(config, "bandwidth-port").isDisabled(), "HTTP takes its port from the URL");
            assertNull(config.node().lookup("#bandwidth-consent"));
            @SuppressWarnings("unchecked") ComboBox<Integer> wifi = (ComboBox<Integer>) config.node().lookup("#wifi-refresh");
            wifi.getSelectionModel().select(Integer.valueOf(3));
            field(config, "dns-hostname").setText("dns.example");
            List<TextField> names = fields(config, "dns-resolver-name"), ips = fields(config, "dns-resolver-ip");
            names.get(0).setText("Test"); ips.get(0).setText("192.0.2.53");
            click(config, "Guardar cambios");
            return null;
        });
        Draft draft = published.get();
        assertNotNull(draft);
        assertNotSame(live, draft);
        for (Holder timing: timings) {
            Group group = NexusConfig.group(timing.getClass());
            for (Entry entry: group.entries()) {
                int expected = entry.id().equals("deep.dhcpWindowMs") ? 1000 : entry.id().equals("deep.dhcpRetryMs") ? 200 : entry.min();
                assertEquals(expected, entry.value(draft.holder(group)), entry.id());
            }
        }
        assertEquals("new.example", draft.ping().host);
        assertEquals(7, draft.ping().count);
        assertEquals(1000, draft.ping().intervalMs);
        assertEquals(900, draft.ping().timeoutMs);
        assertEquals(Family.IPv6, draft.ping().family);
        assertEquals("trace.example", draft.trace().host);
        assertEquals(12, draft.trace().maxHops);
        assertTrue(draft.trace().resolve);
        assertEquals(Family.IPv6, draft.trace().family);
        assertEquals("speed.example", draft.bandwidth().host);
        assertEquals(Family.IPv6, draft.bandwidth().family);
        assertEquals(8, draft.bandwidth().durationSec);
        assertEquals(5, draft.bandwidth().retries);
        assertEquals(Protocol.HTTP, draft.bandwidth().protocol);
        assertEquals(3, draft.wifi().refreshSec);
        assertEquals("dns.example", draft.dns().hostname);
        assertEquals(List.of(Ip.parse("192.0.2.53")), draft.dns().resolvers.get(0).servers());
        assertTrue(draft.dns().records.contains("CNAME"));
        assertEquals("", draft.error());
        assertEquals("old.example", live.ping().host);
        assertTrue(live.dns().records.contains("CNAME"));

        AtomicReference<Draft> canceled = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(live, canceled::set, () -> {}, null);
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            field(config, "ping-host").setText("discarded.example");
            click(config, "Cancelar");
            return null;
        });
        assertNull(canceled.get());
        assertEquals("old.example", live.ping().host);
    }

    // EL SEGUNDO PLANO ENCABEZA EL DIALOGO: SUS INTERRUPTORES Y SUS INTERVALOS LLEGAN AL BORRADOR
    @Test
    void backgroundSectionLeadsTheDialogAndPublishesItsSwitchesAndIntervals() throws Exception {
        Draft live = Draft.current();
        live.background().scanner = false;
        live.background().mcp = false;
        AtomicReference<Draft> published = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(live, published::set, () -> {}, null);
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            VBox first = configCards(config)[0];
            assertEquals("Segundo plano", ((Labeled) first.lookup(".nx-card-title")).getText());
            ToggleSwitch scanner = (ToggleSwitch) config.node().lookup("#setting-background-scanner");
            ToggleSwitch mcp = (ToggleSwitch) config.node().lookup("#setting-background-mcp");
            assertFalse(scanner.isSelected());
            assertTrue(field(config, "timing-background-pingSec").isDisabled(), "the intervals only apply to the scanner");
            scanner.fire();
            mcp.fire();
            assertFalse(field(config, "timing-background-pingSec").isDisabled());
            field(config, "timing-background-pingSec").setText("9");
            field(config, "timing-background-traceMin").setText("12");
            click(config, "Guardar cambios");
            return null;
        });
        assertNotNull(published.get());
        assertTrue(published.get().background().scanner);
        assertTrue(published.get().background().mcp);
        assertEquals(9, published.get().background().pingSec);
        assertEquals(12, published.get().background().traceMin);
        assertFalse(live.background().scanner, "the live settings stay untouched until applied");
    }

    @Test
    void iperfDurationBecomesEvenButHttpKeepsTheRequestedSeconds() throws Exception {
        runFx(() -> {
            for (boolean http: new boolean[]{false, true}) {
                AtomicReference<Draft> published = new AtomicReference<>();
                SettingsDialog config = new SettingsDialog(Draft.current(), published::set, () -> {}, null);
                Scene scene = new Scene(new StackPane(config.node()));
                scene.getRoot().applyCss();
                if (http) {
                    ((ToggleButton) config.node().lookup("#bandwidth-protocol-http")).setSelected(true);
                    field(config, "bandwidth-host").setText("https://speed.example/file");
                }
                field(config, "bandwidth-duration").setText("15");
                click(config, "Guardar cambios");
                assertNotNull(published.get(), "http=" + http);
                assertEquals(http ? 15 : 16, published.get().bandwidth().durationSec, "http=" + http);
            }
            return null;
        });
    }

    @Test
    void dialogKeepsHeaderAndActionsOutsideTheSingleScrollableSettingsArea() throws Exception {
        runFx(() -> {
            for (int width: new int[]{1320, 560}) {
                SettingsDialog config = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, null);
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
            SettingsDialog wide = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, null);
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

            SettingsDialog narrow = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, null);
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
            SettingsDialog config = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, null);
            StackPane root = new StackPane();
            themedScene(root, 1320, 860);
            closeRef.set(Components.popup(root, config.node(), 1100, 780, () -> {}));
            root.applyCss();
            root.layout();
            rootRef.set(root);
            viewRef.set(config);
            VBox fields = (VBox) field(config, "timing-timeouts-dnsMs").getParent().getParent();
            VBox timingCard = (VBox) fields.getParent();
            assertTrue(timingCard.getStyleClass().contains("nx-card"));
            Button toggle = (Button) config.node().lookup("#timing-toggle-timeouts");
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
        AtomicReference<Draft> published = new AtomicReference<>();
        runFx(() -> {
            SettingsDialog config = new SettingsDialog(Draft.current(), published::set, () -> {}, null);
            StackPane root = new StackPane(new Button("Dashboard"));
            themedScene(root, 800, 600);
            Runnable close = Components.popup(root, config.node(), 1100, 780, () -> {});
            root.applyCss();
            field(config, "ping-count").setText("1");
            click(config, "Guardar cambios");
            assertNull(published.get());
            assertNotNull(root.lookup("#message-popup"));
            String message = visibleText(root);
            assertTrue(message.contains("Ajuste no válido"), message);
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
            AtomicReference<Draft> published = new AtomicReference<>();
            runFx(() -> {
                Draft live = Draft.current();
                if (selected == 3) live.dns().records = List.of();
                SettingsDialog config = new SettingsDialog(live, published::set, () -> {}, null);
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
                assertFalse(live.dns().resolvers.isEmpty());
                return null;
            });
        }
    }

    @Test
    void additionalDualStackDestinationsKeepTheDefaultsAndRejectUrls() throws Exception {
        AtomicReference<Draft> published = new AtomicReference<>();
        runFx(() -> {
            Draft live = Draft.current();
            live.ipv6().hosts = List.of();
            SettingsDialog config = new SettingsDialog(live, published::set, () -> {}, null);
            StackPane root = new StackPane(config.node());
            themedScene(root, 800, 600);
            root.applyCss();
            assertEquals(3, config.node().lookupAll("#ipv6-default-host").size());
            ((Button) config.node().lookup("#ipv6-add")).fire();
            field(config, "ipv6-host").setText("Example.COM");
            click(config, "Guardar cambios");
            assertNotNull(published.get());
            assertEquals(List.of("example.com"), published.get().ipv6().hosts);
            assertEquals(List.of("google.com", "cloudflare.com", "wikipedia.org", "example.com"), published.get().ipv6().targets());
            assertTrue(live.ipv6().hosts.isEmpty());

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
                AtomicReference<Draft> published = new AtomicReference<>();
                SettingsDialog config = new SettingsDialog(Draft.current(), published::set, () -> {}, null);
                Scene scene = new Scene(new StackPane(config.node()));
                scene.getRoot().applyCss();
                field(config, "bandwidth-retries").setText(value);
                click(config, "Guardar cambios");
                if (value.equals("0")) {
                    assertNotNull(published.get());
                    assertEquals(0, published.get().bandwidth().retries);
                } else assertNull(published.get(), "bandwidth-retries=" + value);
            }
            return null;
        });
    }

    @Test
    void negativeExcessiveAndNonNumericInputsNeverPublish() throws Exception {
        runFx(() -> {
            for (String id: List.of("ping-count", "ping-interval", "ping-timeout", "trace-max-hops", "bandwidth-duration", "timing-timeouts-dualStackBudgetMs")) {
                for (String value: List.of("-1", "0", "2147483648", "invalid", "")) {
                    AtomicReference<Draft> published = new AtomicReference<>();
                    SettingsDialog config = new SettingsDialog(Draft.current(), published::set, () -> {}, null);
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
            SettingsDialog config = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, null);
            Scene scene = new Scene(new StackPane(config.node()));
            scene.getRoot().applyCss();
            String text = visibleText(config.node());
            assertTrue(text.contains("Monitorización"), text);
            assertTrue(text.contains("Segundo plano"), text);
            assertTrue(text.contains("Escáner persistente"), text);
            assertTrue(text.contains("MCP en segundo plano"), text);
            assertFalse(text.contains("Permitir pruebas automáticas"), text);
            assertTrue(text.contains("Duración (s)"), text);
            assertFalse(text.contains("Se conservan los tres destinos"), text);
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

    @Test
    void revokeButtonCallsTheMcpOnlyWhenItRuns() throws Exception {
        AtomicInteger revoked = new AtomicInteger();
        runFx(() -> {
            SettingsDialog running = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, revoked::incrementAndGet);
            new Scene(new StackPane(running.node())).getRoot().applyCss();
            Button revoke = (Button) running.node().lookup("#config-mcp-revoke");
            assertNotNull(revoke, "the background card offers to revoke MCP grants");
            assertFalse(revoke.isDisabled());
            revoke.fire();
            SettingsDialog stopped = new SettingsDialog(Draft.current(), ignored -> {}, () -> {}, null);
            new Scene(new StackPane(stopped.node())).getRoot().applyCss();
            assertTrue(((Button) stopped.node().lookup("#config-mcp-revoke")).isDisabled(), "without MCP the button is disabled");
            return null;
        });
        assertEquals(1, revoked.get());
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

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
