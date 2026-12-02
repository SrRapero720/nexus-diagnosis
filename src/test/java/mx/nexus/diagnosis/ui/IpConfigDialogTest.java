package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.ui.dialogs.IpConfigDialog;

import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.data.Adapter;

import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import mx.nexus.diagnosis.ui.components.ToggleSwitch;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.text.Text;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

class IpConfigDialogTest {
    private Popup popup;

    private record Popup(StackPane root, Scene scene, List<IpConfigDialog.Request> applied, List<Boolean> closed) {
        TextField field(String id) { return (TextField) root.lookup('#' + id); }
        ToggleSwitch check(String id) { return (ToggleSwitch) root.lookup('#' + id); }
        Button button(String id) { return (Button) root.lookup('#' + id); }
        Label label(String id) { return (Label) root.lookup('#' + id); }
    }

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); }
        catch (IllegalStateException ignored) {}
    }

    @AfterEach
    void closePopup() throws Exception {
        if (popup != null) fx(() -> {
            Button cancel = popup.button("ip-config-cancel");
            if (cancel != null) cancel.fire();
            return null;
        });
    }

    @Test
    void suffixGroupingFollowsTheActualPrefixBoundary() {
        assertEquals("0000:ffff:0000:ffff", IpConfigDialog.formatSuffix("0000ffff0000ffff", 64));
        assertEquals("ff:0000:ffff:0000", IpConfigDialog.formatSuffix("ff0000ffff0000", 72));
    }

    @Test
    void subnetMasksAndNumericPrefixesDescribeTheSameNetwork() {
        assertEquals(24, IpConfigDialog.ipv4Prefix("255.255.255.0"));
        assertEquals(24, IpConfigDialog.ipv4Prefix("24"));
        assertEquals(16, IpConfigDialog.ipv4Prefix(" 255.255.0.0 "));
        assertEquals(30, IpConfigDialog.ipv4Prefix("255.255.255.252"));
        for (String invalid: List.of("", "255.0.255.0", "255.255.255.1", "256.0.0.0", "-1", "mask"))
            assertEquals(-1, IpConfigDialog.ipv4Prefix(invalid), invalid);
    }

    @Test
    void addressAndMaskShareOneRowAndDnsRowsFitWideAndNarrowDialogs() throws Exception {
        fx(() -> {
            for (int width: new int[]{740, 560}) {
                popup = open(width, preset -> new PingProbe.Result(Ip.parse("1.1.1.1"), 12, true, true));
                TextField address = popup.field("ip-config-ipv4");
                TextField mask = popup.field("ip-config-mask");
                TextField gateway = popup.field("ip-config-gateway-v4");
                Bounds addressBounds = address.localToScene(address.getBoundsInLocal());
                Bounds maskBounds = mask.localToScene(mask.getBoundsInLocal());
                Bounds gatewayBounds = gateway.localToScene(gateway.getBoundsInLocal());
                assertEquals(addressBounds.getMinY(), maskBounds.getMinY(), 1);
                assertTrue(addressBounds.getMaxX() < maskBounds.getMinX());
                assertTrue(gatewayBounds.getMinY() > addressBounds.getMaxY());
                assertTrue(address.getParent().lookupAll(".label").stream().map(Label.class::cast)
                        .anyMatch(label -> "/".equals(label.getText())));
                assertEquals("255.255.255.0", mask.getText());
                Label gatewayLabel = gateway.getParent().lookupAll(".label").stream().map(Label.class::cast)
                        .filter(label -> "Puerta de enlace".equals(label.getText())).findFirst().orElseThrow();
                Text gatewayText = gatewayLabel.lookupAll(".text").stream().filter(Text.class::isInstance)
                        .map(Text.class::cast).filter(text -> "Puerta de enlace".equals(text.getText()))
                        .findFirst().orElseThrow(() -> new AssertionError("gateway label is truncated at width " + width));
                Bounds gatewayTextBounds = gatewayText.localToScene(gatewayText.getBoundsInLocal());
                assertTrue(gatewayTextBounds.getMaxX() < gatewayBounds.getMinX());
                assertTrue(gatewayTextBounds.getMinX() >= 0);
                assertPresetLabels(popup);

                int rows = popup.root().lookupAll(".nx-dns-row").size();
                popup.button("ip-config-dns-add").fire();
                popup.root().applyCss();
                popup.root().layout();
                assertEquals(rows + 1, popup.root().lookupAll(".nx-dns-row").size());
                for (int row = 0; row <= rows; row++) {
                    Bounds v4 = popup.field("ip-config-dns-v4-" + row).localToScene(
                            popup.field("ip-config-dns-v4-" + row).getBoundsInLocal());
                    Bounds v6 = popup.field("ip-config-dns-v6-" + row).localToScene(
                            popup.field("ip-config-dns-v6-" + row).getBoundsInLocal());
                    assertEquals(v4.getMinY(), v6.getMinY(), 1);
                    assertTrue(v4.getMaxX() < v6.getMinX());
                    assertTrue(v4.getWidth() > 80 && v6.getWidth() > 80);
                    assertTrue(v4.getMinX() >= 0 && v6.getMaxX() <= width);
                }
                Bounds panel = popup.root().lookup("#ip-config-popup").localToScene(
                        popup.root().lookup("#ip-config-popup").getBoundsInLocal());
                assertTrue(panel.getMinX() >= 0 && panel.getMaxX() <= width);
                assertTrue(panel.getMinY() >= 0 && panel.getMaxY() <= popup.scene().getHeight());
                ThemeTest.snapshot(popup.scene(), "ip-config-" + width);
                popup.button("ip-config-cancel").fire();
                assertEquals(1, popup.closed().size());
            }
            return null;
        });
    }

    @Test
    void everyPresetFillsBothFamiliesWithoutApplyingNetworkChanges() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(Ip.parse("1.1.1.1"), 12, true, true));
            String[][] presets = {
                    {"cloudflare", "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"},
                    {"google", "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"},
                    {"quad9", "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"},
                    {"adguard", "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"},
                    {"opendns", "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53"},
                    {"verisign", "64.6.64.6", "64.6.65.6", "2620:74:1b::1:1", "2620:74:1c::2:2"}
            };
            for (String[] preset: presets) {
                popup.check("ip-config-dns-auto").setSelected(true);
                popup.button("ip-config-dns-" + preset[0]).fire();
                assertFalse(popup.check("ip-config-dns-auto").isSelected());
                assertEquals(2, popup.root().lookupAll(".nx-dns-row").size());
                assertEquals(preset[1], popup.field("ip-config-dns-v4-0").getText());
                assertEquals(preset[2], popup.field("ip-config-dns-v4-1").getText());
                assertEquals(preset[3], popup.field("ip-config-dns-v6-0").getText());
                assertEquals(preset[4], popup.field("ip-config-dns-v6-1").getText());
                assertFalse(popup.field("ip-config-dns-v4-0").isDisabled());
                assertTrue(popup.applied().isEmpty());
                assertTrue(popup.closed().isEmpty());
            }
            return null;
        });
    }

    @Test
    void selectedDnsRetainPriorityWithinEachFamily() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            popup.button("ip-config-dns-cloudflare").fire();
            popup.button("ip-config-apply").fire();
            assertEquals(1, popup.applied().size());
            IpConfigDialog.Request request = popup.applied().getFirst();
            assertEquals(Dns.CLOUDFLARE.servers(), request.dns());
            assertTrue(request.dnsChanged());
            assertFalse(request.dnsAutomatic());
            assertFalse(request.ipv4Changed());
            assertEquals(1, popup.closed().size());
            return null;
        });
    }

    @Test
    void manualDnsRequireAtLeastOneValidAddressInTheCorrectFamily() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            TextField v4 = popup.field("ip-config-dns-v4-0");
            TextField v6 = popup.field("ip-config-dns-v6-0");
            for (String[] invalid: List.of(new String[]{"", ""}, new String[]{"2606:4700:4700::1111", ""},
                    new String[]{"", "1.1.1.1"}, new String[]{"dns.example.com", ""}, new String[]{"1.1.1.1;8.8.8.8", ""})) {
                v4.setText(invalid[0]);
                v6.setText(invalid[1]);
                popup.button("ip-config-apply").fire();
                assertTrue(popup.applied().isEmpty());
                assertFalse(popup.label("ip-config-error").getText().isBlank());
                assertTrue(popup.closed().isEmpty());
            }
            v4.setText("9.9.9.9");
            v6.clear();
            popup.button("ip-config-apply").fire();
            assertEquals(List.of(Ip.parse("9.9.9.9")), popup.applied().getFirst().dns());
            return null;
        });
    }

    @Test
    void automaticDnsIgnoreDisabledDraftFields() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            popup.field("ip-config-dns-v4-0").setText("not-an-ip");
            popup.check("ip-config-dns-auto").setSelected(true);
            assertTrue(popup.field("ip-config-dns-v4-0").isDisabled());
            assertTrue(popup.field("ip-config-dns-v6-0").isDisabled());
            popup.button("ip-config-apply").fire();
            IpConfigDialog.Request request = popup.applied().getFirst();
            assertTrue(request.dnsAutomatic());
            assertTrue(request.dns().isEmpty());
            return null;
        });
    }

    @Test
    void duplicateIpv6DnsAreRejectedEvenWhenWrittenDifferently() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            popup.button("ip-config-dns-add").fire();
            popup.field("ip-config-dns-v6-0").setText("2606:4700:4700::1111");
            popup.field("ip-config-dns-v6-1").setText("2606:4700:4700:0000:0000:0000:0000:1111");
            popup.button("ip-config-apply").fire();
            assertTrue(popup.applied().isEmpty());
            assertFalse(popup.label("ip-config-error").getText().isBlank());
            return null;
        });
    }

    @Test
    void theDnsLimitCountsBothFamiliesWhileAllowingSingleFamilyConfigurations() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            for (int row = 1; row < NetConfig.MAX_DNS; row++) popup.button("ip-config-dns-add").fire();
            assertEquals(NetConfig.MAX_DNS, popup.root().lookupAll(".nx-dns-row").size());
            assertTrue(popup.button("ip-config-dns-add").isDisabled());
            for (int row = 0; row < NetConfig.MAX_DNS; row++) {
                popup.field("ip-config-dns-v4-" + row).setText("192.0.2." + (row + 1));
                popup.field("ip-config-dns-v6-" + row).clear();
            }
            popup.field("ip-config-dns-v6-0").setText("2001:db8::53");
            popup.button("ip-config-apply").fire();
            assertTrue(popup.applied().isEmpty());
            assertFalse(popup.label("ip-config-error").getText().isBlank());
            popup.field("ip-config-dns-v6-0").clear();
            popup.button("ip-config-apply").fire();
            assertEquals(NetConfig.MAX_DNS, popup.applied().getFirst().dns().size());
            return null;
        });
    }

    @Test
    void invalidMaskAndOffLinkGatewayCannotReachTheApplyCallback() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            popup.check("ip-config-dhcp").setSelected(false);
            for (String mask: List.of("255.0.255.0", "0", "31", "33", "-1")) {
                popup.field("ip-config-mask").setText(mask);
                popup.button("ip-config-apply").fire();
                assertTrue(popup.applied().isEmpty(), mask);
                assertFalse(popup.label("ip-config-error").getText().isBlank());
            }
            popup.field("ip-config-mask").setText("255.255.255.0");
            popup.field("ip-config-gateway-v4").setText("192.168.2.1");
            popup.button("ip-config-apply").fire();
            assertTrue(popup.applied().isEmpty());
            popup.field("ip-config-gateway-v4").setText("192.168.1.1");
            popup.button("ip-config-apply").fire();
            assertEquals(AssignedIp.of(Ip.parse("192.168.1.20"), 24), popup.applied().getFirst().ipv4());
            assertTrue(popup.applied().getFirst().ipv4Changed());
            return null;
        });
    }

    @Test
    void compressedSuffixExpandsOnlyTheHostAndIsPassedToTheTransaction() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            popup.check("ip-config-ipv6-stable").setSelected(true);
            popup.field("ip-config-ipv6-suffix").setText("::ffff");
            assertEquals("2806:02f0:1234:5678:0000:0000:0000:ffff/64", popup.label("ip-config-ipv6-preview").getText());
            popup.button("ip-config-apply").fire();
            assertEquals(1, popup.applied().size());
            IpConfigDialog.Request request = popup.applied().getFirst();
            assertTrue(request.addStableV6());
            assertEquals(64, request.observedV6().prefixLength());
            assertEquals("::ffff", request.ipv6Suffix());
            return null;
        });
    }

    @Test
    void expandedIpv6PreviewIsVisibleAndUntruncatedAtBothWidths() throws Exception {
        fx(() -> {
            for (int width: new int[]{740, 560}) {
                popup = open(width, preset -> new PingProbe.Result(null, -1, false, false));
                popup.check("ip-config-ipv6-stable").setSelected(true);
                popup.field("ip-config-ipv6-suffix").setText("::ffff");
                ScrollPane scroll = (ScrollPane) popup.root().lookup(".scroll-pane");
                popup.root().applyCss();
                popup.root().layout();
                scroll.setVvalue(scroll.getVmax());
                popup.root().layout();
                Label preview = popup.label("ip-config-ipv6-preview");
                String expanded = "2806:02f0:1234:5678:0000:0000:0000:ffff/64";
                assertEquals(expanded, preview.getText());
                Text previewText = preview.lookupAll(".text").stream().filter(Text.class::isInstance)
                        .map(Text.class::cast).filter(text -> expanded.equals(text.getText())).findFirst()
                        .orElseThrow(() -> new AssertionError("IPv6 preview is truncated at width " + width));
                Node viewport = scroll.lookup(".viewport");
                Bounds visible = viewport.localToScene(viewport.getLayoutBounds());
                Bounds displayed = previewText.localToScene(previewText.getBoundsInLocal());
                assertTrue(visible.contains(displayed), "expanded IPv6 must fit inside the visible viewport");
                Bounds suffix = popup.field("ip-config-ipv6-suffix").localToScene(
                        popup.field("ip-config-ipv6-suffix").getLayoutBounds());
                assertTrue(visible.contains(suffix), "suffix input must remain visible with its preview");
                ThemeTest.snapshot(popup.scene(), "ip-config-ipv6-" + width);
                popup.button("ip-config-cancel").fire();
            }
            return null;
        });
    }

    @Test
    void malformedSuffixKeepsTheDialogOpenWithoutApplying() throws Exception {
        fx(() -> {
            popup = open(740, preset -> new PingProbe.Result(null, -1, false, false));
            popup.check("ip-config-ipv6-stable").setSelected(true);
            for (String suffix: List.of("1::2::3", "::xyz", "1:2:3:4:5")) {
                popup.field("ip-config-ipv6-suffix").setText(suffix);
                popup.button("ip-config-apply").fire();
                assertEquals("-", popup.label("ip-config-ipv6-preview").getText());
                assertTrue(popup.applied().isEmpty());
                assertFalse(popup.label("ip-config-error").getText().isBlank());
            }
            return null;
        });
    }

    @Test
    void presetLatencyRunsOffFxAndUpdatesTheButtonStatusOnFx() throws Exception {
        for (int width: new int[]{740, 560}) {
            CountDownLatch release = new CountDownLatch(1);
            CountDownLatch updated = new CountDownLatch(6);
            List<Boolean> fxUpdates = new ArrayList<>();
            fx(() -> {
                popup = open(width, preset -> {
                    assertFalse(Platform.isFxApplicationThread());
                    try { assertTrue(release.await(5, TimeUnit.SECONDS)); }
                    catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
                    return switch (preset.name()) {
                        case "Cloudflare" -> new PingProbe.Result(Ip.parse("1.1.1.1"), 12, true, true);
                        case "Google" -> new PingProbe.Result(Ip.parse("8.8.8.8"), 100, true, true);
                        case "Quad9" -> new PingProbe.Result(Ip.parse("9.9.9.9"), 500, true, true);
                        case "AdGuard" -> new PingProbe.Result(Ip.parse("94.140.14.14"), -1, true, true);
                        case "OpenDNS" -> new PingProbe.Result(Ip.parse("208.67.222.222"), -1, false, false);
                        default -> throw new IllegalStateException("simulated probe failure");
                    };
                });
                for (Dns preset: Dns.PRESETS) {
                    Label latency = popup.label("ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT) + "-ping");
                    latency.textProperty().addListener((value, before, after) -> {
                        fxUpdates.add(Platform.isFxApplicationThread());
                        updated.countDown();
                    });
                }
                return null;
            });
            release.countDown();
            assertTrue(updated.await(5, TimeUnit.SECONDS));
            fx(() -> {
                popup.root().applyCss();
                popup.root().layout();
                String[] labels = {"12 ms", "100 ms", "500 ms", "Sin respuesta", "No disponible", "No disponible"};
                String[] colors = {Components.GREEN, Components.AMBER, Components.RED, Components.N300, Components.N300, Components.N300};
                for (Dns preset: Dns.PRESETS) {
                    Label latency = popup.label("ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT) + "-ping");
                    assertEquals(labels[Dns.PRESETS.indexOf(preset)], latency.getText(), preset.name());
                    assertEquals(Color.web(colors[Dns.PRESETS.indexOf(preset)]), latency.getTextFill(), preset.name());
                }
                assertPresetLabels(popup);
                assertEquals(List.of(true, true, true, true, true, true), fxUpdates);
                assertTrue(popup.applied().isEmpty());
                ThemeTest.snapshot(popup.scene(), "ip-config-latency-" + width);
                popup.button("ip-config-cancel").fire();
                return null;
            });
        }
    }

    @Test
    void closingTheDialogDiscardsLateProbeResults() throws Exception {
        CountDownLatch started = new CountDownLatch(3);
        CountDownLatch release = new CountDownLatch(1), finished = new CountDownLatch(3);
        List<String> lateChanges = new ArrayList<>();
        try {
            fx(() -> {
                popup = open(740, preset -> {
                    started.countDown();
                    // SIMULA UNA LLAMADA NATIVA QUE TERMINA DESPUÉS DE RECIBIR LA INTERRUPCIÓN.
                    while (release.getCount() > 0) {
                        try { release.await(); }
                        catch (InterruptedException ignored) {}
                    }
                    finished.countDown();
                    return new PingProbe.Result(Ip.parse("1.1.1.1"), 12, true, true);
                });
                return null;
            });
            assertTrue(started.await(5, TimeUnit.SECONDS));
            fx(() -> {
                for (Dns preset: Dns.PRESETS) {
                    String id = "ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT) + "-ping";
                    popup.label(id).textProperty().addListener((property, before, after) -> lateChanges.add(after));
                }
                popup.button("ip-config-cancel").fire();
                assertEquals(1, popup.closed().size());
                assertNull(popup.root().lookup("#ip-config-popup"));
                return null;
            });
        } finally {
            release.countDown();
            // LOS ECOS CORREN EN EL ABANICO COMPARTIDO: SUS HILOS SIGUEN VIVOS, PERO CADA SONDA DEBE TERMINAR
            assertTrue(finished.await(5, TimeUnit.SECONDS), "closing must let every preset probe end");
        }
        fx(() -> {
            assertTrue(lateChanges.isEmpty());
            assertTrue(popup.applied().isEmpty());
            return null;
        });
    }

    private static Popup open(int width, Function<Dns, PingProbe.Result> probe) {
        StackPane root = new StackPane(new StackPane());
        Scene scene = ThemeTest.scene(root, width, 860);
        List<IpConfigDialog.Request> applied = new ArrayList<>();
        List<Boolean> closed = new ArrayList<>();
        Adapter nic = new Adapter("Ethernet", "Test adapter", Mac.parse("00:11:22:33:44:55"), "test-adapter",
                Adapter.Category.ETHERNET, true, 6, 7, 7, 1_000_000_000L, 1_000_000_000L,
                1500, 1500, 10, 10, true, Ip.parse("192.168.1.1"), "",
                List.of(new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3)),
                List.of(new AssignedIp(Ip.parse("2806:2f0:1234:5678::1234"), 64, 4, 3, 3)),
                List.of(Ip.parse("192.168.1.1")), List.of(Ip.parse("fe80::1")), Ip.parse("192.168.1.1"), Ip.parse("fe80::1"), false, false);
        IpConfigDialog.show(root, nic, new NetConfig.TemporaryAddressState(true, true, true, true),
                applied::add, () -> closed.add(true), probe);
        root.applyCss();
        root.layout();
        return new Popup(root, scene, applied, closed);
    }

    private static void assertPresetLabels(Popup popup) {
        for (Dns preset: Dns.PRESETS) {
            String id = "ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT);
            Button button = popup.button(id);
            Label latency = popup.label(id + "-ping");
            Text name = button.lookupAll(".text").stream().filter(Text.class::isInstance).map(Text.class::cast)
                    .filter(text -> preset.name().equals(text.getText())).findFirst()
                    .orElseThrow(() -> new AssertionError(preset.name() + " name is truncated at " + popup.scene().getWidth()));
            Bounds buttonBounds = button.localToScene(button.getLayoutBounds());
            assertEquals(36, button.getHeight(), 1, "preset must use the ordinary single-line button height");
            Bounds nameBounds = name.localToScene(name.getBoundsInLocal());
            Bounds latencyBounds = latency.localToScene(latency.getLayoutBounds());
            assertTrue(buttonBounds.contains(nameBounds), preset.name() + " name must fit inside the button");
            assertTrue(nameBounds.getMaxX() < latencyBounds.getMinX(), preset.name() + " name must be left of its latency");
            assertEquals((nameBounds.getMinY() + nameBounds.getMaxY()) / 2,
                    (latencyBounds.getMinY() + latencyBounds.getMaxY()) / 2, 2, "name and badge must share one line");
            assertEquals(buttonBounds.getMaxX() - button.getInsets().getRight(), latencyBounds.getMaxX(), 1,
                    "the badge must align with the right inner edge");
            assertTrue(buttonBounds.contains(latencyBounds), preset.name() + " latency must fit inside the button");
            Text latencyText = latency.lookupAll(".text").stream().filter(Text.class::isInstance).map(Text.class::cast)
                    .filter(text -> latency.getText().equals(text.getText())).findFirst()
                    .orElseThrow(() -> new AssertionError(preset.name() + " latency is truncated at " + popup.scene().getWidth()));
            assertTrue(latencyBounds.contains(latencyText.localToScene(latencyText.getBoundsInLocal())),
                    preset.name() + " latency text must fit inside its badge");
        }
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(15, TimeUnit.SECONDS);
    }
}
