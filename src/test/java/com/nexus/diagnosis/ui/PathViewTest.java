package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.WifiLink;
import com.nexus.diagnosis.data.WifiScan;
import com.nexus.diagnosis.data.WifiState;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.MultiWan;
import org.junit.jupiter.api.Test;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.StackPane;

import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica que las filas pública y local del adaptador nunca intercambien sus alcances IPv6. */
class PathViewTest {
    @Test
    void wifiSelectionUsesFreshSamplesAndRejectsOlderSnapshots() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) { }
        FutureTask<Void> task = new FutureTask<>(() -> {
            WifiLink link = new WifiLink("Alpha", "AA:11:22:33:44:55", "802.11ax", 60,
                    100000, 100000, "WPA2", "CCMP", 1, "2.4 GHz");
            WifiScan other = new WifiScan("Bravo", "CC:55:66:77:88:99", -30, 36, "5 GHz");
            for (int width: new int[]{1320, 560}) {
                PathView view = new PathView((id, title, state, measured, target, reveal) -> {});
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
    void localIpv6SelectsLinkLocalEvenWhenTheGlobalAddressArrivesFirst() {
        IphlpUnicast global = new IphlpUnicast("2806:2f0:71c0:f527::20", 64, 4, 4, 5);
        IphlpUnicast linkLocal = new IphlpUnicast("fe80::20", 64, 4, 2, 4);
        List<IphlpUnicast> addresses = List.of(global, linkLocal);

        assertEquals(linkLocal, PathView.bestV6(addresses, false));
        assertEquals(global, PathView.bestV6(addresses, true));
    }

    @Test
    void localIpv6DoesNotFallBackToGlobalOrUla() {
        List<IphlpUnicast> addresses = List.of(
                new IphlpUnicast("2806:2f0:71c0:f527::20", 64, 4, 4, 5),
                new IphlpUnicast("fd00::20", 64, 4, 4, 5));

        assertNull(PathView.bestV6(addresses, false));
    }

    @Test
    void multiWanEvidenceBelongsToEachAdapterIncludingTheNonPreferredOne() {
        AdapterHeaderModel.Adapter ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true);
        AdapterHeaderModel.Adapter wifi = adapter(8, "192.168.2.20", "192.168.2.1", false);
        MultiWan.Path one = path(ethernet, List.of(new MultiWan.Exit("8.8.8.8", 24)));
        MultiWan.Path three = path(wifi, List.of(new MultiWan.Exit("8.8.8.9", 8),
                new MultiWan.Exit("9.9.9.9", 8), new MultiWan.Exit("1.1.1.1", 8)));
        MultiWan.Result result = new MultiWan.Result(List.of(one, three));

        assertEquals(one, PathView.multiWanPath(result, ethernet));
        assertFalse(PathView.multiWanPath(result, ethernet).multipleEgress());
        assertEquals(three, PathView.multiWanPath(result, wifi));
        assertTrue(PathView.multiWanPath(result, wifi).multipleEgress());
    }

    @Test
    void multiWanEvidenceExpiresWhenTheAddressOrGatewayChanges() {
        AdapterHeaderModel.Adapter original = adapter(7, "192.168.1.20", "192.168.1.1", true);
        MultiWan.Result result = new MultiWan.Result(List.of(path(original, List.of(new MultiWan.Exit("8.8.8.8", 24)))));

        assertNull(PathView.multiWanPath(result, adapter(7, "192.168.1.21", "192.168.1.1", true)));
        assertNull(PathView.multiWanPath(result, adapter(7, "192.168.1.20", "192.168.1.2", true)));
        assertNull(PathView.multiWanPath(result, adapter(8, "192.168.1.20", "192.168.1.1", true)));
    }

    private static MultiWan.Path path(AdapterHeaderModel.Adapter row, List<MultiWan.Exit> exits) {
        AdapterFacts.Nic nic = row.nic();
        return new MultiWan.Path(new MultiWan.Candidate(nic.friendly(), nic.guid(), nic.ifIndex(),
                nic.unicastV4().getFirst().ip(), nic.gatewayV4()), exits, 24, 24, 3);
    }

    private static AdapterHeaderModel.Adapter adapter(int index, String ip, String gateway, boolean preferred) {
        AdapterFacts.Nic nic = new AdapterFacts.Nic("NIC " + index, "NIC", "AA", "{" + index + "}",
                AdapterFacts.Category.ETHERNET, true, 6, index, index, 1000, 1000, 1500, 1500, 10, 10,
                true, gateway, "", List.of(new IphlpUnicast(ip, 24, 4, 0, 0)), List.of(),
                List.of(), List.of(), gateway, "");
        IphlpRoute route = new IphlpRoute("0.0.0.0", 0, gateway, index, 10, false);
        return new AdapterHeaderModel.Adapter(nic.guid(), nic, null, null, null, null, List.of(), List.of(route),
                AdapterHeaderModel.Category.ETHERNET, preferred, false, preferred ? route : null, null);
    }
}
