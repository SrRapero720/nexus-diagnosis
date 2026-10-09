package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.MultiWan;
import mx.nexus.diagnosis.ui.components.NetworkPathPane;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.StackPane;
import javafx.scene.Node;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class VpnUiTest {
    @Test
    void vpnAddressesAndMultiWanRemainSeparateFromRestrictedEthernet() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            AdapterFacts.Nic ethernet = new AdapterFacts.Nic("Ethernet", "Marvell AQtion", "02:11:22:33:44:55", "ethernet",
                    AdapterFacts.Category.ETHERNET, true, 6, 22, 22, 10_000_000_000L, 10_000_000_000L, 1500, 1500,
                    4240, 15, true, "192.168.0.1", "", List.of(new IphlpUnicast("192.168.0.103", 24, 4, 3, 3)),
                    List.of(new IphlpUnicast("2806:1234::103", 64, 4, 4, 4)), List.of("192.168.0.1"), List.of(),
                    "192.168.0.1", "fe80::1", true, false);
            AdapterFacts.Nic vpn = new AdapterFacts.Nic("VPN", "WAN Miniport (PPTP)", "", "vpn",
                    AdapterFacts.Category.TUNNEL, true, 23, 59, 59, 0, 0, 1400, 1400, 25, 25, false, "", "",
                    List.of(new IphlpUnicast("192.168.0.201", 32, 4, 0, 0)), List.of(), List.of(), List.of(), "0.0.0.0", "", false, false);
            var source = new AdapterFacts.Snapshot(List.of(ethernet, vpn), ethernet, List.of(
                    new IphlpRoute("0.0.0.0", 0, "192.168.0.1", 22, 0, false),
                    new IphlpRoute("0.0.0.0", 0, "0.0.0.0", 59, 1, false),
                    new IphlpRoute("::", 0, "fe80::1", 22, 256, false)));
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target, reveal) -> {});
            view.reflow(1300);
            view.updateRoutes(source, List.of(), 1);
            view.updateIdentity("8.8.4.4", "2806:1234::103", "vpn", "ethernet");
            view.updateMultiWan(new MultiWan.Result(List.of(new MultiWan.Path(
                    new MultiWan.Candidate("VPN", "vpn", 59, "192.168.0.201", "0.0.0.0"),
                    List.of(new MultiWan.Exit("8.8.8.8", 12, 1, true), new MultiWan.Exit("9.9.9.9", 12, 1, true)), 24, 24, 3))));
            ScrollPane scroll = new ScrollPane(view.adaptersNode());
            scroll.setFitToWidth(true);
            StackPane root = new StackPane(scroll);
            Scene scene = ThemeTest.scene(root, 1300, 900);
            List<String> labels = root.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
            assertTrue(labels.contains("RESTRINGIDA"));
            assertTrue(labels.contains("VPN / túnel detectado"), labels.toString());
            assertTrue(labels.stream().anyMatch(label -> label.contains("3 observadas · 2 confirmadas")), labels.toString());
            assertEquals(1, labels.stream().filter(label -> label.startsWith("2806:1234::103 / PMTU")).count());
            assertEquals(1, labels.stream().filter(label -> label.startsWith("9.9.9.9 / PMTU")).count());
            ThemeTest.snapshot(scene, "vpn-adapters");
            DashboardScreen dashboard = new DashboardScreen();
            try {
                ThemeTest.scene(new StackPane(dashboard.node()), 1300, 900);
                dashboard.bandwidthRunning(true);
                dashboard.setBandwidthResults("900 Mbps", "—", "—");
                dashboard.updateBandwidth(0, true, "REINTENTO", "", "Subida · reintento 1/2");
                var card = DashboardScreen.class.getDeclaredField("cardBw");
                card.setAccessible(true);
                ThemeTest.snapshot((Node) card.get(dashboard), "speedtest-stop");
            } finally { dashboard.close(); }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }
}
