package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.ui.components.NetworkPathPane;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.data.Adapter;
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
            Adapter ethernet = new Adapter("Ethernet", "Marvell AQtion", Mac.parse("02:11:22:33:44:55"), "ethernet",
                    Adapter.Category.ETHERNET, true, 6, 22, 22, 10_000_000_000L, 10_000_000_000L, 1500, 1500,
                    4240, 15, true, Ip.parse("192.168.0.1"), "", List.of(new AssignedIp(Ip.parse("192.168.0.103"), 24, 4, 3, 3)),
                    List.of(new AssignedIp(Ip.parse("2806:1234::103"), 64, 4, 4, 4)), List.of(Ip.parse("192.168.0.1")), List.of(),
                    Ip.parse("192.168.0.1"), Ip.parse("fe80::1"), true, false);
            Adapter vpn = new Adapter("VPN", "WAN Miniport (PPTP)", null, "vpn",
                    Adapter.Category.TUNNEL, true, 23, 59, 59, 0, 0, 1400, 1400, 25, 25, false, null, "",
                    List.of(new AssignedIp(Ip.parse("192.168.0.201"), 32, 4, 0, 0)), List.of(), List.of(), List.of(), Ip.ANY_V4, null, false, false);
            var source = new Adapter.Snapshot(List.of(ethernet, vpn), ethernet, List.of(
                    new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.0.1"), 22, 0, false),
                    new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("0.0.0.0"), 59, 1, false),
                    new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 22, 256, false)));
            NetworkPathPane view = new NetworkPathPane((id, title, state, measured, target) -> {});
            view.reflow(1300);
            view.updateRoutes(source, List.of(), 1);
            view.updateIdentity(new PublicIdentity(Ip.parse("8.8.4.4"), Ip.parse("2806:1234::103"), null, null, "", ""), "vpn", "ethernet");
            Wan.Connection tunnel = new Wan.Connection("VPN", "vpn", 59, Ip.parse("192.168.0.201"), Ip.ANY_V4);
            WanPath exits = new WanPath(tunnel, List.of(new Wan(tunnel, null, "", Ip.parse("8.8.8.8"), 12, 1, 1),
                    new Wan(tunnel, null, "", Ip.parse("9.9.9.9"), 12, 1, 1)), 24, 24, 3);
            view.updateNetwork(new Computer(1, 1, List.of(new Computer.Link(vpn, List.of(), List.of(exits)))));
            ScrollPane scroll = new ScrollPane(view.adaptersNode());
            scroll.setFitToWidth(true);
            StackPane root = new StackPane(scroll);
            Scene scene = ThemeTest.scene(root, 1300, 900);
            List<String> labels = root.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
            assertTrue(labels.contains("RESTRINGIDA"));
            assertTrue(labels.contains("VPN / túnel detectado"), labels.toString());
            assertTrue(labels.contains("MultiWAN 2 IP públicas"), labels.toString());
            assertEquals(1, labels.stream().filter(label -> label.startsWith("2806:1234::103 / PMTU")).count());
            assertEquals(1, labels.stream().filter(label -> label.startsWith("9.9.9.9 / PMTU")).count());
            ThemeTest.snapshot(scene, "vpn-adapters");
            DashboardScreen dashboard = new DashboardScreen();
            try {
                ThemeTest.scene(new StackPane(dashboard.node()), 1300, 900);
                dashboard.bandwidthRunning(true);
                dashboard.bandwidthResults("900 Mbps", "—", "—");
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
