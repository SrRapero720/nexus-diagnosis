package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.MultiWan;
import mx.nexus.diagnosis.backend.Topology;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.model.Network;
import mx.nexus.diagnosis.model.NetworkAdapter;
import mx.nexus.diagnosis.model.WanPath;
import mx.nexus.diagnosis.model.Wan;
import mx.nexus.diagnosis.model.NetworkDevice;
import mx.nexus.diagnosis.model.IpAddress;
import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Node;
import java.nio.file.Path;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.stream.IntStream;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class DashboardNetworkSnapshotTest {
    @Test
    void publicExitEvidenceNeverCreatesDeviceRowsAndRealDevicesRemainVisible() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            DashboardScreen screen = new DashboardScreen();
            try {
                var exits = List.of(new MultiWan.Exit("8.8.8.8", 3, 1, true), new MultiWan.Exit("9.9.9.9", 2, 1, true),
                        new MultiWan.Exit("1.1.1.1", 1, 1, true));
                var path = new MultiWan.Path(new MultiWan.Candidate("Ethernet", "fixture", 7, "192.168.1.20", "192.168.1.1"), exits, 24, 12, 3);
                var wans = exits.stream().map(exit -> new Wan(exit.publicIp(), "fixture", "192.168.1.20", "", "",
                        exit.publicIp(), Wan.Knowledge.UNKNOWN, Wan.Freshness.RECENT, exit.flows(), 1, 1, 1,
                        exit.flows() >= 2 ? 1 : 0)).toList();
                var network = new Network("lan:7:192.168.1.0/24", "", 7, "Router", "192.168.1.0/24", Components.I_NETWORK,
                        Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), wans, "", "");
                var adapter = new NetworkAdapter("fixture", 7, 7, "Ethernet", "", "", AdapterFacts.Category.ETHERNET,
                        true, 0, 0, List.of(), List.of(), List.of(), List.of(network), List.of(WanPath.from(path, wans)), null);
                screen.applyNetwork(new Computer.Snapshot(1, 1, List.of(adapter)));
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                assertTrue(screen.deviceRows.getChildren().isEmpty());
                assertTrue(root.lookupAll("#device-wan-exit").isEmpty());
                var devices = IntStream.rangeClosed(1, 5).mapToObj(number -> new NetworkDevice("device-" + number,
                        "Device " + number, number == 1 ? "Router" : "Dispositivo", "host-" + number, "", "", number == 1,
                        List.of(IpAddress.observed("192.168.1." + number)), HostEvidence.NONE,
                        NetworkDevice.Presence.OBSERVED, 2, 2)).toList();
                var populated = new Network(network.id(), "", 7, "Router", network.cidr(), Components.I_NETWORK,
                        network.kind(), network.layout(), 0, devices, wans, "", network.cidr());
                adapter = new NetworkAdapter("fixture", 7, 7, "Ethernet", "", "", AdapterFacts.Category.ETHERNET,
                        true, 0, 0, List.of(), List.of(), List.of(), List.of(populated), List.of(WanPath.from(path, wans)), null);
                screen.applyNetwork(new Computer.Snapshot(2, 2, List.of(adapter)));
                root.applyCss(); root.layout();
                capture(root, "wan-unresolved");
                assertEquals(5, screen.deviceRows.getChildren().size());
                assertTrue(root.lookupAll("#device-wan-exit").isEmpty());
                assertFalse(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().equals("Salida WAN") || label.getText().contains("Local no observable")));
                assertTrue(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().equals("5 conectados")));
                assertEquals(3, adapter.wanPaths().getFirst().observedCount());
                assertEquals(2, adapter.wanPaths().getFirst().confirmedCount());
                screen.applyNetwork(new Computer.Snapshot(3, 3, List.of()));
                assertTrue(screen.deviceRows.getChildren().isEmpty());
            } finally { screen.close(); }
            return null;
        });
        Platform.runLater(task);
        task.get(20, TimeUnit.SECONDS);
    }
    @Test
    void correlatedPublicAddressesAppearOnTheirRouterRowsAndMapNodes() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            DashboardScreen screen = new DashboardScreen();
            try {
                String local = "192.168.100.1", branch = "path:7:wan:192.168.100.1", rootId = "lan:7:192.168.1.0/24";
                var wans = List.of(new Wan("wan-a", "fixture", "192.168.1.20", branch, local, "8.8.8.8", Wan.Knowledge.CORRELATED,
                        Wan.Freshness.RECENT, 2, 2, 1, 2, 2), new Wan("wan-b", "fixture", "192.168.1.20", branch, local, "9.9.9.9", Wan.Knowledge.CORRELATED,
                        Wan.Freshness.RECENT, 2, 2, 1, 2, 2));
                var router = new NetworkDevice("router", "Router", "Router", "router.local", "", "", true,
                        List.of(IpAddress.observed(local)), HostEvidence.NONE, NetworkDevice.Presence.OBSERVED, 2, 2);
                var lan = new Network(rootId, "", 7, "LAN", "192.168.1.0/24", "", Topology.Kind.LAN, Topology.Layout.CHAIN, 0, List.of(), List.of(), "", "");
                var wan = new Network(branch, rootId, 7, "WAN0", local, "", Topology.Kind.WAN, Topology.Layout.CHAIN, 1, List.of(router), wans, "", local);
                var adapter = new NetworkAdapter("fixture", 7, 7, "Ethernet", "", "", AdapterFacts.Category.ETHERNET, true, 0, 0,
                        List.of(), List.of(), List.of(), List.of(lan, wan), List.of(new WanPath(7, "192.168.1.20", "192.168.1.1", wans, 24, 24, 3)), null);
                screen.applyNetwork(new Computer.Snapshot(1, 2, List.of(adapter)));
                screen.selectSubnet(branch);
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                capture(root, "wan-correlated");
                assertEquals(1, screen.deviceRows.getChildren().size());
                var row = screen.deviceRows.getChildren().getFirst();
                for (String ip: List.of(local, "8.8.8.8", "9.9.9.9"))
                    assertTrue(row.lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> label.getText().contains(ip)));
                assertTrue(root.lookupAll("#topology-node").stream().filter(node -> branch.equals(node.getUserData()))
                        .anyMatch(node -> node.getAccessibleText().contains("8.8.8.8") && node.getAccessibleText().contains("9.9.9.9")));
                assertEquals(0, row.lookupAll("#device-wan-exit").size());
            } finally { screen.close(); }
            return null;
        });
        Platform.runLater(task);
        task.get(20, TimeUnit.SECONDS);
    }

    private static void capture(Node root, String name) throws Exception {
        Node card = root.lookup("#topology-node");
        while (card.getParent() != null && !card.getStyleClass().contains("nx-card")) card = card.getParent();
        SceneCapture.write(card.snapshot(null, null), Path.of("build/reports/rewrite-ui", name + ".png"));
    }

}
