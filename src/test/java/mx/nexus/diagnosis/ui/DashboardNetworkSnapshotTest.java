package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Segment;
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
    private static final Adapter NIC = new Adapter("Ethernet", "", null, "fixture", Adapter.Category.ETHERNET, true, 6, 7, 7, 0, 0,
            1500, 1500, 10, 10, false, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);

    @Test
    void publicExitEvidenceNeverCreatesDeviceRowsAndRealDevicesRemainVisible() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            DashboardScreen screen = new DashboardScreen();
            try {
                var connection = new Wan.Connection("Ethernet", "fixture", 7, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
                var wans = List.of("8.8.8.8", "9.9.9.9", "1.1.1.1").stream().map(ip -> new Wan(connection, null, "",
                        Ip.parse(ip), 2, 1, 1)).toList();
                var path = new WanPath(connection, wans, 24, 12, 3);
                var network = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router",
                        Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(), List.of(), "", "");
                var adapter = new Computer.Link(NIC, List.of(network), List.of(path));
                screen.applyNetwork(new Computer(1, 1, List.of(adapter)));
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                assertTrue(screen.deviceRows.getChildren().isEmpty());
                assertTrue(root.lookupAll("#device-wan-exit").isEmpty());
                var devices = IntStream.rangeClosed(1, 5).mapToObj(number -> new Device("device-" + number,
                        Ip.parse("192.168.1." + number), null, number == 1, null, null, List.of(), "Device " + number,
                        number == 1 ? DeviceKind.ROUTER : DeviceKind.GENERIC, "host-" + number, "", HostEvidence.NONE,
                        Device.Presence.OBSERVED, 2, 2)).toList();
                var populated = new Segment(network.id(), "", network.anchor(), "Router", network.kind(), network.layout(), 0, devices,
                        List.of(), "", network.anchor().text());
                adapter = new Computer.Link(NIC, List.of(populated), List.of(path));
                screen.applyNetwork(new Computer(2, 2, List.of(adapter)));
                root.applyCss(); root.layout();
                capture(root, "wan-unresolved");
                assertEquals(5, screen.deviceRows.getChildren().size());
                assertTrue(root.lookupAll("#device-wan-exit").isEmpty());
                assertFalse(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().equals("Salida WAN") || label.getText().contains("Local no observable")));
                assertTrue(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().equals("5 conectados")));
                assertEquals(3, adapter.wanPaths().getFirst().publics().size());
                assertTrue(adapter.wanPaths().getFirst().multipleEgress());
                assertFalse(screen.deviceRows.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().contains("8.8.8.8")), "branchless public IPs stay out of the device rows");
                assertTrue(root.lookupAll("#topology-node").stream().noneMatch(node -> String.valueOf(node.getAccessibleText()).contains("8.8.8.8")),
                        "branchless public IPs stay out of the map");
                screen.applyNetwork(new Computer(3, 3, List.of()));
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
                var connection = new Wan.Connection("Ethernet", "fixture", 7, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
                var wans = List.of(new Wan(connection, Ip.parse(local), branch, Ip.parse("8.8.8.8"), 2, 2, 2),
                        new Wan(connection, Ip.parse(local), branch, Ip.parse("9.9.9.9"), 2, 2, 2));
                var router = new Device("router", Ip.parse(local), null, true, null, null, List.of(), "Router", DeviceKind.ROUTER,
                        "router.local", "", HostEvidence.NONE, Device.Presence.OBSERVED, 2, 2);
                var lan = new Segment(rootId, "", Prefix.parse("192.168.1.0/24"), "LAN", Segment.Kind.LAN, Segment.Layout.CHAIN, 0, List.of(), List.of(), "", "");
                var wan = new Segment(branch, rootId, Ip.parse(local), "WAN0", Segment.Kind.WAN, Segment.Layout.CHAIN, 1, List.of(router), wans, "", local);
                var adapter = new Computer.Link(NIC, List.of(lan, wan), List.of(new WanPath(connection, wans, 24, 24, 3)));
                screen.applyNetwork(new Computer(1, 2, List.of(adapter)));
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
