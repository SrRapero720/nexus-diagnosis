package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.NetworkMap;
import mx.nexus.diagnosis.component.WanValidator;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Segment;
import javafx.application.Platform;
import javafx.scene.Node;
import java.nio.file.Path;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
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
                var network = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router",
                        Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(), List.of(), "", "");
                // LA UNICA SALIDA SIN RAMA: SALTOS PRIVADOS MAS ALLA DE LA PUERTA QUE NINGUN NODO DEL MAPA REPRESENTA
                List<WanValidator.Trace> traces = new ArrayList<>();
                for (String ip: List.of("8.8.8.8", "9.9.9.9", "1.1.1.1")) for (int flow = 0; flow < 2; flow++)
                    traces.add(new WanValidator.Trace(41000 + traces.size(), Ip.parse(ip), List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.50.1"))));
                var swept = new Segment(network.id(), "", network.anchor(), "Router", network.kind(), network.layout(), 0,
                        List.of(new Device(Ip.parse("192.168.1.1"), null, true, null, null)), "", "");
                WanPath path;
                try (WanValidator validator = new WanValidator()) {
                    path = validator.ingest(new WanValidator.Round(List.of(connection), List.of(new WanValidator.Sample(connection, traces,
                            List.of(), List.of(), 24, 12, 3))), new NetworkMap.Frame(List.of(swept), Set.of()), 1).getFirst();
                }
                assertTrue(path.wans().stream().allMatch(wan -> wan.hop() == null && wan.branchId().isEmpty()));
                var adapter = new Computer.Link(NIC, List.of(network), List.of(path));
                screen.applyNetwork(new Computer(1, 1, List.of(adapter)));
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                assertTrue(screen.devices().rows().getChildren().isEmpty());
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
                assertEquals(5, screen.devices().rows().getChildren().size());
                assertTrue(root.lookupAll("#device-wan-exit").isEmpty());
                assertFalse(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().equals("Salida WAN") || label.getText().contains("Local no observable")));
                assertTrue(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().equals("5 conectados")));
                assertEquals(3, adapter.wanPaths().getFirst().publics().size());
                assertTrue(adapter.wanPaths().getFirst().multipleEgress());
                assertFalse(screen.devices().rows().lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast)
                        .anyMatch(label -> label.getText().contains("8.8.8.8")), "branchless public IPs stay out of the device rows");
                assertTrue(root.lookupAll("#topology-node").stream().noneMatch(node -> String.valueOf(node.getAccessibleText()).contains("8.8.8.8")),
                        "branchless public IPs stay out of the map");
                screen.applyNetwork(new Computer(3, 3, List.of()));
                assertTrue(screen.devices().rows().getChildren().isEmpty());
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
                screen.devices().select(branch);
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                capture(root, "wan-correlated");
                assertEquals(1, screen.devices().rows().getChildren().size());
                var row = screen.devices().rows().getChildren().getFirst();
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

    @Test
    void aPlainNetworkShowsItsPublicIpOnTheGatewayRowAndOnTheLanNode() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            DashboardScreen screen = new DashboardScreen();
            try {
                var connection = new Wan.Connection("Ethernet", "fixture", 7, Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
                var router = new Device("router", Ip.parse("192.168.1.1"), null, true, null, null, List.of(), "Router", DeviceKind.ROUTER,
                        "", "TP-Link", HostEvidence.NONE, Device.Presence.OBSERVED, 2, 2);
                var lan = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router", Segment.Kind.PRIMARY_DHCP,
                        Segment.Layout.CHAIN, 0, List.of(router), "", "");
                WanPath path;
                try (WanValidator validator = new WanValidator()) {
                    path = validator.ingest(new WanValidator.Round(List.of(connection), List.of(new WanValidator.Sample(connection,
                            List.of(new WanValidator.Trace(41001, Ip.parse("8.8.8.8"), List.of(router.ip()))), List.of(), List.of(), 24, 24, 3))),
                            new NetworkMap.Frame(List.of(lan), Set.of()), 1).getFirst();
                }
                // LA FOTO ANOTA CADA WAN EN EL TRAMO DE SU RAMA, COMO LA COMPONE NetworkDiagnosis
                var composed = new Segment(lan.id(), "", lan.anchor(), lan.label(), lan.kind(), lan.layout(), 0, lan.devices(),
                        path.wans().stream().filter(wan -> wan.branchId().equals(lan.id())).toList(), "", "");
                screen.applyNetwork(new Computer(1, 1, List.of(new Computer.Link(NIC, List.of(composed), List.of(path)))));
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                capture(root, "wan-plain");
                List<String> row = texts(screen.devices().rows().getChildren().getFirst());
                assertTrue(row.contains("8.8.8.8"), row.toString());
                assertTrue(row.stream().noneMatch(text -> text.contains("pública")), row.toString());
                Node node = root.lookupAll("#topology-node").stream().filter(item -> lan.id().equals(item.getUserData())).findFirst().orElseThrow();
                assertTrue(texts(node).contains("192.168.1.1 → 8.8.8.8"), texts(node).toString());
            } finally { screen.close(); }
            return null;
        });
        Platform.runLater(task);
        task.get(20, TimeUnit.SECONDS);
    }

    @Test
    void vpnDevicesBehindTheSameLocalPrefixAreListedUnderTheVpnNode() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            // EQUIPO REPORTADO: ETHERNET 192.168.0.72/24 Y UNA L2TP QUE ASIGNA 192.168.0.90/32 DENTRO DEL MISMO PREFIJO
            Adapter ethernet = new Adapter("Ethernet", "Ethernet", Mac.parse("02:AA:BB:CC:DD:EE"), "{eth}", Adapter.Category.ETHERNET, true, 6, 21, 21,
                    1_000_000_000L, 1_000_000_000L, 1500, 1500, 25, 25, true, Ip.parse("192.168.0.1"), "", List.of(new AssignedIp(Ip.parse("192.168.0.72"), 24, 4, 3, 3)),
                    List.of(), List.of(Ip.parse("192.168.0.1")), List.of(), Ip.parse("192.168.0.1"), null, false, false);
            Adapter tunnel = new Adapter("NOT 48 (totalplay)", "WAN Miniport (L2TP)", null, "{l2tp}", Adapter.Category.TUNNEL, true, 23, 58, 58,
                    1000, 1000, 1380, 1380, 1, 1, false, null, "", List.of(new AssignedIp(Ip.parse("192.168.0.90"), 32, 4, 0, 0)), List.of(),
                    List.of(Ip.parse("192.168.0.1")), List.of(), Ip.ANY_V4, null, false, false);
            var facts = new Adapter.Snapshot(List.of(ethernet, tunnel), ethernet, List.of(new Route(Prefix.parse("192.168.0.0/24"), Ip.ANY_V4, 21, 256, false),
                    new Route(Prefix.parse("0.0.0.0/0"), Ip.ANY_V4, 58, 1, false)));
            String lan = "lan:21:192.168.0.0/24", vpn = "vpn:58:{l2tp}";
            NetworkDiagnosis diagnosis = new NetworkDiagnosis();
            DashboardScreen screen = new DashboardScreen();
            try {
                diagnosis.publish(List.of(new Segment(lan, "", Prefix.parse("192.168.0.0/24"), "Router", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0,
                                hosts("192.168.0.1", "192.168.0.72", "192.168.0.115"), "", ""),
                        new Segment(vpn, "", null, "VPN · NOT 48 (totalplay)", Segment.Kind.VPN, Segment.Layout.CHAIN, 100, hosts("192.168.0.90"), "", "")),
                        facts, List.of(), "WORKSTATION");
                Computer snapshot = diagnosis.publish(List.of(new Segment(vpn + ":net:192.168.0.0/24", vpn, Prefix.parse("192.168.0.0/24"), "LAN VPN",
                        Segment.Kind.LAN, Segment.Layout.BRANCH, 10, hosts("192.168.0.1", "192.168.0.3", "192.168.0.4"), "", "192.168.0.1")),
                        facts, List.of(), "WORKSTATION");
                screen.applyNetwork(snapshot);
                var root = new StackPane(screen.node());
                ThemeTest.scene(root, 1320, 860);
                screen.devices().select(vpn);
                List<String> rows = texts(screen.devices().rows());
                for (String ip: List.of("192.168.0.1", "192.168.0.3", "192.168.0.4", "192.168.0.90")) assertTrue(rows.contains(ip), rows.toString());
                assertFalse(rows.contains("192.168.0.115"));
                screen.devices().select(lan);
                rows = texts(screen.devices().rows());
                assertTrue(rows.contains("192.168.0.115") && rows.contains("192.168.0.72") && !rows.contains("192.168.0.3"), rows.toString());
                assertTrue(texts(root.lookup("#topology-origin")).containsAll(List.of("Esta PC", "WORKSTATION")));
            } finally {
                screen.close();
                diagnosis.close();
            }
            return null;
        });
        Platform.runLater(task);
        task.get(20, TimeUnit.SECONDS);
    }

    private static List<Device> hosts(String... ips) {
        return Arrays.stream(ips).map(ip -> new Device(Ip.parse(ip), null, ip.endsWith(".1"), null, null)).toList();
    }

    private static List<String> texts(Node root) {
        return root.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
    }

    private static void capture(Node root, String name) throws Exception {
        Node card = root.lookup("#topology-node");
        while (card.getParent() != null && !card.getStyleClass().contains("nx-card")) card = card.getParent();
        SceneCapture.write(card.snapshot(null, null), Path.of("build/reports/rewrite-ui", name + ".png"));
    }

}
