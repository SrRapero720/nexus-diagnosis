package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.data.Segment;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

class NetworkMapLayoutTest {
    @Test
    void ipv6OnlyRowsKeepDistinctIdentitiesAcrossLayoutRefreshes() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            DashboardScreen view = new DashboardScreen();
            try {
                var one = new Device("", Ip.parse("2001:db8::1"), null, false, Ip.parse("2001:db8::1"), null, List.of(), "host-1", null,
                        "", "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
                var two = new Device("", Ip.parse("2001:db8::2"), null, false, Ip.parse("2001:db8::2"), null, List.of(), "host-2", null,
                        "", "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
                view.devices().subnets(List.of(node("vpn", "", "VPN", "fd00::/64", Segment.Kind.VPN, Segment.Layout.CHAIN, List.of(one, two))));
                view.devices().select("vpn");
                Node first = view.devices().rows().getChildren().getFirst(), second = view.devices().rows().getChildren().getLast();
                view.devices().subnets(List.of(node("vpn", "", "VPN actualizada", "fd00::/64", Segment.Kind.VPN, Segment.Layout.CHAIN, List.of(one, two))));
                assertEquals(2, view.devices().rows().getChildren().size());
                assertSame(first, view.devices().rows().getChildren().getFirst());
                assertSame(second, view.devices().rows().getChildren().getLast());
            } finally { view.close(); }
            return null;
        });
        Platform.runLater(task); task.get();
    }

    @Test
    void siblingWansShareAColumnAndOnlyTheSelectedTransportContinuesIntoTheVpn() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> test = new FutureTask<>(() -> {
            for (boolean localMultiwan: new boolean[]{false, true}) for (int width: new int[]{1320, 560}) {
                DashboardScreen view = new DashboardScreen();
                try {
                    AtomicReference<String> opened = new AtomicReference<>(), waking = new AtomicReference<>(), pinging = new AtomicReference<>();
                    view.devices().actions(new DeviceTable.Actions() {
                        @Override public void portal(String connection, Device device, String url) { opened.set(url); }
                        @Override public void ping(String connection, Device device, Ip address) { pinging.set(connection + '|' + address); }
                        @Override public void wake(String connection, Device device) { waking.set(connection + '|' + device.ip()); }
                        @Override public void scan(String connection, Device device) {}
                    });
                    List<Segment> nodes = new ArrayList<>();
                    nodes.add(node("ont", "", localMultiwan ? "ER605" : "HUAWEI", "192.168.0.1", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, List.of()));
                    if (localMultiwan) for (int i = 0; i < 3; i++) nodes.add(node("wan" + i, "ont", "WAN" + i, "192.168." + (i + 1) + ".1",
                            Segment.Kind.WAN, i == 0 ? Segment.Layout.CHAIN : Segment.Layout.BRANCH, List.of()));
                    nodes.add(node("gap", localMultiwan ? "wan1" : "ont", "[6]", "", Segment.Kind.TRANSIT, Segment.Layout.CHAIN, List.of()));
                    ServiceInfo printer = new ServiceInfo("ImpresoraAbyy", "NPI123.local", "HP LaserJet Professional P1102w", "HP", true,
                            List.of("http://192.168.0.67/"), "IPP+mDNS");
                    var row = new Device("", Ip.parse("192.168.0.67"), Mac.parse("7C:57:58:B4:5B:12"), false, null, null, List.of(), printer.name(),
                            DeviceKind.PRINTER, printer.hostname(), "HP", HostEvidence.NONE.withServices(printer), Device.Presence.OBSERVED, 0, 0);
                    nodes.add(node("vpn", "gap", "VPN", "192.168.0.1\nAlias PPP: 172.31.1.1", Segment.Kind.VPN, Segment.Layout.CHAIN, List.of(row)));
                    for (int i = 0; i < 3; i++) nodes.add(node("remote" + i, "vpn", "VPN-WAN" + i, "192.168." + (i + 1) + ".1",
                            Segment.Kind.WAN, i == 0 ? Segment.Layout.CHAIN : Segment.Layout.BRANCH, List.of()));
                    nodes.add(node("wifi", "", "Wi-Fi", "10.0.0.1", Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, List.of()));
                    Set<String> ids = nodes.stream().map(Segment::id).collect(Collectors.toSet());
                    view.devices().subnets(nodes);
                    view.devices().select("vpn");
                    StackPane root = new StackPane(view.node());
                    ThemeTest.scene(root, width, 1000);
                    assertTrue(x(tab(root, "vpn")) > x(tab(root, localMultiwan ? "wan1" : "ont")));
                    assertTrue(x(tab(root, "remote0")) > x(tab(root, "vpn")));
                    for (String group: localMultiwan ? List.of("wan", "remote") : List.of("remote")) {
                        assertEquals(x(tab(root, group + "0")), x(tab(root, group + "1")), .1);
                        assertEquals(x(tab(root, group + "0")), x(tab(root, group + "2")), .1);
                        assertTrue(y(tab(root, group + "1")) > y(tab(root, group + "0")));
                        assertTrue(y(tab(root, group + "2")) > y(tab(root, group + "1")));
                    }
                    Label gap = (Label) root.lookup(".nx-topology-transit");
                    assertEquals("[6]", gap.getText());
                    assertTrue(gap.isMouseTransparent());
                    assertFalse(gap.isFocusTraversable());
                    view.devices().select("gap");
                    assertEquals("vpn", view.devices().selected());
                    assertEquals(1, view.devices().rows().getChildren().size());
                    item(view.devices().rows(), "device-portal").fire();
                    assertEquals("http://192.168.0.67/", opened.get());
                    item(view.devices().rows(), "device-wake").fire();
                    assertEquals("vpn|192.168.0.67", waking.get());
                    ((Button) view.devices().rows().lookup("#device-ping")).fire();
                    assertEquals("vpn|192.168.0.67", pinging.get());
                    Node card = view.devices().rows();
                    while (card != null && !(card instanceof VBox && card.getStyleClass().contains("nx-card"))) card = card.getParent();
                    ThemeTest.snapshot(card, (localMultiwan ? "routed-vpn-" : "direct-ont-vpn-") + width);
                    int gapIndex = nodes.indexOf(nodes.stream().filter(node -> node.id().equals("gap")).findFirst().orElseThrow());
                    var old = nodes.get(gapIndex);
                    nodes.set(gapIndex, node("gap", old.parentId(), "[7]", "", Segment.Kind.TRANSIT, Segment.Layout.CHAIN, List.of()));
                    view.devices().subnets(nodes);
                    assertEquals("[7]", ((Label) root.lookup(".nx-topology-transit")).getText());
                } finally { view.close(); }
            }
            return null;
        });
        Platform.runLater(test);
        test.get(30, TimeUnit.SECONDS);
    }
    private static double x(Node node) { return node.localToScene(node.getBoundsInLocal()).getMinX(); }
    private static double y(Node node) { return node.localToScene(node.getBoundsInLocal()).getMinY(); }
    private static Segment node(String id, String parent, String label, String detail,
                                Segment.Kind kind, Segment.Layout layout, List<Device> rows) {
        return new Segment(id, parent, null, label, kind, layout, 0, rows,
                "Red operable por la conexión seleccionada. El alias PPP no representa otra LAN.", detail);
    }
    // LAS ACCIONES SECUNDARIAS VIVEN EN EL MENU DEL BOTON "MAS" DE LA FILA
    private static MenuItem item(Node rows, String id) {
        return ((Button) rows.lookup("#device-more")).getContextMenu().getItems().stream().filter(entry -> id.equals(entry.getId()))
                .findFirst().orElseThrow();
    }
    private static Node tab(Node root, String id) {
        return root.lookupAll("#topology-node").stream().filter(node -> id.equals(node.getUserData())).findFirst().orElseThrow();
    }
}
