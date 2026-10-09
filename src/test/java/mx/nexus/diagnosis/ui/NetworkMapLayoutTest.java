package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.backend.result.ServiceInfo;
import mx.nexus.diagnosis.backend.Topology;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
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
                var one = new DashboardScreen.DeviceRow(Components.I_NETWORK, Components.N300, "host-1", "Dispositivo", "—",
                        "—", "2001:db8::1", "—", "—", "Conectado", Components.GREEN, "", HostEvidence.NONE);
                var two = new DashboardScreen.DeviceRow(Components.I_NETWORK, Components.N300, "host-2", "Dispositivo", "—",
                        "—", "2001:db8::2", "—", "—", "Conectado", Components.GREEN, "", HostEvidence.NONE);
                view.setSubnets(List.of(node("vpn", "", "VPN", "fd00::/64", Topology.Kind.VPN, Topology.Layout.CHAIN, List.of(one, two))));
                view.selectSubnet("vpn");
                Node first = view.deviceRows.getChildren().getFirst(), second = view.deviceRows.getChildren().getLast();
                view.setSubnets(List.of(node("vpn", "", "VPN actualizada", "fd00::/64", Topology.Kind.VPN, Topology.Layout.CHAIN, List.of(one, two))));
                assertEquals(2, view.deviceRows.getChildren().size());
                assertSame(first, view.deviceRows.getChildren().getFirst());
                assertSame(second, view.deviceRows.getChildren().getLast());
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
                    view.setDeviceActions(new DashboardScreen.DeviceActions() {
                        @Override public void portal(String connection, DashboardScreen.DeviceRow device, String url) { opened.set(url); }
                        @Override public void ping(String connection, DashboardScreen.DeviceRow device, String address) { pinging.set(connection + '|' + address); }
                        @Override public void wake(String connection, DashboardScreen.DeviceRow device) { waking.set(connection + '|' + device.ipv4()); }
                        @Override public void scan(String connection, DashboardScreen.DeviceRow device) {}
                    });
                    List<DashboardScreen.Subnet> nodes = new ArrayList<>();
                    nodes.add(node("ont", "", localMultiwan ? "ER605" : "HUAWEI", "192.168.0.1", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, List.of()));
                    if (localMultiwan) for (int i = 0; i < 3; i++) nodes.add(node("wan" + i, "ont", "WAN" + i, "192.168." + (i + 1) + ".1",
                            Topology.Kind.WAN, i == 0 ? Topology.Layout.CHAIN : Topology.Layout.BRANCH, List.of()));
                    nodes.add(node("gap", localMultiwan ? "wan1" : "ont", "[6]", "", Topology.Kind.TRANSIT, Topology.Layout.CHAIN, List.of()));
                    ServiceInfo printer = new ServiceInfo("ImpresoraAbyy", "NPI123.local", "HP LaserJet Professional P1102w", "HP", true,
                            List.of("http://192.168.0.67/"), "IPP+mDNS");
                    var row = new DashboardScreen.DeviceRow(Components.I_PRINT, Components.N300, printer.name(), "Impresora", "HP",
                            "192.168.0.67", "—", "—", "7C:57:58:B4:5B:12", "Conectado", Components.GREEN, printer.hostname(), HostEvidence.NONE.withServices(printer));
                    nodes.add(node("vpn", "gap", "VPN", "192.168.0.1\nAlias PPP: 172.31.1.1", Topology.Kind.VPN, Topology.Layout.CHAIN, List.of(row)));
                    for (int i = 0; i < 3; i++) nodes.add(node("remote" + i, "vpn", "VPN-WAN" + i, "192.168." + (i + 1) + ".1",
                            Topology.Kind.WAN, i == 0 ? Topology.Layout.CHAIN : Topology.Layout.BRANCH, List.of()));
                    nodes.add(node("wifi", "", "Wi-Fi", "10.0.0.1", Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, List.of()));
                    Set<String> ids = nodes.stream().map(DashboardScreen.Subnet::id).collect(Collectors.toSet());
                    view.setSubnets(nodes);
                    view.selectSubnet("vpn");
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
                    view.selectSubnet("gap");
                    assertEquals("vpn", view.selectedSubnetId());
                    assertEquals(1, view.deviceRows.getChildren().size());
                    ((Button) view.deviceRows.lookup("#device-portal")).fire();
                    assertEquals("http://192.168.0.67/", opened.get());
                    ((Button) view.deviceRows.lookup("#device-wake")).fire();
                    assertEquals("vpn|192.168.0.67", waking.get());
                    ((Button) view.deviceRows.lookup("#device-ping")).fire();
                    assertEquals("vpn|192.168.0.67", pinging.get());
                    Node card = view.deviceRows;
                    while (card != null && !(card instanceof VBox && card.getStyleClass().contains("nx-card"))) card = card.getParent();
                    ThemeTest.snapshot(card, (localMultiwan ? "routed-vpn-" : "direct-ont-vpn-") + width);
                    int gapIndex = nodes.indexOf(nodes.stream().filter(node -> node.id().equals("gap")).findFirst().orElseThrow());
                    var old = nodes.get(gapIndex);
                    nodes.set(gapIndex, node("gap", old.parentId(), "[7]", "", Topology.Kind.TRANSIT, Topology.Layout.CHAIN, List.of()));
                    view.setSubnets(nodes);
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
    private static DashboardScreen.Subnet node(String id, String parent, String label, String detail,
                                                Topology.Kind kind, Topology.Layout layout, List<DashboardScreen.DeviceRow> rows) {
        return new DashboardScreen.Subnet(id, parent, "", label, Components.I_NETWORK, kind, layout, 0, rows,
                "Red operable por la conexión seleccionada. El alias PPP no representa otra LAN.", detail);
    }
    private static Node tab(Node root, String id) {
        return root.lookupAll("#topology-node").stream().filter(node -> id.equals(node.getUserData())).findFirst().orElseThrow();
    }
}
