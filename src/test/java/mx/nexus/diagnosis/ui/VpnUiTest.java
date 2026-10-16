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
import mx.nexus.diagnosis.nativebridge.Ras;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.Node;
import org.junit.jupiter.api.Test;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class VpnUiTest {
    @Test
    void fullTunnelVpnIsEmbeddedIntoItsRestrictedEthernetCarrier() throws Exception {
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
            Map<String, Region> details = new LinkedHashMap<>();
            view.detailAction(detail -> details.put(detail.title(), detail.body()));
            view.reflow(1300);
            Ras.Connection ras = new Ras.Connection("VPN", Ip.parse("192.168.0.103"), Ip.parse("203.0.113.7"),
                    Ip.parse("192.168.0.201"), Ip.parse("192.168.0.200"));
            view.updateRoutes(source, List.of(), List.of(ras), 1);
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

            // UNA SOLA FILA: EL TUNEL VIAJA DENTRO DE SU PORTADOR Y NO OCUPA OTRA OPCION DEL SELECTOR
            HBox selector = (HBox) root.lookup("#adapter-selector");
            assertEquals(1, selector.getChildren().size());
            assertEquals("Ethernet", ((ToggleButton) selector.getChildren().getFirst()).getText());
            assertTrue(labels.contains("Adaptadores: 1 de 1 conectados"), labels.toString());
            assertTrue(labels.contains("VPN / Proxy: Activo"), labels.toString());
            assertTrue(labels.stream().noneMatch(label -> label.contains("MultiWAN") || label.equals("NO HAY")
                    || label.contains("Firma del enlace") || label.equals("RESTRINGIDA")), labels.toString());
            Label vpnBadge = root.lookupAll(".nx-badge").stream().map(Label.class::cast).filter(badge -> "VPN".equals(badge.getText()))
                    .findFirst().orElseThrow();
            assertEquals("Dirección asignada al túnel VPN", vpnBadge.getTooltip().getText());
            assertTrue(((Label) ((HBox) vpnBadge.getParent()).getChildren().getFirst()).getText().startsWith("192.168.0.201 / PMTU"));
            for (String ip: List.of("8.8.4.4", "8.8.8.8", "9.9.9.9", "2806:1234::103", "192.168.0.103"))
                assertEquals(1, labels.stream().filter(label -> label.startsWith(ip + " / PMTU")).count(), ip);
            // LA MTU SE DEGRADA AL TUNEL Y LA PUERTA DE ENLACE IPv4 ES LA DEL TUNEL, CON LA DEL PORTADOR EN EL TOOLTIP
            Label mtu = root.lookupAll(".label").stream().map(Label.class::cast).filter(label -> "IPv4 1400 / IPv6 1400".equals(label.getText()))
                    .findFirst().orElseThrow();
            assertTrue(mtu.getTooltip().getText().contains("MTU degradada por VPN: 1500 → 1400 (IPv4)"), mtu.getTooltip().getText());
            HBox gateways = (HBox) root.lookupAll(".nx-key").stream().filter(key -> "Puerta de enlace".equals(((Label) key).getText()))
                    .findFirst().orElseThrow().getParent();
            Label gatewayV4 = gateways.lookupAll(".label").stream().map(Label.class::cast).filter(label -> "0.0.0.0".equals(label.getText()))
                    .findFirst().orElseThrow();
            assertTrue(gatewayV4.getTooltip().getText().contains("Portador: 192.168.0.1"), gatewayV4.getTooltip().getText());

            // LOS DETALLES MUESTRAN EL TUNEL CON SUS EXTREMOS RAS Y LA VALIDACION WAN DE LA CONEXION
            root.lookup("#adapter-vpn").fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ENTER, false, false, false, false));
            root.lookup("#adapter-link").fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.SPACE, false, false, false, false));
            assertEquals(List.of("VPN y proxy · Ethernet", "Conexión · Ethernet"), List.copyOf(details.keySet()));
            List<String> vpnDetail = texts(details.get("VPN y proxy · Ethernet"));
            assertTrue(vpnDetail.containsAll(List.of("Túnel VPN", "203.0.113.7", "192.168.0.200", "Proxy del sistema sin medir")), vpnDetail.toString());
            List<String> linkDetail = texts(details.get("Conexión · Ethernet"));
            assertTrue(linkDetail.containsAll(List.of("02:11:22:33:44:55", "Túnel VPN", "Portador IPv4", "192.168.0.1",
                    "2 IP públicas · salida múltiple", "24/24 flujos estables · 3 destinos STUN")), linkDetail.toString());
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

    // TEXTOS DEL CUERPO DE UN DETALLE: EL CONTENIDO DEL DESPLAZAMIENTO AUN SIN ESCENA
    static List<String> texts(Region body) {
        return ((ScrollPane) body).getContent().lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).toList();
    }
}
