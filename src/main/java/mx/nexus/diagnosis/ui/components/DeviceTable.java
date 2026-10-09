package mx.nexus.diagnosis.ui.components;

import javafx.geometry.Pos;
import javafx.geometry.Side;
import javafx.scene.control.Button;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.MenuItem;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import mx.nexus.diagnosis.backend.ServiceProbe;
import mx.nexus.diagnosis.backend.DeviceKind;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.model.NetworkDevice;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.DeviceRow;
import mx.nexus.diagnosis.report.State;

import java.util.List;
import java.util.Arrays;
import java.util.stream.Collectors;

import static mx.nexus.diagnosis.ui.components.Components.*;

// FILA COMPARTIDA PARA INVENTARIO: LAS VISTAS ENTREGAN DATOS Y ACCIONES, NUNCA EJECUTA RED.
public final class DeviceTable {
    private static final Components.TableColumnSpec[] FULL = {
            new Components.TableColumnSpec("", 36, Pos.CENTER, false), new Components.TableColumnSpec("Dispositivo", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Host", 104, Pos.CENTER_LEFT, true), new Components.TableColumnSpec("Fabricante", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("IPv4", 104, Pos.CENTER_LEFT, true), new Components.TableColumnSpec("IPv6 (pública / local)", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("MAC", 104, Pos.CENTER_LEFT, true), new Components.TableColumnSpec("Estado", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Acciones", 184, Pos.CENTER, false)
    };
    private static final Components.TableColumnSpec[] COMPACT = {
            new Components.TableColumnSpec("Hostname", 140, Pos.CENTER_LEFT, true), new Components.TableColumnSpec("IP local / IPv6 pública", 210, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("MAC", 140, Pos.CENTER_LEFT, true), new Components.TableColumnSpec("Estado", 100, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Ping", 85, Pos.CENTER_LEFT, true), new Components.TableColumnSpec("Acciones", 164, Pos.CENTER, false)
    };
    private DeviceTable() {}

    public interface Actions {
        void portal(String connection, DeviceRow device, String url);
        void ping(String connection, DeviceRow device, String address);
        void wake(String connection, DeviceRow device);
        void scan(String connection, DeviceRow device);
    }

    public static HBox header(boolean compact) { return headerRow(compact ? COMPACT : FULL); }

    public static String address(DeviceRow device) {
        if (IpTools.isIp(device.ipv4())) return device.ipv4();
        for (String address: (device.ipv6Public() + '\n' + device.ipv6Local()).split("\\s+"))
            if (IpTools.isIp(address)) return address;
        return "";
    }

    public static DeviceRow present(NetworkDevice device) {
        String ip = device.primaryIp();
        String v6 = device.addresses().stream().filter(address -> address.ipv6() && IpTools.isGlobalV6(address.value())).map(address -> address.value()).collect(Collectors.joining("\n"));
        String local = device.addresses().stream().filter(address -> address.ipv6() && !IpTools.isGlobalV6(address.value())).map(address -> address.value()).collect(Collectors.joining("\n"));
        DeviceKind kind = DeviceKind.classify(device.vendor(), device.name() + ' ' + device.hostname(), device.router(), device.evidence().android(), device.evidence().services());
        boolean offline = device.presence() == NetworkDevice.Presence.UNRESPONSIVE, pending = device.presence() == NetworkDevice.Presence.PENDING;
        return new DeviceRow(Components.glyphFor(kind), offline || pending ? N600 : device.router() ? ACCENT_300 : N300,
                device.name().isBlank() ? ip : device.name(), device.kind().isBlank() ? kind.label() : device.kind(), device.vendor().isBlank() ? "—" : device.vendor(),
                IpTools.isV4Literal(ip) ? ip : "—", v6.isBlank() ? "—" : v6, local.isBlank() ? "—" : local, device.mac().isBlank() ? "—" : device.mac(), offline ? "Sin respuesta" : pending ? "Pendiente" : "Conectado",
                offline || pending ? N600 : GREEN, device.hostname(), device.evidence());
    }

    public static HBox compact(DeviceRow d, String connection, String ping, Actions actions) {
        Components.VerdictRow status = verdictRow();
        State state = "Sin respuesta".equals(d.status()) ? State.AMBER : "Pendiente".equals(d.status()) ? State.NEUTRAL : State.GOOD;
        updateVerdict(status, state, d.status(), "Estado: " + d.status());
        VBox ips = new VBox(copyCell(d.ipv4(), SCALE_VALUE, TEXT), copyCell(d.ipv6Public(), SCALE_LABEL, N300), copyCell(d.ipv6Local(), SCALE_TAG, N500));
        return columnRow(true, COMPACT, d.hostname().isBlank() ? colored(d.name(), SCALE_VALUE, TEXT) : copyCell(d.hostname(), SCALE_VALUE, TEXT),
                ips, copyCell(d.mac(), SCALE_LABEL, N400), status.pill().node, colored(ping, SCALE_LABEL, N300), controls(d, connection, actions));
    }

    public static HBox row(DeviceRow d, String connection, Actions actions) {
        StackPane ico = new StackPane(icon(d.glyph(), 20, d.glyphColor()));
        ico.getStyleClass().add("nx-dev-icon");
        VBox name = new VBox(colored(d.name(), SCALE_VALUE, TEXT), colored(d.kindLabel(), SCALE_TAG, N500));
        if (!d.evidence().services().model().isBlank() && !d.evidence().services().model().equals(d.name()))
            name.getChildren().add(colored(d.evidence().services().model(), SCALE_TAG, N400));
        String evidence = d.evidence().label();
        if (!evidence.isBlank()) name.getChildren().add(colored(evidence, SCALE_MICRO, N500));
        VBox ipv6 = new VBox(copyCell(d.ipv6Public(), SCALE_LABEL, N300), copyCell(d.ipv6Local(), SCALE_TAG, N500));
        State state = "Sin respuesta".equals(d.status()) ? State.AMBER : "Pendiente".equals(d.status()) ? State.NEUTRAL : State.GOOD;
        Components.VerdictRow status = verdictRow();
        updateVerdict(status, state, d.status(), "Estado: " + d.status());
        VBox ipv4 = new VBox(copyCell(d.ipv4(), SCALE_VALUE, TEXT));
        for (var wan: d.wans()) ipv4.getChildren().add(copyCell(wan.publicIp() + " · pública", SCALE_LABEL, N300));
        return columnRow(true, FULL, ico, name, d.hostname().isBlank() ? colored("—", SCALE_LABEL, N500) : copyCell(d.hostname(), SCALE_LABEL, N300),
                colored(d.vendor(), SCALE_VALUE, N300), ipv4, ipv6, copyCell(d.mac(), SCALE_LABEL, N400), status.pill().node, controls(d, connection, actions));
    }

    private static HBox controls(DeviceRow d, String connection, Actions actions) {
        List<String> addresses = Arrays.stream((d.ipv4() + '\n' + d.ipv6Public() + '\n' + d.ipv6Local()).split("\\s+"))
                .filter(IpTools::isIp).distinct().toList();
        Button ping = iconButton(I_HEART, "Ping IPv4 / IPv6 por esta conexión", () -> {});
        ping.setOnAction(event -> {
            if (addresses.size() == 1) actions.ping(connection, d, addresses.getFirst());
            else {
                ContextMenu menu = new ContextMenu();
                for (String address: addresses) {
                    MenuItem item = new MenuItem((IpTools.isV6Literal(address) ? "IPv6 · " : "IPv4 · ") + address);
                    item.setOnAction(action -> actions.ping(connection, d, address));
                    menu.getItems().add(item);
                }
                menu.show(ping, Side.BOTTOM, 0, 0);
            }
        });
        Button wake = iconButton(I_POWER, "Wake-on-LAN", () -> actions.wake(connection, d));
        Button scan = iconButton(I_PORTS, "Escanear puertos", () -> actions.scan(connection, d));
        ping.setId("device-ping"); wake.setId("device-wake"); scan.setId("device-scan");
        HBox controls = new HBox(4, ping, wake, scan);
        List<String> portals = d.evidence().services().portals();
        if (portals.isEmpty() && "Router".equals(d.kindLabel()) && IpTools.isV4Literal(d.ipv4())) portals = List.of(ServiceProbe.portal(d.ipv4(), 80));
        if (!portals.isEmpty()) {
            List<String> targets = portals;
            Button portal = iconButton(I_GLOBE, "Abrir portal", () -> {});
            portal.setId("device-portal");
            portal.setOnAction(event -> {
                if (targets.size() == 1) actions.portal(connection, d, targets.getFirst());
                else {
                    ContextMenu menu = new ContextMenu();
                    for (String target: targets) {
                        MenuItem item = new MenuItem(target);
                        item.setOnAction(action -> actions.portal(connection, d, target));
                        menu.getItems().add(item);
                    }
                    menu.show(portal, Side.BOTTOM, 0, 0);
                }
            });
            controls.getChildren().addFirst(portal);
        }
        controls.setDisable(actions == null || address(d).isBlank());
        controls.setAlignment(Pos.CENTER);
        return controls;
    }
}
