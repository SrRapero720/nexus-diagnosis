package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.ServiceProbe;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Wan;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import javafx.geometry.Pos;
import javafx.geometry.Side;
import javafx.scene.control.Button;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.MenuItem;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

// FILA COMPARTIDA PARA INVENTARIO: LAS VISTAS ENTREGAN DATOS Y ACCIONES, NUNCA EJECUTA RED.
public final class DeviceTable {
    private static final TableColumnSpec[] FULL = {
            new TableColumnSpec("", 36, Pos.CENTER, false), new TableColumnSpec("Dispositivo", 104, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Host", 104, Pos.CENTER_LEFT, true), new TableColumnSpec("Fabricante", 104, Pos.CENTER_LEFT, true),
            new TableColumnSpec("IPv4", 104, Pos.CENTER_LEFT, true), new TableColumnSpec("IPv6 (pública / local)", 104, Pos.CENTER_LEFT, true),
            new TableColumnSpec("MAC", 104, Pos.CENTER_LEFT, true), new TableColumnSpec("Estado", 104, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Acciones", 184, Pos.CENTER_RIGHT, false)
    };
    private static final TableColumnSpec[] COMPACT = {
            new TableColumnSpec("Hostname", 140, Pos.CENTER_LEFT, true), new TableColumnSpec("IP local / IPv6 pública", 210, Pos.CENTER_LEFT, true),
            new TableColumnSpec("MAC", 140, Pos.CENTER_LEFT, true), new TableColumnSpec("Estado", 100, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Ping", 85, Pos.CENTER_LEFT, true), new TableColumnSpec("Acciones", 164, Pos.CENTER_RIGHT, false)
    };
    private DeviceTable() {}

    public interface Actions {
        void portal(String connection, Device device, String url);
        void ping(String connection, Device device, Ip address);
        void wake(String connection, Device device);
        void scan(String connection, Device device);
    }

    /** Tabla vacía con el esquema de Inicio o el compacto del saturador. */
    public static Table table(boolean compact) {
        return Components.table(compact ? COMPACT : FULL);
    }

    public static HBox compact(Device d, String connection, String ping, Actions actions) {
        VBox ips = new VBox(copyCell(d.ip().v6() ? "—" : d.ip().text(), SCALE_VALUE, Tone.TEXT), copyCell(v6(d, true), SCALE_LABEL, Tone.SOFT),
                copyCell(v6(d, false), SCALE_TAG, Tone.SUBTLE));
        return columnRow(true, COMPACT, d.hostname().isBlank() ? colored(d.name().isBlank() ? d.ip().text() : d.name(), SCALE_VALUE, Tone.TEXT) : copyCell(d.hostname(), SCALE_VALUE, Tone.TEXT),
                ips, copyCell(d.mac() == null ? "—" : d.mac().text(), SCALE_LABEL, Tone.MUTED), presence(d),
                colored(ping, SCALE_LABEL, Tone.SOFT), controls(d, connection, actions));
    }

    // wans SON LAS WAN CUYA RUTA PRIVADA ES ESTE EQUIPO: SU IP PUBLICA SE ANOTA BAJO SU IPV4
    public static HBox row(Device d, List<Wan> wans, String connection, Actions actions) {
        DeviceKind kind = DeviceKind.classify(d.vendor(), d.name() + ' ' + d.hostname(), d.router(), d.evidence().android(), d.evidence().services());
        boolean quiet = d.presence() != Device.Presence.OBSERVED;
        StackPane ico = new StackPane(icon(glyphFor(kind), 20, quiet ? Tone.SUBTLE : d.router() ? Tone.ACCENT : Tone.SOFT));
        ico.getStyleClass().add("nx-dev-icon");
        VBox name = new VBox(colored(d.name().isBlank() ? d.ip().text() : d.name(), SCALE_VALUE, Tone.TEXT),
                colored((d.kind() == null ? kind : d.kind()).label(), SCALE_TAG, Tone.SUBTLE));
        if (!d.evidence().services().model().isBlank() && !d.evidence().services().model().equals(d.name()))
            name.getChildren().add(colored(d.evidence().services().model(), SCALE_TAG, Tone.MUTED));
        String evidence = d.evidence().label();
        if (!evidence.isBlank()) name.getChildren().add(colored(evidence, SCALE_MICRO, Tone.SUBTLE));
        VBox ipv6 = new VBox(copyCell(v6(d, true), SCALE_LABEL, Tone.SOFT), copyCell(v6(d, false), SCALE_TAG, Tone.SUBTLE));
        VBox ipv4 = new VBox(copyCell(d.ip().v6() ? "—" : d.ip().text(), SCALE_VALUE, Tone.TEXT));
        for (Wan wan: wans) ipv4.getChildren().add(copyCell(wan.publicIp() + " · pública", wan.publicIp().text(), null, SCALE_LABEL, Tone.SOFT));
        return columnRow(true, FULL, ico, name, d.hostname().isBlank() ? colored("—", SCALE_LABEL, Tone.SUBTLE) : copyCell(d.hostname(), SCALE_LABEL, Tone.SOFT),
                colored(d.vendor().isBlank() ? "—" : d.vendor(), SCALE_VALUE, Tone.SOFT), ipv4, ipv6, copyCell(d.mac() == null ? "—" : d.mac().text(), SCALE_LABEL, Tone.MUTED),
                presence(d), controls(d, connection, actions));
    }

    private static HBox controls(Device d, String connection, Actions actions) {
        // DIRECCIONES PARA ACTUAR: LA IPV4 Y LUEGO SUS IPV6 PUBLICAS Y LOCALES, SIN REPETIR
        List<Ip> addresses = new ArrayList<>();
        if (!d.ip().v6()) addresses.add(d.ip());
        for (Ip address: d.v6(true)) if (!addresses.contains(address)) addresses.add(address);
        for (Ip address: d.v6(false)) if (!addresses.contains(address)) addresses.add(address);
        Button ping = choice(I_HEART, "Ping IPv4 / IPv6 por esta conexión", addresses,
                address -> (address.v6() ? "IPv6 · " : "IPv4 · ") + address.text(), address -> actions.ping(connection, d, address));
        Button wake = iconButton(I_POWER, "Wake-on-LAN", () -> actions.wake(connection, d));
        Button scan = iconButton(I_PORTS, "Escanear puertos", () -> actions.scan(connection, d));
        ping.setId("device-ping"); wake.setId("device-wake"); scan.setId("device-scan");
        HBox controls = new HBox(4, ping, wake, scan);
        List<String> portals = d.evidence().services().portals();
        boolean router = (d.kind() == null ? DeviceKind.classify(d.vendor(), d.name() + ' ' + d.hostname(), d.router(),
                d.evidence().android(), d.evidence().services()) : d.kind()) == DeviceKind.ROUTER;
        if (portals.isEmpty() && router && !d.ip().v6()) portals = List.of(ServiceProbe.portal(d.ip(), 80));
        if (!portals.isEmpty()) {
            Button portal = choice(I_GLOBE, "Abrir portal", portals, target -> target, target -> actions.portal(connection, d, target));
            portal.setId("device-portal");
            controls.getChildren().addFirst(portal);
        }
        controls.setDisable(actions == null);
        controls.setAlignment(Pos.CENTER_RIGHT);
        return controls;
    }

    // UNA SOLA OPCION SE EJECUTA DIRECTO; VARIAS SE OFRECEN EN UN MENU BAJO EL BOTON
    private static <T> Button choice(String glyph, String hint, List<T> options, Function<T, String> label, Consumer<T> action) {
        Button button = iconButton(glyph, hint, () -> {});
        button.setOnAction(event -> {
            if (options.size() == 1) {
                action.accept(options.getFirst());
                return;
            }
            ContextMenu menu = new ContextMenu();
            for (T option: options) {
                MenuItem item = new MenuItem(label.apply(option));
                item.setOnAction(selected -> action.accept(option));
                menu.getItems().add(item);
            }
            menu.show(button, Side.BOTTOM, 0, 0);
        });
        return button;
    }

    // PILDORA DE PRESENCIA: UN EQUIPO SIN RESPUESTA EN VARIAS RONDAS MEDIDAS SE ADVIERTE; UNO PENDIENTE AUN NO TIENE VEREDICTO
    private static Region presence(Device d) {
        String status = switch (d.presence()) {
            case UNRESPONSIVE -> "Sin respuesta";
            case PENDING -> "Pendiente";
            case OBSERVED -> "Conectado";
        };
        return pill(switch (d.presence()) {
            case UNRESPONSIVE -> State.AMBER;
            case PENDING -> State.NEUTRAL;
            case OBSERVED -> State.GOOD;
        }, status, "Estado: " + status);
    }

    // MISMO CRITERIO QUE EL PANEL DE ADAPTADORES: PUBLICA SI ES GLOBAL, LOCAL CUALQUIER OTRA IPV6 ASIGNABLE
    private static String v6(Device d, boolean global) {
        String text = d.v6(global).stream().map(Ip::text).collect(Collectors.joining("\n"));
        return text.isBlank() ? "—" : text;
    }
}
