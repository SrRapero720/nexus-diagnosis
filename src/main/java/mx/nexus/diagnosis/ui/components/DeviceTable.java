package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.ServiceProbe;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.ServiceInfo;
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
            new TableColumnSpec("Host", 104, Pos.CENTER_LEFT, true), new TableColumnSpec("IPv4", 104, Pos.CENTER_LEFT, true),
            new TableColumnSpec("IPv6 (pública / local)", 104, Pos.CENTER_LEFT, true), new TableColumnSpec("MAC", 104, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Estado", 104, Pos.CENTER_LEFT, true), new TableColumnSpec("Acciones", 184, Pos.CENTER_RIGHT, false)
    };
    private DeviceTable() {}

    public interface Actions {
        void portal(String connection, Device device, String url);
        void ping(String connection, Device device, Ip address);
        void wake(String connection, Device device);
        void scan(String connection, Device device);
    }

    /** Tabla vacía con el esquema de dispositivos de Inicio. */
    public static Table table() {
        return Components.table(FULL);
    }

    // wans SON LAS WAN CUYA RUTA PRIVADA ES ESTE EQUIPO: SU IP PUBLICA SE ANOTA BAJO SU IPV4
    public static HBox row(Device d, List<Wan> wans, String connection, Actions actions) {
        HostEvidence evidence = d.evidence();
        ServiceInfo services = evidence.services();
        // EL INVENTARIO YA CLASIFICO; SIN TIPO, LA FILA DEDUCE UNO CON TODO LO QUE SABE DEL EQUIPO
        DeviceKind kind = d.kind() != null ? d.kind() : DeviceKind.classify(d.vendor(), d.name() + ' ' + d.hostname() + ' '
                + evidence.model() + ' ' + evidence.announcedName(), d.router(), evidence, services);
        boolean quiet = d.presence() != Device.Presence.OBSERVED;
        StackPane ico = new StackPane(icon(glyphFor(kind), 20, quiet ? Tone.SUBTLE : d.router() ? Tone.ACCENT : Tone.SOFT));
        ico.getStyleClass().add("nx-dev-icon");
        // UNA IMPRESORA SE NOMBRA POR SU ANUNCIO O SU MODELO, UN MOVIL POR EL NOMBRE QUE EL MISMO ANUNCIA O SU MODELO;
        // EL RESTO POR SU FABRICANTE, SU HOST O SU IP
        String model = !services.model().isBlank() ? services.model() : evidence.model();
        String title = kind == DeviceKind.PRINTER && !services.name().isBlank() ? services.name()
                : kind == DeviceKind.PRINTER && !model.isBlank() ? model
                : kind.mobile() && !evidence.announcedName().isBlank() ? evidence.announcedName()
                : kind.mobile() && !model.isBlank() ? model
                : !d.vendor().isBlank() ? d.vendor() : !d.hostname().isBlank() ? d.hostname() : d.ip().text();
        VBox name = new VBox(colored(title, SCALE_VALUE, Tone.TEXT), colored(kind.label(), SCALE_TAG, Tone.SUBTLE));
        if (!model.isBlank() && !model.equals(title)) name.getChildren().add(colored(model, SCALE_TAG, Tone.MUTED));
        String label = evidence.label();
        if (!label.isBlank()) name.getChildren().add(colored(label, SCALE_MICRO, Tone.SUBTLE));
        // LAS CELDAS DE IP SOLO LLEVAN LAS LINEAS QUE EXISTEN Y SE CENTRAN EN LA FILA COMO LAS DEMAS CELDAS
        VBox ipv4 = new VBox(d.ip().v6() ? colored("—", SCALE_VALUE, Tone.SUBTLE) : copyCell(d.ip().text(), SCALE_VALUE, Tone.TEXT));
        for (Wan wan: wans) ipv4.getChildren().add(copyCell(wan.publicIp().text(), wan.publicIp().text(),
                "IP pública validada por la ruta privada " + wan.hop(), SCALE_LABEL, Tone.SOFT));
        // MISMO CRITERIO QUE EL PANEL DE ADAPTADORES: PUBLICA SI ES GLOBAL, LOCAL CUALQUIER OTRA IPV6 ASIGNABLE
        VBox ipv6 = new VBox();
        for (boolean global: new boolean[]{true, false}) {
            String text = d.v6(global).stream().map(Ip::text).collect(Collectors.joining("\n"));
            if (!text.isEmpty()) ipv6.getChildren().add(copyCell(text, global ? SCALE_LABEL : SCALE_TAG, global ? Tone.SOFT : Tone.SUBTLE));
        }
        if (ipv6.getChildren().isEmpty()) ipv6.getChildren().add(colored("—", SCALE_LABEL, Tone.SUBTLE));
        ipv4.setAlignment(Pos.CENTER_LEFT);
        ipv6.setAlignment(Pos.CENTER_LEFT);
        return columnRow(true, FULL, ico, name, d.hostname().isBlank() ? colored("—", SCALE_LABEL, Tone.SUBTLE) : copyCell(d.hostname(), SCALE_LABEL, Tone.SOFT),
                ipv4, ipv6, copyCell(d.mac() == null ? "—" : d.mac().text(), SCALE_LABEL, Tone.MUTED), presence(d), controls(d, kind, connection, actions));
    }

    private static HBox controls(Device d, DeviceKind kind, String connection, Actions actions) {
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
        if (portals.isEmpty() && kind == DeviceKind.ROUTER && !d.ip().v6()) portals = List.of(ServiceProbe.portal(d.ip(), 80));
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
}
