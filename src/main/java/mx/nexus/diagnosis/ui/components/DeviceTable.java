package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.DeviceOverrides;
import mx.nexus.diagnosis.component.ServiceProbe;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Wan;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.Side;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Tabla de dispositivos de una red: filas de 48 px que conservan su nodo y se rellenan en su lugar cuando cambia lo
 * visible, reordenables con el asa o con Alt y las flechas. Delega cada acción y nunca ejecuta red.
 */
public final class DeviceTable {
    // ANCHOS EN px: ASA, TIPO, DIRECCIONES, HOST, ESTADO CON TEXTO O SOLO GLIFO Y ACCIONES. DISPOSITIVO ES LA ELASTICA
    private static final double GRIP_W = 14, KIND_W = 28, ADDRESS_W = 150, HOST_W = 132, STATE_W = 122, STATE_ICON_W = 34,
            ACTIONS_W = 72;
    // ANCHO DE TABLA DESDE EL QUE CABEN LA COLUMNA HOST Y EL TEXTO DEL ESTADO
    private static final double HOST_MIN_W = 860, STATE_TEXT_MIN_W = 620;
    // ASA (grip-vertical) Y MARCA DE TIPO ELEGIDO (thumbtack)
    private static final String I_GRIP = "", I_PIN = "";
    private static final PseudoClass SELECTED = PseudoClass.getPseudoClass("selected");
    private static final PseudoClass QUIET = PseudoClass.getPseudoClass("quiet");

    private final VBox node = new VBox();
    private final VBox rows = new VBox(2);
    private final Label hostHead, stateHead, empty;
    private final RowDrag drag;
    // FILAS RETENIDAS POR RED E IDENTIDAD: VOLVER A UNA RED REUSA SUS NODOS. EL ORDEN MANUAL SE GUARDA POR RED
    private final Map<Key, Row> retained = new HashMap<>();
    private final Map<String, List<String>> orders = new HashMap<>();
    private Actions actions;
    private String segment = "";
    private Row selected;
    // UNA ACTUALIZACION QUE LLEGA DURANTE UN ARRASTRE ESPERA A QUE TERMINE
    private Runnable pending;
    private boolean host = true, stateText = true;

    /** Crea la tabla vacía con su cabecera. Sin acciones sus controles quedan deshabilitados. */
    public DeviceTable(Actions actions) {
        this.actions = actions;
        this.hostHead = head("Host", HOST_W, Pos.CENTER_LEFT);
        this.stateHead = head("Estado", STATE_W, Pos.CENTER);
        Label device = head("Dispositivo", 0, Pos.CENTER_LEFT);
        HBox.setHgrow(device, Priority.ALWAYS);
        HBox header = new HBox(head("", GRIP_W, Pos.CENTER), head("", KIND_W, Pos.CENTER), device,
                head("Direcciones", ADDRESS_W, Pos.CENTER_LEFT), this.hostHead, this.stateHead, head("", ACTIONS_W, Pos.CENTER));
        header.getStyleClass().add("nx-dev-head");
        this.empty = styled("Sin dispositivos en este tramo", "nx-sub");
        this.empty.setPadding(new Insets(10, 8, 6, 8));
        Components.show(this.empty, false);
        this.node.getStyleClass().add("nx-dev-table");
        this.node.setMinWidth(0);
        this.node.getChildren().addAll(header, this.rows, this.empty);
        this.drag = new RowDrag(this.rows, this.node, this::commit, () -> {
            Runnable queued = this.pending;
            this.pending = null;
            if (queued != null) queued.run();
        });
        // COLUMNAS SEGUN EL ANCHO PROPIO: SIN HOST BAJO 860 px Y PILDORA DE ESTADO SOLO CON GLIFO BAJO 620 px
        this.node.widthProperty().addListener((observable, before, width) -> {
            if (width.doubleValue() <= 0) return;
            boolean wide = width.doubleValue() >= HOST_MIN_W, text = width.doubleValue() >= STATE_TEXT_MIN_W;
            if (wide == this.host && text == this.stateText) return;
            this.host = wide;
            this.stateText = text;
            Components.show(this.hostHead, wide);
            this.stateHead.setText(text ? "ESTADO" : "");
            size(this.stateHead, text ? STATE_W : STATE_ICON_W);
            for (final Row row: this.retained.values()) row.density();
        });
    }

    /** Nodo de la tabla: cabecera, filas y aviso de tramo vacío. */
    public VBox node() {
        return this.node;
    }

    /** Contenedor de las filas visibles en su orden. */
    public VBox rows() {
        return this.rows;
    }

    /** Sustituye las acciones de las filas. Con null sus controles quedan deshabilitados. */
    public void actions(Actions actions) {
        // LO QUE SE LEYO SIN ACCIONES NO TRAJO EL ORDEN GUARDADO: SE VUELVE A PEDIR
        if (this.actions == null) this.orders.clear();
        this.actions = actions;
        for (final Row row: this.retained.values()) row.enabled();
    }

    /** Muestra los equipos de una red: conserva el nodo de cada uno, aplica el orden guardado y rellena solo lo que cambió. */
    public void show(String segmentId, List<Entry> entries) {
        if (this.drag.active()) {
            this.pending = () -> this.show(segmentId, entries);
            return;
        }
        this.segment = segmentId;
        List<String> saved = this.orders.computeIfAbsent(segmentId, id -> this.actions == null ? List.of() : List.copyOf(this.actions.order(id)));
        Map<String, Integer> rank = new HashMap<>();
        for (int i = 0; i < saved.size(); i++) rank.putIfAbsent(saved.get(i), i);
        List<Row> shown = new ArrayList<>(entries.size());
        Set<Key> present = new HashSet<>();
        for (final Entry entry: entries) {
            Key key = new Key(segmentId, entry.device().ip(), entry.device().mac());
            if (!present.add(key)) continue;
            Row row = this.retained.computeIfAbsent(key, ignored -> new Row());
            row.fill(segmentId, entry);
            shown.add(row);
        }
        this.retained.keySet().removeIf(key -> key.segment().equals(segmentId) && !present.contains(key));
        // LO GUARDADO VA PRIMERO EN SU ORDEN Y LO NUEVO DESPUES POR IP
        shown.sort(Comparator.comparingInt((Row row) -> rank.getOrDefault(row.order, Integer.MAX_VALUE))
                .thenComparing(row -> row.entry.device().ip()));
        List<Node> nodes = new ArrayList<>(shown.size());
        for (final Row row: shown) nodes.add(row.node);
        if (!this.rows.getChildren().equals(nodes)) this.rows.getChildren().setAll(nodes);
        if (this.selected != null && !shown.contains(this.selected)) this.select(null);
        Components.show(this.empty, nodes.isEmpty());
    }

    /** Cambia el aviso que ocupa la tabla cuando la red no tiene equipos. */
    public void placeholder(String text) {
        this.empty.setText(text);
    }

    /** Olvida las filas y el orden en memoria de las redes que ya no existen. */
    public void retain(Set<String> segmentIds) {
        this.retained.keySet().removeIf(key -> !segmentIds.contains(key.segment()));
        this.orders.keySet().retainAll(segmentIds);
    }

    // EL ORDEN VISIBLE ES EL NUEVO ORDEN MANUAL DE LA RED: SE QUEDA EN MEMORIA Y SE ENTREGA PARA GUARDARLO
    private void commit() {
        List<String> keys = new ArrayList<>(this.rows.getChildren().size());
        for (final Node child: this.rows.getChildren()) if (child.getProperties().get(Row.class) instanceof Row row) keys.add(row.order);
        this.orders.put(this.segment, List.copyOf(keys));
        if (this.actions != null) this.actions.order(this.segment, List.copyOf(keys));
    }

    private void select(Row row) {
        if (this.selected == row) return;
        if (this.selected != null) this.selected.selected(false);
        this.selected = row;
        if (row != null) row.selected(true);
    }

    // CELDA DE CABECERA EN MAYUSCULAS (EL CSS DE JAVAFX NO TRANSFORMA TEXTO) CON EL ANCHO DE SU COLUMNA
    private static Label head(String text, double width, Pos align) {
        Label label = styled(text.toUpperCase(Locale.ROOT), "nx-table-head");
        label.setAlignment(align);
        label.setMaxWidth(Double.MAX_VALUE);
        if (width > 0) size(label, width);
        else label.setMinWidth(0);
        return label;
    }

    private static void size(Region region, double width) {
        region.setMinWidth(width);
        region.setPrefWidth(width);
        region.setMaxWidth(width);
    }

    // FILA DE UN EQUIPO: SUS CELDAS SON FIJAS Y fill SOLO REESCRIBE LO QUE MUESTRA EL EQUIPO
    private final class Row {
        private final HBox node = new HBox();
        private final Button kind = new Button();
        private final Label kindGlyph = glyph(I_DEVICES, 16);
        private final Label title = styled("", "nx-dev-title"), subtitle = styled("", "nx-dev-sub"), detail = styled("", "nx-dev-detail");
        private final Label pin = glyph(I_PIN, 10);
        private final VBox name = new VBox(1, this.title, this.subtitle, this.detail);
        private final VBox address = new VBox(1);
        private final StackPane host = new StackPane(), state = new StackPane();
        private final VerdictRow pill = verdictRow();
        private final Button ping = iconButton(I_HEART, "Ping", this::ping), more = iconButton(I_MORE, "Más acciones", this::more);
        private final ContextMenu menu = new ContextMenu();
        private final HBox controls = new HBox(8, this.ping, this.more);
        private Entry entry;
        private String connection = "", order = "", hostname = "", model = "";
        private DeviceKind shownKind = DeviceKind.GENERIC;

        Row() {
            this.node.getStyleClass().add("nx-dev-row");
            this.node.setFocusTraversable(true);
            this.node.getProperties().put(Row.class, this);
            Label grip = glyph(I_GRIP, 14);
            grip.getStyleClass().add("nx-dev-grip");
            grip.setAlignment(Pos.CENTER);
            size(grip, GRIP_W);
            tip(grip, "Arrastra para reordenar · Alt+↑/↓ con la fila elegida");
            this.kind.setId("device-kind");
            this.kind.getStyleClass().add("nx-dev-kind");
            this.kind.setGraphic(this.kindGlyph);
            this.kind.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
            size(this.kind, KIND_W);
            this.kind.setOnAction(event -> this.choose());
            this.title.setTextOverrun(OverrunStyle.ELLIPSIS);
            this.subtitle.setTextOverrun(OverrunStyle.ELLIPSIS);
            this.subtitle.setContentDisplay(ContentDisplay.RIGHT);
            this.subtitle.setGraphicTextGap(5);
            this.pin.getStyleClass().add("nx-dev-pin");
            tip(this.pin, "Tipo elegido por ti");
            this.detail.setWrapText(true);
            this.detail.setMinHeight(Region.USE_PREF_SIZE);
            Components.show(this.detail, false);
            for (final Label line: List.of(this.title, this.subtitle, this.detail)) {
                line.setMinWidth(0);
                line.setMaxWidth(Double.MAX_VALUE);
            }
            this.name.setMinWidth(0);
            this.name.getStyleClass().add("nx-dev-name");
            this.address.getStyleClass().add("nx-dev-address");
            this.host.getStyleClass().add("nx-dev-host");
            this.state.getStyleClass().add("nx-dev-state");
            this.name.setAlignment(Pos.CENTER_LEFT);
            HBox.setHgrow(this.name, Priority.ALWAYS);
            this.address.setAlignment(Pos.CENTER_LEFT);
            size(this.address, ADDRESS_W);
            this.host.setAlignment(Pos.CENTER_LEFT);
            size(this.host, HOST_W);
            this.state.setAlignment(Pos.CENTER);
            this.state.getChildren().add(this.pill.pill().node);
            this.ping.setId("device-ping");
            this.more.setId("device-more");
            for (final Button button: List.of(this.ping, this.more)) button.getStyleClass().add("nx-dev-action");
            this.more.setContextMenu(this.menu);
            this.controls.setAlignment(Pos.CENTER_RIGHT);
            size(this.controls, ACTIONS_W);
            this.node.getChildren().addAll(grip, this.kind, this.name, this.address, this.host, this.state, this.controls);
            DeviceTable.this.drag.attach(grip, this.node);
            // UN CLIC ELIGE LA FILA, ARRIBA Y ABAJO CAMBIAN DE FILA Y CON Alt MUEVEN LA ELEGIDA
            this.node.addEventHandler(MouseEvent.MOUSE_PRESSED, event -> {
                DeviceTable.this.select(this);
                // UN CONTROL DE LA FILA (BOTON O CELDA COPIABLE) CONSERVA SU PROPIO FOCO
                for (Node step = event.getTarget() instanceof Node target ? target : null; step != null && step != this.node; step = step.getParent())
                    if (step.isFocusTraversable()) return;
                this.node.requestFocus();
            });
            this.node.focusedProperty().addListener((observable, before, focused) -> {
                if (focused) DeviceTable.this.select(this);
            });
            this.node.addEventHandler(KeyEvent.KEY_PRESSED, event -> {
                if (event.getTarget() != this.node || event.getCode() != KeyCode.UP && event.getCode() != KeyCode.DOWN) return;
                event.consume();
                List<Node> children = DeviceTable.this.rows.getChildren();
                int at = children.indexOf(this.node), to = at + (event.getCode() == KeyCode.UP ? -1 : 1);
                if (at < 0 || to < 0 || to >= children.size() || DeviceTable.this.drag.active()) return;
                if (event.isAltDown()) {
                    children.remove(this.node);
                    children.add(to, this.node);
                    this.node.requestFocus();
                    DeviceTable.this.commit();
                } else children.get(to).requestFocus();
            });
            this.density();
            this.enabled();
        }

        // SOLO LO VISIBLE CAMBIA LA FILA: LOS TIEMPOS DE OBSERVACION DE CADA RONDA NO LA TOCAN
        void fill(String segmentId, Entry next) {
            Entry before = this.entry;
            if (before != null && segmentId.equals(this.connection) && visible(before.device(), next.device())
                    && before.wans().equals(next.wans()) && Objects.equals(before.conflict(), next.conflict())) return;
            this.entry = next;
            this.connection = segmentId;
            Device d = next.device();
            HostEvidence evidence = d.evidence();
            ServiceInfo services = evidence.services();
            this.order = DeviceOverrides.key(segmentId, d);
            // SIN TIPO DEL INVENTARIO LA FILA DEDUCE UNO CON TODO LO QUE SABE DEL EQUIPO
            DeviceKind kind = d.kind() != null ? d.kind() : DeviceKind.classify(d.vendor(), d.name() + ' ' + d.hostname() + ' '
                    + evidence.model() + ' ' + evidence.announcedName(), d.router(), evidence, services);
            this.shownKind = kind;
            this.kindGlyph.setText(glyphFor(kind));
            this.kind.pseudoClassStateChanged(QUIET, d.presence() != Device.Presence.OBSERVED);
            tip(this.kind, "Tipo: " + kind.label() + (evidence.chosen() ? " (elegido por ti)" : "") + "\nClic para cambiarlo");
            // UNA IMPRESORA SE NOMBRA POR SU ANUNCIO O SU MODELO, UN MOVIL POR EL NOMBRE QUE EL MISMO ANUNCIA O SU MODELO.
            // EL RESTO POR SU FABRICANTE, SU HOST O SU IP
            String model = !services.model().isBlank() ? services.model() : evidence.model();
            String shown = kind == DeviceKind.PRINTER && !services.name().isBlank() ? services.name()
                    : kind == DeviceKind.PRINTER && !model.isBlank() ? model
                    : kind.mobile() && !evidence.announcedName().isBlank() ? evidence.announcedName()
                    : kind.mobile() && !model.isBlank() ? model
                    : !d.vendor().isBlank() ? d.vendor() : !d.hostname().isBlank() ? d.hostname() : d.ip().text();
            this.title.setText(shown);
            this.model = model.equals(shown) ? "" : model;
            this.hostname = d.hostname().equals(shown) ? "" : d.hostname();
            this.subtitle.setGraphic(evidence.chosen() ? this.pin : null);
            // DIRECCIONES: LA PRINCIPAL SOBRE LAS IP PUBLICAS VALIDADAS (SOLO EN SU ROUTER) Y LA MAC. LAS IPV6 VAN EN UNA ETIQUETA
            List<Ip> global = d.v6(true), local = d.v6(false);
            List<Ip> extra = new ArrayList<>(global);
            extra.addAll(local);
            extra.removeIf(ip -> ip.same(d.ip()));
            Label primary = copyCell(d.ip().text(), SCALE_LABEL, Tone.TEXT);
            primary.getStyleClass().add("nx-dev-ip");
            primary.setMinWidth(0);
            primary.setTextOverrun(OverrunStyle.ELLIPSIS);
            HBox first = new HBox(6, primary);
            first.setAlignment(Pos.CENTER_LEFT);
            first.setMinWidth(0);
            String v6 = (global.isEmpty() ? "" : "IPv6 pública: " + global.stream().map(Ip::text).collect(Collectors.joining(", ")))
                    + (!global.isEmpty() && !local.isEmpty() ? "\n" : "")
                    + (local.isEmpty() ? "" : "IPv6 local: " + local.stream().map(Ip::text).collect(Collectors.joining(", ")));
            if (!extra.isEmpty()) {
                Label tag = copyCell("IPv6", extra.getFirst().text(), v6, SCALE_MICRO, Tone.INFO);
                tag.getStyleClass().add("nx-dev-v6");
                tag.setMinWidth(Region.USE_PREF_SIZE);
                first.getChildren().add(tag);
            }
            List<Node> lines = new ArrayList<>(List.of(first));
            for (final Wan wan: next.wans()) {
                Label exit = copyCell(wan.publicIp().text(), wan.publicIp().text(),
                        "IP pública validada por la ruta privada " + wan.hop(), SCALE_TAG, Tone.SOFT);
                exit.setGraphic(icon(I_GLOBE, 10, Tone.SUBTLE));
                lines.add(exit);
            }
            Mac mac = d.mac();
            lines.add(mac == null ? colored("Sin MAC", SCALE_TAG, Tone.SUBTLE) : copyCell(mac.text(), SCALE_TAG, Tone.MUTED));
            this.address.getChildren().setAll(lines);
            Label hostCell = d.hostname().isBlank() ? colored("-", SCALE_LABEL, Tone.SUBTLE) : copyCell(d.hostname(), SCALE_LABEL, Tone.SOFT);
            hostCell.setMinWidth(0);
            hostCell.setTextOverrun(OverrunStyle.ELLIPSIS);
            this.host.getChildren().setAll(hostCell);
            // ESTADO: UN CONFLICTO DE IP CONOCIDO PESA MAS QUE LA PRESENCIA
            LanAnomalies.IpConflict conflict = next.conflict();
            String status = switch (d.presence()) {
                case UNRESPONSIVE -> "Sin respuesta";
                case PENDING -> "Pendiente";
                case OBSERVED -> "Conectado";
            };
            if (conflict != null) updateVerdict(this.pill, conflict.level() == LanAnomalies.Level.DANGER ? State.BAD : State.AMBER,
                    "Conflicto IP", "Conflicto IP: " + conflict.evidence() + (conflict.macs().isEmpty() ? ""
                            : "\nMAC: " + conflict.macs().stream().map(Mac::text).collect(Collectors.joining(", "))));
            else updateVerdict(this.pill, switch (d.presence()) {
                case UNRESPONSIVE -> State.AMBER;
                case PENDING -> State.NEUTRAL;
                case OBSERVED -> State.GOOD;
            }, status, "Estado: " + status);
            // LA LINEA DE EVIDENCIA Y LAS IPV6 SE DESPLIEGAN BAJO EL NOMBRE AL ELEGIR LA FILA
            String label = evidence.label();
            this.detail.setText(String.join("\n", Stream.of(label, v6).filter(text -> !text.isBlank()).toList()));
            tip(this.name, shown + "\n" + kind.label() + (this.model.isEmpty() ? "" : " · " + this.model)
                    + (d.hostname().isBlank() ? "" : "\nHost: " + d.hostname()) + (label.isBlank() ? "" : "\n" + label));
            this.menu();
            this.density();
            this.selected(DeviceTable.this.selected == this);
        }

        // SIN SU COLUMNA EL HOST PASA A LA LINEA SECUNDARIA Y EN TABLAS ESTRECHAS LA PILDORA SOLO MUESTRA SU GLIFO
        void density() {
            boolean wide = DeviceTable.this.host;
            Components.show(this.host, wide);
            String line = this.shownKind.label() + (this.model.isEmpty() ? "" : " · " + this.model)
                    + (wide || this.hostname.isEmpty() ? "" : " · " + this.hostname);
            this.subtitle.setText(line);
            Components.show(this.pill.value(), DeviceTable.this.stateText);
            size(this.state, DeviceTable.this.stateText ? STATE_W : STATE_ICON_W);
        }

        void enabled() {
            boolean off = DeviceTable.this.actions == null;
            this.controls.setDisable(off);
            this.kind.setDisable(off);
        }

        void selected(boolean on) {
            this.node.pseudoClassStateChanged(SELECTED, on);
            Components.show(this.detail, on && !this.detail.getText().isBlank());
        }

        private void choose() {
            Actions current = DeviceTable.this.actions;
            Entry shown = this.entry;
            if (current == null || shown == null) return;
            String network = this.connection;
            KindPicker.show(this.kind, this.shownKind, shown.device().evidence().chosen(),
                    chosen -> current.kind(network, shown.device(), chosen));
        }

        // PING: LA IPV4 Y LUEGO SUS IPV6 PUBLICAS Y LOCALES SIN REPETIR. UNA SOLA DIRECCION SE PRUEBA DIRECTO
        private void ping() {
            Actions current = DeviceTable.this.actions;
            Entry shown = this.entry;
            if (current == null || shown == null) return;
            Device d = shown.device();
            List<Ip> addresses = new ArrayList<>();
            if (!d.ip().v6()) addresses.add(d.ip());
            for (final Ip address: d.v6(true)) if (!addresses.contains(address)) addresses.add(address);
            for (final Ip address: d.v6(false)) if (!addresses.contains(address)) addresses.add(address);
            if (addresses.isEmpty()) addresses.add(d.ip());
            String network = this.connection;
            if (addresses.size() == 1) {
                current.ping(network, d, addresses.getFirst());
                return;
            }
            ContextMenu choices = new ContextMenu();
            for (final Ip address: addresses) {
                MenuItem item = new MenuItem((address.v6() ? "IPv6 · " : "IPv4 · ") + address.text());
                item.setOnAction(event -> current.ping(network, d, address));
                choices.getItems().add(item);
            }
            if (this.ping.getScene() != null && this.ping.getScene().getWindow() != null) choices.show(this.ping, Side.BOTTOM, 0, 0);
        }

        private void more() {
            if (this.more.getScene() != null && this.more.getScene().getWindow() != null) this.menu.show(this.more, Side.BOTTOM, 0, 0);
        }

        // MENU DE MAS ACCIONES: PORTALES (EL ROUTER IPV4 SIN PORTALES USA http://<ip>/), WAKE-ON-LAN, PUERTOS Y TIPO
        private void menu() {
            Device d = this.entry.device();
            List<String> portals = d.evidence().services().portals();
            if (portals.isEmpty() && this.shownKind == DeviceKind.ROUTER && !d.ip().v6()) portals = List.of(ServiceProbe.portal(d.ip(), 80));
            List<MenuItem> items = new ArrayList<>();
            for (final String portal: portals) {
                MenuItem item = new MenuItem(portals.size() == 1 ? "Abrir portal" : "Abrir " + portal, icon(I_GLOBE, 13, Tone.MUTED));
                if (items.isEmpty()) item.setId("device-portal");
                item.setOnAction(event -> this.act(actions -> actions.portal(this.connection, d, portal)));
                items.add(item);
            }
            MenuItem wake = new MenuItem("Wake-on-LAN", icon(I_POWER, 13, Tone.MUTED));
            wake.setId("device-wake");
            wake.setOnAction(event -> this.act(actions -> actions.wake(this.connection, d)));
            MenuItem scan = new MenuItem("Escanear puertos", icon(I_PORTS, 13, Tone.MUTED));
            scan.setId("device-scan");
            scan.setOnAction(event -> this.act(actions -> actions.scan(this.connection, d)));
            MenuItem type = new MenuItem("Cambiar tipo…", icon(glyphFor(this.shownKind), 13, Tone.MUTED));
            type.setId("device-type");
            type.setOnAction(event -> this.choose());
            items.addAll(List.of(wake, scan, new SeparatorMenuItem(), type));
            this.menu.getItems().setAll(items);
        }

        private void act(Consumer<Actions> action) {
            Actions current = DeviceTable.this.actions;
            if (current != null) action.accept(current);
        }
    }

    // UTILITY

    // MISMO EQUIPO A LA VISTA: TODO SALVO LOS TIEMPOS DE OBSERVACION
    private static boolean visible(Device a, Device b) {
        return a.ip().equals(b.ip()) && Objects.equals(a.mac(), b.mac()) && a.router() == b.router()
                && a.addresses().equals(b.addresses()) && a.name().equals(b.name()) && a.kind() == b.kind()
                && a.hostname().equals(b.hostname()) && a.vendor().equals(b.vendor()) && a.evidence().equals(b.evidence())
                && a.presence() == b.presence();
    }

    /**
     * Equipo de una fila con las WAN cuya ruta privada es él y el conflicto de IP que Windows le detectó.
     *
     * @param device equipo del inventario
     * @param wans WAN validadas por este equipo, con su IP pública anotada bajo su dirección
     * @param conflict conflicto de IP conocido o null
     */
    public record Entry(Device device, List<Wan> wans, LanAnomalies.IpConflict conflict) {
        /** Valida el equipo y copia las WAN. */
        public Entry {
            Objects.requireNonNull(device);
            wans = wans == null ? List.of() : List.copyOf(wans);
        }
    }

    private record Key(String segment, Ip ip, Mac mac) {}

    /** Acciones de una fila, donde connection es el id de la red del equipo. La tabla nunca ejecuta red. */
    public interface Actions {
        /** Abre el portal web del equipo. */
        void portal(String connection, Device device, String url);

        /** Hace ping a una dirección del equipo por su conexión. */
        void ping(String connection, Device device, Ip address);

        /** Envía Wake-on-LAN al equipo. */
        void wake(String connection, Device device);

        /** Escanea los puertos del equipo. */
        void scan(String connection, Device device);

        /** Guarda el tipo elegido por el usuario o, con null, vuelve al automático. */
        default void kind(String connection, Device device, DeviceKind kind) {}

        /** Devuelve el orden manual guardado de las claves de equipo de la red. */
        default List<String> order(String connection) {
            return List.of();
        }

        /** Guarda el orden manual de las claves de equipo de la red. */
        default void order(String connection, List<String> keys) {}
    }
}
