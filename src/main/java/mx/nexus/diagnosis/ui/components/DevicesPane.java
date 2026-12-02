package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javafx.css.PseudoClass;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Line;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Tarjeta Conexiones, rutas y dispositivos: el croquis de rutas que cuelga de esta PC y la tabla de dispositivos del tramo
 * elegido. La selección pertenece a la ruta estable, nunca a su CIDR ni a su posición en el árbol.
 */
public final class DevicesPane {
    private static final PseudoClass ACTIVE = PseudoClass.getPseudoClass("active");
    private static final String PLACEHOLDER_ID = "Buscando…", PC_ID = "pc";

    private final VBox card;
    private final Label count = tag("0 conectados", "nx-tag-neutral");
    private final VBox topology;
    private final SubnetTab origin;
    private final DeviceTable table = new DeviceTable(null);
    private final Map<String, SubnetTab> tabs = new HashMap<>();
    private List<Segment> subnets = new ArrayList<>();
    private List<TopologyLink> rendered = List.of();
    private List<LanAnomalies.IpConflict> conflicts = List.of();
    private String selected = PLACEHOLDER_ID;

    /** Arma la tarjeta con el origen "Esta PC" y el tramo provisional mientras se explora la red. */
    public DevicesPane() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-devices.fxml");
        this.topology = view.node("topology");
        ScrollPane scroll = view.node("topologyScroll");
        // ORIGEN DEL ESQUEMA: EL PROPIO EQUIPO NO SE SELECCIONA NI RECIBE FOCO, SOLO ANCLA LAS RUTAS
        FxmlView pc = new FxmlView("/ui/components/topology-tab.fxml");
        HBox node = pc.root();
        node.setId("topology-origin");
        node.getStyleClass().add("nx-subnet-tab-origin");
        node.setUserData(PC_ID);
        node.setFocusTraversable(false);
        node.setMouseTransparent(true);
        node.setAccessibleText("Esta PC");
        Label glyph = glyph(I_PC, 18);
        pc.<StackPane>node("icon").getChildren().add(glyph);
        this.origin = new SubnetTab(node, pc.node("title"), pc.node("detail"), pc.node("count"), glyph);
        this.origin.title().setText("Esta PC");
        show(this.origin.count(), false);
        this.topology.layoutBoundsProperty().addListener((observable, before, bounds) ->
                scroll.setPrefViewportHeight(Math.clamp(bounds.getHeight() + 12, 76, 350)));
        VBox body = view.root();
        body.getChildren().add(this.table.node());
        this.card = info(card(body, I_DEVICES, "Conexiones, rutas y dispositivos", null, this.count),
                "Rutas desde esta PC hacia cada red. Elige un tramo para ver sus dispositivos. Toca el icono de un equipo para"
                        + " cambiar su tipo y arrastra el asa para ordenarlos.");
        this.subnets(List.of());
    }

    /** Nodo de la tarjeta. */
    public VBox node() {
        return this.card;
    }

    /** Tabla de dispositivos del tramo elegido. */
    public DeviceTable table() {
        return this.table;
    }

    /** Filas visibles de la tabla. */
    public VBox rows() {
        return this.table.rows();
    }

    /** Fija las acciones de las filas (ping, portal, Wake-on-LAN, puertos, tipo y orden). */
    public void actions(DeviceTable.Actions actions) {
        this.table.actions(actions);
    }

    /** Aplica una foto de red: nombra el origen con el host de esta PC y publica sus tramos. */
    public void network(Computer snapshot) {
        // EL PROPIO EQUIPO ES LA FILA DE LA LAN PRINCIPAL QUE LLEVA LA MAC DE SU ADAPTADOR
        String host = "";
        for (final Computer.Link link: snapshot.adapters()) for (final Segment network: link.networks())
            if (network.kind() == Segment.Kind.PRIMARY_DHCP && link.adapter().mac() != null)
                for (final Device device: network.devices()) if (link.adapter().mac().equals(device.mac())) host = device.hostname();
        this.origin.detail().setText(host);
        this.subnets(snapshot.adapters().stream().flatMap(adapter -> adapter.networks().stream()).toList());
    }

    /** Publica los tramos de la red. Sin tramos muestra uno provisional que cuelga de esta PC. */
    public void subnets(List<Segment> list) {
        this.subnets = list.isEmpty() ? new ArrayList<>(List.of(new Segment(PLACEHOLDER_ID, "", null,
                this.rendered.isEmpty() ? "Explorando la red local" : "Sin redes activas", Segment.Kind.PRIMARY_DHCP,
                Segment.Layout.CHAIN, 0, List.of(), "", PLACEHOLDER_ID))) : new ArrayList<>(list);
        this.subnets.sort(Comparator.comparingInt(Segment::order).thenComparing(Segment::id));
        Set<String> present = new HashSet<>();
        for (final Segment subnet: this.subnets) present.add(subnet.id());
        this.table.retain(present);
        int index = this.indexOf(this.selected);
        if (index < 0 || this.subnets.get(index).kind() == Segment.Kind.TRANSIT)
            this.selected = this.subnets.stream().filter(subnet -> subnet.kind() != Segment.Kind.TRANSIT)
                    .map(Segment::id).findFirst().orElse("");
        this.renderTopology();
        this.showSubnet();
    }

    /** Devuelve el id del tramo elegido. */
    public String selected() {
        return this.selected;
    }

    /** Elige un tramo por su id. Los tramos de tránsito no se eligen. */
    public void select(String id) {
        int index = this.indexOf(id);
        if (index < 0 || this.subnets.get(index).kind() == Segment.Kind.TRANSIT) return;
        this.selected = id;
        this.renderTopology();
        this.showSubnet();
    }

    /** Aplica los conflictos de IP que detectó la vigilancia de la LAN a las filas de su interfaz. */
    public void conflicts(List<LanAnomalies.IpConflict> list) {
        List<LanAnomalies.IpConflict> next = list == null ? List.of() : List.copyOf(list);
        if (next.equals(this.conflicts)) return;
        this.conflicts = next;
        this.showSubnet();
    }

    private int indexOf(String id) {
        for (int i = 0; i < this.subnets.size(); i++) if (this.subnets.get(i).id().equals(id)) return i;
        return -1;
    }

    private void renderTopology() {
        Map<String, Segment> indexed = new LinkedHashMap<>();
        List<TopologyLink> links = new ArrayList<>();
        for (final Segment subnet: this.subnets) {
            indexed.put(subnet.id(), subnet);
            links.add(new TopologyLink(subnet.id(), subnet.parentId(), subnet.layout(), subnet.order(),
                    subnet.kind() == Segment.Kind.TRANSIT ? subnet.label() : ""));
            if (subnet.kind() == Segment.Kind.TRANSIT) {
                this.tabs.remove(subnet.id());
                continue;
            }
            SubnetTab tab = this.tabs.computeIfAbsent(subnet.id(), id -> {
                FxmlView view = new FxmlView("/ui/components/topology-tab.fxml");
                HBox node = view.root();
                Label glyph = glyph(kindGlyph(subnet.kind()), 18);
                view.<StackPane>node("icon").getChildren().add(glyph);
                node.setUserData(id);
                node.setOnMouseClicked(event -> this.select(id));
                node.setOnKeyPressed(event -> {
                    if (event.getCode() == KeyCode.ENTER || event.getCode() == KeyCode.SPACE) {
                        this.select(id);
                        event.consume();
                    }
                });
                return new SubnetTab(node, view.node("title"), view.node("detail"), view.node("count"), glyph);
            });
            boolean active = subnet.id().equals(this.selected);
            // CADA WAN DE LA RAMA SE ANOTA COMO SU RUTA PRIVADA Y LA IP PUBLICA QUE VALIDO, NUNCA COMO UN NODO PROPIO
            StringBuilder detail = new StringBuilder(subnet.detail());
            for (final Wan wan: subnet.wans()) detail.append(detail.isEmpty() ? "" : "\n").append(wan.hop()).append(" → ").append(wan.publicIp());
            tab.title().setText(subnet.label());
            tab.detail().setText(detail.toString());
            tab.count().setText(Integer.toString(subnet.devices().size()));
            tab.glyph().setText(kindGlyph(subnet.kind()));
            tab.node().pseudoClassStateChanged(ACTIVE, active);
            tab.node().setAccessibleText(subnet.label() + " · " + detail);
            tab.node().setAccessibleHelp(subnet.coverage());
        }
        this.tabs.keySet().retainAll(indexed.keySet());
        if (this.rendered.equals(links)) return;
        this.rendered = List.copyOf(links);
        // CADA RAIZ (Y CADA TRAMO CUYO PADRE YA NO EXISTE) CUELGA DEL PROPIO EQUIPO
        Map<String, List<Segment>> children = new LinkedHashMap<>();
        for (final Segment subnet: this.subnets) {
            String parent = indexed.containsKey(subnet.parentId()) ? subnet.parentId() : PC_ID;
            children.computeIfAbsent(parent, ignored -> new ArrayList<>()).add(subnet);
        }
        this.topology.getChildren().setAll(this.path(PC_ID, indexed, children, new HashSet<>()));
    }

    // LOS HIJOS DE UN MISMO ROUTER COMPARTEN COLUMNA Y CADA RAMA PUEDE CONTINUAR HORIZONTALMENTE POR SU PROPIA RUTA
    private HBox path(String id, Map<String, Segment> indexed, Map<String, List<Segment>> children, Set<String> visited) {
        HBox path = new HBox(8);
        path.setAlignment(Pos.TOP_LEFT);
        path.setUserData(id);
        path.getStyleClass().add("nx-topology-path");
        if (!visited.add(id)) return path;
        Segment first = indexed.get(id);
        Node head;
        if (first == null) head = this.origin.node();
        else if (first.kind() == Segment.Kind.TRANSIT) {
            Label gap = colored(first.label(), SCALE_VALUE, Tone.MUTED);
            gap.getStyleClass().add("nx-topology-transit");
            gap.setMinSize(36, 46);
            gap.setAlignment(Pos.CENTER);
            gap.setMouseTransparent(true);
            gap.setFocusTraversable(false);
            head = gap;
        } else head = this.tabs.get(id).node();
        VBox column = new VBox(head);
        column.setUserData(id);
        column.getStyleClass().add("nx-topology-column");
        path.getChildren().add(column);
        VBox routes = new VBox(7);
        routes.setUserData(id);
        routes.getStyleClass().add("nx-route-branches");
        List<Segment> following = new ArrayList<>(children.getOrDefault(id, List.of()).stream()
                .sorted(Comparator.comparingInt(subnet -> subnet.layout() == Segment.Layout.CHAIN ? 0 : 1)).toList());
        // UN CICLO DE PADRES NUNCA ALCANZA EL ORIGEN: SUS TRAMOS SIN VISITAR TAMBIEN CUELGAN DEL EQUIPO
        if (first == null) following.addAll(this.subnets);
        for (final Segment child: following) {
            if (visited.contains(child.id())) continue;
            HBox branch = new HBox(8, link(), this.path(child.id(), indexed, children, visited));
            branch.setAlignment(Pos.TOP_LEFT);
            routes.getChildren().add(branch);
        }
        if (!routes.getChildren().isEmpty()) {
            StackPane fork = new StackPane(routes);
            fork.setAlignment(Pos.TOP_LEFT);
            if (routes.getChildren().size() > 1) {
                Line spine = new Line(10, 23, 10, 23);
                spine.getStyleClass().addAll("nx-topology-edge", "nx-topology-spine");
                spine.setManaged(false);
                spine.setMouseTransparent(true);
                spine.endYProperty().bind(routes.getChildren().getLast().layoutYProperty().add(23));
                fork.getChildren().addFirst(spine);
            }
            path.getChildren().add(fork);
        }
        return path;
    }

    // FILAS DEL TRAMO ELEGIDO: LA IP PUBLICA SE ANOTA EN EL ROUTER DE SU RAMA PRIVADA Y NUNCA CREA UNA FILA NI UN NODO PROPIO
    private void showSubnet() {
        int index = this.indexOf(this.selected);
        if (index < 0) return;
        Segment segment = this.subnets.get(index);
        int online = 0, ifIndex = segment.interfaceIndex();
        List<DeviceTable.Entry> entries = new ArrayList<>(segment.devices().size());
        for (final Device device: segment.devices()) {
            if (device.presence() == Device.Presence.OBSERVED) online++;
            LanAnomalies.IpConflict conflict = null;
            for (final LanAnomalies.IpConflict known: this.conflicts)
                if (known.ifIndex() == ifIndex && device.ip().same(known.ip())
                        && (known.level() == LanAnomalies.Level.DANGER || known.level() == LanAnomalies.Level.WARNING)) conflict = known;
            entries.add(new DeviceTable.Entry(device, segment.wans().stream().filter(wan -> device.ip().same(wan.hop())).toList(), conflict));
        }
        boolean upstream = segment.kind() == Segment.Kind.UPSTREAM_ROUTER || segment.kind() == Segment.Kind.ONT || segment.kind() == Segment.Kind.WAN;
        this.count.setText(online + (upstream ? " observados" : " conectados"));
        this.table.placeholder(segment.id().equals(PLACEHOLDER_ID) ? "Buscando dispositivos…" : "Sin dispositivos en este tramo");
        this.table.show(segment.id(), entries);
    }

    // UTILITY

    // CONECTOR TIPO NODO/CADENA ENTRE PESTAÑAS DE LA JERARQUIA (IZQUIERDA A DERECHA)
    private static Node link() {
        Line segment = new Line(0, 0, 16, 0);
        segment.getStyleClass().add("nx-topology-edge");
        Circle node = new Circle(3);
        node.getStyleClass().add("nx-topology-junction");
        StackPane link = new StackPane(segment, node);
        link.setMinWidth(20);
        link.setMinHeight(46);
        link.setPrefHeight(46);
        link.setMaxHeight(46);
        return link;
    }

    private static String kindGlyph(Segment.Kind kind) {
        return switch (kind) {
            case PRIMARY_DHCP, LAN -> I_NETWORK;
            case ONT, SECONDARY_ROUTER, UPSTREAM_ROUTER, WAN, TRANSIT -> I_ROUTE;
            case VPN -> I_STREAM;
        };
    }

    private record SubnetTab(HBox node, Label title, Label detail, Label count, Label glyph) {}

    private record TopologyLink(String id, String parentId, Segment.Layout layout, int order, String transit) {}
}
