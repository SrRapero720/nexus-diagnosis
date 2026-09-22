package com.nexus.diagnosis.ui.screens;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.BufferbloatResult;
import com.nexus.diagnosis.data.DnsHealth;
import com.nexus.diagnosis.data.HostEvidence;
import com.nexus.diagnosis.data.ServiceInfo;
import com.nexus.diagnosis.data.TopologyUpstream;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.net.DevicePresence;
import com.nexus.diagnosis.net.DeviceKind;
import com.nexus.diagnosis.net.MultiWan;
import com.nexus.diagnosis.net.ServiceProbe;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.report.DnsVerdict;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.ui.components.Components;
import com.nexus.diagnosis.ui.components.FxmlView;
import com.nexus.diagnosis.ui.components.InterferencePane;
import com.nexus.diagnosis.ui.components.LatencyChart;
import com.nexus.diagnosis.ui.components.NetworkPathPane;
import com.nexus.diagnosis.ui.components.SpeedGauge;
import java.util.*;
import java.util.function.Consumer;
import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.MenuItem;
import javafx.geometry.Side;
import javafx.css.PseudoClass;
import javafx.geometry.Bounds;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.scene.input.KeyCode;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Line;
import javafx.util.Duration;

import static com.nexus.diagnosis.ui.components.Components.*;

// VISTA PRINCIPAL: IDENTIDAD DE RED, PRUEBAS Y DISPOSITIVOS; CONSTRUYE EL ÁRBOL UNA VEZ.
// EL CONTROLADOR ACTUALIZA LOS NODOS MUTABLES CON DATOS EN VIVO.
public final class DashboardScreen {
    private static final PseudoClass ACTIVE = PseudoClass.getPseudoClass("active");
    private static final PseudoClass UPLOAD = PseudoClass.getPseudoClass("upload");
    private static final PseudoClass WARN = PseudoClass.getPseudoClass("warn");

    // ESQUEMA DE COLUMNAS POR TABLA: UN SOLO ARRAY ALIMENTA EL ENCABEZADO Y CADA FILA, SIN DERIVA DE ANCHOS
    private static final Components.TableColumnSpec[] DEVICE_COLS = {
            new Components.TableColumnSpec("", 36, Pos.CENTER, false),
            new Components.TableColumnSpec("Dispositivo", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Host", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Fabricante", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("IPv4", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("IPv6 (pública / local)", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("MAC", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Estado", 104, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("Acciones", 184, Pos.CENTER, false)
    };
    private static final Components.TableColumnSpec[] DNS_COLS = {
            new Components.TableColumnSpec("Servidor", 0, Pos.CENTER_LEFT, true),
            new Components.TableColumnSpec("IP", 150, Pos.CENTER_LEFT, false),
            new Components.TableColumnSpec("Latencia", 70, Pos.CENTER_RIGHT, false),
            new Components.TableColumnSpec("Latencia (DNSSEC)", 90, Pos.CENTER_RIGHT, false),
            new Components.TableColumnSpec("DoH", 46, Pos.CENTER, false),
            new Components.TableColumnSpec("DoT", 46, Pos.CENTER, false),
            new Components.TableColumnSpec("DNSSEC", 64, Pos.CENTER, false),
            new Components.TableColumnSpec("Canal", 52, Pos.CENTER, false),
            new Components.TableColumnSpec("Estado", 58, Pos.CENTER, false)
    };

    private final ScrollPane scroll;
    private final VBox content;
    private final NetworkPathPane path;
    private final InterferencePane itf;

    // RESUMEN GENERAL: RETIENE EL ULTIMO ESTADO MEDIDO POR DOMINIO Y APUNTA AL BLOQUE QUE EXPLICA CADA AVISO
    private final Map<String, Notice> notices = new LinkedHashMap<>();
    private StackPane overviewIcon;
    private HBox overviewCard, overviewWarnings;
    private Label overviewGlyph, overviewKicker, overviewState;
    private boolean overviewCompact;
    private final Map<String, Button> overviewButtons = new HashMap<>();

    // GRAFICAS Y CONTENEDORES DINAMICOS
    public final LatencyChart pingChart = new LatencyChart();
    public StackPane gaugeBox;
    public final SpeedGauge gauge = new SpeedGauge();
    public VBox traceHops;
    public VBox dnsRows;
    public VBox deviceRows;
    public Button traceRefresh, bwRefresh, bwCancel;

    // ETIQUETAS MUTABLES (LAS ACTUALIZA LA LOGICA REAL)
    // SALTOS DE TRACEROUTE YA PINTADOS: PERMITE AÑADIR INCREMENTALMENTE EN VEZ DE RECONSTRUIR TODA LA LISTA
    private int traceRendered;
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter, bwReposo, bwP95, bwGrade;
    private Label deviceCount, deviceCoverage;
    // LATENCIA Y ESTADO DNS EMPAREJADOS POR IP DE RESOLVER: UN BARRIDO TARDIO NUNCA ESCRIBE EN LA FILA EQUIVOCADA
    private final Map<String, Label> dnsMs = new LinkedHashMap<>();
    private final Map<String, Label> dnsDnssecMs = new LinkedHashMap<>();
    private final Map<String, Components.StatePill> dnsState = new LinkedHashMap<>();
    private final Map<String, DnsStatus> resolverStates = new LinkedHashMap<>();
    private State dnsSecurityState = State.NEUTRAL;
    private boolean dnsSecurityMeasured;
    // PILDORAS DE SEGURIDAD DNS POR FILA, EMPAREJADAS POR IP DE RESOLVER
    private final Map<String, RowPills> dnsRowPills = new LinkedHashMap<>();

    // GRIDS QUE SE REFLUYEN SEGUN EL ANCHO (RESPONSIVE) Y SU ULTIMO BUCKET DE COLUMNAS CALCULADO
    private GridPane mosaicGrid;
    private int mosaicBucket = -1;
    private VBox cardPing, cardBw, cardTrace, cardDns;

    // SUBREDES DESCUBIERTAS: PESTAÑAS CLICABLES, CADA UNA CON SUS DISPOSITIVOS
    private VBox topologyRoots;
    private ScrollPane topologyScroll;
    private boolean topologyBatch;
    private Label topologyCaption;
    private List<Subnet> subnets = new ArrayList<>();
    // BARRIDOS CONSECUTIVOS SIN RESPUESTA POR "id|ip"; SOLO HILO FX, IGUAL QUE subnets
    private final Map<String, DevicePresence> presence = new HashMap<>();
    private static final int MAX_SUBNET_MISSES = 2;
    private final Map<String, Integer> subnetMisses = new HashMap<>();
    private String selectedSubnetId = PLACEHOLDER_ID;
    private static final String PLACEHOLDER_ID = "Buscando…";
    private DeviceActions deviceActions;
    private final Map<DeviceKey, DeviceNode> deviceNodes = new HashMap<>();
    private List<TopologyLink> renderedTree = List.of();
    private final Map<String, SubnetTab> subnetTabs = new HashMap<>();
    private List<Settings.Resolver> configuredResolvers = List.of();

    // CUERPO: EL FXML DECLARA LA COMPOSICION Y EL CONTROLADOR SOLO CONECTA DATOS Y ACCIONES.
    public DashboardScreen() {
        FxmlView view = new FxmlView("/ui/screens/dashboard.fxml");
        scroll = view.root();
        content = view.node("content");
        mosaicGrid = view.node("tests");
        overviewBanner();
        path = new NetworkPathPane(this::updateNotice);
        itf = new InterferencePane(this::updateNotice);
        mosaic();
        content.getChildren().addFirst(path.adaptersNode());
        content.getChildren().addAll(path.node(), itf.node(), devicesCard());
        scroll.viewportBoundsProperty().addListener((observable, previous, bounds) -> {
            double width = bounds.getWidth();
            reflowMosaic(width);
            path.reflow(width);
            itf.reflow(width);
        });
    }

    public void close() {
        gauge.close();
    }

    public Node node() {
        return scroll;
    }

    public Node overviewNode() {
        return overviewCard;
    }

    public void setOverviewCompact(boolean compact) {
        overviewCompact = compact;
        overviewKicker.setVisible(!compact);
        overviewKicker.setManaged(!compact);
        overviewWarnings.setVisible(!compact);
        overviewWarnings.setManaged(!compact);
    }

    public NetworkPathPane path() {
        return path;
    }

    public InterferencePane itf() {
        return itf;
    }

    public void setIpEditAction(Consumer<AdapterFacts.Nic> action) {
        path.setIpEditAction(action);
    }

    public void setAdapterActions(Consumer<AdapterFacts.Nic> settings, Consumer<AdapterFacts.Nic> report) {
        path.setAdapterActions(settings, report);
    }

    public void setDeviceActions(DeviceActions actions) {
        deviceActions = actions;
    }

    // ===================== ESTADO GENERAL =====================

    // CABECERA: ESTADO GLOBAL Y AVISOS QUE REVELAN SU BLOQUE DE ORIGEN.
    private HBox overviewBanner() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-overview.fxml");
        overviewCard = view.root();
        overviewIcon = view.node("icon");
        overviewGlyph = Components.glyph(I_WARN, 18);
        overviewIcon.getChildren().add(overviewGlyph);
        overviewKicker = view.node("kicker");
        overviewState = view.node("state");
        overviewWarnings = view.node("warnings");
        Components.boxState(overviewCard, State.NEUTRAL);
        return overviewCard;
    }

    private void updateNotice(String id, String title, State state, boolean measured, Node target, Runnable reveal) {
        notices.put(id, new Notice(id, title, state, measured, target, reveal));
        List<Notice> problems = notices.values().stream()
                .filter(n -> n.measured() && (n.state() == State.BAD || n.state() == State.AMBER))
                .sorted((a, b) -> {
                    int bySeverity = Integer.compare(severity(b.state()), severity(a.state()));
                    return bySeverity != 0 ? bySeverity : Integer.compare(priority(a.id()), priority(b.id()));
                })
                .toList();
        overviewIcon.getStyleClass().removeAll("nx-overview-good", "nx-overview-warn", "nx-overview-bad",
                "nx-overview-neutral");
        if (!problems.isEmpty()) {
            boolean bad = problems.stream().anyMatch(n -> n.state() == State.BAD);
            Components.boxState(overviewCard, bad ? State.BAD : State.AMBER);
            overviewIcon.getStyleClass().add(bad ? "nx-overview-bad" : "nx-overview-warn");
            overviewGlyph.setText(bad ? I_X_C : I_WARN);
            overviewState.setText(problems.size() + (problems.size() == 1 ? " aviso" : " avisos"));
            int visible = Math.min(2, problems.size());
            List<Node> buttons = new ArrayList<>(visible + 1);
            for (int i = 0; i < visible; i++) buttons.add(overviewButton(problems.get(i)));
            if (problems.size() > visible) buttons.add(tag("+" + (problems.size() - visible), "nx-tag-neutral"));
            overviewWarnings.getChildren().setAll(buttons);
            overviewKicker.setVisible(!overviewCompact);
            overviewKicker.setManaged(!overviewCompact);
            overviewWarnings.setVisible(!overviewCompact);
            overviewWarnings.setManaged(!overviewCompact);
            overviewCard.setVisible(true);
            overviewCard.setManaged(true);
        } else {
            overviewWarnings.getChildren().clear();
            overviewCard.setVisible(false);
            overviewCard.setManaged(false);
        }
    }

    private Button overviewButton(Notice notice) {
        Button button = overviewButtons.computeIfAbsent(notice.id(), id -> {
            Button created = button("Aviso", null, false);
            created.getStyleClass().add("nx-overview-notice");
            return created;
        });
        button.setText(notice.title());
        button.setMinWidth(0);
        button.setMaxWidth(132);
        button.setGraphic(Components.statusIcon(notice.state(), notice.title()));
        button.getStyleClass().removeAll("nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral");
        button.getStyleClass().add(Components.stateSurfaceClass(notice.state()));
        button.setOnAction(e -> reveal(notice));
        Tooltip.install(button, Components.tooltip("Ir a " + notice.title()));
        return button;
    }

    private void reveal(Notice notice) {
        if (notice.reveal() != null) notice.reveal().run();
        reveal(notice.target());
    }

    private void reveal(Node target) {
        Platform.runLater(() -> {
            if (target == null || target.getScene() == null) return;
            Bounds targetBounds = content.sceneToLocal(target.localToScene(target.getBoundsInLocal()));
            double range = Math.max(1, content.getBoundsInLocal().getHeight() - scroll.getViewportBounds().getHeight());
            scroll.setVvalue(Math.max(0, Math.min(1, (targetBounds.getMinY() - 12) / range)));
            target.getStyleClass().remove("nx-jump-target");
            target.getStyleClass().add("nx-jump-target");
            PauseTransition pulse = new PauseTransition(Duration.seconds(1.2));
            pulse.setOnFinished(e -> target.getStyleClass().remove("nx-jump-target"));
            pulse.play();
        });
    }

    private static int severity(State state) {
        return state == State.BAD ? 2 : state == State.AMBER ? 1 : 0;
    }

    private static int priority(String id) {
        if (id.startsWith("connection-") || id.equals("routes") || id.equals("nic")) return 0;
        if (id.equals("dns") || id.equals("interference") || id.equals("roots") || id.equals("services")
                || id.equals("wpad")) return 1;
        return 2;
    }

    private static State strictWorst(State... states) {
        State result = State.GOOD;
        for (State state: states) {
            if (state == State.BAD) return State.BAD;
            if (state == State.AMBER) result = State.AMBER;
            else if (state == State.NEUTRAL && result == State.GOOD) result = State.NEUTRAL;
        }
        return result;
    }

    // ===================== MOSAICO DE PRUEBAS =====================

    private GridPane mosaic() {
        cardPing = pingCard();
        cardBw = bwCard();
        cardTrace = traceCard();
        cardDns = dnsCard();
        for (VBox c: new VBox[]{cardPing, cardBw, cardTrace, cardDns}) {
            Components.boxState(c, State.NEUTRAL);
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        reflowMosaic(1300);
        return mosaicGrid;
    }

    // ANCHO: TRACEROUTE OCUPA DOS FILAS Y DNS CUATRO BLOQUES; MEDIO: 2 COLUMNAS. ESTRECHO: APILADO.
    // CACHEA EL BUCKET Y SALE SIN RECONSTRUIR CUANDO EL ANCHO NO CRUZA UN BREAKPOINT
    private void reflowMosaic(double width) {
        if (mosaicGrid == null) return;
        int cols = width >= 1024 ? 6 : (width >= 680 ? 2 : 1);
        if (cols == mosaicBucket) return;
        mosaicBucket = cols;
        applyGridColumns(mosaicGrid, cols);
        if (cols == 6) {
            mosaicGrid.add(cardPing, 0, 0, 2, 1);
            mosaicGrid.add(cardBw, 2, 0, 2, 1);
            mosaicGrid.add(cardTrace, 4, 0, 2, 2);
            mosaicGrid.add(cardDns, 0, 1, 4, 1);
        } else if (cols == 2) {
            mosaicGrid.add(cardPing, 0, 0);
            mosaicGrid.add(cardBw, 1, 0);
            mosaicGrid.add(cardTrace, 0, 1, 2, 1);
            mosaicGrid.add(cardDns, 0, 2, 2, 1);
        } else {
            mosaicGrid.add(cardPing, 0, 0);
            mosaicGrid.add(cardBw, 0, 1);
            mosaicGrid.add(cardTrace, 0, 2);
            mosaicGrid.add(cardDns, 0, 3);
        }
    }

    private VBox pingCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-ping.fxml");
        pingLast = view.node("last");
        pingLoss = view.node("loss");
        pingMin = view.node("min");
        pingAvg = view.node("avg");
        pingMax = view.node("max");
        pingJitter = view.node("jitter");
        view.<StackPane>node("chart").getChildren().add(pingChart);
        view.<HBox>node("minimum").getChildren().addFirst(icon(I_DOWN, 16, GREEN));
        view.<HBox>node("maximum").getChildren().addFirst(icon(I_UP, 16, AMBER));
        pingSub = styled("→ " + Settings.get().pingHost, "nx-sub");
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_HEART, "Ping", pingSub, null));
        return card;
    }

    private VBox traceCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-traceroute.fxml");
        traceSub = styled("Ejecutando al iniciar…", "nx-sub");
        traceRefresh = refreshButton();
        traceHops = view.node("hops");
        traceHops.getChildren().add(hint("Ejecutando traceroute…"));
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_ROUTE, "Traceroute", traceSub, traceRefresh));
        return card;
    }

    private HBox hop(String n, String color, String ip, String host, String ms) {
        Label num = colored(n, Components.SCALE_LABEL, ACCENT_300);
        num.setMinWidth(36);
        num.setAlignment(Pos.CENTER_RIGHT);
        num.getStyleClass().add("nx-bold");
        VBox names = new VBox(copyCell(ip, Components.SCALE_LABEL, TEXT), styled(host, "nx-sub"));
        HBox.setHgrow(names, Priority.ALWAYS);
        HBox row = new HBox(12, num, new Circle(4.5, Color.web(color)), names, colored(ms, Components.SCALE_LABEL, color));
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(8, 0, 8, 0));
        row.getStyleClass().add("nx-row-rule");
        return row;
    }

    private VBox bwCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-bandwidth.fxml");
        bwSub = styled("Listo", "nx-sub");
        bwRefresh = refreshButton();
        bwCancel = button("Detener", null, null, false);
        bwCancel.setId("bandwidth-cancel");
        bwCancel.setDisable(true);
        bwCancel.setVisible(false);
        bwCancel.managedProperty().bind(bwCancel.visibleProperty());
        bwRefresh.managedProperty().bind(bwRefresh.visibleProperty());
        gaugeBox = view.node("gauge");
        gaugeBox.getChildren().add(gauge);
        bwCenterNum = view.node("value");
        bwCenterUnit = view.node("unit");
        bwCenterLabel = view.node("phase");
        bwPingLine = view.node("ping");
        bwDl = view.node("download");
        bwUl = view.node("upload");
        bwJitter = view.node("jitter");
        bwReposo = view.node("baseline");
        bwP95 = view.node("p95");
        bwGrade = view.node("grade");
        view.<HBox>node("downloadStat").getChildren().addFirst(icon(I_DOWN, 16, ACCENT_300));
        view.<HBox>node("uploadStat").getChildren().addFirst(icon(I_UP, 16, INFO_FG));
        gauge.setOnValue(this::renderBwValue);
        gauge.setValue(0, false);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_SPEED, "Ancho de banda", bwSub, new HBox(6, bwCancel, bwRefresh)));
        return card;
    }

    private VBox dnsCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-dns.fxml");
        dnsRows = view.node("rows");
        view.<VBox>node("table").getChildren().addFirst(headerRow(DNS_COLS));
        setResolvers(Settings.get().resolvers);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_GLOBE, "Comprobación DNS", "Resolución y seguridad por servidor"));
        return card;
    }

    // RECONSTRUYE LA TABLA DNS DESDE LOS RESOLVERS CONFIGURADOS; LATENCIA, ESTADO Y PILDORAS SE RELLENAN AL SONDEAR
    public void setResolvers(List<Settings.Resolver> list) {
        if (configuredResolvers.equals(list)) return;
        configuredResolvers = List.copyOf(list);
        dnsMs.clear();
        dnsDnssecMs.clear();
        dnsState.clear();
        resolverStates.clear();
        dnsSecurityState = State.NEUTRAL;
        dnsSecurityMeasured = false;
        dnsRowPills.clear();
        List<Node> rows = new ArrayList<>();
        for (Settings.Resolver r: list) rows.add(dnsRow(r.name(), r.ip()));
        dnsRows.getChildren().setAll(rows);
        if (cardDns != null) refreshDnsOverview();
    }

    private HBox dnsRow(String name, String ip) {
        HBox nameCell = new HBox(8, icon(I_GLOBE, 18, ACCENT_300), colored(name, Components.SCALE_VALUE, TEXT));
        nameCell.setAlignment(Pos.CENTER_LEFT);

        Label ms = styled("…", "nx-dns-ms");
        Label dnssecMs = styled("…", "nx-dns-ms");
        Components.StatePill state = gridPill();
        dnsMs.put(ip, ms);
        dnsDnssecMs.put(ip, dnssecMs);
        dnsState.put(ip, state);

        Components.StatePill doh = gridPill(), dot = gridPill(), sec = gridPill(), leak = gridPill();
        dnsRowPills.put(ip, new RowPills(doh, dot, sec, leak));

        return columnRow(true, DNS_COLS, nameCell, copyCell(ip, Components.SCALE_VALUE, N300), ms, dnssecMs,
                doh.node, dot.node, sec.node, leak.node, state.node);
    }

    // PILDORA DE CELDA DNS: UN GLIFO FLUENT CONMUTABLE, INICIA EN NEUTRAL (SIN SONDEAR)
    private Components.StatePill gridPill() {
        Label g = Components.glyph(stateGlyph(State.NEUTRAL), 18);
        Components.StatePill p = new Components.StatePill(g, g, g);
        p.set(State.NEUTRAL, "Sin sondear");
        return p;
    }

    // ===================== DISPOSITIVOS DE LA RED LOCAL =====================

    private VBox devicesCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-devices.fxml");
        deviceCount = view.node("count");
        deviceCoverage = view.node("coverage");
        topologyRoots = view.node("topology");
        topologyCaption = view.node("caption");
        topologyScroll = view.node("topologyScroll");
        topologyRoots.layoutBoundsProperty().addListener((observable, oldBounds, bounds) ->
                topologyScroll.setPrefViewportHeight(Math.min(350, Math.max(76, bounds.getHeight() + 12))));
        deviceRows = view.node("rows");
        view.<HBox>node("title").getChildren().addFirst(icon(I_DEVICES, 24, ACCENT_300));
        view.<VBox>node("table").getChildren().addFirst(headerRow(DEVICE_COLS));
        setSubnets(List.of(new Subnet(PLACEHOLDER_ID, "", "", "Explorando la red local", I_NETWORK,
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, new ArrayList<>(), "", PLACEHOLDER_ID)));
        VBox card = view.root();
        Components.boxState(card, State.GOOD);
        return card;
    }

    // LA SELECCION PERTENECE A LA RUTA ESTABLE, NUNCA A SU CIDR NI A SU POSICION EN EL ARBOL.
    public void setSubnets(List<Subnet> list) {
        presence.clear();
        if (list.isEmpty()) return;
        subnets = new ArrayList<>(list);
        subnets.sort(Comparator.comparingInt(Subnet::order).thenComparing(Subnet::id));
        Set<String> present = new HashSet<>();
        for (Subnet subnet: subnets) present.add(subnet.id());
        deviceNodes.keySet().removeIf(key -> !present.contains(key.subnetId()));
        retainSubnetSelection();
        renderTopology();
        showSubnet();
    }

    public String selectedSubnetId() {
        return selectedSubnetId;
    }

    public void selectSubnet(String id) {
        int index = indexOfId(id);
        if (index < 0 || subnets.get(index).kind() == Topology.Kind.TRANSIT) return;
        selectedSubnetId = id;
        renderTopology();
        showSubnet();
    }

    public void applyTopology(List<Subnet> frame, Set<String> measured) {
        topologyBatch = true;
        try {
            Set<String> seen = new HashSet<>();
            for (Subnet subnet: frame) {
                upsertSubnet(subnet.id(), subnet.parentId(), subnet.cidr(), subnet.label(), subnet.glyph(), subnet.kind(),
                        subnet.layout(), subnet.order(), subnet.devices(), subnet.coverage(), subnet.detail(), measured.contains(subnet.id()));
                seen.add(subnet.id());
            }
            reconcileSubnets(seen, true);
            reconcileSubnets(seen, false);
        } finally { topologyBatch = false; }
        renderTopology();
        showSubnet();
    }

    public void upsertSubnet(String id, String parentId, String cidr, String label, String glyph,
                             Topology.Kind kind, Topology.Layout layout, int order,
                             List<DeviceRow> rows, String coverage, String detail, boolean measured) {
        if (subnets.size() == 1 && PLACEHOLDER_ID.equals(subnets.getFirst().id())) subnets.clear();
        List<DeviceRow> ordered = new ArrayList<>(rows);
        ordered.sort((first, second) -> IpTools.compareV4(first.ipv4(), second.ipv4()));
        int index = indexOfId(id);
        if (index < 0) {
            presence.computeIfAbsent(id, ignored -> new DevicePresence())
                    .update(ordered, DeviceRow::ipv4, DeviceRow::mac, System.currentTimeMillis());
            subnets.add(new Subnet(id, parentId, cidr, label, glyph, kind, layout, order, ordered, coverage, detail));
        } else {
            Subnet previous = subnets.get(index);
            subnets.set(index, new Subnet(id, parentId, cidr, label, glyph, kind, layout, order,
                    measured ? mergeRows(id, previous.devices(), ordered) : previous.devices(), coverage, detail));
        }
        subnets.sort(Comparator.comparingInt(Subnet::order).thenComparing(Subnet::id));
        retainSubnetSelection();
        if (!topologyBatch) { renderTopology(); showSubnet(); }
    }

    // DOS RONDAS AUSENTES RETIRAN LA RUTA Y SUS CACHES; OTRA WAN CON EL MISMO CIDR PERMANECE INTACTA.
    public void reconcileSubnets(Set<String> seenIds, boolean localRound) {
        Set<String> removed = new HashSet<>();
        for (Subnet subnet: subnets) {
            boolean local = subnet.kind().local();
            if (local != localRound) continue;
            String id = subnet.id();
            if (PLACEHOLDER_ID.equals(id) || seenIds.contains(id)) {
                subnetMisses.remove(id);
            } else if (subnetMisses.merge(id, 1, Integer::sum) >= MAX_SUBNET_MISSES) removed.add(id);
        }
        if (removed.isEmpty()) return;
        subnets.removeIf(subnet -> removed.contains(subnet.id()));
        for (String id: removed) {
            subnetMisses.remove(id);
            presence.remove(id);
            deviceNodes.keySet().removeIf(key -> key.subnetId().equals(id));
        }
        if (subnets.isEmpty()) subnets.add(new Subnet(PLACEHOLDER_ID, "", "", "Sin redes activas", I_NETWORK,
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, new ArrayList<>(), "", PLACEHOLDER_ID));
        retainSubnetSelection();
        if (!topologyBatch) { renderTopology(); showSubnet(); }
    }

    // ENRIQUECIMIENTO POR LOTES (FABRICANTE/NOMBRE/TIPO) FUSIONADO EN EL HILO FX: CONSERVA EL ESTADO DE LIVENESS DE LA
    // FILA (NO RESUCITA UN DISPOSITIVO QUE UN RESCAN MARCO DESCONECTADO). UN SOLO INDICE POR IP EN VEZ DE UN BARRIDO POR FILA
    public void updateDeviceRows(String id, List<DeviceFacts> facts) {
        int si = indexOfId(id);
        if (si < 0 || facts.isEmpty()) return;
        Map<String, DeviceFacts> byIp = new HashMap<>(facts.size() * 2);
        for (DeviceFacts f: facts) byIp.put(f.ip(), f);
        List<DeviceRow> rows = subnets.get(si).devices();
        boolean visible = id.equals(selectedSubnetId);
        for (int i = 0; i < rows.size(); i++) {
            DeviceRow cur = rows.get(i);
            DeviceFacts f = byIp.get(cur.ipv4());
            if (f == null) continue;
            boolean currentMac = cur.mac() != null && !cur.mac().isBlank() && !"—".equals(cur.mac());
            boolean expectedMac = f.mac() != null && !f.mac().isBlank() && !"—".equals(f.mac());
            if (currentMac != expectedMac || currentMac && !cur.mac().equalsIgnoreCase(f.mac())) continue;
            // SOLO SE ACTUALIZA LA IDENTIDAD; EL ESTADO Y SU COLOR SALEN DE LA FILA ACTUAL. ICONO EN GRIS SI OFFLINE
            boolean offline = "Desconectado".equals(cur.status());
            String host = f.hostname() != null && !f.hostname().isEmpty() ? f.hostname() : cur.hostname();
            HostEvidence evidence = cur.evidence().withServices(f.services());
            ServiceInfo known = evidence.services();
            boolean printer = known.printer() && !DeviceKind.ROUTER.label().equals(f.kindLabel());
            boolean unidentified = DeviceKind.GENERIC.label().equals(f.kindLabel());
            String glyph = printer ? Components.glyphFor(DeviceKind.PRINTER) : unidentified ? cur.glyph() : f.glyph();
            String kind = printer ? DeviceKind.PRINTER.label() : unidentified ? cur.kindLabel() : f.kindLabel();
            String name = printer && !known.name().isBlank() ? known.name()
                    : printer && !known.model().isBlank() ? known.model() : f.name().equals(f.ip()) ? cur.name() : f.name();
            String vendor = printer && !known.vendor().isBlank() ? known.vendor()
                    : f.vendor() == null || f.vendor().isBlank() || "—".equals(f.vendor()) ? cur.vendor() : f.vendor();
            DeviceRow merged = new DeviceRow(glyph, offline ? cur.glyphColor() : f.glyphColor(), name,
                    kind, vendor, cur.ipv4(), cur.ipv6Public(), cur.ipv6Local(), cur.mac(),
                    cur.status(), cur.statusColor(), host, evidence);
            rows.set(i, merged);
        }
        if (visible) showSubnet();
    }

    // LA PRESENCIA COMPARTIDA CONSERVA IDENTIDADES TRAS CAMBIOS DHCP Y AUSENCIAS AISLADAS.
    private List<DeviceRow> mergeRows(String id, List<DeviceRow> existing, List<DeviceRow> incoming) {
        DevicePresence history = presence.computeIfAbsent(id, ignored -> {
            DevicePresence created = new DevicePresence();
            created.update(existing, DeviceRow::ipv4, DeviceRow::mac, System.currentTimeMillis());
            return created;
        });
        Map<String, String> moved = history.update(incoming, DeviceRow::ipv4, DeviceRow::mac, System.currentTimeMillis());
        Map<String, DeviceRow> oldByIp = new HashMap<>();
        for (DeviceRow r: existing) oldByIp.put(r.ipv4(), r);
        Map<String, String> previous = new HashMap<>();
        moved.forEach((old, current) -> previous.put(current, old));
        Set<String> live = new HashSet<>();
        List<DeviceRow> merged = new ArrayList<>();
        for (DeviceRow in: incoming) {
            if (!live.add(in.ipv4())) continue;
            DeviceRow old = oldByIp.get(previous.getOrDefault(in.ipv4(), in.ipv4()));
            merged.add(old == null ? in : online(adoptFacts(old, in)));
        }
        for (DeviceRow old: existing)
            if (!live.contains(old.ipv4()) && history.retained(old.ipv4()))
                merged.add(history.online(old.ipv4()) ? old : offline(old));
        merged.sort((first, second) -> IpTools.compareV4(first.ipv4(), second.ipv4()));
        return merged;
    }

    // EL RESCAN PUEDE TRAER MAC (ARP) E IPv6 (NDP) QUE EL PRIMER BARRIDO NO VIO: SE ADOPTAN SI LA FILA NO LAS TENIA
    private DeviceRow adoptFacts(DeviceRow r, DeviceRow in) {
        boolean oldMac = r.mac() != null && !r.mac().isBlank() && !"—".equals(r.mac());
        boolean newMac = in.mac() != null && !in.mac().isBlank() && !"—".equals(in.mac());
        if (oldMac && newMac && !r.mac().equalsIgnoreCase(in.mac())) return in;
        String mac = newMac ? in.mac() : oldMac ? r.mac() : "—";
        String pub = "—".equals(r.ipv6Public()) && !"—".equals(in.ipv6Public()) ? in.ipv6Public() : r.ipv6Public();
        String loc = "—".equals(r.ipv6Local()) && !"—".equals(in.ipv6Local()) ? in.ipv6Local() : r.ipv6Local();
        HostEvidence evidence = r.evidence().merge(in.evidence());
        if (mac.equals(r.mac()) && pub.equals(r.ipv6Public()) && loc.equals(r.ipv6Local())
                && evidence.equals(r.evidence()) && r.ipv4().equals(in.ipv4())) return r;
        return new DeviceRow(r.glyph(), in.glyphColor(), r.name().equals(r.ipv4()) ? in.ipv4() : r.name(), r.kindLabel(), r.vendor(),
                in.ipv4(), pub, loc, mac, r.status(), r.statusColor(), r.hostname(), evidence);
    }

    private DeviceRow online(DeviceRow r) {
        return "Conectado".equals(r.status()) ? r
                : new DeviceRow(r.glyph(), N300, r.name(), r.kindLabel(), r.vendor(),
                r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "Conectado", GREEN, r.hostname(),
                r.evidence());
    }

    private DeviceRow offline(DeviceRow r) {
        return new DeviceRow(r.glyph(), N600, r.name(), r.kindLabel(), r.vendor(),
                r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "Desconectado", N600, r.hostname(),
                r.evidence());
    }

    private int indexOfId(String id) {
        for (int i = 0; i < subnets.size(); i++) if (subnets.get(i).id().equals(id)) return i;
        return -1;
    }

    private void retainSubnetSelection() {
        int index = indexOfId(selectedSubnetId);
        if (index < 0 || subnets.get(index).kind() == Topology.Kind.TRANSIT)
            selectedSubnetId = subnets.stream().filter(subnet -> subnet.kind() != Topology.Kind.TRANSIT)
                    .map(Subnet::id).findFirst().orElse("");
    }

    private void renderTopology() {
        Map<String, Subnet> indexed = new LinkedHashMap<>();
        List<TopologyLink> links = new ArrayList<>();
        for (Subnet subnet: subnets) {
            indexed.put(subnet.id(), subnet);
            links.add(new TopologyLink(subnet.id(), subnet.parentId(), subnet.layout(), subnet.order(),
                    subnet.kind() == Topology.Kind.TRANSIT ? subnet.label() : ""));
            if (subnet.kind() == Topology.Kind.TRANSIT) {
                subnetTabs.remove(subnet.id());
                continue;
            }
            SubnetTab tab = subnetTabs.computeIfAbsent(subnet.id(), id -> {
                FxmlView view = new FxmlView("/ui/components/topology-tab.fxml");
                HBox node = view.root();
                Label glyph = Components.icon(subnet.glyph(), 18, N500);
                view.<StackPane>node("icon").getChildren().add(glyph);
                node.setUserData(id);
                node.setOnMouseClicked(event -> selectSubnet(id));
                node.setOnKeyPressed(event -> {
                    if (event.getCode() == KeyCode.ENTER || event.getCode() == KeyCode.SPACE) {
                        selectSubnet(id);
                        event.consume();
                    }
                });
                return new SubnetTab(node, view.node("title"), view.node("detail"), view.node("count"), glyph);
            });
            boolean active = subnet.id().equals(selectedSubnetId);
            tab.title().setText(subnet.label());
            tab.detail().setText(subnet.detail());
            tab.count().setText(Integer.toString(subnet.devices().size()));
            tab.glyph().setText(subnet.glyph());
            tab.glyph().setStyle("-fx-font-size: 18px; -fx-text-fill: " + (active ? ACCENT_300 : N500) + ';');
            tab.title().setStyle("-fx-text-fill: " + (active ? ACCENT_200 : TEXT) + ';');
            tab.node().pseudoClassStateChanged(ACTIVE, active);
            tab.node().setAccessibleText(subnet.label() + " · " + subnet.detail());
            tab.node().setAccessibleHelp(subnet.coverage());
        }
        subnetTabs.keySet().retainAll(indexed.keySet());
        boolean wan = subnets.stream().anyMatch(subnet -> subnet.kind() == Topology.Kind.WAN || subnet.kind() == Topology.Kind.VPN);
        topologyCaption.setVisible(wan);
        topologyCaption.setManaged(wan);
        if (renderedTree.equals(links)) return;
        renderedTree = List.copyOf(links);
        Map<String, List<Subnet>> children = new LinkedHashMap<>();
        for (Subnet subnet: subnets) {
            String parent = indexed.containsKey(subnet.parentId()) ? subnet.parentId() : "";
            children.computeIfAbsent(parent, ignored -> new ArrayList<>()).add(subnet);
        }
        Set<String> visited = new HashSet<>();
        List<Node> roots = new ArrayList<>();
        for (Subnet root: children.getOrDefault("", List.of())) roots.add(topologyPath(root, children, visited));
        for (Subnet orphan: subnets) if (!visited.contains(orphan.id())) roots.add(topologyPath(orphan, children, visited));
        topologyRoots.getChildren().setAll(roots);
    }

    // LOS HIJOS DE UN MISMO ROUTER COMPARTEN COLUMNA; CADA RAMA PUEDE CONTINUAR HORIZONTALMENTE POR SU PROPIA RUTA.
    private HBox topologyPath(Subnet first, Map<String, List<Subnet>> children, Set<String> visited) {
        HBox path = new HBox(8);
        path.setAlignment(Pos.TOP_LEFT);
        path.setUserData(first.id());
        path.getStyleClass().add("nx-topology-path");
        if (!visited.add(first.id())) return path;
        Node head;
        if (first.kind() == Topology.Kind.TRANSIT) {
            Label gap = colored(first.label(), Components.SCALE_VALUE, N400);
            gap.getStyleClass().add("nx-topology-transit");
            gap.setMinSize(36, 46);
            gap.setAlignment(Pos.CENTER);
            gap.setMouseTransparent(true);
            gap.setFocusTraversable(false);
            head = gap;
        } else head = subnetTabs.get(first.id()).node();
        VBox column = new VBox(head);
        column.setUserData(first.id());
        column.getStyleClass().add("nx-topology-column");
        path.getChildren().add(column);
        VBox routes = new VBox(7);
        routes.setUserData(first.id());
        routes.getStyleClass().add("nx-route-branches");
        List<Subnet> following = children.getOrDefault(first.id(), List.of()).stream()
                .sorted(Comparator.comparingInt(subnet -> subnet.layout() == Topology.Layout.CHAIN ? 0 : 1)).toList();
        for (Subnet child: following) {
            if (visited.contains(child.id())) continue;
            HBox branch = new HBox(8, chainLink(), topologyPath(child, children, visited));
            branch.setAlignment(Pos.TOP_LEFT);
            routes.getChildren().add(branch);
        }
        if (!routes.getChildren().isEmpty()) {
            StackPane fork = new StackPane(routes);
            fork.setAlignment(Pos.TOP_LEFT);
            if (routes.getChildren().size() > 1) {
                Line spine = new Line(10, 23, 10, 23);
                spine.setStroke(Color.web(N600));
                spine.setStrokeWidth(1.2);
                spine.setManaged(false);
                spine.setMouseTransparent(true);
                spine.endYProperty().bind(routes.getChildren().getLast().layoutYProperty().add(23));
                fork.getChildren().addFirst(spine);
            }
            path.getChildren().add(fork);
        }
        return path;
    }

    // CONECTOR TIPO NODO/CADENA ENTRE PESTAÑAS DE LA JERARQUIA (IZQUIERDA A DERECHA)
    private Node chainLink() {
        Line seg = new Line(0, 0, 16, 0);
        seg.setStroke(Color.web(N600));
        seg.setStrokeWidth(1.6);
        Circle node = new Circle(3);
        node.setFill(Color.web(Components.FILL));
        node.setStroke(Color.web(Components.ACCENT));
        node.setStrokeWidth(1.6);
        StackPane link = new StackPane(seg, node);
        link.setMinWidth(20);
        link.setMinHeight(46);
        link.setPrefHeight(46);
        link.setMaxHeight(46);
        return link;
    }

    private void showSubnet() {
        int index = indexOfId(selectedSubnetId);
        if (index < 0) return;
        Subnet s = subnets.get(index);
        String coverage = s.coverage() == null ? "" : s.coverage();
        deviceCoverage.setText(coverage);
        deviceCoverage.setVisible(!coverage.isBlank());
        deviceCoverage.setManaged(!coverage.isBlank());
        int online = 0;
        List<Node> rows = new ArrayList<>();
        Set<DeviceKey> present = new HashSet<>();
        for (DeviceRow d: s.devices()) {
            if (!"Desconectado".equals(d.status())) online++;
            DeviceKey key = new DeviceKey(s.id(), d.ipv4(), d.mac());
            present.add(key);
            DeviceNode previous = deviceNodes.get(key);
            if (previous == null || !previous.data().equals(d)) {
                previous = new DeviceNode(d, deviceRow(d));
                deviceNodes.put(key, previous);
            }
            rows.add(previous.node());
        }
        deviceNodes.keySet().removeIf(key -> key.subnetId().equals(s.id()) && !present.contains(key));
        boolean upstream = s.kind() == Topology.Kind.UPSTREAM_ROUTER || s.kind() == Topology.Kind.ONT || s.kind() == Topology.Kind.WAN;
        deviceCount.setText(online + (upstream ? " observados" : " conectados"));
        if (!deviceRows.getChildren().equals(rows)) deviceRows.getChildren().setAll(rows);
    }

    private HBox deviceRow(DeviceRow d) {
        String connection = selectedSubnetId;
        StackPane ico = new StackPane(icon(d.glyph(), 20, d.glyphColor()));
        ico.getStyleClass().add("nx-dev-icon");
        VBox name = new VBox(colored(d.name(), Components.SCALE_VALUE, TEXT), colored(d.kindLabel(), Components.SCALE_TAG, N500));
        if (!d.evidence().services().model().isBlank() && !d.evidence().services().model().equals(d.name()))
            name.getChildren().add(colored(d.evidence().services().model(), Components.SCALE_TAG, N400));
        String evidence = d.evidence().label();
        if (!evidence.isBlank()) name.getChildren().add(colored(evidence, Components.SCALE_MICRO, N500));
        VBox ipv6 = new VBox(copyCell(d.ipv6Public(), Components.SCALE_LABEL, N300), copyCell(d.ipv6Local(), Components.SCALE_TAG, N500));
        State rowState = "Desconectado".equals(d.status()) ? State.AMBER : State.GOOD;
        Components.VerdictRow status = verdictRow();
        updateVerdict(status, rowState, d.status(), "Estado: " + d.status());
        // NOMBRE ANUNCIADO EN LA LAN (NBNS/mDNS): COPIABLE PARA ALCANZAR EL EQUIPO SIN LA IP; "—" SI CALLA
        Node hostCell = d.hostname() == null || d.hostname().isEmpty()
                ? colored("—", Components.SCALE_LABEL, N500)
                : copyCell(d.hostname(), Components.SCALE_LABEL, N300);

        Button ping = iconButton(I_HEART, "Ping", () -> {
            if (deviceActions != null) deviceActions.ping(d);
        });
        Button wake = iconButton(I_POWER, "Wake-on-LAN", () -> {
            if (deviceActions != null) deviceActions.wake(connection, d);
        });
        Button scan = iconButton(I_PORTS, "Escanear puertos", () -> {
            if (deviceActions != null) deviceActions.scan(d);
        });
        wake.setId("device-wake");
        HBox actions = new HBox(4, ping, wake, scan);
        List<String> portals = d.evidence().services().portals();
        if (portals.isEmpty() && "Router".equals(d.kindLabel())) portals = List.of(ServiceProbe.portal(d.ipv4(), 80));
        if (!portals.isEmpty()) {
            List<String> targets = portals;
            Button portal = iconButton(I_GLOBE, "Abrir portal", () -> {});
            portal.setId("device-portal");
            portal.setOnAction(event -> {
                if (deviceActions == null) return;
                if (targets.size() == 1) deviceActions.portal(connection, d, targets.getFirst());
                else {
                    ContextMenu menu = new ContextMenu();
                    for (String target: targets) {
                        MenuItem item = new MenuItem(target);
                        item.setOnAction(action -> deviceActions.portal(connection, d, target));
                        menu.getItems().add(item);
                    }
                    menu.show(portal, Side.BOTTOM, 0, 0);
                }
            });
            actions.getChildren().addFirst(portal);
        }
        actions.setAlignment(Pos.CENTER);

        return columnRow(true, DEVICE_COLS, ico, name, hostCell,
                colored(d.vendor(), Components.SCALE_VALUE, N300), copyCell(d.ipv4(), Components.SCALE_VALUE, TEXT), ipv6,
                copyCell(d.mac(), Components.SCALE_LABEL, N400), status.pill().node, actions);
    }

    // ===================== ACTUALIZACIONES EN VIVO =====================

    public void updateIdentity(String pubV4, String pubV6, String guid, String v6Guid) {
        path.updateIdentity(pubV4, pubV6, guid, v6Guid);
    }

    public void setCgnat(TopologyUpstream.CgnatCriterion reason) {
        path.setCgnat(reason);
    }

    public void updateAsnDetail(String source) {
        path.updateAsnDetail(source);
    }

    public void updateEgressAsn(String label) {
        path.updateEgressAsn(label);
    }

    public void updateMultiWan(MultiWan.Result result) {
        path.updateMultiWan(result);
    }

    // BUFFERBLOAT: null = SIN MEDIR (NEUTRAL); "N/A" = SIN ICMP/OFFLINE (NEUTRAL, DISTINTO DE APROBADO); RESTO = MEDIDO
    public void updateBufferbloat(BufferbloatResult r) {
        if (r == null) {
            bwReposo.setText("—");
            bwP95.setText("—");
            setGrade("—", State.NEUTRAL);
            Components.boxState(cardBw, State.NEUTRAL);
            updateNotice("bufferbloat", "Bufferbloat", State.NEUTRAL, false, cardBw, null);
            return;
        }
        String grade = r.grade();
        if ("N/A".equals(grade)) {
            bwReposo.setText("—");
            bwP95.setText("—");
            setGrade("N/A", State.NEUTRAL);
            Components.boxState(cardBw, State.NEUTRAL);
            updateNotice("bufferbloat", "Bufferbloat", State.NEUTRAL, false, cardBw, null);
            return;
        }
        // REPOSO, p95 Y VEREDICTO BUFFERBLOAT VIVEN EN LA FILA DE STATS DEL ANCHO DE BANDA, NO EN UN BLOQUE APARTE
        bwReposo.setText(r.baselineMs() + " ms");
        bwP95.setText("↓" + r.p95Down() + (r.upPresent() ? " ↑" + r.p95Up() : "") + " ms");
        State state = PathVerdict.gradeState(grade);
        setGrade(grade + " " + gradeWord(grade), state);
        Components.boxState(cardBw, state);
        updateNotice("bufferbloat", "Bufferbloat", state, true, cardBw, null);
    }

    // FIJA EL VEREDICTO BUFFERBLOAT (A+…F) COLOREADO EN LA FILA DE STATS DEL ANCHO DE BANDA
    private void setGrade(String text, State st) {
        bwGrade.setText(text);
        bwGrade.getStyleClass().removeAll("nx-good", "nx-bad", "nx-warn", "nx-neutral");
        bwGrade.getStyleClass().add(stateClass(st));
    }

    private static String gradeWord(String grade) {
        return switch (grade) {
            case "A+" -> "excelente";
            case "A" -> "muy bueno";
            case "B" -> "bueno";
            case "C" -> "regular";
            case "D" -> "pobre";
            case "F" -> "malo";
            default -> "";
        };
    }

    public void updatePing(int last, int min, int avg, int max, int jitter, int lossPct, double[] samples) {
        boolean reachable = samples.length > 0;
        pingLast.setText(reachable ? Integer.toString(last) : "—");
        pingMin.setText(reachable ? Integer.toString(min) : "—");
        pingAvg.setText(reachable ? Integer.toString(avg) : "—");
        pingMax.setText(reachable ? Integer.toString(max) : "—");
        pingJitter.setText(reachable ? Integer.toString(jitter) : "—");
        pingLoss.setText(lossPct + "% pérdida");
        pingLoss.pseudoClassStateChanged(WARN, lossPct != 0);
        pingChart.setSamples(samples);
        State state = lossPct >= 5 ? State.BAD : lossPct > 0 ? State.AMBER : State.GOOD;
        Components.boxState(cardPing, state);
        updateNotice("ping", "Pérdida de paquetes", state, true, cardPing, null);
    }

    // EMPAREJADO POR IP DE RESOLVER: UN BARRIDO TARDIO TRAS EDITAR LA LISTA NO ESCRIBE EN LA FILA EQUIVOCADA
    public void updateResolver(String ip, String avgMs, String dnssecMs, DnsStatus status) {
        Label ms = dnsMs.get(ip);
        if (ms == null) return;   // RESOLVER EDITADO FUERA: SU IP YA NO TIENE FILA
        ms.setText(avgMs);
        ms.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
        ms.getStyleClass().add(stateClass(status.state));
        Label dnssec = dnsDnssecMs.get(ip);
        if (dnssec != null) dnssec.setText(dnssecMs);
        Components.StatePill state = dnsState.get(ip);
        if (state != null) state.set(status.state, switch (status) {
            case OK -> "Resolver: Correcto";
            case DEGRADED -> "Resolver: Degradado";
            case ERROR -> "Resolver: Error";
            case DISABLED -> "No hay registros seleccionados";
        });
        resolverStates.put(ip, status);
        refreshDnsOverview();
    }

    // REALIMENTA LAS PILDORAS DE SEGURIDAD DNS DESDE EL LOTE DE DnsHealth DE UN BARRIDO: RESUMEN (PEOR CASO) Y DETALLE POR IP
    public void updateDnsHealth(List<DnsHealth> batch) {
        State doh = DnsVerdict.aggregate(batch, DnsVerdict::doh);
        State dot = DnsVerdict.aggregate(batch, DnsVerdict::dot);
        State dnssec = DnsVerdict.aggregate(batch, DnsVerdict::dnssec);
        State leaks = DnsVerdict.aggregate(batch, DnsVerdict::leaks);
        State dnsOverall = strictWorst(doh, dot, dnssec, leaks);
        boolean complete = !batch.isEmpty() && doh != State.NEUTRAL && dot != State.NEUTRAL
                && dnssec != State.NEUTRAL && leaks != State.NEUTRAL;
        boolean actionable = dnsOverall == State.BAD || dnsOverall == State.AMBER;
        dnsSecurityState = dnsOverall == State.BAD ? State.AMBER : dnsOverall;
        dnsSecurityMeasured = complete || actionable;
        for (DnsHealth h: batch) {
            RowPills p = dnsRowPills.get(h.ip());
            if (p == null) continue;   // EMPAREJADO POR IP: UN RESOLVER EDITADO FUERA YA NO TIENE FILA
            p.doh().set(DnsVerdict.doh(h), "DoH: " + probeText(h.doh()));
            p.dot().set(DnsVerdict.dot(h), "DoT: " + probeText(h.dot()));
            p.dnssec().set(DnsVerdict.dnssec(h), "DNSSEC: " + dnssecText(h));
            p.leaks().set(DnsVerdict.leaks(h), "Canal DNS: " + channelText(h));
        }
        refreshDnsOverview();
    }

    private void refreshDnsOverview() {
        boolean resolutionComplete = !dnsState.isEmpty() && resolverStates.size() == dnsState.size()
                && resolverStates.values().stream().anyMatch(status -> status != DnsStatus.DISABLED);
        State resolution = State.NEUTRAL;
        if (resolutionComplete) {
            long errors = resolverStates.values().stream().filter(status -> status == DnsStatus.ERROR).count();
            boolean degraded = resolverStates.values().stream().anyMatch(status -> status == DnsStatus.DEGRADED);
            resolution = errors == resolverStates.size() ? State.BAD
                    : errors > 0 || degraded ? State.AMBER : State.GOOD;
        }
        State overall = resolution == State.BAD ? State.BAD : strictWorst(resolution, dnsSecurityState);
        boolean actionable = overall == State.BAD || overall == State.AMBER;
        boolean measured = actionable || (resolutionComplete && dnsSecurityMeasured);
        Components.boxState(cardDns, measured ? overall : State.NEUTRAL);
        updateNotice("dns", "DNS", overall, measured, cardDns, null);
    }

    private static String probeText(DnsHealth.Probe p) {
        return switch (p) {
            case SUPPORTED -> "compatible";
            case REFUSED -> "rechazado";
            case UNSUPPORTED -> "no compatible";
            case TIMEOUT -> "sin respuesta";
            case UNKNOWN -> "sin sondear";
        };
    }

    private static String dnssecText(DnsHealth h) {
        return switch (DnsVerdict.dnssec(h)) {
            case GOOD -> "valida y exige";
            case AMBER -> h.dnssecValidates() ? "valida, no exige"
                    : h.dnssecEnforces() ? "exige, no valida" : "sin protección DNSSEC";
            case BAD -> "sin protección DNSSEC";
            case NEUTRAL -> h.dns53Untrusted() ? "inconcluso: canal DNS/53 alterado" : "sin sondear";
        };
    }

    private static String channelText(DnsHealth h) {
        List<String> f = new ArrayList<>();
        if (h.hijack()) f.add("Redirección NXDOMAIN del ISP");
        if (h.divergent()) f.add("Respuesta divergente");
        if (h.dns53Intercepted()) f.add("DNS/53 redirigido por la red o el ISP");
        if (h.dns53Untrusted() && !h.dns53Intercepted()) f.add("Canal DNS/53 no atribuible");
        if (h.hostsShadowed()) f.add("Sombreado por hosts");
        return f.isEmpty() ? "directo" : String.join(" · ", f);
    }

    public void setPingTarget(String host) {
        pingSub.setText("→ " + host);
        for (Label value: List.of(pingLast, pingMin, pingAvg, pingMax, pingJitter)) value.setText("—");
        pingLoss.setText("— pérdida");
        pingLoss.pseudoClassStateChanged(WARN, false);
        pingChart.setSamples(new double[0]);
        Components.boxState(cardPing, State.NEUTRAL);
        updateNotice("ping", "Pérdida de paquetes", State.NEUTRAL, false, cardPing, null);
    }

    public void showPing() {
        reveal(cardPing);
    }

    public void setTraceTarget(String host) {
        traceSub.setText("→ " + host + " · listo");
    }

    // REPONE LA ÚLTIMA FILA PARA QUE UNA RACHA SIN RESPUESTA PUEDA CRECER DE X2 A XN SIN DUPLICARSE.
    public void updateTrace(List<String[]> hops, String sub) {
        traceSub.setText(sub);
        if (hops.isEmpty()) {
            traceHops.getChildren().setAll(hint("Ejecutando traceroute…"));
            traceRendered = 0;
            return;
        }
        int start = 0;
        if (hops.size() < traceRendered) {
            traceHops.getChildren().clear();
            traceRendered = 0;
        } else if (traceRendered > 0 && !traceHops.getChildren().isEmpty()) {
            traceHops.getChildren().removeLast();
            start = traceRendered - 1;
        }
        if (traceRendered == 0) traceHops.getChildren().clear();   // QUITA EL PLACEHOLDER
        for (int i = start; i < hops.size(); i++) {
            String[] h = hops.get(i);
            traceHops.getChildren().add(hop(h[0], h[1], h[2], h[3], h[4]));
        }
        traceRendered = hops.size();
    }

    public void updateBandwidth(double mbps, boolean upload, String centerLabel, String pingLine, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.setValue(mbps, upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText(pingLine);
        bwSub.setText(phaseSub);
    }

    public void bandwidthRunning(boolean running) {
        bwRefresh.setDisable(running);
        bwRefresh.setVisible(!running);
        bwCancel.setDisable(!running);
        bwCancel.setVisible(running);
    }

    public void updateBandwidthPhase(boolean upload, String centerLabel, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.setPhase(upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText("");
        bwSub.setText(phaseSub);
    }

    public void transitionBandwidthToZero(boolean upload, boolean nextPhase, Runnable onComplete) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.transitionToZero(upload, onComplete);
        bwCenterLabel.setText(nextPhase ? "PREPARANDO" : "FINALIZANDO");
        bwPingLine.setText("");
        bwSub.setText(nextPhase ? "Preparando subida…" : "Finalizando…");
    }

    // NUMERO DESTACADO CENTRAL SEGUN EL VALOR ANIMADO DE LA AGUJA (Mbps / Gbps); EL COLOR LO FIJA :upload
    private void renderBwValue(double v) {
        String num, unit;
        if (v >= 1000) {
            num = String.format(Locale.US, "%.2f", v / 1000);
            unit = "Gbps";
        } else {
            num = Long.toString(Math.round(v));
            unit = "Mbps";
        }
        bwCenterNum.setText(num);
        bwCenterUnit.setText(unit);
    }

    public void setBandwidthResults(String dl, String ul, String jitter) {
        bwDl.setText(dl);
        bwUl.setText(ul);
        bwJitter.setText(jitter);
    }

    // ===================== HELPERS =====================

    private Button refreshButton() {
        Button b = button("Reanalizar", I_REFRESH, false);
        b.getStyleClass().add("nx-btn-sm");
        return b;
    }

    // TIPOS: IDENTIDAD DE FILAS Y CONTRATO DE DATOS DEL CONTROLADOR.
    private record DeviceNode(DeviceRow data, HBox node) {}

    private record DeviceKey(String subnetId, String ip, String mac) {}

    private record SubnetTab(HBox node, Label title, Label detail, Label count, Label glyph) {}

    private record TopologyLink(String id, String parentId, Topology.Layout layout, int order, String transit) {}

    // CIDR ES PRESENTACION; ID Y PARENTID CONSERVAN LA RUTA INCLUSO CON DIRECCIONES SOLAPADAS.
    public record Subnet(String id, String parentId, String cidr, String label, String glyph, Topology.Kind kind,
                         Topology.Layout layout, int order, List<DeviceRow> devices, String coverage, String detail) {
        public Subnet {
            devices = new ArrayList<>(devices);
        }
    }

    // UNA FILA DE DISPOSITIVO YA FORMATEADA PARA LA TABLA DE LA RED LOCAL; HOSTNAME ES EL NOMBRE ANUNCIADO (NBNS/MDNS).
    public record DeviceRow(String glyph, String glyphColor, String name, String kindLabel, String vendor,
                     String ipv4, String ipv6Public, String ipv6Local, String mac, String status, String statusColor,
                     String hostname, HostEvidence evidence) {
        public DeviceRow {
            evidence = evidence == null ? HostEvidence.NONE : evidence;
        }

        public DeviceRow(String glyph, String glyphColor, String name, String kindLabel, String vendor, String ipv4,
                  String ipv6Public, String ipv6Local, String mac, String status, String statusColor,
                  String hostname) {
            this(glyph, glyphColor, name, kindLabel, vendor, ipv4, ipv6Public, ipv6Local, mac, status,
                    statusColor, hostname, HostEvidence.NONE);
        }
    }

    // ESTADO DNS: CORRECTO, DEGRADADO SI FALLAN ALGUNOS REGISTROS, ERROR SI FALLAN TODOS O DESACTIVADO.
    public enum DnsStatus {
        OK(State.GOOD), DEGRADED(State.AMBER), ERROR(State.BAD), DISABLED(State.NEUTRAL);
        final State state;

        DnsStatus(State state) {
            this.state = state;
        }
    }

    // CUATRO PILDORAS DE UNA FILA DNS (DoH, DoT, DNSSEC, FUGAS), REPINTADAS POR IP AL LLEGAR CADA BARRIDO
    private record RowPills(Components.StatePill doh, Components.StatePill dot, Components.StatePill dnssec,
                            Components.StatePill leaks) {}

    // ACCIONES PUNTUALES DE UNA FILA LAN; LA VISTA SOLO ENTREGA EL DISPOSITIVO Y NUNCA EJECUTA RED.
    public interface DeviceActions {
        void portal(String connection, DeviceRow device, String url);
        void ping(DeviceRow device);

        void wake(String connection, DeviceRow device);

        void scan(DeviceRow device);
    }

    private record Notice(String id, String title, State state, boolean measured, Node target, Runnable reveal) {}

    // UNA FILA DE DISPOSITIVO YA FORMATEADA PARA ENRIQUECIMIENTO: SOLO IDENTIDAD, NUNCA ESTADO DE CONEXION.
    public record DeviceFacts(String ip, String mac, String glyph, String glyphColor, String name, String kindLabel,
                       String vendor, String hostname, ServiceInfo services) {}

}
