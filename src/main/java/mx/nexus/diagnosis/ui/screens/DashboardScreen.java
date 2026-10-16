package mx.nexus.diagnosis.ui.screens;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.HotVisor;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.report.DnsVerdict;
import mx.nexus.diagnosis.report.InterferenceVerdict;
import mx.nexus.diagnosis.report.PathVerdict;
import mx.nexus.diagnosis.ui.components.DeepPane;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import mx.nexus.diagnosis.ui.components.FxmlView;
import mx.nexus.diagnosis.ui.components.HotVisorPane;
import mx.nexus.diagnosis.ui.components.LatencyChart;
import mx.nexus.diagnosis.ui.components.NetworkPathPane;
import mx.nexus.diagnosis.ui.components.SpeedGauge;
import mx.nexus.diagnosis.ui.components.TraceMode;
import java.util.*;
import java.util.function.Consumer;
import javafx.animation.Animation;
import javafx.animation.Interpolator;
import javafx.animation.PauseTransition;
import javafx.animation.TranslateTransition;
import javafx.application.Platform;
import javafx.css.PseudoClass;
import javafx.geometry.Bounds;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Line;
import javafx.scene.shape.Rectangle;
import javafx.util.Duration;

import static mx.nexus.diagnosis.config.NexusConfig.DNS;
import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static mx.nexus.diagnosis.ui.components.Components.*;

// VISTA PRINCIPAL: CABECERA DE VISTAS Y AVISOS, VISTA DE RED Y VISTA DE HERRAMIENTAS; CONSTRUYE EL ÁRBOL UNA VEZ.
// EL CONTROLADOR ACTUALIZA LOS NODOS MUTABLES CON DATOS EN VIVO.
public final class DashboardScreen {
    private static final PseudoClass ACTIVE = PseudoClass.getPseudoClass("active");
    private static final PseudoClass UPLOAD = PseudoClass.getPseudoClass("upload");
    private static final PseudoClass WARN = PseudoClass.getPseudoClass("warn");
    private static final PseudoClass GOOD = PseudoClass.getPseudoClass("good");
    private static final PseudoClass PAUSED = PseudoClass.getPseudoClass("paused");
    public static final String HOT_WAITING = "Hot visor espera un traceroute completado…";

    // ESQUEMA DE COLUMNAS DE LA COMPROBACION DNS: NOMBRE E IP APILADOS, LATENCIAS EN UNA CELDA Y UN GLIFO POR SEÑAL DE
    // SEGURIDAD. CADA ANCHO FIJO ES SU CABECERA MAS 4 px: LA FILA MIDE 426 px Y ES LA QUE FIJA LOS UMBRALES DEL MOSAICO
    private static final TableColumnSpec[] DNS_COLS = {
            new TableColumnSpec("Servidor", 96, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Latencia/DNSSEC", 98, Pos.CENTER_RIGHT, false),
            new TableColumnSpec("Estado", 40, Pos.CENTER, false),
            new TableColumnSpec("DoH", 28, Pos.CENTER, false),
            new TableColumnSpec("DoT", 26, Pos.CENTER, false),
            new TableColumnSpec("DNSSEC", 48, Pos.CENTER, false),
            new TableColumnSpec("Canal", 34, Pos.CENTER, false)
    };
    // COLUMNAS DE LA INSPECCION TLS, LA CARA DE SEGURIDAD DEL BLOQUE DNS: HOST, ESTADO, EMISOR DE LA HOJA Y PROTOCOLO
    private static final TableColumnSpec[] TLS_COLS = {
            new TableColumnSpec("Host", 140, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Estado", 44, Pos.CENTER, false),
            new TableColumnSpec("Emisor hoja", 120, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Protocolo", 65, Pos.CENTER_LEFT, false)
    };
    // MARCA DE UN CUERPO DE CARA: GUARDA COMO ELEGIR SU CARA PARA QUE reveal LA MUESTRE AL SALTAR A UN AVISO
    private static final Object FACE = new Object();

    // VISTAS: CADA UNA CON SU PROPIO DESPLAZAMIENTO; EL SELECTOR DE LA CABECERA ELIGE LA VISIBLE
    private final StackPane views;
    private final Map<View, ScrollPane> pages = new EnumMap<>(View.class);
    private final Segmented<View> viewSelector;
    private View shownView = View.NETWORK;
    private final NetworkPathPane path;
    private final DeepPane deep;

    // RESUMEN GENERAL: RETIENE EL ULTIMO ESTADO MEDIDO POR DOMINIO Y APUNTA AL BLOQUE QUE EXPLICA CADA AVISO.
    // EL CAJON CUELGA BAJO LA CABECERA: OCULTO SIN AVISOS, ASOMA SU BORDE CON ELLOS Y SE DESPLIEGA BAJO EL PUNTERO
    private final Map<String, Notice> notices = new LinkedHashMap<>();
    private StackPane overviewIcon;
    private VBox overviewCard;
    private HBox overviewWarnings;
    private Region overviewEdge;
    private Label overviewGlyph, overviewState;
    private Drawer drawer = Drawer.HIDDEN;
    private TranslateTransition motion;
    private final Map<String, Button> overviewButtons = new HashMap<>();

    // GRAFICAS Y CONTENEDORES DINAMICOS
    public final LatencyChart pingChart = new LatencyChart();
    public StackPane gaugeBox;
    public final SpeedGauge gauge = new SpeedGauge();
    public VBox traceHops;
    private final HotVisorPane hotPane = new HotVisorPane();
    private Label pingNote;
    private Segmented<TraceMode> traceModes;
    private Consumer<TraceMode> traceModeAction = mode -> {};
    public VBox dnsRows;
    public VBox deviceRows;
    public Button traceRefresh, bwRefresh, bwCancel, pingClear;

    // ETIQUETAS MUTABLES (LAS ACTUALIZA LA LOGICA REAL)
    // SALTOS DE TRACEROUTE YA PINTADOS: PERMITE AÑADIR INCREMENTALMENTE EN VEZ DE RECONSTRUIR TODA LA LISTA
    private List<TraceRow> traceRendered = List.of();
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter, bwReposo, bwP95, bwGrade;
    private Label deviceCount;
    // LATENCIA, ESTADO Y PILDORAS DE SEGURIDAD DNS EMPAREJADOS POR IP DE RESOLVER: UN BARRIDO TARDIO NUNCA ESCRIBE EN
    // LA FILA EQUIVOCADA
    private final Map<Ip, Label> dnsMs = new LinkedHashMap<>();
    private final Map<Ip, StatePill> dnsState = new LinkedHashMap<>();
    private final Map<Ip, DnsStatus> resolverStates = new LinkedHashMap<>();
    private final Map<Ip, DnsPills> dnsPills = new LinkedHashMap<>();
    // LA TARJETA DNS PINTA EL PEOR DE DOS JUICIOS INDEPENDIENTES: RESOLUCION (ESTADO POR FILA) Y SEGURIDAD (CIFRADO,
    // DNSSEC Y CANAL), CADA UNO CON SU PROPIO AVISO
    private VerdictRow dnsSecurityV;
    private State dnsResolution = State.NEUTRAL, dnsSecurity = State.NEUTRAL;
    // CARA DE SEGURIDAD DEL BLOQUE DNS: LA INSPECCION TLS CON SU VEREDICTO EN LA CABECERA Y SU TABLA POR HOST
    private VerdictRow tlsV;
    private Table tlsTable;
    private List<TlsInspect.Chain> displayedChains;
    private State tlsState = State.NEUTRAL;

    // MOSAICO DE PRUEBAS QUE SE REFLUYE SEGUN EL ANCHO
    private final ResponsiveGrid mosaic;
    private final VBox cardPing, cardBw, cardTrace, cardDeep, cardDns;

    // SUBREDES DESCUBIERTAS: PESTAÑAS CLICABLES, CADA UNA CON SUS DISPOSITIVOS; TODAS CUELGAN DEL NODO FIJO "ESTA PC"
    private VBox topologyRoots;
    private ScrollPane topologyScroll;
    private SubnetTab origin;
    private List<Segment> subnets = new ArrayList<>();
    private String selectedSubnetId = PLACEHOLDER_ID;
    private static final String PLACEHOLDER_ID = "Buscando…", PC_ID = "pc";
    private DeviceActions deviceActions = new DeviceActions() {
        @Override public void portal(String connection, Device device, String url) {}
        @Override public void ping(String connection, Device device, Ip address) {}
        @Override public void wake(String connection, Device device) {}
        @Override public void scan(String connection, Device device) {}
    };
    private final Map<DeviceKey, DeviceNode> deviceNodes = new HashMap<>();
    private List<TopologyLink> renderedTree = List.of();
    private final Map<String, SubnetTab> subnetTabs = new HashMap<>();
    private List<Dns> configuredResolvers = List.of();

    // CUERPO: EL FXML DECLARA LAS DOS VISTAS Y EL CONTROLADOR SOLO CONECTA DATOS Y ACCIONES.
    public DashboardScreen() {
        FxmlView view = new FxmlView("/ui/screens/dashboard.fxml");
        views = view.root();
        pages.put(View.NETWORK, view.node("networkView"));
        pages.put(View.TOOLS, view.node("toolsView"));
        overviewDrawer(view.node("notices"));
        // ICONO Y TEXTO POR VISTA; EL SELECTOR NUNCA SE COMPRIME: LA MARCA DE LA BARRA DE TITULO CEDE ANTES QUE EL
        viewSelector = markedSegmented(List.of(View.values()), View::label, next -> glyph(next.glyph(), 15), View.NETWORK, this::view);
        viewSelector.node().setId("dashboard-view");
        viewSelector.node().setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        viewSelector.node().setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        path = new NetworkPathPane(this::updateNotice);
        deep = new DeepPane(this::updateNotice);
        cardPing = pingCard();
        cardBw = bwCard();
        cardTrace = traceCard();
        cardDeep = deep.node();
        cardDns = dnsCard();
        // ANCHO: TRACEROUTE OCUPA DOS FILAS A LA DERECHA CON DIAGNOSTICO PROFUNDO DEBAJO; DNS Y DOBLE PILA, A MITADES IGUALES, VAN BAJO
        // PING Y ANCHO DE BANDA. LOS UMBRALES GARANTIZAN QUE LA TABLA DNS QUEPA EN SU CELDA. CUARTETO: COLUMNA, FILA, ANCHO Y ALTO
        mosaic = ResponsiveGrid.cards(cardPing, cardBw, cardTrace, cardDeep, cardDns, path.dualNode(), path.wifiNode())
                .layout(1490, 6, 0, 0, 2, 1, 2, 0, 2, 1, 4, 0, 2, 2, 4, 2, 2, 1, 0, 1, 2, 1, 2, 1, 2, 1, 0, 2, 4, 1)
                .layout(1000, 2, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 2, 1, 0, 2, 2, 1, 0, 3, 1, 1, 1, 3, 1, 1, 0, 4, 2, 1)
                .layout(680, 2, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 2, 1, 0, 2, 1, 1, 0, 3, 2, 1, 1, 2, 1, 1, 0, 4, 2, 1)
                .layout(0, 1);
        mosaic.reflow(1300);
        resolvers(DNS.resolvers);
        view.<VBox>node("networkContent").getChildren().setAll(path.adaptersNode(), mosaic.node(), devicesCard());
        // HERRAMIENTAS: LA VISTA SOLO ANUNCIA QUE AUN NO HAY UTILIDADES; LAS FUTURAS HERRAMIENTAS DE RED LOCAL VAN AQUI
        VBox tools = card(new FxmlView("/ui/screens/dashboard-tools.fxml").root(), I_TOOLS, "Herramientas NeXus",
                styled("Utilidades de red local", "nx-sub"), null);
        tools.setId("tools-card");
        view.<VBox>node("toolsContent").getChildren().setAll(tools);
        pages.get(View.NETWORK).viewportBoundsProperty().addListener((observable, previous, bounds) -> {
            mosaic.reflow(bounds.getWidth());
            path.reflow(bounds.getWidth());
        });
    }

    public void close() {
        gauge.close();
    }

    public Node node() {
        return views;
    }

    /** Selector de vistas que la ventana coloca en su barra de título. */
    public Node header() {
        return viewSelector.node();
    }

    public Node overviewNode() {
        return overviewCard;
    }

    /** Estado del cajón de avisos: oculto sin avisos, asomando su borde bajo la cabecera o desplegado bajo el puntero. */
    public Drawer drawer() {
        return drawer;
    }

    public View view() {
        return shownView;
    }

    /** Muestra una vista y sincroniza su selector; cada vista conserva su propio desplazamiento. */
    public void view(View next) {
        shownView = next;
        viewSelector.select(next);
        for (Map.Entry<View, ScrollPane> page: pages.entrySet()) show(page.getValue(), page.getKey() == next);
    }

    public void testAdapterAction(Consumer<Adapter> action) {
        path.testAdapterAction(action);
    }

    public void updateTestAdapter(String guid) {
        path.updateTestAdapter(guid);
    }

    public NetworkPathPane path() {
        return path;
    }

    /** Etiqueta de progreso de la sonda elevada dentro de su tarjeta; vacía se oculta. */
    public Label deepProgress() {
        return deep.progress();
    }

    /** Receptor de los detalles que abren las píldoras clicables del adaptador y del diagnóstico profundo. */
    public void detailAction(Consumer<Detail> action) {
        path.detailAction(action);
        deep.detailAction(action);
    }

    public void ipEditAction(Consumer<Adapter> action) {
        path.ipEditAction(action);
    }

    public void adapterActions(Consumer<Adapter> settings, Consumer<Adapter> report) {
        path.adapterActions(settings, report);
    }

    public void deviceActions(DeviceActions actions) {
        deviceActions = actions;
    }

    // ===================== ESTADO GENERAL =====================

    // CAJON DE AVISOS: ESTADO GLOBAL Y BOTONES QUE REVELAN SU BLOQUE; EL RECORTE DEL ANFITRION LO ESCONDE TRAS LA CABECERA
    private void overviewDrawer(StackPane host) {
        FxmlView view = new FxmlView("/ui/screens/dashboard-overview.fxml");
        overviewCard = view.root();
        overviewIcon = view.node("icon");
        overviewGlyph = glyph(I_WARN, 18);
        overviewIcon.getChildren().add(overviewGlyph);
        overviewState = view.node("state");
        overviewWarnings = view.node("warnings");
        overviewEdge = view.node("edge");
        boxState(overviewCard, State.NEUTRAL);
        Rectangle clip = new Rectangle();
        clip.widthProperty().bind(host.widthProperty());
        clip.heightProperty().bind(host.heightProperty());
        host.setClip(clip);
        StackPane.setMargin(overviewCard, new Insets(0, 20, 0, 20));
        host.getChildren().add(overviewCard);
        motion = new TranslateTransition(Duration.millis(260), overviewCard);
        motion.setOnFinished(event -> overviewCard.setVisible(drawer != Drawer.HIDDEN));
        // RECOGIDO SOLO SU BORDE ES ALCANZABLE: ENTRAR CON EL PUNTERO LO DESPLIEGA Y SALIR LO RECOGE. MIENTRAS SE RECOGE
        // TRAS ELEGIR UN AVISO, EL BORDE PASA BAJO EL PUNTERO QUIETO Y NO DEBE VOLVER A ABRIRLO
        overviewCard.setOnMouseEntered(event -> {
            if (drawer == Drawer.PEEK && motion.getStatus() != Animation.Status.RUNNING) slide(Drawer.OPEN);
        });
        overviewCard.setOnMouseExited(event -> {
            if (drawer == Drawer.OPEN) slide(Drawer.PEEK);
        });
        // LA ALTURA Y LA POSICION DEL BORDE SOLO SE CONOCEN AL DISPONER Y CAMBIAN CON LOS AVISOS: EL DESTINO SE RECALCULA
        // SIN ANIMAR; EL BORDE SE COLOCA DESPUES DE MEDIR EL CAJON, POR ESO AMBOS AVISAN
        overviewCard.heightProperty().addListener((observable, previous, height) -> settle());
        overviewEdge.layoutYProperty().addListener((observable, previous, layoutY) -> settle());
    }

    private void settle() {
        double target = target();
        if (Double.isNaN(target)) return;
        if (motion.getStatus() == Animation.Status.RUNNING) {
            motion.stop();
            motion.setToY(target);
            motion.playFromStart();
        } else {
            overviewCard.setTranslateY(target);
            overviewCard.setVisible(drawer != Drawer.HIDDEN);
        }
    }

    // BAJA CON ease-out (ASOMAR, DESPLEGAR) Y SUBE CON ease-in (RECOGER, ESCONDER); SIN MEDIR, EL OYENTE DE ALTURA LO COLOCA
    private void slide(Drawer next) {
        boolean lowering = next.ordinal() > drawer.ordinal();
        drawer = next;
        double target = target();
        if (Double.isNaN(target)) {
            overviewCard.setVisible(next != Drawer.HIDDEN);
            return;
        }
        overviewCard.setVisible(true);
        motion.stop();
        motion.setToY(target);
        motion.setInterpolator(lowering ? Interpolator.EASE_OUT : Interpolator.EASE_IN);
        motion.playFromStart();
    }

    // DESTINO VERTICAL DEL ESTADO: TODO EL CAJON TRAS LA CABECERA, SOLO SU BORDE A LA VISTA O DESPLEGADO; NaN SIN MEDIR
    private double target() {
        double height = overviewCard.getHeight();
        if (height <= 0) return Double.NaN;
        return switch (drawer) {
            case HIDDEN -> -height;
            case PEEK -> -overviewEdge.getLayoutY();
            case OPEN -> 0;
        };
    }

    private void updateNotice(String id, String title, State state, boolean measured, Node target) {
        Notice notice = new Notice(id, title, state, measured, target);
        // LAS SONDAS REPITEN EL MISMO AVISO VARIAS VECES POR SEGUNDO; SIN CAMBIOS NO SE RECONSTRUYE LA TIRA
        if (notice.equals(notices.put(id, notice))) return;
        List<Notice> problems = notices.values().stream()
                .filter(n -> n.measured() && (n.state() == State.BAD || n.state() == State.AMBER))
                .sorted((a, b) -> {
                    int bySeverity = Integer.compare(b.state().severity(true), a.state().severity(true));
                    return bySeverity != 0 ? bySeverity : Integer.compare(priority(a.id()), priority(b.id()));
                })
                .toList();
        overviewIcon.getStyleClass().removeAll("nx-overview-warn", "nx-overview-bad");
        if (problems.isEmpty()) {
            overviewWarnings.getChildren().clear();
            if (drawer != Drawer.HIDDEN) slide(Drawer.HIDDEN);
            return;
        }
        boolean bad = problems.stream().anyMatch(n -> n.state() == State.BAD);
        boxState(overviewCard, bad ? State.BAD : State.AMBER);
        overviewIcon.getStyleClass().add(bad ? "nx-overview-bad" : "nx-overview-warn");
        overviewGlyph.setText(bad ? I_X_C : I_WARN);
        overviewState.setText(problems.size() + (problems.size() == 1 ? " aviso" : " avisos"));
        int visible = Math.min(2, problems.size());
        List<Node> buttons = new ArrayList<>(visible + 1);
        for (int i = 0; i < visible; i++) buttons.add(overviewButton(problems.get(i)));
        if (problems.size() > visible) buttons.add(tag("+" + (problems.size() - visible), "nx-tag-neutral"));
        overviewWarnings.getChildren().setAll(buttons);
        if (drawer == Drawer.HIDDEN) slide(Drawer.PEEK);
    }

    // CADA AVISO CONSERVA SU BOTON, SU GLIFO Y SU TOOLTIP; UNA ACTUALIZACION SOLO CAMBIA TEXTO Y CLASES DE ESTADO
    private Button overviewButton(Notice notice) {
        Button button = overviewButtons.computeIfAbsent(notice.id(), id -> {
            Label glyph = glyph(stateGlyph(notice.state()), 18);
            glyph.getStyleClass().add("nx-status-glyph");
            Button created = button("Aviso", glyph, null, false);
            created.getStyleClass().add("nx-overview-notice");
            created.setMinWidth(0);
            created.setMaxWidth(165);
            return created;
        });
        Label glyph = (Label) button.getGraphic();
        glyph.setText(stateGlyph(notice.state()));
        tint(glyph, notice.state());
        button.setText(notice.title());
        surface(button, notice.state());
        // ELEGIR UN AVISO RECOGE EL CAJON ANTES DE SALTAR A SU BLOQUE
        button.setOnAction(e -> {
            slide(Drawer.PEEK);
            reveal(notice.target());
        });
        return tip(button, "Ir a " + notice.title());
    }

    // CAMBIA A LA VISTA QUE CONTIENE EL DESTINO, ELIGE LA CARA QUE LO ALOJA Y DESPLAZA Y RESALTA UN MOMENTO SU TARJETA
    private void reveal(Node target) {
        View owner = null;
        Node card = null;
        for (Node node = target; node != null && owner == null; node = node.getParent()) {
            if (node.hasProperties() && node.getProperties().get(FACE) instanceof Runnable face) face.run();
            if (card == null && node.getStyleClass().contains("nx-card")) card = node;
            for (Map.Entry<View, ScrollPane> page: pages.entrySet()) if (node == page.getValue().getContent()) owner = page.getKey();
        }
        if (owner == null || card == null) return;
        view(owner);
        ScrollPane page = pages.get(owner);
        Node block = card;
        Platform.runLater(() -> {
            if (block.getScene() == null) return;
            // LA VISTA RECIEN MOSTRADA AUN NO SE HA MEDIDO: SE APLICA CSS Y SE DISPONE ANTES DE CALCULAR EL DESPLAZAMIENTO
            views.applyCss();
            views.layout();
            Node content = page.getContent();
            Bounds bounds = content.sceneToLocal(block.localToScene(block.getBoundsInLocal()));
            double range = Math.max(1, content.getBoundsInLocal().getHeight() - page.getViewportBounds().getHeight());
            // EL BLOQUE QUEDA BAJO EL BORDE DEL CAJON RECOGIDO, NUNCA TAPADO POR EL
            page.setVvalue(Math.clamp((bounds.getMinY() - 24) / range, 0, 1));
            block.getStyleClass().remove("nx-jump-target");
            block.getStyleClass().add("nx-jump-target");
            PauseTransition pulse = new PauseTransition(Duration.seconds(1.2));
            pulse.setOnFinished(e -> block.getStyleClass().remove("nx-jump-target"));
            pulse.play();
        });
    }

    private static int priority(String id) {
        if (id.startsWith("connection-") || id.equals("routes") || id.equals("nic")) return 0;
        if (id.equals("dns") || id.equals("dns-security") || id.equals("roots") || id.equals("services")) return 1;
        return 2;
    }

    // ===================== MOSAICO DE PRUEBAS =====================

    private VBox pingCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-ping.fxml");
        pingLast = view.node("last");
        pingLoss = view.node("loss");
        pingMin = view.node("min");
        pingAvg = view.node("avg");
        pingMax = view.node("max");
        pingJitter = view.node("jitter");
        pingNote = styled("En pausa: Hot visor activo", "nx-sub");
        show(pingNote, false);
        view.<StackPane>node("chart").getChildren().addAll(pingChart, pingNote);
        view.<HBox>node("minimum").getChildren().addFirst(icon(I_DOWN, 16, Tone.GOOD));
        view.<HBox>node("maximum").getChildren().addFirst(icon(I_UP, 16, Tone.WARN));
        pingSub = styled("→ " + PING.host, "nx-sub");
        // SOLO UN PING TEMPORAL A UN DISPOSITIVO OFRECE VOLVER AL DESTINO DE LA CONFIGURACION
        pingClear = tip(button("Limpiar", I_X_C, false), "Volver a hacer ping al destino de la configuración");
        pingClear.setId("ping-clear");
        pingClear.getStyleClass().add("nx-btn-sm");
        pingClear.setDisable(true);
        show(pingClear, false);
        return card(view.root(), I_HEART, "Ping", pingSub, pingClear);
    }

    private VBox traceCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-traceroute.fxml");
        traceSub = styled("Ejecutando al iniciar…", "nx-sub");
        traceRefresh = refreshButton();
        traceHops = view.node("hops");
        traceHops.getChildren().add(hint("Ejecutando traceroute…"));
        hotPane.hint(HOT_WAITING);
        show(hotPane, false);
        view.<VBox>node("body").getChildren().add(hotPane);
        // PILDORA SEGMENTADA DE ICONOS JUNTO A Reanalizar: UN BOTON POR MODO Y SIEMPRE UNO ACTIVO
        traceModes = segmented(List.of(TraceMode.values()), TraceMode::label, TraceMode::glyph, TraceMode.ROUTE, this::traceMode);
        traceModes.node().setId("trace-mode");
        HBox actions = new HBox(6, traceModes.node(), traceRefresh);
        actions.setAlignment(Pos.CENTER_RIGHT);
        // REANALIZAR MIDE LO MISMO QUE LA PÍLDORA SEGMENTADA: EL ESTILO EN LÍNEA GANA A LA ALTURA FIJA DE LA HOJA CSS
        traceModes.node().heightProperty().addListener((observable, previous, height) -> traceRefresh.setStyle(
                "-fx-min-height: " + height.doubleValue() + "px; -fx-pref-height: " + height.doubleValue() + "px;"));
        return card(view.root(), I_ROUTE, "Traceroute", traceSub, actions);
    }

    private HBox hop(TraceRow h) {
        Label num = colored(h.number(), SCALE_LABEL, Tone.ACCENT);
        num.setMinWidth(36);
        num.setAlignment(Pos.CENTER_RIGHT);
        num.getStyleClass().add("nx-bold");
        Tone tone = h.state() == State.NEUTRAL ? Tone.SUBTLE : Tone.of(h.state());
        Label detail = styled(h.detail(), "nx-sub");
        if (h.state() == State.AMBER) tint(detail, h.state());
        VBox names = new VBox(copyCell(h.address(), SCALE_LABEL, h.pending() ? Tone.SUBTLE : Tone.TEXT), detail);
        names.setMinWidth(0);
        HBox.setHgrow(names, Priority.ALWAYS);
        // LA TUPLA DE LATENCIAS NUNCA SE TRUNCA: ES LA MEDIDA; EL NOMBRE Y EL DETALLE CEDEN ANCHO CON PUNTOS SUSPENSIVOS
        Label ms = colored(h.ms(), SCALE_LABEL, tone);
        ms.setMinWidth(Region.USE_PREF_SIZE);
        HBox row = new HBox(12, num, icon(I_DOT, 9, tone), names, ms);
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
        show(bwCancel, false);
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
        view.<HBox>node("downloadStat").getChildren().addFirst(icon(I_DOWN, 16, Tone.ACCENT));
        view.<HBox>node("uploadStat").getChildren().addFirst(icon(I_UP, 16, Tone.INFO));
        // NUMERO DESTACADO CENTRAL SEGUN EL VALOR ANIMADO DE LA AGUJA (Mbps / Gbps); EL COLOR LO FIJA :upload
        gauge.onValue(v -> {
            bwCenterNum.setText(v >= 1000 ? String.format(Locale.US, "%.2f", v / 1000) : Long.toString(Math.round(v)));
            bwCenterUnit.setText(v >= 1000 ? "Gbps" : "Mbps");
        });
        gauge.value(0, false);
        return card(view.root(), I_SPEED, "Ancho de banda", bwSub, new HBox(6, bwCancel, bwRefresh));
    }

    private VBox dnsCard() {
        Table table = table(DNS_COLS);
        dnsRows = table.rows();
        // EL TITULO YA NOMBRA CADA CARA: SU VEREDICTO ES SOLO ICONO Y EL RESUMEN VIVE EN EL TOOLTIP
        dnsSecurityV = verdictRow();
        show(dnsSecurityV.value(), false);
        dnsSecurityV.pill().node.getStyleClass().add("nx-icon-only");
        tlsV = verdictRow();
        show(tlsV.value(), false);
        tlsV.pill().node.getStyleClass().add("nx-icon-only");
        tlsTable = table(TLS_COLS);
        tlsTable.rows().getChildren().setAll(hint("Sin datos de inspección TLS"));
        VBox card = faceted(I_GLOBE, "dns-facet",
                new Face("Comprobación DNS", "Resolución, latencia y seguridad por servidor", dnsSecurityV.pill().node, table.node()),
                new Face("Interceptación TLS", "Verificación de cadena contra cacerts y Windows", tlsV.pill().node, tlsTable.node()));
        card.setId("dns-check-card");
        return card;
    }

    // TARJETA DE DOS CARAS: EL SELECTOR DE ICONOS DE LA CABECERA CAMBIA TITULO, SUBTITULO, VEREDICTO Y CUERPO; CADA CUERPO
    // RECUERDA COMO ELEGIR SU CARA PARA QUE reveal LA MUESTRE AL SALTAR A UN AVISO
    private VBox faceted(String glyph, String selectorId, Face network, Face security) {
        Label subtitle = styled(network.subtitle(), "nx-sub");
        HBox trailing = new HBox(8, network.verdict(), security.verdict());
        trailing.setAlignment(Pos.CENTER_RIGHT);
        VBox card = card(card(12, network.body(), security.body()), glyph, network.title(), subtitle, trailing);
        Label title = (Label) card.lookup(".nx-card-title");
        Consumer<Facet> swap = facet -> {
            Face shown = facet == Facet.NETWORK ? network : security;
            title.setText(shown.title());
            subtitle.setText(shown.subtitle());
            show(network.verdict(), facet == Facet.NETWORK);
            show(security.verdict(), facet == Facet.SECURITY);
            show(network.body(), facet == Facet.NETWORK);
            show(security.body(), facet == Facet.SECURITY);
        };
        Segmented<Facet> faces = segmented(List.of(Facet.values()), Facet::label, Facet::glyph, Facet.NETWORK, swap);
        faces.node().setId(selectorId);
        trailing.getChildren().add(faces.node());
        swap.accept(Facet.NETWORK);
        network.body().getProperties().put(FACE, (Runnable) () -> {
            faces.select(Facet.NETWORK);
            swap.accept(Facet.NETWORK);
        });
        security.body().getProperties().put(FACE, (Runnable) () -> {
            faces.select(Facet.SECURITY);
            swap.accept(Facet.SECURITY);
        });
        return card;
    }

    // RECONSTRUYE LA TABLA DNS DESDE LOS RESOLVERS CONFIGURADOS; LATENCIA, ESTADO Y PILDORAS SE RELLENAN AL SONDEAR
    public void resolvers(List<Dns> list) {
        if (configuredResolvers.equals(list)) return;
        configuredResolvers = List.copyOf(list);
        dnsMs.clear();
        dnsState.clear();
        resolverStates.clear();
        dnsPills.clear();
        List<Node> rows = new ArrayList<>();
        for (Dns resolver: list) for (Ip server: resolver.servers()) {
            Label ms = styled("…", "nx-dns-ms");
            StatePill state = gridPill();
            DnsPills pills = new DnsPills(gridPill(), gridPill(), gridPill(), gridPill());
            dnsMs.put(server, ms);
            dnsState.put(server, state);
            dnsPills.put(server, pills);
            rows.add(columnRow(true, DNS_COLS, iconCell(I_GLOBE, colored(resolver.name(), SCALE_VALUE, Tone.TEXT),
                    copyCell(server.text(), SCALE_TAG, Tone.SOFT)), ms, state.node,
                    pills.doh().node, pills.dot().node, pills.dnssec().node, pills.leaks().node));
        }
        dnsRows.getChildren().setAll(rows);
        dnsSecurity = State.NEUTRAL;
        updateVerdict(dnsSecurityV, State.NEUTRAL, "Sin sondear", "Seguridad DNS sin sondear");
        updateNotice("dns-security", "Seguridad DNS", State.NEUTRAL, false, cardDns);
        refreshDnsOverview();
    }

    // ===================== DISPOSITIVOS DE LA RED LOCAL =====================

    private VBox devicesCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-devices.fxml");
        deviceCount = tag("0 conectados", "nx-tag-neutral");
        topologyRoots = view.node("topology");
        topologyScroll = view.node("topologyScroll");
        // ORIGEN DEL ESQUEMA: EL PROPIO EQUIPO NO SE SELECCIONA NI RECIBE FOCO; SOLO ANCLA LAS RUTAS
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
        origin = new SubnetTab(node, pc.node("title"), pc.node("detail"), pc.node("count"), glyph);
        origin.title().setText("Esta PC");
        show(origin.count(), false);
        topologyRoots.layoutBoundsProperty().addListener((observable, oldBounds, bounds) ->
                topologyScroll.setPrefViewportHeight(Math.min(350, Math.max(76, bounds.getHeight() + 12))));
        Table table = DeviceTable.table();
        deviceRows = table.rows();
        VBox card = view.root();
        card.getChildren().add(table.node());
        subnets(List.of(new Segment(PLACEHOLDER_ID, "", null, "Explorando la red local", Segment.Kind.PRIMARY_DHCP,
                Segment.Layout.CHAIN, 0, List.of(), "", PLACEHOLDER_ID)));
        return card(card, I_DEVICES, "Conexiones, rutas y dispositivos",
                styled("Croquis de la LAN y dispositivos conectados", "nx-sub"), deviceCount);
    }

    // LA SELECCION PERTENECE A LA RUTA ESTABLE, NUNCA A SU CIDR NI A SU POSICION EN EL ARBOL.
    public void subnets(List<Segment> list) {
        subnets = list.isEmpty() ? new ArrayList<>(List.of(new Segment(PLACEHOLDER_ID, "", null, "Sin redes activas",
                Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(), "", PLACEHOLDER_ID))) : new ArrayList<>(list);
        subnets.sort(Comparator.comparingInt(Segment::order).thenComparing(Segment::id));
        Set<String> present = new HashSet<>();
        for (Segment subnet: subnets) present.add(subnet.id());
        deviceNodes.keySet().removeIf(key -> !present.contains(key.subnetId()));
        int index = indexOfId(selectedSubnetId);
        if (index < 0 || subnets.get(index).kind() == Segment.Kind.TRANSIT)
            selectedSubnetId = subnets.stream().filter(subnet -> subnet.kind() != Segment.Kind.TRANSIT)
                    .map(Segment::id).findFirst().orElse("");
        renderTopology();
        showSubnet();
    }

    public String selectedSubnetId() {
        return selectedSubnetId;
    }

    public void selectSubnet(String id) {
        int index = indexOfId(id);
        if (index < 0 || subnets.get(index).kind() == Segment.Kind.TRANSIT) return;
        selectedSubnetId = id;
        renderTopology();
        showSubnet();
    }

    public void applyNetwork(Computer snapshot) {
        path.updateNetwork(snapshot);
        // EL PROPIO EQUIPO ES LA FILA DE LA LAN PRINCIPAL QUE LLEVA LA MAC DE SU ADAPTADOR
        String host = "";
        for (Computer.Link link: snapshot.adapters()) for (Segment network: link.networks())
            if (network.kind() == Segment.Kind.PRIMARY_DHCP && link.adapter().mac() != null)
                for (Device device: network.devices()) if (link.adapter().mac().equals(device.mac())) host = device.hostname();
        origin.detail().setText(host);
        subnets(snapshot.adapters().stream().flatMap(adapter -> adapter.networks().stream()).toList());
    }

    private int indexOfId(String id) {
        for (int i = 0; i < subnets.size(); i++) if (subnets.get(i).id().equals(id)) return i;
        return -1;
    }

    private void renderTopology() {
        Map<String, Segment> indexed = new LinkedHashMap<>();
        List<TopologyLink> links = new ArrayList<>();
        for (Segment subnet: subnets) {
            indexed.put(subnet.id(), subnet);
            links.add(new TopologyLink(subnet.id(), subnet.parentId(), subnet.layout(), subnet.order(),
                    subnet.kind() == Segment.Kind.TRANSIT ? subnet.label() : ""));
            if (subnet.kind() == Segment.Kind.TRANSIT) {
                subnetTabs.remove(subnet.id());
                continue;
            }
            SubnetTab tab = subnetTabs.computeIfAbsent(subnet.id(), id -> {
                FxmlView view = new FxmlView("/ui/components/topology-tab.fxml");
                HBox node = view.root();
                Label glyph = glyph(kindGlyph(subnet.kind()), 18);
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
            // CADA WAN DE LA RAMA SE ANOTA COMO SU RUTA PRIVADA Y LA IP PUBLICA QUE VALIDO; NUNCA COMO UN NODO PROPIO
            StringBuilder detail = new StringBuilder(subnet.detail());
            for (Wan wan: subnet.wans()) detail.append(detail.isEmpty() ? "" : "\n").append(wan.hop()).append(" → ").append(wan.publicIp());
            tab.title().setText(subnet.label());
            tab.detail().setText(detail.toString());
            tab.count().setText(Integer.toString(subnet.devices().size()));
            tab.glyph().setText(kindGlyph(subnet.kind()));
            tab.node().pseudoClassStateChanged(ACTIVE, active);
            tab.node().setAccessibleText(subnet.label() + " · " + detail);
            tab.node().setAccessibleHelp(subnet.coverage());
        }
        subnetTabs.keySet().retainAll(indexed.keySet());
        if (renderedTree.equals(links)) return;
        renderedTree = List.copyOf(links);
        // CADA RAIZ (Y CADA TRAMO CUYO PADRE YA NO EXISTE) CUELGA DEL PROPIO EQUIPO
        Map<String, List<Segment>> children = new LinkedHashMap<>();
        for (Segment subnet: subnets) {
            String parent = indexed.containsKey(subnet.parentId()) ? subnet.parentId() : PC_ID;
            children.computeIfAbsent(parent, ignored -> new ArrayList<>()).add(subnet);
        }
        topologyRoots.getChildren().setAll(topologyPath(PC_ID, indexed, children, new HashSet<>()));
    }

    // LOS HIJOS DE UN MISMO ROUTER COMPARTEN COLUMNA; CADA RAMA PUEDE CONTINUAR HORIZONTALMENTE POR SU PROPIA RUTA.
    private HBox topologyPath(String id, Map<String, Segment> indexed, Map<String, List<Segment>> children, Set<String> visited) {
        HBox path = new HBox(8);
        path.setAlignment(Pos.TOP_LEFT);
        path.setUserData(id);
        path.getStyleClass().add("nx-topology-path");
        if (!visited.add(id)) return path;
        Segment first = indexed.get(id);
        Node head;
        if (first == null) head = origin.node();
        else if (first.kind() == Segment.Kind.TRANSIT) {
            Label gap = colored(first.label(), SCALE_VALUE, Tone.MUTED);
            gap.getStyleClass().add("nx-topology-transit");
            gap.setMinSize(36, 46);
            gap.setAlignment(Pos.CENTER);
            gap.setMouseTransparent(true);
            gap.setFocusTraversable(false);
            head = gap;
        } else head = subnetTabs.get(id).node();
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
        if (first == null) following.addAll(subnets);
        for (Segment child: following) {
            if (visited.contains(child.id())) continue;
            HBox branch = new HBox(8, chainLink(), topologyPath(child.id(), indexed, children, visited));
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

    // CONECTOR TIPO NODO/CADENA ENTRE PESTAÑAS DE LA JERARQUIA (IZQUIERDA A DERECHA)
    private Node chainLink() {
        Line seg = new Line(0, 0, 16, 0);
        seg.getStyleClass().add("nx-topology-edge");
        Circle node = new Circle(3);
        node.getStyleClass().add("nx-topology-junction");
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
        Segment s = subnets.get(index);
        int online = 0;
        List<Node> rows = new ArrayList<>();
        Set<DeviceKey> present = new HashSet<>();
        for (Device d: s.devices()) {
            if (d.presence() == Device.Presence.OBSERVED) online++;
            // LA IP PUBLICA SE ANOTA EN EL ROUTER DE SU RAMA PRIVADA; NUNCA CREA UNA FILA NI UN NODO PROPIO
            List<Wan> wans = s.wans().stream().filter(wan -> d.ip().same(wan.hop())).toList();
            DeviceKey key = new DeviceKey(s.id(), d.ip(), d.mac());
            present.add(key);
            DeviceNode previous = deviceNodes.get(key);
            // LOS TIEMPOS DE OBSERVACION CAMBIAN EN CADA RONDA PERO NO SE MUESTRAN: SOLO LO VISIBLE RECONSTRUYE LA FILA
            Device shown = previous == null ? null : previous.data();
            if (shown == null || !previous.wans().equals(wans) || !shown.ip().equals(d.ip()) || !Objects.equals(shown.mac(), d.mac())
                    || shown.router() != d.router() || !shown.addresses().equals(d.addresses()) || !shown.name().equals(d.name())
                    || shown.kind() != d.kind() || !shown.hostname().equals(d.hostname()) || !shown.vendor().equals(d.vendor())
                    || !shown.evidence().equals(d.evidence()) || shown.presence() != d.presence()) {
                previous = new DeviceNode(d, wans, DeviceTable.row(d, wans, selectedSubnetId, deviceActions == null ? null : new DeviceTable.Actions() {
                    public void portal(String link, Device row, String url) { deviceActions.portal(link, row, url); }
                    public void ping(String connection, Device row, Ip address) { deviceActions.ping(connection, row, address); }
                    public void wake(String link, Device row) { deviceActions.wake(link, row); }
                    public void scan(String connection, Device row) { deviceActions.scan(connection, row); }
                }));
                deviceNodes.put(key, previous);
            }
            rows.add(previous.node());
        }
        deviceNodes.keySet().removeIf(key -> key.subnetId().equals(s.id()) && !present.contains(key));
        boolean upstream = s.kind() == Segment.Kind.UPSTREAM_ROUTER || s.kind() == Segment.Kind.ONT || s.kind() == Segment.Kind.WAN;
        deviceCount.setText(online + (upstream ? " observados" : " conectados"));
        if (!deviceRows.getChildren().equals(rows)) deviceRows.getChildren().setAll(rows);
    }

    private static String kindGlyph(Segment.Kind kind) {
        return switch (kind) {
            case PRIMARY_DHCP, LAN -> I_NETWORK;
            case ONT, SECONDARY_ROUTER, UPSTREAM_ROUTER, WAN, TRANSIT -> I_ROUTE;
            case VPN -> I_STREAM;
        };
    }

    // ===================== ACTUALIZACIONES EN VIVO =====================

    public void updateIdentity(PublicIdentity identity, String guid, String v6Guid) {
        path.updateIdentity(identity, guid, v6Guid);
    }

    public void cgnat(TopologyUpstream.CgnatCriterion reason) {
        path.cgnat(reason);
    }

    public void updateEgressAsn(String label) {
        path.updateEgressAsn(label);
    }

    // BUFFERBLOAT: null = SIN MEDIR (NEUTRAL); "N/A" = SIN ICMP/OFFLINE (NEUTRAL, DISTINTO DE APROBADO); RESTO = MEDIDO
    public void updateBufferbloat(BufferbloatResult r) {
        if (r == null || "N/A".equals(r.grade())) {
            bwReposo.setText("—");
            bwP95.setText("—");
            bwGrade.setText(r == null ? "—" : "N/A");
            tint(bwGrade, State.NEUTRAL);
            boxState(cardBw, State.NEUTRAL);
            updateNotice("bufferbloat", "Bufferbloat", State.NEUTRAL, false, cardBw);
            return;
        }
        // REPOSO, p95 Y VEREDICTO BUFFERBLOAT VIVEN EN LA FILA DE STATS DEL ANCHO DE BANDA, NO EN UN BLOQUE APARTE
        String grade = r.grade();
        bwReposo.setText(r.baselineMs() + " ms");
        bwP95.setText("↓" + r.p95Down() + (r.upPresent() ? " ↑" + r.p95Up() : "") + " ms");
        State state = PathVerdict.gradeState(grade);
        bwGrade.setText(grade + " " + gradeWord(grade));
        tint(bwGrade, state);
        boxState(cardBw, state);
        updateNotice("bufferbloat", "Bufferbloat", state, true, cardBw);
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
        pingLoss.pseudoClassStateChanged(GOOD, lossPct == 0);
        pingChart.samples(samples);
        State state = lossPct >= 5 ? State.BAD : lossPct > 0 ? State.AMBER : State.GOOD;
        boxState(cardPing, state);
        updateNotice("ping", "Pérdida de paquetes", state, true, cardPing);
    }

    // EMPAREJADO POR IP DE RESOLVER: UN BARRIDO TARDIO TRAS EDITAR LA LISTA NO ESCRIBE EN LA FILA EQUIVOCADA
    public void updateResolver(Ip ip, String latency, DnsStatus status) {
        Label ms = dnsMs.get(ip);
        if (ms == null) return;
        ms.setText(latency);
        tint(ms, status.state);
        StatePill state = dnsState.get(ip);
        if (state != null) state.set(status.state, switch (status) {
            case OK -> "Resolver: Correcto";
            case DEGRADED -> "Resolver: Degradado";
            case ERROR -> "Resolver: Error";
            case DISABLED -> "No hay registros seleccionados";
        });
        resolverStates.put(ip, status);
        refreshDnsOverview();
    }

    // RESUMEN (PEOR CASO) Y PILDORAS POR IP DE UN BARRIDO DnsHealth; UN RESOLVER EDITADO FUERA YA NO TIENE FILA
    public void updateDnsHealth(List<DnsHealth> batch) {
        State doh = DnsVerdict.aggregate(batch, DnsVerdict::doh);
        State dot = DnsVerdict.aggregate(batch, DnsVerdict::dot);
        State dnssec = DnsVerdict.aggregate(batch, DnsVerdict::dnssec);
        State leaks = DnsVerdict.aggregate(batch, DnsVerdict::leaks);
        State overall = State.worst(true, doh, dot, dnssec, leaks);
        boolean complete = !batch.isEmpty() && doh != State.NEUTRAL && dot != State.NEUTRAL
                && dnssec != State.NEUTRAL && leaks != State.NEUTRAL;
        // LA FALTA DE CIFRADO O VALIDACION NO CORTA LA CONEXION: COMO MUCHO ES UNA ADVERTENCIA
        State state = overall == State.BAD ? State.AMBER : overall;
        boolean measured = complete || state == State.AMBER;
        for (DnsHealth h: batch) {
            DnsPills p = dnsPills.get(h.ip());
            if (p == null) continue;
            p.doh().set(DnsVerdict.doh(h), "DoH: " + probeText(h.doh()));
            p.dot().set(DnsVerdict.dot(h), "DoT: " + probeText(h.dot()));
            p.dnssec().set(DnsVerdict.dnssec(h), "DNSSEC: " + dnssecText(h));
            p.leaks().set(DnsVerdict.leaks(h), "Canal DNS: " + channelText(h));
        }
        String summary = !measured ? "Sondeando…" : switch (state) {
            case GOOD -> "Cifrado y validación correctos";
            case AMBER, BAD -> "Con observaciones";
            case NEUTRAL -> "Inconcluso";
        };
        dnsSecurity = measured ? state : State.NEUTRAL;
        updateVerdict(dnsSecurityV, dnsSecurity, summary, "Seguridad DNS: " + summary + " · DoH " + word(doh) + " · DoT "
                + word(dot) + " · DNSSEC " + word(dnssec) + " · Canal " + word(leaks));
        dnsTint();
        updateNotice("dns-security", "Seguridad DNS", state, measured, cardDns);
    }

    /** Foto de interferencia: la inspección TLS va a la cara de seguridad del bloque DNS; raíces y servicios, al profundo. */
    public void updateInterference(Interference it, boolean wifiPresent) {
        if (it == null) return;
        updateTls(it.tls());
        deep.updateInterference(it, wifiPresent);
    }

    // INSPECCION TLS: VEREDICTO GLOBAL EN LA CABECERA DE LA CARA DE SEGURIDAD Y UNA FILA POR HOST; EL AVISO APUNTA AL
    // CUERPO DE LA CARA PARA QUE reveal LA ELIJA
    private void updateTls(TlsInspect.Verdict v) {
        if (v == null) {
            updateVerdict(tlsV, State.NEUTRAL, "Sin datos", "Inspección TLS sin datos");
            displayedChains = null;
            tlsTable.rows().getChildren().setAll(hint("Sin datos de inspección TLS"));
            tlsState = State.NEUTRAL;
            dnsTint();
            updateNotice("tls", "Interceptación TLS", State.NEUTRAL, false, tlsTable.node());
            return;
        }
        tlsState = InterferenceVerdict.tlsState(v.overall());
        updateVerdict(tlsV, tlsState, InterferenceVerdict.tlsText(v.overall()),
                "Veredicto global: " + InterferenceVerdict.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " — hosts: " + String.join(", ", v.flaggedHosts()) : ""));
        if (!v.chains().equals(displayedChains)) {
            List<Node> rows = new ArrayList<>();
            for (TlsInspect.Chain chain: v.chains()) {
                String issuer = chain.leafIssuerOrg() != null && !chain.leafIssuerOrg().isBlank() ? chain.leafIssuerOrg() : chain.leafIssuer();
                Label protocol = styled(chain.protocol(), "nx-cell");
                tint(protocol, State.NEUTRAL);
                rows.add(columnRow(true, TLS_COLS, copyCell(chain.host(), SCALE_LABEL, Tone.TEXT),
                        statusIcon(InterferenceVerdict.chainState(chain), InterferenceVerdict.chainStateText(chain) + " · " + chain.detail()),
                        copyCell(issuer, SCALE_LABEL, Tone.MUTED), protocol));
            }
            if (rows.isEmpty()) rows.add(hint("Sin cadenas registradas"));
            tlsTable.rows().getChildren().setAll(rows);
            displayedChains = List.copyOf(v.chains());
        }
        dnsTint();
        updateNotice("tls", "Interceptación TLS", tlsState, true, tlsTable.node());
    }

    // LA TARJETA PINTA EL PEOR DE SUS TRES JUICIOS: RESOLUCION, SEGURIDAD DNS E INSPECCION TLS, AUNQUE LA CARA ESTE OCULTA
    private void dnsTint() {
        boxState(cardDns, State.worst(false, dnsResolution, dnsSecurity, tlsState));
    }

    // LA RESOLUCION JUZGA LAS FILAS: TODOS LOS SERVIDORES FALLAN = ERROR; ALGUNO FALLA O DEGRADA = AVISO
    private void refreshDnsOverview() {
        boolean complete = !dnsState.isEmpty() && resolverStates.size() == dnsState.size()
                && resolverStates.values().stream().anyMatch(status -> status != DnsStatus.DISABLED);
        dnsResolution = State.NEUTRAL;
        if (complete) {
            long errors = resolverStates.values().stream().filter(status -> status == DnsStatus.ERROR).count();
            boolean degraded = resolverStates.values().stream().anyMatch(status -> status == DnsStatus.DEGRADED);
            dnsResolution = errors == resolverStates.size() ? State.BAD : errors > 0 || degraded ? State.AMBER : State.GOOD;
        }
        dnsTint();
        updateNotice("dns", "DNS", dnsResolution, complete, cardDns);
    }

    // PILDORA DE CELDA DNS: UN GLIFO CONMUTABLE QUE INICIA NEUTRAL (SIN SONDEAR)
    private static StatePill gridPill() {
        Label g = glyph(stateGlyph(State.NEUTRAL), 18);
        StatePill p = new StatePill(g, g, g);
        p.set(State.NEUTRAL, "Sin sondear");
        return p;
    }

    private static String word(State state) {
        return switch (state) {
            case GOOD -> "correcto";
            case AMBER -> "con observaciones";
            case BAD -> "con fallas";
            case NEUTRAL -> "sin sondear";
        };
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

    /** Muestra el nuevo destino del ping sin medidas; {@code override} indica una IP temporal que Limpiar descarta. */
    public void pingTarget(String host, boolean override) {
        pingSub.setText("→ " + host);
        // EL FOCO SALE DEL BOTON ANTES DE OCULTARLO PARA QUE EL DESPLAZAMIENTO NO SALTE AL SIGUIENTE CONTROL
        if (!override && pingClear.isFocused()) cardPing.requestFocus();
        pingClear.setDisable(!override);
        show(pingClear, override);
        for (Label value: List.of(pingLast, pingMin, pingAvg, pingMax, pingJitter)) value.setText("—");
        pingLoss.setText("— pérdida");
        pingLoss.pseudoClassStateChanged(WARN, false);
        pingLoss.pseudoClassStateChanged(GOOD, false);
        pingChart.samples(new double[0]);
        boxState(cardPing, State.NEUTRAL);
        updateNotice("ping", "Pérdida de paquetes", State.NEUTRAL, false, cardPing);
    }

    public void showPing() {
        reveal(cardPing);
    }

    public void traceModeAction(Consumer<TraceMode> action) {
        traceModeAction = action;
    }

    /** Muestra el cuerpo del modo y avisa al controlador; es idempotente para el mismo modo. */
    public void traceMode(TraceMode mode) {
        boolean hot = mode == TraceMode.HOT_VISOR;
        traceModes.select(mode);
        show(traceHops, !hot);
        show(hotPane, hot);
        traceModeAction.accept(mode);
    }

    public void updateHotVisor(List<HotVisor.Row> rows) {
        hotPane.update(rows);
    }

    public void hotVisorHint(String text) {
        hotPane.hint(text);
    }

    /** Deshabilita la gráfica de ping con su nota mientras Hot visor ocupa la salida de pruebas. */
    public void pingPaused(boolean paused) {
        pingChart.setDisable(paused);
        show(pingNote, paused);
        pingChart.pseudoClassStateChanged(PAUSED, paused);
    }

    public void traceTarget(String host) {
        traceSub.setText("→ " + host + " · listo");
    }

    // SOLO LAS FILAS CUYO DATO CAMBIÓ SE RECONSTRUYEN: LA TRAZA EN VIVO ACTUALIZA SALTOS SUELTOS SIN REPINTAR LA LISTA
    public void updateTrace(List<TraceRow> hops, String sub, boolean complete) {
        traceSub.setText(sub);
        List<Node> nodes = traceHops.getChildren();
        if (hops.isEmpty()) {
            nodes.clear();
            nodes.add(hint("Ejecutando traceroute…"));
            traceRendered = List.of();
            boxState(cardTrace, State.NEUTRAL);
            updateNotice("trace", "Traceroute", State.NEUTRAL, false, cardTrace);
            return;
        }
        if (traceRendered.isEmpty()) nodes.clear();   // QUITA EL PLACEHOLDER
        for (int i = 0; i < hops.size(); i++) {
            if (i < traceRendered.size() && traceRendered.get(i).equals(hops.get(i))) continue;
            if (i < nodes.size()) nodes.set(i, hop(hops.get(i)));
            else nodes.add(hop(hops.get(i)));
        }
        if (nodes.size() > hops.size()) nodes.subList(hops.size(), nodes.size()).clear();
        traceRendered = List.copyOf(hops);
        // UN SALTO CON PÉRDIDA O UN DISPARO DE LATENCIA MARCA LA TARJETA; LOS SALTOS MUDOS O EN MEDICIÓN NO PESAN
        State state = State.worst(false, hops.stream().map(TraceRow::state).toArray(State[]::new));
        boxState(cardTrace, state);
        updateNotice("trace", "Traceroute", state, complete, cardTrace);
    }

    /** Resultado de la sonda elevada (motor WFP, puente, filtros y ETW) para las píldoras del diagnóstico profundo. */
    public void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        deep.updateDeep(r);
    }

    public void updateBandwidth(double mbps, boolean upload, String centerLabel, String pingLine, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.value(mbps, upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText(pingLine);
        bwSub.setText(phaseSub);
    }

    public void bandwidthRunning(boolean running) {
        bwRefresh.setDisable(running);
        show(bwRefresh, !running);
        bwCancel.setDisable(!running);
        show(bwCancel, running);
    }

    public void updateBandwidthPhase(boolean upload, String centerLabel, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.phase(upload);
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

    public void bandwidthResults(String dl, String ul, String jitter) {
        bwDl.setText(dl);
        bwUl.setText(ul);
        bwJitter.setText(jitter);
    }

    private Button refreshButton() {
        Button b = button("Reanalizar", I_REFRESH, false);
        b.getStyleClass().add("nx-btn-sm");
        return b;
    }

    // TIPOS: IDENTIDAD DE FILAS Y CONTRATO DE DATOS DEL CONTROLADOR.
    private record DeviceNode(Device data, List<Wan> wans, HBox node) {}

    private record DeviceKey(String subnetId, Ip ip, Mac mac) {}

    private record SubnetTab(HBox node, Label title, Label detail, Label count, Label glyph) {}

    private record TopologyLink(String id, String parentId, Segment.Layout layout, int order, String transit) {}

    private record Notice(String id, String title, State state, boolean measured, Node target) {}

    // CARA DE UNA TARJETA: TITULO, SUBTITULO, VEREDICTO DE CABECERA Y CUERPO QUE SE MUESTRAN JUNTOS
    private record Face(String title, String subtitle, Node verdict, Node body) {}

    // CUATRO PILDORAS DE SEGURIDAD DE UNA FILA DNS (DoH, DoT, DNSSEC, CANAL), REPINTADAS POR IP AL LLEGAR CADA BARRIDO
    private record DnsPills(StatePill doh, StatePill dot, StatePill dnssec, StatePill leaks) {}

    /** Fila visible de traceroute: posición en el trayecto, estado, dirección, detalle, tupla de latencias y si aún mide. */
    public record TraceRow(String number, State state, String address, String detail, String ms, boolean pending) {}

    // ESTADO DNS: CORRECTO, DEGRADADO SI FALLAN ALGUNOS REGISTROS, ERROR SI FALLAN TODOS O DESACTIVADO.
    public enum DnsStatus {
        OK(State.GOOD), DEGRADED(State.AMBER), ERROR(State.BAD), DISABLED(State.NEUTRAL);
        final State state;

        DnsStatus(State state) {
            this.state = state;
        }
    }

    /** Posiciones del cajón de avisos: tras la cabecera, asomando su borde o desplegado. */
    public enum Drawer {
        HIDDEN, PEEK, OPEN
    }

    /** Vistas del diagnóstico con su icono; el orden define el del selector de la cabecera. */
    public enum View {
        NETWORK("Red", I_NETWORK), TOOLS("Herramientas", I_TOOLS);

        private final String label, glyph;

        View(String label, String glyph) {
            this.label = label;
            this.glyph = glyph;
        }

        public String label() { return label; }

        public String glyph() { return glyph; }
    }

    // CARAS DE UNA TARJETA DE DOS CARAS: RED (LA COMPROBACION) Y SEGURIDAD (LA INSPECCION); SOLO ICONO CON SU TOOLTIP
    private enum Facet {
        NETWORK("Red", I_NETWORK), SECURITY("Seguridad", I_SHIELD);

        private final String label, glyph;

        Facet(String label, String glyph) {
            this.label = label;
            this.glyph = glyph;
        }

        String label() { return label; }

        String glyph() { return glyph; }
    }

    // ACCIONES PUNTUALES DE UNA FILA LAN; LA VISTA SOLO ENTREGA EL DISPOSITIVO Y NUNCA EJECUTA RED.
    public interface DeviceActions {
        void portal(String connection, Device device, String url);

        void ping(String connection, Device device, Ip address);

        void wake(String connection, Device device);

        void scan(String connection, Device device);
    }
}
