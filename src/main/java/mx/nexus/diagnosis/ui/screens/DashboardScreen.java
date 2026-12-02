package mx.nexus.diagnosis.ui.screens;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.HotVisor;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.report.DnsVerdict;
import mx.nexus.diagnosis.report.InterferenceVerdict;
import mx.nexus.diagnosis.report.PathVerdict;
import mx.nexus.diagnosis.ui.components.CheckBoard;
import mx.nexus.diagnosis.ui.components.CheckTreePane;
import mx.nexus.diagnosis.ui.components.DeepPane;
import mx.nexus.diagnosis.ui.components.DevicesPane;
import mx.nexus.diagnosis.ui.components.FxmlView;
import mx.nexus.diagnosis.ui.components.HotVisorPane;
import mx.nexus.diagnosis.ui.components.LatencyChart;
import mx.nexus.diagnosis.ui.components.LinkPane;
import mx.nexus.diagnosis.ui.components.NetworkPathPane;
import mx.nexus.diagnosis.ui.components.RouterPane;
import mx.nexus.diagnosis.ui.components.SpeedGauge;
import mx.nexus.diagnosis.ui.components.ToolsView;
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
import javafx.geometry.Side;
import javafx.scene.CacheHint;
import javafx.scene.control.Button;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.scene.shape.Rectangle;
import javafx.util.Duration;

import static mx.nexus.diagnosis.config.NexusConfig.DNS;
import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static mx.nexus.diagnosis.ui.components.Components.*;

/** Vista principal con cabecera de vistas y avisos, vista de red y vista de herramientas, cuyo árbol se construye una vez. */
public final class DashboardScreen {
    private static final PseudoClass UPLOAD = PseudoClass.getPseudoClass("upload");
    private static final PseudoClass WARN = PseudoClass.getPseudoClass("warn");
    private static final PseudoClass GOOD = PseudoClass.getPseudoClass("good");
    private static final PseudoClass PAUSED = PseudoClass.getPseudoClass("paused");
    public static final String HOT_WAITING = "Esperando un traceroute completo…";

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

    // VISTAS: CADA UNA CON SU PROPIO DESPLAZAMIENTO. EL SELECTOR DE LA CABECERA ELIGE LA VISIBLE
    private final StackPane views;
    private final Map<View, ScrollPane> pages = new EnumMap<>(View.class);
    private final Segmented<View> viewSelector;
    private View shownView = View.NETWORK;
    private final NetworkPathPane path;
    private final DeepPane deep;
    private final RouterPane router;
    private final LinkPane link;

    // RESUMEN GENERAL: RETIENE EL ULTIMO ESTADO MEDIDO POR DOMINIO Y APUNTA AL BLOQUE QUE EXPLICA CADA AVISO.
    // EL CAJON CUELGA BAJO LA CABECERA: OCULTO SIN AVISOS, ASOMA SU BORDE CON ELLOS Y SE DESPLIEGA BAJO EL PUNTERO
    private final Map<String, Notice> notices = new LinkedHashMap<>();
    // AVISOS SIN TARJETA (EL MCP QUE NO ARRANCO): ELEGIRLOS CORRE SU ACCION EN LUGAR DE SALTAR A UN BLOQUE
    private final Map<String, Runnable> alerts = new HashMap<>();
    private StackPane overviewIcon;
    private VBox overviewCard;
    private HBox overviewWarnings;
    private Region overviewEdge;
    private Label overviewGlyph, overviewState;
    private Drawer drawer = Drawer.HIDDEN;
    private TranslateTransition motion;
    private final Map<String, Button> overviewButtons = new HashMap<>();
    // LOS AVISOS QUE NO CABEN EN LA TIRA QUEDAN TRAS "+N", QUE ABRE UN MENU CON CADA UNO
    private Button overviewMore;
    private final ContextMenu overviewMenu = new ContextMenu();
    private List<Notice> overflow = List.of();
    // ARBOL DE PRUEBAS: CADA AVISO CON id DE UNA PRUEBA LO ALIMENTA. UNA PRUEBA BLOQUEADA POR SU PRERREQUISITO SALE DEL
    // CAJON Y SU DESTINO QUEDA GRIS CON EL MOTIVO. LA PESTAÑA ARBOL DIBUJA LA RESOLUCION COMPLETA
    private final CheckBoard board = new CheckBoard();
    private final CheckTreePane tree = new CheckTreePane(this::reveal);
    private final Map<Region, String> held = new HashMap<>();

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
    public Button traceRefresh, bwRefresh, bwCancel, pingClear;

    // ETIQUETAS MUTABLES (LAS ACTUALIZA LA LOGICA REAL)
    // SALTOS DE TRACEROUTE YA PINTADOS: PERMITE AÑADIR INCREMENTALMENTE EN VEZ DE RECONSTRUIR TODA LA LISTA
    private List<TraceRow> traceRendered = List.of();
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter, bwReposo, bwP95, bwGrade;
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

    // CROQUIS DE RUTAS Y TABLA DE DISPOSITIVOS. PAGINA DE HERRAMIENTAS
    private final DevicesPane devices = new DevicesPane();
    private final ToolsView tools = new ToolsView();
    private List<Dns> configuredResolvers = List.of();

    /** Crea la vista con el FXML que declara las tres vistas. */
    public DashboardScreen() {
        FxmlView view = new FxmlView("/ui/screens/dashboard.fxml");
        views = view.root();
        pages.put(View.NETWORK, view.node("networkView"));
        pages.put(View.TOOLS, view.node("toolsView"));
        pages.put(View.TREE, view.node("treeView"));
        view.<VBox>node("treeContent").getChildren().setAll(tree.node());
        overviewDrawer(view.node("notices"));
        // ICONO Y TEXTO POR VISTA. EL SELECTOR NUNCA SE COMPRIME: LA MARCA DE LA BARRA DE TITULO CEDE ANTES QUE EL
        viewSelector = markedSegmented(List.of(View.values()), View::label, next -> glyph(next.glyph(), 15), View.NETWORK, this::view);
        viewSelector.node().setId("dashboard-view");
        viewSelector.node().setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        viewSelector.node().setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        // LOS PANELES PUBLICAN POR EL MISMO EMBUDO Y EL RESUMEN OPCIONAL SOLO VIAJA AL ARBOL DE PRUEBAS
        NoticeSink sink = new NoticeSink() {
            @Override
            public void update(String id, String title, State state, boolean measured, Node target) {
                updateNotice(id, title, state, measured, target, "");
            }

            @Override
            public void update(String id, String title, State state, boolean measured, Node target, String summary) {
                updateNotice(id, title, state, measured, target, summary);
            }
        };
        path = new NetworkPathPane(sink);
        deep = new DeepPane(sink);
        cardPing = pingCard();
        cardBw = bwCard();
        cardTrace = traceCard();
        cardDeep = deep.node();
        cardDns = dnsCard();
        router = new RouterPane(sink);
        link = new LinkPane(sink);
        // ANCHO: TRACEROUTE OCUPA DOS FILAS A LA DERECHA CON DIAGNOSTICO PROFUNDO DEBAJO. DNS Y DOBLE PILA, A MITADES IGUALES, VAN BAJO
        // PING Y ANCHO DE BANDA. ROUTER Y NAT JUNTO A EQUIPO Y ENLACE CIERRAN EL MOSAICO CON LAS MISMAS PROPORCIONES QUE WI-FI Y
        // DIAGNOSTICO PROFUNDO. LOS UMBRALES GARANTIZAN QUE LA TABLA DNS QUEPA EN SU CELDA. CUARTETO: COLUMNA, FILA, ANCHO Y ALTO
        mosaic = ResponsiveGrid.cards(cardPing, cardBw, cardTrace, cardDeep, cardDns, path.dualNode(), path.wifiNode(), router.node(),
                        link.node())
                .layout(1490, 6, 0, 0, 2, 1, 2, 0, 2, 1, 4, 0, 2, 2, 4, 2, 2, 1, 0, 1, 2, 1, 2, 1, 2, 1, 0, 2, 4, 1, 0, 3, 4, 1, 4, 3, 2, 1)
                .layout(1000, 2, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 2, 1, 0, 2, 2, 1, 0, 3, 1, 1, 1, 3, 1, 1, 0, 4, 2, 1, 0, 5, 1, 1, 1, 5, 1, 1)
                .layout(680, 2, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 2, 1, 0, 2, 1, 1, 0, 3, 2, 1, 1, 2, 1, 1, 0, 4, 2, 1, 0, 5, 1, 1, 1, 5, 1, 1)
                .layout(0, 1);
        mosaic.reflow(1300);
        resolvers(DNS.resolvers);
        view.<VBox>node("networkContent").getChildren().setAll(path.adaptersNode(), mosaic.node(), devices.node());
        // HERRAMIENTAS: SU REJILLA SIGUE EL ANCHO DE SU PROPIA PAGINA Y EL HISTORIAL SE RECARGA AL MOSTRARLA
        view.<VBox>node("toolsContent").getChildren().setAll(tools.node());
        pages.get(View.TOOLS).viewportBoundsProperty().addListener((observable, previous, bounds) -> tools.reflow(bounds.getWidth()));
        pages.get(View.TOOLS).visibleProperty().addListener((observable, previous, visible) -> tools.shown(visible));
        pages.get(View.NETWORK).viewportBoundsProperty().addListener((observable, previous, bounds) -> {
            mosaic.reflow(bounds.getWidth());
            path.reflow(bounds.getWidth());
        });
    }

    /** Libera los recursos de la vista. */
    public void close() {
        gauge.close();
    }

    /** Devuelve el nodo raíz de la vista. */
    public Node node() {
        return views;
    }

    /** Selector de vistas que la ventana coloca en su barra de título. */
    public Node header() {
        return viewSelector.node();
    }

    /** Devuelve el nodo de la vista de resumen. */
    public Node overviewNode() {
        return overviewCard;
    }

    /** Estado del cajón de avisos: oculto sin avisos, asomando su borde bajo la cabecera o desplegado bajo el puntero. */
    public Drawer drawer() {
        return drawer;
    }

    /** Devuelve la vista activa. */
    public View view() {
        return shownView;
    }

    /** Muestra una vista y sincroniza su selector. Cada vista conserva su propio desplazamiento. */
    public void view(View next) {
        shownView = next;
        viewSelector.select(next);
        for (Map.Entry<View, ScrollPane> page: pages.entrySet()) show(page.getValue(), page.getKey() == next);
    }

    /** Estado efectivo de cada prueba del árbol con sus dependencias aplicadas, en una foto inmutable segura desde cualquier hilo. */
    public Map<Check, CheckStatus> checks() {
        return board.resolved();
    }

    /** Publica en el cajón un aviso medido que no pertenece a ninguna tarjeta: elegirlo corre {@code open}. */
    public void alert(String id, String title, State state, Runnable open) {
        alerts.put(id, Objects.requireNonNull(open));
        updateNotice(id, title, state, true, null);
    }

    /** Lleva a la tarjeta que muestra la prueba y la resalta. Si un prerrequisito la deshabilita, lleva a la de su causa real. */
    public void reveal(Check check) {
        CheckStatus status = board.resolved().get(check);
        Notice notice = notices.get((status != null && status.blocked() ? status.cause() : check).id());
        if (notice == null) notice = notices.get(check.id());
        if (notice != null) reveal(notice.target());
        else view(View.NETWORK);
    }

    /** Registra la acción de elegir el adaptador de pruebas. */
    public void testAdapterAction(Consumer<Adapter> action) {
        path.testAdapterAction(action);
    }

    /** Marca el adaptador de pruebas. */
    public void updateTestAdapter(String guid) {
        path.updateTestAdapter(guid);
    }

    /** Devuelve el panel de ruta y enlace. */
    public NetworkPathPane path() {
        return path;
    }

    /** Devuelve la tarjeta "Router y NAT". */
    public RouterPane routerPane() {
        return router;
    }

    /** Devuelve la tarjeta "Equipo y enlace". */
    public LinkPane linkPane() {
        return link;
    }

    /** Etiqueta de progreso de la sonda elevada dentro de su tarjeta. Vacía se oculta. */
    public Label deepProgress() {
        return deep.progress();
    }

    /** Receptor de los detalles que abren las píldoras clicables del adaptador, del diagnóstico profundo, del router y del enlace. */
    public void detailAction(Consumer<Detail> action) {
        path.detailAction(action);
        deep.detailAction(action);
        router.detailAction(action);
        link.detailAction(action);
    }

    /** Registra la acción de editar la IP de un adaptador. */
    public void ipEditAction(Consumer<Adapter> action) {
        path.ipEditAction(action);
    }

    /** Registra las acciones de ajustes y de informe de un adaptador. */
    public void adapterActions(Consumer<Adapter> settings, Consumer<Adapter> report) {
        path.adapterActions(settings, report);
    }

    /** Tarjeta de rutas y dispositivos: tramos, tabla, acciones de fila y conflictos de IP. */
    public DevicesPane devices() {
        return devices;
    }

    /** Página Herramientas: historial, Netfix y diagnóstico de impresoras. */
    public ToolsView tools() {
        return tools;
    }

    // ===================== ESTADO GENERAL =====================

    // CAJON DE AVISOS: ESTADO GLOBAL Y BOTONES QUE REVELAN SU BLOQUE. EL RECORTE DEL ANFITRION LO ESCONDE TRAS LA CABECERA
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
        // LA SOMBRA Y LOS BOTONES SOLO SE TRASLADAN: CACHEADOS MIENTRAS SE DESLIZA, LA SOMBRA NO SE RECALCULA POR FOTOGRAMA
        motion.setOnFinished(event -> {
            overviewCard.setCache(false);
            overviewCard.setVisible(drawer != Drawer.HIDDEN);
        });
        overviewMore = button("", null, false);
        overviewMore.setId("overview-more");
        overviewMore.getStyleClass().add("nx-overview-more");
        overviewMore.setMinWidth(Region.USE_PREF_SIZE);
        tip(overviewMore, "Más avisos");
        // EL MENU TAMBIEN ABRE CON CLIC DERECHO. SIN VENTANA (PRUEBAS Y CAPTURAS) NO PUEDE MOSTRARSE PERO SUS ENTRADAS EXISTEN
        overviewMore.setContextMenu(overviewMenu);
        overviewMore.setOnAction(event -> {
            if (overviewMore.getScene() != null && overviewMore.getScene().getWindow() != null)
                overviewMenu.show(overviewMore, Side.BOTTOM, 0, 4);
        });
        overviewMenu.setOnHidden(event -> {
            if (drawer == Drawer.OPEN && !overviewCard.isHover()) slide(Drawer.PEEK);
        });
        // RECOGIDO SOLO SU BORDE ES ALCANZABLE: ENTRAR CON EL PUNTERO LO DESPLIEGA Y SALIR LO RECOGE, SALVO CON EL MENU
        // ABIERTO. MIENTRAS SE RECOGE TRAS ELEGIR UN AVISO, EL BORDE PASA BAJO EL PUNTERO QUIETO Y NO DEBE REABRIRLO
        overviewCard.setOnMouseEntered(event -> {
            if (drawer == Drawer.PEEK && motion.getStatus() != Animation.Status.RUNNING) slide(Drawer.OPEN);
        });
        overviewCard.setOnMouseExited(event -> {
            if (drawer == Drawer.OPEN && !overviewMenu.isShowing()) slide(Drawer.PEEK);
        });
        // LA ALTURA Y LA POSICION DEL BORDE SOLO SE CONOCEN AL DISPONER Y CAMBIAN CON LOS AVISOS: EL DESTINO SE RECALCULA
        // SIN ANIMAR. EL BORDE SE COLOCA DESPUES DE MEDIR EL CAJON, POR ESO AMBOS AVISAN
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

    // BAJA CON ease-out (ASOMAR, DESPLEGAR) Y SUBE CON ease-in (RECOGER, ESCONDER). SIN MEDIR, EL OYENTE DE ALTURA LO COLOCA
    private void slide(Drawer next) {
        boolean lowering = next.ordinal() > drawer.ordinal();
        drawer = next;
        double target = target();
        if (Double.isNaN(target)) {
            overviewCard.setVisible(next != Drawer.HIDDEN);
            return;
        }
        overviewCard.setVisible(true);
        overviewCard.setCacheHint(CacheHint.SPEED);
        overviewCard.setCache(true);
        motion.stop();
        motion.setToY(target);
        motion.setInterpolator(lowering ? Interpolator.EASE_OUT : Interpolator.EASE_IN);
        motion.playFromStart();
    }

    // DESTINO VERTICAL DEL ESTADO: TODO EL CAJON TRAS LA CABECERA, SOLO SU BORDE A LA VISTA O DESPLEGADO. NaN SIN MEDIR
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
        updateNotice(id, title, state, measured, target, "");
    }

    private void updateNotice(String id, String title, State state, boolean measured, Node target, String summary) {
        Notice notice = new Notice(id, title, state, measured, target, summary == null ? "" : summary);
        // LAS SONDAS REPITEN EL MISMO AVISO VARIAS VECES POR SEGUNDO. SIN CAMBIOS NO SE RECONSTRUYE LA TIRA
        if (notice.equals(notices.put(id, notice))) return;
        Check check = Check.of(id);
        if (check != null && board.put(check, state, measured, notice.summary())) tree.update(board.resolved());
        holdBlocked();
        // UNA PRUEBA DESHABILITADA POR SU PRERREQUISITO NO AVISA: LA CAUSA REAL VA PRIMERO, LUEGO GRAVEDAD Y ORDEN DEL ARBOL
        Map<Check, CheckStatus> resolved = board.resolved();
        List<Notice> problems = notices.values().stream()
                .filter(n -> n.measured() && (n.state() == State.BAD || n.state() == State.AMBER))
                .filter(n -> Check.of(n.id()) == null || resolved.get(Check.of(n.id())).state() != State.DISABLED)
                .sorted(Comparator.comparing((Notice n) -> Check.of(n.id()) == null || !board.cause(Check.of(n.id())))
                        .thenComparing(n -> -n.state().severity(true))
                        .thenComparing(n -> Check.of(n.id()) == null ? Integer.MAX_VALUE : Check.of(n.id()).ordinal()))
                .toList();
        overviewIcon.getStyleClass().removeAll("nx-overview-warn", "nx-overview-bad");
        if (problems.isEmpty()) {
            overflow = List.of();
            overviewMenu.hide();
            overviewMenu.getItems().clear();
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
        // LOS AVISOS QUE NO CABEN VAN AL MENU DE "+N": CADA ENTRADA LLEVA SU ESTADO Y REVELA SU TARJETA
        List<Notice> hidden = List.copyOf(problems.subList(visible, problems.size()));
        if (!hidden.equals(overflow)) {
            overflow = hidden;
            List<MenuItem> items = new ArrayList<>(hidden.size());
            for (final Notice entry: hidden) {
                Label mark = glyph(stateGlyph(entry.state()), 13);
                tint(mark, entry.state());
                MenuItem item = new MenuItem(entry.title(), mark);
                item.setOnAction(chosen -> {
                    slide(Drawer.PEEK);
                    if (alerts.get(entry.id()) instanceof Runnable action) action.run();
                    else reveal(entry.target());
                });
                items.add(item);
            }
            overviewMenu.getItems().setAll(items);
        }
        if (!hidden.isEmpty()) {
            overviewMore.setText("+" + hidden.size());
            buttons.add(overviewMore);
        } else overviewMenu.hide();
        if (!overviewWarnings.getChildren().equals(buttons)) overviewWarnings.getChildren().setAll(buttons);
        if (drawer == Drawer.HIDDEN) slide(Drawer.PEEK);
    }

    // CADA AVISO CONSERVA SU BOTON, SU GLIFO Y SU TOOLTIP. UNA ACTUALIZACION SOLO CAMBIA TEXTO Y CLASES DE ESTADO
    private Button overviewButton(Notice notice) {
        Button button = overviewButtons.computeIfAbsent(notice.id(), id -> {
            Label glyph = glyph(stateGlyph(notice.state()), 15);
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
            if (alerts.get(notice.id()) instanceof Runnable action) action.run();
            else reveal(notice.target());
        });
        return tip(button, (alerts.containsKey(notice.id()) ? "Ver " : "Ir a ") + notice.title());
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
            // LA TARJETA PULSA Y, SI EL AVISO APUNTA A UNA PILDORA DENTRO DE ELLA, LA PILDORA TAMBIEN
            List<Node> marked = target == block || !target.getStyleClass().contains("nx-state-badge") ? List.of(block) : List.of(block, target);
            for (Node node: marked) {
                node.getStyleClass().remove("nx-jump-target");
                node.getStyleClass().add("nx-jump-target");
            }
            PauseTransition pulse = new PauseTransition(Duration.seconds(1.2));
            pulse.setOnFinished(e -> marked.forEach(node -> node.getStyleClass().remove("nx-jump-target")));
            pulse.play();
        });
    }

    // UN DESTINO CUYAS PRUEBAS ESTAN TODAS DESHABILITADAS POR UN PRERREQUISITO QUEDA GRIS CON EL MOTIVO. COMPARTIDO CON UNA
    // PRUEBA LIBRE (O SIN ARBOL) CONSERVA SU ESTADO. AL DESBLOQUEARSE RECUPERA EL ESTADO Y EL TOOLTIP DE SU DUEÑO
    private void holdBlocked() {
        Map<Check, CheckStatus> resolved = board.resolved();
        Map<Region, String> reasons = new HashMap<>();
        for (Notice notice: notices.values()) {
            if (!(notice.target() instanceof Region target)) continue;
            Check check = Check.of(notice.id());
            CheckStatus status = check == null ? null : resolved.get(check);
            if (status == null || !status.blocked()) reasons.put(target, null);
            else if (!reasons.containsKey(target)) reasons.put(target, status.summary());
        }
        held.keySet().removeIf(target -> {
            if (reasons.get(target) != null) return false;
            hold(target, null);
            return true;
        });
        reasons.forEach((target, reason) -> {
            if (reason != null && !reason.equals(held.put(target, reason))) hold(target, reason);
        });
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
        pingClear = tip(button("Limpiar", I_X_C, false), "Volver al destino configurado");
        pingClear.setId("ping-clear");
        pingClear.getStyleClass().add("nx-btn-sm");
        pingClear.setDisable(true);
        show(pingClear, false);
        return card(view.root(), I_HEART, "Ping", pingSub, pingClear);
    }

    private VBox traceCard() {
        FxmlView view = new FxmlView("/ui/screens/dashboard-traceroute.fxml");
        traceSub = styled("Iniciando…", "nx-sub");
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
        // UN SALTO MUDO RECORDADO MUESTRA SU ULTIMO ROUTER EN GRIS CON UN DISTINTIVO AMBAR: NO RESPONDIO EN ESTA TRAZA
        boolean known = !h.known().isEmpty();
        Node line = detail;
        if (known) {
            Label mark = tip(badge(h.detail(), BadgeVariant.AMBER), h.known());
            mark.getStyleClass().add("nx-trace-known");
            mark.setMinWidth(Region.USE_PREF_SIZE);
            line = mark;
        }
        VBox names = new VBox(copyCell(h.address(), SCALE_LABEL, h.pending() || known ? Tone.SUBTLE : Tone.TEXT), line);
        names.setMinWidth(0);
        HBox.setHgrow(names, Priority.ALWAYS);
        // LA TUPLA DE LATENCIAS NUNCA SE TRUNCA: ES LA MEDIDA. EL NOMBRE Y EL DETALLE CEDEN ANCHO CON PUNTOS SUSPENSIVOS
        Label ms = colored(h.ms(), SCALE_LABEL, tone);
        ms.setMinWidth(Region.USE_PREF_SIZE);
        HBox row = new HBox(12, num, icon(I_DOT, 9, known ? Tone.WARN : tone), names, ms);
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
        // NUMERO DESTACADO CENTRAL SEGUN EL VALOR ANIMADO DE LA AGUJA (Mbps / Gbps). EL COLOR LO FIJA :upload
        gauge.onValue(v -> {
            bwCenterNum.setText(v >= 1000 ? String.format(Locale.US, "%.2f", v / 1000) : Long.toString(Math.round(v)));
            bwCenterUnit.setText(v >= 1000 ? "Gbps" : "Mbps");
        });
        gauge.value(0, false);
        return info(card(view.root(), I_SPEED, "Ancho de banda", bwSub, new HBox(6, bwCancel, bwRefresh)),
                "Solo mide al pulsar Reanalizar, contra un servidor de terceros. Mientras corre, las sondas automáticas se pausan.");
    }

    private VBox dnsCard() {
        Table table = table(DNS_COLS);
        dnsRows = table.rows();
        // EL TITULO YA NOMBRA CADA CARA: SU VEREDICTO ES SOLO ICONO Y EL RESUMEN VIVE EN EL TOOLTIP
        dnsSecurityV = verdictRow(18);
        show(dnsSecurityV.value(), false);
        dnsSecurityV.pill().node.getStyleClass().add("nx-icon-only");
        tlsV = verdictRow(18);
        show(tlsV.value(), false);
        tlsV.pill().node.getStyleClass().add("nx-icon-only");
        tlsTable = table(TLS_COLS);
        tlsTable.rows().getChildren().setAll(hint("Sin datos"));
        VBox card = faceted(I_GLOBE, "dns-facet",
                new Face("Comprobación DNS", "Resolución y latencia de cada servidor, con DoH, DoT, DNSSEC y canal DNS/53. "
                        + "Un servidor sin DoH, DoT o DNSSEC es informativo, no un fallo.", dnsSecurityV.pill().node, table.node()),
                new Face("Interceptación TLS", "Compara la cadena de cada host con cacerts del JDK y el almacén de Windows.",
                        tlsV.pill().node, tlsTable.node()));
        card.setId("dns-check-card");
        return card;
    }

    // TARJETA DE DOS CARAS: EL SELECTOR DE ICONOS DE LA CABECERA CAMBIA TITULO, INFORMACION, VEREDICTO Y CUERPO. CADA
    // CUERPO RECUERDA COMO ELEGIR SU CARA PARA QUE reveal LA MUESTRE AL SALTAR A UN AVISO
    private VBox faceted(String glyph, String selectorId, Face network, Face security) {
        HBox trailing = new HBox(8, network.verdict(), security.verdict());
        trailing.setAlignment(Pos.CENTER_RIGHT);
        VBox card = info(card(card(12, network.body(), security.body()), glyph, network.title(), null, trailing), network.info());
        Label title = (Label) card.lookup(".nx-card-title");
        Label info = (Label) card.lookup(".nx-card-info");
        Consumer<Facet> swap = facet -> {
            Face shown = facet == Facet.NETWORK ? network : security;
            title.setText(shown.title());
            info.setText(shown.info());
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

    /** Reconstruye la tabla DNS con los resolvers configurados, y latencia, estado y píldoras se rellenan al sondear. */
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

    /** Aplica la foto de red con adaptadores, croquis de dispositivos e IP candidatas del diagnóstico de impresoras. */
    public void applyNetwork(Computer snapshot) {
        path.updateNetwork(snapshot);
        devices.network(snapshot);
        tools.network(snapshot);
    }

    // ===================== ACTUALIZACIONES EN VIVO =====================

    /** Actualiza la identidad pública asociada al adaptador. */
    public void updateIdentity(PublicIdentity identity, String guid, String v6Guid) {
        path.updateIdentity(identity, guid, v6Guid);
    }

    /** Agrega un criterio CGNAT cumplido. */
    public void cgnat(TopologyUpstream.CgnatCriterion reason) {
        path.cgnat(reason);
    }

    /** Actualiza la etiqueta del ASN de salida. */
    public void updateEgressAsn(String label) {
        path.updateEgressAsn(label);
    }

    /** Actualiza el bufferbloat, donde null es sin medir y "N/A" es sin ICMP u offline, ambos neutrales. */
    public void updateBufferbloat(BufferbloatResult r) {
        if (r == null || "N/A".equals(r.grade())) {
            bwReposo.setText("-");
            bwP95.setText("-");
            bwGrade.setText(r == null ? "-" : "N/A");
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

    /** Actualiza los valores y la gráfica del ping. */
    public void updatePing(int last, int min, int avg, int max, int jitter, int lossPct, double[] samples) {
        boolean reachable = samples.length > 0;
        pingLast.setText(reachable ? Integer.toString(last) : "-");
        pingMin.setText(reachable ? Integer.toString(min) : "-");
        pingAvg.setText(reachable ? Integer.toString(avg) : "-");
        pingMax.setText(reachable ? Integer.toString(max) : "-");
        pingJitter.setText(reachable ? Integer.toString(jitter) : "-");
        pingLoss.setText(lossPct + "% pérdida");
        pingLoss.pseudoClassStateChanged(WARN, lossPct != 0);
        pingLoss.pseudoClassStateChanged(GOOD, lossPct == 0);
        pingChart.samples(samples);
        State state = lossPct >= 5 ? State.BAD : lossPct > 0 ? State.AMBER : State.GOOD;
        boxState(cardPing, state);
        updateNotice("ping", "Pérdida de paquetes", state, true, cardPing);
    }

    /** Actualiza la fila del resolver emparejada por IP, para que un barrido tardío no escriba en la fila equivocada. */
    public void updateResolver(Ip ip, String latency, DnsStatus status) {
        Label ms = dnsMs.get(ip);
        if (ms == null) return;
        ms.setText(latency);
        tint(ms, status.state);
        StatePill state = dnsState.get(ip);
        if (state != null) state.set(status.state, switch (status) {
            case OK -> "Resolución correcta";
            case DEGRADED -> "Resolución degradada";
            case ERROR -> "Resolución con error";
            case DISABLED -> "Sin registros seleccionados";
        });
        resolverStates.put(ip, status);
        refreshDnsOverview();
    }

    /** Actualiza las píldoras por IP de un barrido DnsHealth y el resumen del canal. */
    public void updateDnsHealth(List<DnsHealth> batch) {
        // SOLO EL CANAL (SECUESTRO, DIVERGENCIA U HOSTS) AVISA Y TIÑE: SIN DoH, DoT O DNSSEC ES INFORMATIVO. UN CANAL
        // ALTERADO NO CORTA LA RESOLUCION, ASI QUE COMO MUCHO ES UNA ADVERTENCIA
        State channel = DnsVerdict.aggregate(batch, DnsVerdict::leaks);
        State state = channel == State.BAD ? State.AMBER : channel;
        boolean measured = !batch.isEmpty();
        int doh = 0, dot = 0, dnssec = 0;
        for (DnsHealth h: batch) {
            State validated = DnsVerdict.dnssec(h);
            if (h.doh() == DnsHealth.Probe.SUPPORTED) doh++;
            if (h.dot() == DnsHealth.Probe.SUPPORTED) dot++;
            if (validated == State.GOOD) dnssec++;
            DnsPills p = dnsPills.get(h.ip());
            if (p == null) continue;
            p.doh().set(DnsVerdict.doh(h), probeMark(h.doh()), "DoH: " + probeText(h.doh()));
            p.dot().set(DnsVerdict.dot(h), probeMark(h.dot()), "DoT: " + probeText(h.dot()));
            p.dnssec().set(validated, validated != State.GOOD && h.dnssecProbed() ? I_MINUS_C : stateGlyph(validated),
                    "DNSSEC: " + dnssecText(h));
            p.leaks().set(DnsVerdict.leaks(h), "Canal DNS: " + channelText(h));
        }
        int total = batch.size();
        String summary = !measured ? "Sondeando…" : switch (state) {
            case AMBER -> "Canal alterado";
            case NEUTRAL -> "Canal inconcluso";
            default -> doh == total && dot == total && dnssec == total ? "Protegido" : "Canal directo";
        };
        dnsSecurity = measured ? state : State.NEUTRAL;
        updateVerdict(dnsSecurityV, dnsSecurity, summary, !measured ? "Seguridad DNS: sondeando…" : "Seguridad DNS: " + summary
                + " · DoH " + doh + "/" + total + " · DoT " + dot + "/" + total + " · DNSSEC " + dnssec + "/" + total);
        dnsTint();
        updateNotice("dns-security", "Seguridad DNS", state, measured, cardDns);
    }

    /** Foto de interferencia: la inspección TLS va a la cara de seguridad del bloque DNS. Raíces y servicios, al profundo. */
    public void updateInterference(Interference it, boolean wifiPresent) {
        if (it == null) return;
        updateTls(it.tls());
        deep.updateInterference(it, wifiPresent);
    }

    // INSPECCION TLS: VEREDICTO GLOBAL EN LA CABECERA DE LA CARA DE SEGURIDAD Y UNA FILA POR HOST. EL AVISO APUNTA AL
    // CUERPO DE LA CARA PARA QUE reveal LA ELIJA
    private void updateTls(TlsInspect.Verdict v) {
        if (v == null) {
            updateVerdict(tlsV, State.NEUTRAL, "Sin datos", "Interceptación TLS: sin datos");
            displayedChains = null;
            tlsTable.rows().getChildren().setAll(hint("Sin datos"));
            tlsState = State.NEUTRAL;
            dnsTint();
            updateNotice("tls", "Interceptación TLS", State.NEUTRAL, false, tlsTable.node());
            return;
        }
        tlsState = InterferenceVerdict.tlsState(v.overall());
        updateVerdict(tlsV, tlsState, InterferenceVerdict.tlsText(v.overall()),
                "Interceptación TLS: " + InterferenceVerdict.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " · hosts: " + String.join(", ", v.flaggedHosts()) : ""));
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

    // LA RESOLUCION JUZGA LAS FILAS: TODOS LOS SERVIDORES FALLAN = ERROR. ALGUNO FALLA O DEGRADA = AVISO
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

    // UN PROTOCOLO QUE EL SERVIDOR NO OFRECE YA ESTA MEDIDO: SU GLIFO NO ES EL DE "SIN SONDEAR"
    private static String probeMark(DnsHealth.Probe p) {
        return switch (p) {
            case SUPPORTED -> I_CHECK_C;
            case UNKNOWN -> I_MORE;
            case REFUSED, UNSUPPORTED, TIMEOUT -> I_MINUS_C;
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
        if (!h.dnssecProbed()) return h.dns53Untrusted() ? "inconcluso, canal DNS/53 alterado" : "sin sondear";
        if (h.dnssecValidates()) return h.dnssecEnforces() ? "valida y exige" : "valida, no exige";
        return h.dnssecEnforces() ? "exige, no valida" : "no compatible";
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

    /** Muestra el nuevo destino del ping sin medidas. {@code override} indica una IP temporal que Limpiar descarta. */
    public void pingTarget(String host, boolean override) {
        pingSub.setText("→ " + host);
        // EL FOCO SALE DEL BOTON ANTES DE OCULTARLO PARA QUE EL DESPLAZAMIENTO NO SALTE AL SIGUIENTE CONTROL
        if (!override && pingClear.isFocused()) cardPing.requestFocus();
        pingClear.setDisable(!override);
        show(pingClear, override);
        for (Label value: List.of(pingLast, pingMin, pingAvg, pingMax, pingJitter)) value.setText("-");
        pingLoss.setText("- pérdida");
        pingLoss.pseudoClassStateChanged(WARN, false);
        pingLoss.pseudoClassStateChanged(GOOD, false);
        pingChart.samples(new double[0]);
        boxState(cardPing, State.NEUTRAL);
        updateNotice("ping", "Pérdida de paquetes", State.NEUTRAL, false, cardPing);
    }

    /** Muestra la tarjeta de ping. */
    public void showPing() {
        reveal(cardPing);
    }

    /** Registra la acción al cambiar el modo de traza. */
    public void traceModeAction(Consumer<TraceMode> action) {
        traceModeAction = action;
    }

    /** Muestra el cuerpo del modo y avisa al controlador. Es idempotente para el mismo modo. */
    public void traceMode(TraceMode mode) {
        boolean hot = mode == TraceMode.HOT_VISOR;
        traceModes.select(mode);
        show(traceHops, !hot);
        show(hotPane, hot);
        traceModeAction.accept(mode);
    }

    /** Actualiza las filas del hot visor. */
    public void updateHotVisor(List<HotVisor.Row> rows) {
        hotPane.update(rows);
    }

    /** Fija el texto de ayuda del hot visor. */
    public void hotVisorHint(String text) {
        hotPane.hint(text);
    }

    /** Deshabilita la gráfica de ping con su nota mientras Hot visor ocupa la salida de pruebas. */
    public void pingPaused(boolean paused) {
        pingChart.setDisable(paused);
        show(pingNote, paused);
        pingChart.pseudoClassStateChanged(PAUSED, paused);
    }

    /** Fija el destino de la traza. */
    public void traceTarget(String host) {
        traceSub.setText("→ " + host + " · listo");
    }

    /** Actualiza la traza y reconstruye solo las filas cuyo dato cambió. */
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
        // UN SALTO CON PÉRDIDA O UN DISPARO DE LATENCIA MARCA LA TARJETA. LOS SALTOS MUDOS O EN MEDICIÓN NO PESAN
        State state = State.worst(false, hops.stream().map(TraceRow::state).toArray(State[]::new));
        boxState(cardTrace, state);
        updateNotice("trace", "Traceroute", state, complete, cardTrace);
    }

    /** Resultado de la sonda elevada (motor WFP, puente, filtros y ETW) para las píldoras del diagnóstico profundo. */
    public void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        deep.updateDeep(r);
    }

    /** Actualiza el velocímetro y las líneas de la prueba de ancho de banda. */
    public void updateBandwidth(double mbps, boolean upload, String centerLabel, String pingLine, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.value(mbps, upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText(pingLine);
        bwSub.setText(phaseSub);
        // PRUEBA DEL ARBOL: LA ULTIMA CORRIDA MANUAL. AL COMPLETAR, LAS TASAS DE CADA FASE YA ESTAN EN SU FILA DE RESULTADOS
        switch (centerLabel) {
            case "COMPLETADO" -> updateNotice("bandwidth", "Ancho de banda", State.GOOD, true, cardBw,
                    "↓ " + bwDl.getText() + " · ↑ " + bwUl.getText());
            case "ERROR" -> updateNotice("bandwidth", "Ancho de banda", State.AMBER, true, cardBw, "No se pudo medir: " + phaseSub);
            case "SIN MEDIR", "CANCELADO" -> updateNotice("bandwidth", "Ancho de banda", State.NEUTRAL, false, cardBw,
                    "SIN MEDIR".equals(centerLabel) ? "Sin medir" : "Prueba detenida");
            default -> updateNotice("bandwidth", "Ancho de banda", State.NEUTRAL, false, cardBw, "Midiendo…");
        }
    }

    /** Marca si la prueba de ancho de banda está en curso. */
    public void bandwidthRunning(boolean running) {
        bwRefresh.setDisable(running);
        show(bwRefresh, !running);
        bwCancel.setDisable(!running);
        show(bwCancel, running);
    }

    /** Actualiza la etiqueta central y el subtítulo de la fase. */
    public void updateBandwidthPhase(boolean upload, String centerLabel, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.phase(upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText("");
        bwSub.setText(phaseSub);
    }

    /** Anima el velocímetro hasta cero y avisa al terminar. */
    public void transitionBandwidthToZero(boolean upload, boolean nextPhase, Runnable onComplete) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.transitionToZero(upload, onComplete);
        bwCenterLabel.setText(nextPhase ? "PREPARANDO" : "FINALIZANDO");
        bwPingLine.setText("");
        bwSub.setText(nextPhase ? "Descarga medida" : "Subida medida");
    }

    /** Muestra los resultados de descarga, subida y jitter. */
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
    private record Notice(String id, String title, State state, boolean measured, Node target, String summary) {}

    // CARA DE UNA TARJETA: TITULO, TEXTO INFORMATIVO, VEREDICTO DE CABECERA Y CUERPO QUE SE MUESTRAN JUNTOS
    private record Face(String title, String info, Node verdict, Node body) {}

    // CUATRO PILDORAS DE SEGURIDAD DE UNA FILA DNS (DoH, DoT, DNSSEC, CANAL), REPINTADAS POR IP AL LLEGAR CADA BARRIDO
    private record DnsPills(StatePill doh, StatePill dot, StatePill dnssec, StatePill leaks) {}

    /**
     * Fila visible de traceroute: posición en el trayecto, estado, dirección, detalle, tupla de latencias, si aún mide y,
     * en un salto mudo que muestra su último router conocido, el texto de su distintivo (vacío en el resto).
     */
    public record TraceRow(String number, State state, String address, String detail, String ms, boolean pending, String known) {
        /** Normaliza known nulo a vacío. */
        public TraceRow {
            known = known == null ? "" : known;
        }

        /** Fila sin memoria de una traza anterior. */
        public TraceRow(String number, State state, String address, String detail, String ms, boolean pending) {
            this(number, state, address, detail, ms, pending, "");
        }
    }

    /** Estado DNS: correcto, degradado si fallan algunos registros, error si fallan todos o desactivado. */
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

    /** Vistas del diagnóstico con su icono. El orden define el del selector de la cabecera. */
    public enum View {
        NETWORK("Red", I_NETWORK), TOOLS("Herramientas", I_TOOLS), TREE("Árbol", I_SITEMAP);

        private final String label, glyph;

        View(String label, String glyph) {
            this.label = label;
            this.glyph = glyph;
        }

        /** Devuelve la etiqueta del estado. */
        public String label() { return label; }

        /** Devuelve el glifo del estado. */
        public String glyph() { return glyph; }
    }

    // CARAS DE UNA TARJETA DE DOS CARAS: RED (LA COMPROBACION) Y SEGURIDAD (LA INSPECCION). SOLO ICONO CON SU TOOLTIP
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
}
