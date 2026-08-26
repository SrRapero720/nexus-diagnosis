package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.css.PseudoClass;
import javafx.geometry.Bounds;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Line;
import javafx.util.Duration;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.report.DnsVerdict;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static com.nexus.diagnosis.ui.Fluent.ACCENT_300;
import static com.nexus.diagnosis.ui.Fluent.AMBER;
import static com.nexus.diagnosis.ui.Fluent.GREEN;
import static com.nexus.diagnosis.ui.Fluent.N300;
import static com.nexus.diagnosis.ui.Fluent.N400;
import static com.nexus.diagnosis.ui.Fluent.N500;
import static com.nexus.diagnosis.ui.Fluent.N600;
import static com.nexus.diagnosis.ui.Fluent.PURPLE;
import static com.nexus.diagnosis.ui.Fluent.RED;
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.badge;
import static com.nexus.diagnosis.ui.Fluent.copyCell;
import static com.nexus.diagnosis.ui.Fluent.I_CHECK_C;
import static com.nexus.diagnosis.ui.Fluent.I_CITY;
import static com.nexus.diagnosis.ui.Fluent.I_DEVICES;
import static com.nexus.diagnosis.ui.Fluent.I_DOWN;
import static com.nexus.diagnosis.ui.Fluent.I_EDIT;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_HEART;
import static com.nexus.diagnosis.ui.Fluent.I_MORE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_REFRESH;
import static com.nexus.diagnosis.ui.Fluent.I_ROUTE;
import static com.nexus.diagnosis.ui.Fluent.I_POWER;
import static com.nexus.diagnosis.ui.Fluent.I_SCAN;
import static com.nexus.diagnosis.ui.Fluent.I_SPEED;
import static com.nexus.diagnosis.ui.Fluent.I_STREAM;
import static com.nexus.diagnosis.ui.Fluent.I_TARGET;
import static com.nexus.diagnosis.ui.Fluent.I_UP;
import static com.nexus.diagnosis.ui.Fluent.I_WARN;
import static com.nexus.diagnosis.ui.Fluent.I_X_C;
import static com.nexus.diagnosis.ui.Fluent.card;
import static com.nexus.diagnosis.ui.Fluent.hgrow;
import static com.nexus.diagnosis.ui.Fluent.icon;
import static com.nexus.diagnosis.ui.Fluent.iconChip;
import static com.nexus.diagnosis.ui.Fluent.mono;
import static com.nexus.diagnosis.ui.Fluent.sel;
import static com.nexus.diagnosis.ui.Fluent.styled;
import static com.nexus.diagnosis.ui.Fluent.tag;
import static com.nexus.diagnosis.ui.Fluent.tableScroll;
import static com.nexus.diagnosis.ui.Fluent.colored;
import static com.nexus.diagnosis.ui.Fluent.hint;
import static com.nexus.diagnosis.ui.Fluent.head;
import static com.nexus.diagnosis.ui.Fluent.columnRow;
import static com.nexus.diagnosis.ui.Fluent.headerRow;
import static com.nexus.diagnosis.ui.Fluent.vline;
import static com.nexus.diagnosis.ui.Fluent.setV;
import static com.nexus.diagnosis.ui.Fluent.stateGlyph;
import static com.nexus.diagnosis.ui.Fluent.stateClass;
import static com.nexus.diagnosis.ui.Fluent.applyGridColumns;

/**
 * Vista principal del dashboard: franja de identidad de red, mosaico de pruebas (Ping, Traceroute,
 * Ancho de banda, DNS) y tabla de dispositivos. Construye el arbol una vez guardando los nodos
 * mutables y expone metodos de actualizacion que el controlador alimenta con datos en vivo.
 */
final class DashboardView {
    private static final PseudoClass ACTIVE = PseudoClass.getPseudoClass("active");
    private static final PseudoClass UPLOAD = PseudoClass.getPseudoClass("upload");
    private static final PseudoClass WARN = PseudoClass.getPseudoClass("warn");

    // ESQUEMA DE COLUMNAS POR TABLA: UN SOLO ARRAY ALIMENTA EL ENCABEZADO Y CADA FILA, SIN DERIVA DE ANCHOS
    private static final Fluent.Col[] DEVICE_COLS = {
            new Fluent.Col("", 36, Pos.CENTER, false),
            new Fluent.Col("Dispositivo", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("Host", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("Fabricante", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("IPv4", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("IPv6 (pública / local)", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("MAC", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("Estado", 104, Pos.CENTER_LEFT, true),
            new Fluent.Col("Acciones", 116, Pos.CENTER, false)
    };
    private static final Fluent.Col[] DNS_COLS = {
            new Fluent.Col("Servidor", 0, Pos.CENTER_LEFT, true),
            new Fluent.Col("IP", 150, Pos.CENTER_LEFT, false),
            new Fluent.Col("Latencia", 70, Pos.CENTER_RIGHT, false),
            new Fluent.Col("Latencia (DNSSEC)", 90, Pos.CENTER_RIGHT, false),
            new Fluent.Col("DoH", 46, Pos.CENTER, false),
            new Fluent.Col("DoT", 46, Pos.CENTER, false),
            new Fluent.Col("DNSSEC", 64, Pos.CENTER, false),
            new Fluent.Col("Canal", 52, Pos.CENTER, false),
            new Fluent.Col("Estado", 58, Pos.CENTER, false)
    };

    private final ScrollPane scroll;
    private final VBox content;
    private final PathView path;
    private final InterferenceView itf;

    // RESUMEN GENERAL: RETIENE EL ULTIMO ESTADO MEDIDO POR DOMINIO Y APUNTA AL BLOQUE QUE EXPLICA CADA AVISO
    private static final Set<String> CORE_CHECKS = Set.of("connection-ipv4", "connection-gateway",
            "connection-traffic", "connection-conflicts", "dns", "interference", "ping");
    private final Map<String, Notice> notices = new LinkedHashMap<>();
    private StackPane overviewIcon;
    private VBox overviewCard;
    private Label overviewGlyph, overviewState, overviewSub;
    private FlowPane overviewWarnings;
    private Separator overviewSeparator;
    private final Map<String, Button> overviewButtons = new HashMap<>();

    // GRAFICAS Y CONTENEDORES DINAMICOS
    final Sparkline pingChart = new Sparkline();
    final StackPane gaugeBox = new StackPane();
    final Gauge gauge = new Gauge();
    final VBox traceHops = new VBox();
    final VBox dnsRows = new VBox();
    final VBox deviceRows = new VBox();
    Button traceRefresh, bwRefresh;

    // ETIQUETAS MUTABLES (LAS ACTUALIZA LA LOGICA REAL)
    private Label ispName, asnName;
    private Fluent.VLine multiWanV;
    private VBox gatewayBox, dnsBox;
    private VBox pubIpBox, localIpBox;
    private TextField delegatedPrefix;
    // SALTOS DE TRACEROUTE YA PINTADOS: PERMITE AÑADIR INCREMENTALMENTE EN VEZ DE RECONSTRUIR TODA LA LISTA
    private int traceRendered;
    // ULTIMA IP PUBLICA CONOCIDA + BANDERA CGNAT: PARA REPINTAR EL BADGE SIN VOLVER A SONDEAR
    private String pubV4 = "", pubV6 = "";
    private String ipv6Assignment = "", ipv6AssignmentTip = "";
    private boolean cgnat;
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter, bwReposo, bwP95, bwGrade;
    private Label deviceCount;
    // LATENCIA Y ESTADO DNS EMPAREJADOS POR IP DE RESOLVER: UN BARRIDO TARDIO NUNCA ESCRIBE EN LA FILA EQUIVOCADA
    private final Map<String, Label> dnsMs = new LinkedHashMap<>();
    private final Map<String, Label> dnsDnssecMs = new LinkedHashMap<>();
    private final Map<String, Fluent.StatePill> dnsState = new LinkedHashMap<>();
    private final Map<String, DnsStatus> resolverStates = new LinkedHashMap<>();
    private State dnsSecurityState = State.NEUTRAL;
    private boolean dnsSecurityMeasured;
    // PILDORAS DE SEGURIDAD DNS POR FILA, EMPAREJADAS POR IP DE RESOLVER
    private final Map<String, RowPills> dnsRowPills = new LinkedHashMap<>();

    // DETALLE DE IDENTIDAD ASN PLEGADO EN LA FRANJA: ORIGEN Y ASN DE SALIDA DEL PRIMER SALTO PUBLICO
    private Label asnSource, egressAsn;
    // TUNEL/VPN EN LA RUTA POR DEFECTO (IDENTITY STRIP)
    private Fluent.VLine tunnelV;
    // CRITERIOS CGNAT ACUMULADOS (RFC 6598) PARA EL TOOLTIP DEL BADGE; SOLO SE TOCA EN EL HILO FX
    private final EnumSet<TopologyUpstream.CgnatCriterion> cgnatReasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);

    // GRIDS QUE SE REFLUYEN SEGUN EL ANCHO (RESPONSIVE) Y SU ULTIMO BUCKET DE COLUMNAS CALCULADO
    private GridPane infoGrid, mosaicGrid;
    private final VBox[] infoCols = new VBox[3];
    private int infoBucket = -1, mosaicBucket = -1;
    private VBox cardPing, cardBw, cardTrace, cardDns;

    // SUBREDES DESCUBIERTAS: PESTAÑAS CLICABLES, CADA UNA CON SUS DISPOSITIVOS
    private HBox subnetTabsBox;
    private VBox branchTabsBox;
    private Label branchTitle;
    private List<Subnet> subnets = new ArrayList<>();
    // BARRIDOS CONSECUTIVOS SIN RESPUESTA POR "cidr|ip"; SOLO HILO FX, IGUAL QUE subnets
    private static final int MAX_MISSES = 30;
    private final Map<String, Integer> misses = new HashMap<>();
    private static final int MAX_SUBNET_MISSES = 2;
    private final Map<String, Integer> subnetMisses = new HashMap<>();
    private int selectedSubnet;
    private static final String PLACEHOLDER_CIDR = "Buscando…";
    private Runnable ipEditAction = () -> {};
    private DeviceActions deviceActions;

    /** Una subred del mapa de red: CIDR, tipo, icono y filas de dispositivos ya formateadas. */
    record Subnet(String cidr, String kind, String glyph, Topology.Kind topologyKind, Topology.Layout layout,
                  int order, List<DeviceRow> devices) {}

    /** Una fila de dispositivo ya formateada para la tabla de la red local; {@code hostname} es el nombre anunciado (NBNS/mDNS). */
    record DeviceRow(String glyph, String glyphColor, String name, String kindLabel, String vendor,
                     String ipv4, String ipv6Public, String ipv6Local, String mac, String status, String statusColor,
                     String hostname) {}

    /** Estado de un resolver DNS tras comprobar sus registros: OK, degradado (algún registro cae) o error (todos). */
    enum DnsStatus {
        OK(State.GOOD), DEGRADED(State.AMBER), ERROR(State.BAD);
        final State state;
        DnsStatus(State state) {
            this.state = state;
        }
    }

    // CUATRO PILDORAS DE UNA FILA DNS (DoH, DoT, DNSSEC, FUGAS), REPINTADAS POR IP AL LLEGAR CADA BARRIDO
    private record RowPills(Fluent.StatePill doh, Fluent.StatePill dot, Fluent.StatePill dnssec, Fluent.StatePill leaks) {}

    /** Destino de un veredicto vivo que puede aparecer como aviso en el estado general. */
    @FunctionalInterface
    interface NoticeSink {
        void update(String id, String title, State state, boolean measured, Node target, Runnable reveal);
    }

    /** Acciones puntuales de una fila LAN; la vista solo entrega el dispositivo y nunca ejecuta red. */
    interface DeviceActions {
        void ping(DeviceRow device);
        void wake(DeviceRow device);
        void scan(DeviceRow device);
    }

    private record Notice(String id, String title, State state, boolean measured, Node target, Runnable reveal) {}

    /** Una fila de dispositivo ya formateada para enriquecimiento: solo identidad, nunca estado de conexion. */
    record DeviceFacts(String ip, String mac, String glyph, String glyphColor, String name, String kindLabel,
                       String vendor, String hostname) {}

    DashboardView() {
        VBox overview = overviewBanner();
        path = new PathView(this::updateNotice);
        itf = new InterferenceView(this::updateNotice);
        content = new VBox(18, overview, infoStrip(), path.node(), mosaic(), itf.node(), devicesCard());
        content.setPadding(new Insets(20));

        scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("nx-edge-scroll");
        // REFLOW SEGUN EL ANCHO DEL VIEWPORT (NO EL DEL CONTENIDO, QUE QUEDA FIJO AL MINIMO DE LAS TARJETAS)
        scroll.viewportBoundsProperty().addListener((o, ov, nv) -> {
            double w = nv.getWidth();
            reflowInfo(w);
            reflowMosaic(w);
            path.reflow(w);
            itf.reflow(w);
        });
    }

    Node node() { return scroll; }
    PathView path() { return path; }
    InterferenceView itf() { return itf; }
    void setIpEditAction(Runnable action) { ipEditAction = action == null ? () -> {} : action; }
    void setDeviceActions(DeviceActions actions) { deviceActions = actions; }

    // ===================== ESTADO GENERAL =====================

    private VBox overviewBanner() {
        overviewGlyph = Fluent.glyph(I_MORE, 38);
        overviewIcon = new StackPane(overviewGlyph);
        overviewIcon.getStyleClass().addAll("nx-overview-icon", "nx-overview-neutral");

        Label kicker = styled("ESTADO GENERAL", "nx-kicker");
        overviewState = styled("Analizando…", "nx-overview-state");
        overviewSub = styled("Comprobando la conexión y los servicios de red", "nx-overview-sub");
        overviewSub.setWrapText(true);
        VBox copy = new VBox(2, kicker, overviewState, overviewSub);
        copy.setMinWidth(138);

        overviewSeparator = new Separator(Orientation.VERTICAL);
        overviewSeparator.getStyleClass().add("nx-overview-separator");
        overviewSeparator.setMinHeight(58);
        overviewSeparator.setVisible(false);
        overviewSeparator.setManaged(false);
        overviewWarnings = new FlowPane(8, 8);
        overviewWarnings.setAlignment(Pos.CENTER_RIGHT);
        overviewWarnings.getStyleClass().add("nx-overview-notices");
        overviewWarnings.setVisible(false);
        overviewWarnings.setManaged(false);
        HBox.setHgrow(overviewWarnings, Priority.ALWAYS);

        HBox row = new HBox(18, overviewIcon, copy, overviewSeparator, overviewWarnings);
        row.setAlignment(Pos.CENTER_LEFT);
        overviewCard = new VBox(row);
        overviewCard.getStyleClass().addAll("nx-card", "nx-overview");
        Fluent.boxState(overviewCard, State.NEUTRAL);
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
        boolean ready = CORE_CHECKS.stream().allMatch(key -> {
            Notice notice = notices.get(key);
            return notice != null && notice.measured();
        });

        overviewIcon.getStyleClass().removeAll("nx-overview-good", "nx-overview-warn", "nx-overview-bad",
                "nx-overview-neutral");
        if (!problems.isEmpty()) {
            boolean bad = problems.stream().anyMatch(n -> n.state() == State.BAD);
            Fluent.boxState(overviewCard, bad ? State.BAD : State.AMBER);
            overviewIcon.getStyleClass().add(bad ? "nx-overview-bad" : "nx-overview-warn");
            overviewGlyph.setText(bad ? I_X_C : I_WARN);
            overviewState.setText(problems.size() + (problems.size() == 1 ? " Aviso" : " Avisos"));
            overviewSub.setText(bad ? "Hay problemas que requieren atención" : "La red funciona con observaciones");
            List<Node> buttons = new ArrayList<>(problems.size());
            for (Notice notice: problems) buttons.add(overviewButton(notice));
            overviewWarnings.getChildren().setAll(buttons);
            overviewWarnings.setVisible(true);
            overviewWarnings.setManaged(true);
            overviewSeparator.setVisible(true);
            overviewSeparator.setManaged(true);
        } else if (ready) {
            Fluent.boxState(overviewCard, State.GOOD);
            overviewIcon.getStyleClass().add("nx-overview-good");
            overviewGlyph.setText(I_CHECK_C);
            overviewState.setText("Perfecto");
            overviewSub.setText("Sin incidencias detectadas");
            overviewWarnings.getChildren().clear();
            overviewWarnings.setVisible(false);
            overviewWarnings.setManaged(false);
            overviewSeparator.setVisible(false);
            overviewSeparator.setManaged(false);
        } else {
            Fluent.boxState(overviewCard, State.NEUTRAL);
            overviewIcon.getStyleClass().add("nx-overview-neutral");
            overviewGlyph.setText(I_MORE);
            overviewState.setText("Analizando…");
            overviewSub.setText("Comprobando la conexión y los servicios de red");
            overviewWarnings.getChildren().clear();
            overviewWarnings.setVisible(false);
            overviewWarnings.setManaged(false);
            overviewSeparator.setVisible(false);
            overviewSeparator.setManaged(false);
        }
    }

    private Button overviewButton(Notice notice) {
        Button button = overviewButtons.computeIfAbsent(notice.id(), id -> {
            Button created = new Button();
            created.getStyleClass().add("nx-overview-notice");
            return created;
        });
        button.setText(notice.title());
        button.setMinWidth(0);
        button.setMaxWidth(180);
        button.setGraphic(Fluent.statusIcon(notice.state(), notice.title()));
        button.getStyleClass().removeAll("nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral");
        button.getStyleClass().add(Fluent.stateSurfaceClass(notice.state()));
        button.setOnAction(e -> reveal(notice));
        Tooltip.install(button, new Tooltip("Ir a " + notice.title()));
        return button;
    }

    private void reveal(Notice notice) {
        if (notice.reveal() != null) notice.reveal().run();
        Platform.runLater(() -> {
            Node target = notice.target();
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

    // ===================== FRANJA DE IDENTIDAD DE RED =====================

    private VBox infoStrip() {
        // ESTADO PENDIENTE HONESTO: LA IDENTIDAD REAL LLEGA EN updateIdentity; SIN DATO SE MUESTRA "Sin datos", NO UN SEMBRADO
        ispName = colored("Detectando…", Fluent.SCALE_VALUE, TEXT);
        ispName.setAlignment(Pos.CENTER_RIGHT);
        ispName.setMinWidth(0);
        ispName.setMaxWidth(Double.MAX_VALUE);
        asnName = styled("", "nx-sub");
        asnName.setAlignment(Pos.CENTER_RIGHT);
        asnName.setMinWidth(0);
        asnName.setMaxWidth(Double.MAX_VALUE);
        gatewayBox = ipStack();
        gatewayBox.getChildren().setAll(ipStackNodes("—", "", TEXT, false));
        dnsBox = ipStack();
        dnsBox.getChildren().setAll(ipStackNodes("—", "", N300, false));
        // ASN DE SALIDA DEL PRIMER SALTO PUBLICO Y ORIGEN DE LA IDENTIDAD
        egressAsn = styled("", "nx-sub");
        egressAsn.setAlignment(Pos.CENTER_RIGHT);
        egressAsn.setMinWidth(0);
        asnSource = colored("—", Fluent.SCALE_TAG, N500);
        multiWanV = vline();
        setV(multiWanV, State.NEUTRAL, "Comprobando…", "Buscando salidas públicas distintas");
        // TUNEL/VPN HONESTO (T4): "Comprobando…" HASTA QUE LA CORRELACION RUTA POR DEFECTO → ADAPTADOR TERMINA
        tunnelV = vline();
        tunnelV.value().setText("Comprobando…");

        pubIpBox = ipStack();
        pubIpBox.getChildren().setAll(ipStackNodes("—", "", N300, false));
        localIpBox = ipStack();
        localIpBox.getChildren().setAll(ipStackNodes("—", "", N400, false));
        delegatedPrefix = selRight("—", Fluent.SCALE_LABEL, N400);

        VBox ispVal = new VBox(1, ispName, asnName, egressAsn);
        ispVal.setMinWidth(0);
        ispVal.setAlignment(Pos.CENTER_RIGHT);
        HBox originVal = new HBox(6, asnSource);
        originVal.setAlignment(Pos.CENTER_RIGHT);
        HBox tunnelVal = new HBox(tunnelV.pill().node);
        tunnelVal.setAlignment(Pos.CENTER_RIGHT);
        HBox multiWanVal = new HBox(multiWanV.pill().node);
        multiWanVal.setAlignment(Pos.CENTER_RIGHT);

        Button editIp = iconAction(I_EDIT, "Editar IP, gateway, DNS y opciones IPv6",
                () -> ipEditAction.run());

        infoCols[0] = infoCol(I_CITY, "Proveedor", infoRow("ISP", ispVal),
                infoRow("Origen", originVal), infoRow("Multi-WAN", multiWanVal), infoRow("VPN / Túnel", tunnelVal));
        infoCols[1] = infoColAction(I_GLOBE, "IP (IPv4 / IPv6)", editIp, infoRow("Puerta de enlace", gatewayBox),
                infoRow("DNS activos", dnsBox), infoRow("Pública", pubIpBox), infoRow("Local", localIpBox),
                infoRow("Prefijo GUA", delegatedPrefix));
        infoCols[2] = path.conflictsNode();
        for (VBox c: infoCols) {
            c.setMinWidth(0);
            c.setMaxWidth(Double.MAX_VALUE);
        }

        infoGrid = new GridPane();
        reflowInfo(1300);

        VBox strip = card(0, infoGrid);
        strip.getStyleClass().add("nx-strip");
        return strip;
    }

    private VBox infoCol(String glyph, String kicker, Node... rows) {
        return infoColAction(glyph, kicker, null, rows);
    }

    private VBox infoColAction(String glyph, String kicker, Node action, Node... rows) {
        HBox header = new HBox(7, icon(glyph, 15, ACCENT_300), styled(kicker.toUpperCase(), "nx-kicker"));
        if (action != null) header.getChildren().addAll(hgrow(), action);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox col = new VBox(8, header);
        col.getChildren().addAll(rows);
        col.setPadding(new Insets(13, 16, 13, 16));
        col.setMinWidth(0);
        return col;
    }

    // TRES DIVISIONES EN ANCHO: PROVEEDOR, DIRECCIONES Y CONFLICTOS; REFLOW 2/1 EN VENTANAS MENORES.
    // CACHEA EL BUCKET Y SALE SIN RECONSTRUIR CUANDO EL ANCHO NO CRUZA UN BREAKPOINT
    private void reflowInfo(double width) {
        if (infoGrid == null) return;
        int n = width >= 1024 ? 3 : (width >= 680 ? 2 : 1);
        if (n == infoBucket) return;
        infoBucket = n;
        applyGridColumns(infoGrid, n);
        for (int i = 0; i < infoCols.length; i++) {
            int col = i % n;
            if (n == 2 && i == 2) infoGrid.add(infoCols[i], 0, 1, 2, 1);
            else infoGrid.add(infoCols[i], col, i / n);
            infoCols[i].getStyleClass().remove("nx-col-divider");
            boolean lastInRow = col == n - 1 || i == infoCols.length - 1;
            if (!lastInRow) infoCols[i].getStyleClass().add("nx-col-divider");
        }
    }

    // FILA CLAVE-VALOR: LA CLAVE NO SE ENCOGE Y EL VALOR RELLENA Y TRUNCA CON ELIPSIS SI NO CABE
    private HBox infoRow(String key, Region value) {
        Label k = styled(key, "nx-sub");
        k.setMinWidth(Region.USE_PREF_SIZE);
        value.setMinWidth(0);
        value.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(value, Priority.ALWAYS);
        HBox row = new HBox(8, k, value);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    private VBox ipStack() {
        VBox v = new VBox(1);
        v.setMinWidth(0);
        v.setAlignment(Pos.CENTER_RIGHT);
        return v;
    }

    // IPv4 SOBRE IPv6 EN LINEAS SEPARADAS; UN BADGE CGNAT SE PEGA A LA IPv4 CUANDO HAY NAT DE OPERADOR
    private List<Node> ipStackNodes(String v4, String v6, String color, boolean cgnat) {
        return ipStackNodes(v4, v6, color, cgnat, "", "");
    }

    private List<Node> ipStackNodes(String v4, String v6, String color, boolean cgnat,
                                    String v6Badge, String v6Tip) {
        List<Node> out = new ArrayList<>();
        TextField v4node = selRight(v4 == null || v4.isBlank() ? "—" : v4, Fluent.SCALE_LABEL, color);
        if (cgnat) {
            HBox.setHgrow(v4node, Priority.ALWAYS);
            HBox line = new HBox(6, v4node, cgnatBadge());
            line.setAlignment(Pos.CENTER_RIGHT);
            out.add(line);
        } else {
            out.add(v4node);
        }
        if (v6 != null && !v6.isBlank()) {
            TextField address = selRight(v6, Fluent.SCALE_TAG, color);
            if (v6Badge == null || v6Badge.isBlank()) {
                out.add(address);
            } else {
                Label origin = badge(v6Badge);
                Tooltip.install(origin, new Tooltip(v6Tip == null || v6Tip.isBlank() ? v6Badge : v6Tip));
                HBox.setHgrow(address, Priority.ALWAYS);
                HBox line = new HBox(6, address, origin);
                line.setAlignment(Pos.CENTER_RIGHT);
                out.add(line);
            }
        }
        return out;
    }

    private TextField selRight(String text, double size, String color) {
        TextField t = sel(text, size, color);
        t.setAlignment(Pos.CENTER_RIGHT);
        t.setMinWidth(0);
        t.setMaxWidth(Double.MAX_VALUE);
        return t;
    }

    // ===================== MOSAICO DE PRUEBAS =====================

    private GridPane mosaic() {
        cardPing = pingCard();
        cardBw = bwCard();
        cardTrace = traceCard();
        cardDns = dnsCard();
        for (VBox c: new VBox[]{cardPing, cardBw, cardTrace, cardDns}) {
            Fluent.boxState(c, State.NEUTRAL);
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        mosaicGrid = new GridPane();
        mosaicGrid.setHgap(14);
        mosaicGrid.setVgap(14);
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
        // ESTADO PENDIENTE HONESTO: SIN VALORES SEMBRADOS NI GRAFICA SEMBRADA HASTA QUE LLEGAN PINGS REALES
        pingLast = bigNum("—");
        pingLoss = styled("— pérdida", "nx-loss");
        HBox stat = new HBox(8, pingLast, unit("ms latencia"), hgrow(), pingLoss);
        stat.setAlignment(Pos.BOTTOM_LEFT);

        pingChart.setMinHeight(180);
        VBox.setVgrow(pingChart, Priority.ALWAYS);

        pingMin = boldValue("—");
        pingAvg = boldValue("—");
        pingMax = boldValue("—");
        pingJitter = boldValue("—");
        HBox footer = new HBox(16,
                statBit(I_DOWN, GREEN, "mín", pingMin), statBit(null, null, "prom", pingAvg),
                statBit(I_UP, AMBER, "máx", pingMax), hgrow(), statBit(null, null, "jitter", pingJitter));
        footer.setAlignment(Pos.CENTER_LEFT);

        pingSub = styled("→ 8.8.8.8", "nx-sub");
        return card(12, head(I_HEART, "Ping", pingSub, null), stat, pingChart, footer);
    }

    private VBox traceCard() {
        traceSub = styled("Ejecutando al iniciar…", "nx-sub");
        traceRefresh = refreshButton();
        traceHops.getChildren().setAll(hint("Ejecutando traceroute…"));

        // SCROLL PROPIO PARA LOS SALTOS: LA TARJETA NO SE ESTIRA AUNQUE HAYA 30 SALTOS
        ScrollPane traceScroll = new ScrollPane(traceHops);
        traceScroll.setFitToWidth(true);
        traceScroll.getStyleClass().add("nx-edge-scroll");
        traceScroll.setMinHeight(120);
        traceScroll.setPrefHeight(200);
        VBox.setVgrow(traceScroll, Priority.ALWAYS);

        return card(12, head(I_ROUTE, "Traceroute", traceSub, traceRefresh), traceScroll);
    }

    private HBox hop(String n, String color, String ip, String host, String ms) {
        Label num = colored(n, Fluent.SCALE_LABEL, ACCENT_300);
        num.setMinWidth(18);
        num.setAlignment(Pos.CENTER_RIGHT);
        num.getStyleClass().add("nx-bold");
        VBox names = new VBox(copyCell(ip, Fluent.SCALE_LABEL, TEXT), styled(host, "nx-sub"));
        HBox.setHgrow(names, Priority.ALWAYS);
        HBox row = new HBox(12, num, new Circle(4.5, Color.web(color)), names, colored(ms, Fluent.SCALE_LABEL, color));
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(8, 0, 8, 0));
        row.getStyleClass().add("nx-row-rule");
        return row;
    }

    private VBox bwCard() {
        bwSub = styled("Listo", "nx-sub");
        bwRefresh = refreshButton();
        gaugeBox.setMinHeight(210);
        VBox.setVgrow(gaugeBox, Priority.ALWAYS);

        // EL CANVAS Y EL READOUT OCUPAN FILAS DISTINTAS: LA AGUJA NUNCA CRUZA NUMERO, UNIDAD NI ESTADO
        VBox readout = bwReadout();
        gaugeBox.getChildren().setAll(gauge);
        gauge.setOnValue(this::renderBwValue);
        gauge.setValue(0, false);

        bwDl = boldValue("—");
        bwUl = boldValue("—");
        bwJitter = boldValue("—");
        bwReposo = boldValue("—");
        bwP95 = boldValue("—");
        bwGrade = boldValue("—");
        // DOS LINEAS PARA QUE NO SE TRUNQUE: DESCARGA/SUBIDA/JITTER ARRIBA, REPOSO/p95/VEREDICTO BUFFERBLOAT ABAJO
        HBox line1 = new HBox(18,
                statBit(I_DOWN, ACCENT_300, "Descarga", bwDl),
                statBit(I_UP, PURPLE, "Subida", bwUl),
                statBit(null, null, "Jitter", bwJitter));
        line1.setAlignment(Pos.CENTER);
        HBox line2 = new HBox(18,
                statBit(null, null, "Reposo", bwReposo),
                statBit(null, null, "p95", bwP95),
                bwGrade);
        line2.setAlignment(Pos.CENTER);
        VBox legend = new VBox(4, line1, line2);
        legend.setAlignment(Pos.CENTER);

        return card(8, head(I_SPEED, "Ancho de banda", bwSub, bwRefresh), gaugeBox, readout, legend);
    }

    private VBox bwReadout() {
        bwCenterNum = styled("0", "nx-bw-value");
        bwCenterUnit = colored("Mbps", Fluent.SCALE_VALUE, N500);
        HBox val = new HBox(5, bwCenterNum, bwCenterUnit);
        val.setAlignment(Pos.BASELINE_CENTER);
        bwCenterLabel = colored("LISTO", Fluent.SCALE_MICRO, N500);
        bwPingLine = colored("", Fluent.SCALE_MICRO, N500);
        VBox box = new VBox(1, val, bwCenterLabel, bwPingLine);
        box.setAlignment(Pos.CENTER);
        box.setMinHeight(66);
        return box;
    }

    private VBox dnsCard() {
        HBox header = headerRow(DNS_COLS);
        setResolvers(Settings.get().resolvers);

        VBox table = new VBox(header, dnsRows);
        return card(12, head(I_GLOBE, "DNS Checker", styled("Resolución y seguridad por servidor", "nx-sub"), null),
                tableScroll(table));
    }

    // RECONSTRUYE LA TABLA DNS DESDE LOS RESOLVERS CONFIGURADOS; LATENCIA, ESTADO Y PILDORAS SE RELLENAN AL SONDEAR
    void setResolvers(List<Settings.Resolver> list) {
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
        HBox nameCell = new HBox(8, icon(I_GLOBE, 15, ACCENT_300), colored(name, Fluent.SCALE_VALUE, TEXT));
        nameCell.setAlignment(Pos.CENTER_LEFT);

        Label ms = styled("…", "nx-dns-ms");
        Label dnssecMs = styled("…", "nx-dns-ms");
        Fluent.StatePill state = gridPill();
        dnsMs.put(ip, ms);
        dnsDnssecMs.put(ip, dnssecMs);
        dnsState.put(ip, state);

        Fluent.StatePill doh = gridPill(), dot = gridPill(), sec = gridPill(), leak = gridPill();
        dnsRowPills.put(ip, new RowPills(doh, dot, sec, leak));

        return columnRow(true, DNS_COLS, nameCell, copyCell(ip, Fluent.SCALE_VALUE, N300), ms, dnssecMs,
                doh.node, dot.node, sec.node, leak.node, state.node);
    }

    // PILDORA DE CELDA DNS: UN GLIFO FLUENT CONMUTABLE, INICIA EN NEUTRAL (SIN SONDEAR)
    private Fluent.StatePill gridPill() {
        Label g = Fluent.glyph(stateGlyph(State.NEUTRAL), 16);
        Fluent.StatePill p = new Fluent.StatePill(g, g, g);
        p.set(State.NEUTRAL, "Sin sondear");
        return p;
    }

    // ===================== DISPOSITIVOS DE LA RED LOCAL =====================

    private VBox devicesCard() {
        deviceCount = tag("0 conectados", "nx-tag-neutral");
        HBox title = new HBox(10, icon(I_DEVICES, 19, ACCENT_300),
                styled("Dispositivos en la red local", "nx-card-title-lg"), deviceCount);
        title.setAlignment(Pos.CENTER_LEFT);

        subnetTabsBox = new HBox(8);
        subnetTabsBox.setAlignment(Pos.CENTER_LEFT);
        // NO ESTIRAR LAS PESTAÑAS A LO ALTO DE LA TIRA: MANTIENEN SU ALTURA Y QUEDAN CENTRADAS VERTICALMENTE
        subnetTabsBox.setFillHeight(false);
        // TIRA HORIZONTAL DE LA JERARQUIA: SE DESPLAZA SI NO CABE, SIN BARRA VERTICAL
        ScrollPane tabScroll = new ScrollPane(subnetTabsBox);
        tabScroll.setFitToHeight(true);
        tabScroll.getStyleClass().add("nx-edge-scroll");
        tabScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        tabScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        // ALTO FIJO QUE ENCAJA LA PESTAÑA DE DOS LINEAS MAS LA BARRA HORIZONTAL, PARA QUE NO SE RECORTE
        tabScroll.setMinHeight(62);
        tabScroll.setPrefHeight(62);
        branchTitle = styled("DHCP secundarios", "nx-kicker");
        branchTitle.setVisible(false);
        branchTitle.setManaged(false);
        branchTabsBox = new VBox(7);
        branchTabsBox.getStyleClass().add("nx-branch-list");

        HBox header = headerRow(DEVICE_COLS);

        // ESTADO INICIAL VACIO: EL DESCUBRIMIENTO DE TOPOLOGIA LO REEMPLAZA AL COMPLETAR CADA SUBRED
        setSubnets(List.of(new Subnet(PLACEHOLDER_CIDR, "Explorando la red local", I_NETWORK,
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, new ArrayList<>())));

        VBox table = new VBox(header, deviceRows);
        VBox devices = card(14, title, tabScroll, branchTitle, branchTabsBox, tableScroll(table));
        Fluent.boxState(devices, State.GOOD);
        return devices;
    }

    // RECONSTRUYE LAS PESTAÑAS DE SUBRED Y MUESTRA LA SELECCIONADA
    void setSubnets(List<Subnet> list) {
        if (list.isEmpty()) return;
        subnets = list;
        if (selectedSubnet >= list.size()) selectedSubnet = 0;
        rebuildSubnetTabs();
        showSubnet(selectedSubnet);
    }

    // INSERTA O ACTUALIZA UNA SUBRED POR SU CIDR: EN RESCAN HACE DIFF DE FILAS SIN DUPLICAR (SOLO HILO FX)
    void upsertSubnet(String cidr, String label, String glyph, Topology.Kind kind, Topology.Layout layout, int order,
                      List<DeviceRow> rows) {
        // QUITA EL PLACEHOLDER INICIAL EN EL PRIMER UPSERT REAL
        if (subnets.size() == 1 && PLACEHOLDER_CIDR.equals(subnets.get(0).cidr())) subnets = new ArrayList<>();
        String selected = selectedSubnet < subnets.size() ? subnets.get(selectedSubnet).cidr() : null;
        List<DeviceRow> ordered = new ArrayList<>(rows);
        ordered.sort((first, second) -> IpTools.compareV4(first.ipv4(), second.ipv4()));
        int idx = indexOfCidr(cidr);
        if (idx < 0) {
            subnets.add(new Subnet(cidr, label, glyph, kind, layout, order, ordered));
        } else {
            Subnet old = subnets.get(idx);
            subnets.set(idx, new Subnet(cidr, label, glyph, kind, layout, order,
                    mergeRows(cidr, old.devices(), ordered)));
        }
        subnets.sort(Comparator.comparingInt((Subnet subnet) -> subnet.layout() == Topology.Layout.CHAIN ? 0 : 1)
                .thenComparingInt(Subnet::order).thenComparing(Subnet::cidr));
        selectedSubnet = selected == null ? 0 : Math.max(0, indexOfCidr(selected));
        rebuildSubnetTabs();
        showSubnet(selectedSubnet);
    }

    // RECONCILIA UNA RONDA COMPLETA: DOS AUSENCIAS EVITAN PARPADEO, PERO UNA RED/ONT RETIRADA NO VIVE HASTA REINICIAR
    void reconcileSubnets(Set<String> seenCidrs) {
        String selected = selectedSubnet < subnets.size() ? subnets.get(selectedSubnet).cidr() : null;
        List<String> remove = new ArrayList<>();
        for (Subnet subnet: subnets) {
            String cidr = subnet.cidr();
            if (PLACEHOLDER_CIDR.equals(cidr) || seenCidrs.contains(cidr)) {
                subnetMisses.remove(cidr);
                continue;
            }
            if (subnetMisses.merge(cidr, 1, Integer::sum) >= MAX_SUBNET_MISSES) remove.add(cidr);
        }
        if (remove.isEmpty()) return;
        subnets.removeIf(subnet -> remove.contains(subnet.cidr()));
        for (String cidr: remove) {
            subnetMisses.remove(cidr);
            misses.keySet().removeIf(key -> key.startsWith(cidr + '|'));
        }
        if (subnets.isEmpty()) {
            subnets.add(new Subnet(PLACEHOLDER_CIDR, "Sin redes activas", I_NETWORK,
                    Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, new ArrayList<>()));
        }
        int next = selected == null ? -1 : indexOfCidr(selected);
        selectedSubnet = next >= 0 ? next : 0;
        rebuildSubnetTabs();
        showSubnet(selectedSubnet);
    }

    // ENRIQUECIMIENTO POR LOTES (FABRICANTE/NOMBRE/TIPO) FUSIONADO EN EL HILO FX: CONSERVA EL ESTADO DE LIVENESS DE LA
    // FILA (NO RESUCITA UN DISPOSITIVO QUE UN RESCAN MARCO DESCONECTADO). UN SOLO INDICE POR IP EN VEZ DE UN BARRIDO POR FILA
    void updateDeviceRows(String cidr, List<DeviceFacts> facts) {
        int si = indexOfCidr(cidr);
        if (si < 0 || facts.isEmpty()) return;
        Map<String, DeviceFacts> byIp = new HashMap<>(facts.size() * 2);
        for (DeviceFacts f: facts) byIp.put(f.ip(), f);
        List<DeviceRow> rows = subnets.get(si).devices();
        boolean visible = si == selectedSubnet;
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
            DeviceRow merged = new DeviceRow(f.glyph(), offline ? cur.glyphColor() : f.glyphColor(), f.name(),
                    f.kindLabel(), f.vendor(), cur.ipv4(), cur.ipv6Public(), cur.ipv6Local(), cur.mac(),
                    cur.status(), cur.statusColor(), host);
            rows.set(i, merged);
            if (visible && i < deviceRows.getChildren().size()) deviceRows.getChildren().set(i, deviceRow(merged));
        }
    }

    // MERGE POR IP: CONSERVA EL ENRIQUECIMIENTO DE LAS FILAS QUE SIGUEN VIVAS, MARCA OFFLINE LAS AUSENTES, AÑADE NUEVAS.
    // TRAS MAX_MISSES BARRIDOS SIN RESPONDER LA FILA SE RETIRA: LA TABLA NO PUEDE CRECER PARA SIEMPRE CON DHCP ROTATIVO
    private List<DeviceRow> mergeRows(String cidr, List<DeviceRow> existing, List<DeviceRow> incoming) {
        Map<String, DeviceRow> liveByIp = new LinkedHashMap<>();
        for (DeviceRow r: incoming) liveByIp.put(r.ipv4(), r);
        Set<String> kept = new HashSet<>();
        List<DeviceRow> merged = new ArrayList<>();
        for (DeviceRow r: existing) {
            DeviceRow in = liveByIp.get(r.ipv4());
            String key = cidr + '|' + r.ipv4();
            if (in != null) {
                misses.remove(key);
                merged.add(online(adoptFacts(r, in)));
                kept.add(r.ipv4());
            } else {
                int n = misses.merge(key, 1, Integer::sum);
                if (n <= MAX_MISSES) merged.add(offline(r));
                else misses.remove(key);
            }
        }
        for (DeviceRow r: incoming) if (!kept.contains(r.ipv4())) merged.add(r);
        merged.sort((first, second) -> IpTools.compareV4(first.ipv4(), second.ipv4()));
        return merged;
    }

    // EL RESCAN PUEDE TRAER MAC (ARP) E IPv6 (NDP) QUE EL PRIMER BARRIDO NO VIO: SE ADOPTAN SI LA FILA NO LAS TENIA
    private DeviceRow adoptFacts(DeviceRow r, DeviceRow in) {
        boolean oldMac = r.mac() != null && !r.mac().isBlank() && !"—".equals(r.mac());
        boolean newMac = in.mac() != null && !in.mac().isBlank() && !"—".equals(in.mac());
        if (oldMac && newMac && !r.mac().equalsIgnoreCase(in.mac())) return in;
        String mac = "—".equals(r.mac()) && !"—".equals(in.mac()) ? in.mac() : r.mac();
        String pub = "—".equals(r.ipv6Public()) && !"—".equals(in.ipv6Public()) ? in.ipv6Public() : r.ipv6Public();
        String loc = "—".equals(r.ipv6Local()) && !"—".equals(in.ipv6Local()) ? in.ipv6Local() : r.ipv6Local();
        if (mac.equals(r.mac()) && pub.equals(r.ipv6Public()) && loc.equals(r.ipv6Local())) return r;
        return new DeviceRow(r.glyph(), r.glyphColor(), r.name(), r.kindLabel(), r.vendor(),
                r.ipv4(), pub, loc, mac, r.status(), r.statusColor(), r.hostname());
    }

    private DeviceRow online(DeviceRow r) {
        return "Conectado".equals(r.status()) ? r
                : new DeviceRow(r.glyph(), r.glyphColor(), r.name(), r.kindLabel(), r.vendor(),
                        r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "Conectado", GREEN, r.hostname());
    }

    private DeviceRow offline(DeviceRow r) {
        return new DeviceRow(r.glyph(), N600, r.name(), r.kindLabel(), r.vendor(),
                r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "Desconectado", N600, r.hostname());
    }

    private int indexOfCidr(String cidr) {
        for (int i = 0; i < subnets.size(); i++) if (subnets.get(i).cidr().equals(cidr)) return i;
        return -1;
    }

    private void rebuildSubnetTabs() {
        List<Node> chain = new ArrayList<>();
        List<Node> branches = new ArrayList<>();
        int chainIndex = 0;
        for (int i = 0; i < subnets.size(); i++) {
            int idx = i;
            Subnet s = subnets.get(i);
            String tabDetail = s.topologyKind() == Topology.Kind.ONT ? "Router · " + s.cidr() : s.cidr();
            HBox tab = subnetTab(i == selectedSubnet, s.glyph(), s.kind(), tabDetail, Integer.toString(s.devices().size()));
            tab.setOnMouseClicked(e -> {
                selectedSubnet = idx;
                rebuildSubnetTabs();
                showSubnet(idx);
            });
            if (s.layout() == Topology.Layout.BRANCH) {
                tab.setMaxWidth(360);
                tab.getStyleClass().add("nx-branch-tab");
                branches.add(tab);
            } else {
                // SOLO LA RUTA ROUTER→ONT USA CONECTORES HORIZONTALES; LAS RAMAS DHCP QUEDAN FUERA DE LA CADENA
                if (chainIndex++ > 0) chain.add(chainLink());
                chain.add(tab);
            }
        }
        subnetTabsBox.getChildren().setAll(chain);
        branchTabsBox.getChildren().setAll(branches);
        boolean hasBranches = !branches.isEmpty();
        branchTitle.setVisible(hasBranches);
        branchTitle.setManaged(hasBranches);
        branchTabsBox.setVisible(hasBranches);
        branchTabsBox.setManaged(hasBranches);
    }

    // CONECTOR TIPO NODO/CADENA ENTRE PESTAÑAS DE LA JERARQUIA (IZQUIERDA A DERECHA)
    private Node chainLink() {
        Line seg = new Line(0, 0, 16, 0);
        seg.setStroke(Color.web(N600));
        seg.setStrokeWidth(1.6);
        Circle node = new Circle(3);
        node.setFill(Color.web(Fluent.TAB_IDLE));
        node.setStroke(Color.web(Fluent.ACCENT));
        node.setStrokeWidth(1.6);
        StackPane link = new StackPane(seg, node);
        link.setMinWidth(20);
        return link;
    }

    private void showSubnet(int i) {
        Subnet s = subnets.get(i);
        int online = 0;
        List<Node> rows = new ArrayList<>();
        for (DeviceRow d: s.devices()) {
            if (!"Desconectado".equals(d.status())) online++;
            rows.add(deviceRow(d));
        }
        deviceCount.setText(online + " conectados");
        deviceRows.getChildren().setAll(rows);
    }

    private HBox deviceRow(DeviceRow d) {
        StackPane ico = new StackPane(icon(d.glyph(), 16, d.glyphColor()));
        ico.getStyleClass().add("nx-dev-icon");
        VBox name = new VBox(colored(d.name(), Fluent.SCALE_VALUE, TEXT), colored(d.kindLabel(), Fluent.SCALE_TAG, N500));
        VBox ipv6 = new VBox(copyCell(d.ipv6Public(), Fluent.SCALE_LABEL, N300), copyCell(d.ipv6Local(), Fluent.SCALE_TAG, N500));
        State rowState = "Desconectado".equals(d.status()) ? State.AMBER : State.GOOD;
        Fluent.VLine status = vline();
        setV(status, rowState, d.status(), "Estado: " + d.status());
        // NOMBRE ANUNCIADO EN LA LAN (NBNS/mDNS): COPIABLE PARA ALCANZAR EL EQUIPO SIN LA IP; "—" SI CALLA
        Node hostCell = d.hostname() == null || d.hostname().isEmpty()
                ? colored("—", Fluent.SCALE_LABEL, N500)
                : copyCell(d.hostname(), Fluent.SCALE_LABEL, N300);

        Button ping = iconAction(I_TARGET, "Ping", () -> { if (deviceActions != null) deviceActions.ping(d); });
        Button wake = iconAction(I_POWER, "Wake-on-LAN", () -> { if (deviceActions != null) deviceActions.wake(d); });
        Button scan = iconAction(I_SCAN, "Escanear puertos", () -> { if (deviceActions != null) deviceActions.scan(d); });
        wake.setDisable(d.mac() == null || !d.mac().matches("(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}"));
        HBox actions = new HBox(4, ping, wake, scan);
        actions.setAlignment(Pos.CENTER);

        return columnRow(true, DEVICE_COLS, ico, name, hostCell,
                colored(d.vendor(), Fluent.SCALE_VALUE, N300), copyCell(d.ipv4(), Fluent.SCALE_VALUE, TEXT), ipv6,
                copyCell(d.mac(), Fluent.SCALE_LABEL, N400), status.pill().node, actions);
    }

    private HBox subnetTab(boolean active, String glyph, String label, String sub, String count) {
        VBox texts = new VBox(colored(label, Fluent.SCALE_VALUE, active ? Fluent.ACCENT_200 : TEXT), mono(sub, Fluent.SCALE_MICRO, N500));
        HBox tab = new HBox(9, icon(glyph, 15, active ? ACCENT_300 : N500), texts, tag(count, "nx-tag-neutral"));
        tab.setAlignment(Pos.CENTER_LEFT);
        tab.getStyleClass().add("nx-subnet-tab");
        tab.pseudoClassStateChanged(ACTIVE, active);
        return tab;
    }

    // ===================== ACTUALIZACIONES EN VIVO =====================

    // PUERTA DE ENLACE Y DNS ACTIVOS SE APILAN POR FAMILIA; EL CHECKER CONSERVA EL DETALLE DE SALUD POR RESOLVER
    void updateFacts(String gatewayV4, String gatewayV6, String localV4, String localV6, List<String> dnsV4,
                     List<String> dnsV6, String delegatedPrefixV6, IphlpUnicast ipv6Config) {
        ipv6Assignment = ipv6Config == null ? "" : ipv6Config.assignment().label();
        ipv6AssignmentTip = ipv6Config == null ? "" : ipv6Config.assignmentDetail();
        gatewayBox.getChildren().setAll(ipStackNodes(gatewayV4, gatewayV6, TEXT, false));
        dnsBox.getChildren().setAll(ipStackNodes(joinDns(dnsV4), joinDns(dnsV6), N300, false));
        localIpBox.getChildren().setAll(ipStackNodes(localV4, localV6, N400, false,
                ipv6Assignment, ipv6AssignmentTip));
        delegatedPrefix.setText(delegatedPrefixV6 == null || delegatedPrefixV6.isEmpty() ? "—" : delegatedPrefixV6);
    }

    private static String joinDns(List<String> servers) {
        return servers == null || servers.isEmpty() ? "—" : String.join(" / ", servers);
    }

    void updateIdentity(String isp, String asn, String pubV4, String pubV6) {
        // SIN DATO NO SE CONSERVA EL SEMBRADO: SE MUESTRA "Sin datos" (LA SONDA ES UNICA, YA TERMINO DE DETECTAR)
        ispName.setText(isp != null && !isp.isBlank() ? isp : "Sin datos");
        asnName.setText(asn == null || asn.isBlank() ? "" : "· " + asn);
        this.pubV4 = pubV4;
        this.pubV6 = pubV6;
        pubIpBox.getChildren().setAll(ipStackNodes(pubV4, pubV6, N300, cgnat));
    }

    // NAT DE OPERADOR DETECTADA CON SU CRITERIO (RFC 6598): ACUMULA LA EVIDENCIA Y REPINTA EL BADGE CON TOOLTIP
    void setCgnat(TopologyUpstream.CgnatCriterion reason) {
        cgnat = true;
        if (reason != null) cgnatReasons.add(reason);
        pubIpBox.getChildren().setAll(ipStackNodes(pubV4, pubV6, N300, true));
    }

    // BADGE CGNAT CON TOOLTIP QUE NOMBRA EL/LOS CRITERIO(S) QUE DISPARARON; NUNCA INVENTA UNO QUE NO SE CUMPLIO
    private Label cgnatBadge() {
        Label b = badge("CGNAT");
        Tooltip.install(b, new Tooltip(cgnatEvidence()));
        return b;
    }

    private String cgnatEvidence() {
        if (cgnatReasons.isEmpty()) return "NAT del operador (RFC 6598) · criterio por confirmar";
        List<String> parts = new ArrayList<>();
        for (TopologyUpstream.CgnatCriterion c: cgnatReasons) parts.add(PathVerdict.cgnatCriterionText(c));
        return "NAT del operador (RFC 6598): " + String.join(" · ", parts);
    }

    // TUNEL / VPN (T4): VEREDICTO HONESTO DE LA CORRELACION RUTA POR DEFECTO → CATEGORIA + BUS DEL ADAPTADOR
    void updateTunnel(boolean resolved, boolean tunnel, String friendly) {
        if (!resolved) {
            setV(tunnelV, State.NEUTRAL, "Sin datos", "No se pudo mapear la ruta por defecto a un adaptador");
            return;
        }
        if (tunnel) {
            setV(tunnelV, State.AMBER, "Detectado · " + friendly,
                    "Adaptador de la ruta por defecto: " + friendly + " (categoría virtual/túnel o bus ROOT)");
        } else {
            setV(tunnelV, State.GOOD, "No detectado",
                    "Adaptador de la ruta por defecto: " + friendly + " (NIC físico PCI/USB)");
        }
    }

    // DETALLE ASN PLEGADO EN LA FRANJA: ORIGEN DE LA IDENTIDAD (CYMRU / RDAP / DNS)
    void updateAsnDetail(String source) {
        asnSource.setText(source == null || source.isBlank() ? "—" : "vía " + source);
    }

    void updateEgressAsn(String label) {
        egressAsn.setText(label == null || label.isBlank() ? "" : "salida " + label);
    }

    void updateMultiWan(int detected, boolean conclusive, String detail) {
        if (!conclusive) {
            setV(multiWanV, State.NEUTRAL, "Inconcluso", Text.dash(detail));
        } else if (detected > 1) {
            setV(multiWanV, State.AMBER, "Detectado: " + detected, Text.dash(detail));
        } else {
            setV(multiWanV, State.GOOD, "No detectado", Text.dash(detail));
        }
    }

    // BUFFERBLOAT: null = SIN MEDIR (NEUTRAL); "N/A" = SIN ICMP/OFFLINE (NEUTRAL, DISTINTO DE APROBADO); RESTO = MEDIDO
    void updateBufferbloat(BufferbloatResult r) {
        if (r == null) {
            bwReposo.setText("—");
            bwP95.setText("—");
            setGrade("—", State.NEUTRAL);
            Fluent.boxState(cardBw, State.NEUTRAL);
            updateNotice("bufferbloat", "Bufferbloat", State.NEUTRAL, false, cardBw, null);
            return;
        }
        String grade = r.grade();
        if ("N/A".equals(grade)) {
            bwReposo.setText("—");
            bwP95.setText("—");
            setGrade("N/A", State.NEUTRAL);
            Fluent.boxState(cardBw, State.NEUTRAL);
            updateNotice("bufferbloat", "Bufferbloat", State.NEUTRAL, false, cardBw, null);
            return;
        }
        // REPOSO, p95 Y VEREDICTO BUFFERBLOAT VIVEN EN LA FILA DE STATS DEL ANCHO DE BANDA, NO EN UN BLOQUE APARTE
        bwReposo.setText(r.baselineMs() + " ms");
        bwP95.setText("↓" + r.p95Down() + (r.upPresent() ? " ↑" + r.p95Up() : "") + " ms");
        State state = PathVerdict.gradeState(grade);
        setGrade(grade + " " + gradeWord(grade), state);
        Fluent.boxState(cardBw, state);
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

    void updatePing(int last, int min, int avg, int max, int jitter, int lossPct, double[] samples) {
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
        Fluent.boxState(cardPing, state);
        updateNotice("ping", "Pérdida de paquetes", state, true, cardPing, null);
    }

    // EMPAREJADO POR IP DE RESOLVER: UN BARRIDO TARDIO TRAS EDITAR LA LISTA NO ESCRIBE EN LA FILA EQUIVOCADA
    void updateResolver(String ip, String avgMs, String dnssecMs, DnsStatus status) {
        Label ms = dnsMs.get(ip);
        if (ms == null) return;   // RESOLVER EDITADO FUERA: SU IP YA NO TIENE FILA
        ms.setText(avgMs);
        ms.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
        ms.getStyleClass().add(stateClass(status.state));
        Label dnssec = dnsDnssecMs.get(ip);
        if (dnssec != null) dnssec.setText(dnssecMs);
        Fluent.StatePill state = dnsState.get(ip);
        if (state != null) state.set(status.state, switch (status) {
            case OK -> "Resolver: Correcto";
            case DEGRADED -> "Resolver: Degradado";
            case ERROR -> "Resolver: Error";
        });
        resolverStates.put(ip, status);
        refreshDnsOverview();
    }

    // REALIMENTA LAS PILDORAS DE SEGURIDAD DNS DESDE EL LOTE DE DnsHealth DE UN BARRIDO: RESUMEN (PEOR CASO) Y DETALLE POR IP
    void updateDnsHealth(List<DnsHealth> batch) {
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
        boolean resolutionComplete = !dnsState.isEmpty() && resolverStates.size() == dnsState.size();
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
        Fluent.boxState(cardDns, measured ? overall : State.NEUTRAL);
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

    void setPingTarget(String host) {
        pingSub.setText("→ " + host);
    }

    void setTraceTarget(String host) {
        traceSub.setText("→ " + host + " · listo");
    }

    // AÑADE LOS SALTOS NUEVOS DE FORMA INCREMENTAL (O(1) POR SALTO); RECONSTRUYE SOLO SI LA LISTA SE ACORTA/REINICIA
    void updateTrace(List<String[]> hops, String sub) {
        traceSub.setText(sub);
        if (hops.isEmpty()) {
            traceHops.getChildren().setAll(hint("Ejecutando traceroute…"));
            traceRendered = 0;
            return;
        }
        if (hops.size() < traceRendered) {
            traceHops.getChildren().clear();
            traceRendered = 0;
        }
        if (traceRendered == 0) traceHops.getChildren().clear();   // QUITA EL PLACEHOLDER
        for (int i = traceRendered; i < hops.size(); i++) {
            String[] h = hops.get(i);
            traceHops.getChildren().add(hop(h[0], h[1], h[2], h[3], h[4]));
        }
        traceRendered = hops.size();
    }

    void updateBandwidth(double mbps, boolean upload, String centerLabel, String pingLine, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.setValue(mbps, upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText(pingLine);
        bwSub.setText(phaseSub);
    }

    void updateBandwidthPhase(boolean upload, String centerLabel, String phaseSub) {
        bwCenterNum.pseudoClassStateChanged(UPLOAD, upload);
        gauge.setPhase(upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText("");
        bwSub.setText(phaseSub);
    }

    void transitionBandwidthToZero(boolean upload, boolean nextPhase, Runnable onComplete) {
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

    void setBandwidthResults(String dl, String ul, String jitter) {
        bwDl.setText(dl);
        bwUl.setText(ul);
        bwJitter.setText(jitter);
    }

    // ===================== HELPERS =====================

    private Button refreshButton() {
        Button b = new Button("Reanalizar");
        b.setGraphic(icon(I_REFRESH, 13, TEXT));
        b.getStyleClass().addAll("nx-btn", "nx-btn-sm");
        return b;
    }

    private Button iconAction(String glyph, String tooltip, Runnable action) {
        Button button = new Button();
        Label graphic = icon(glyph, 14, TEXT);
        graphic.setMinWidth(Region.USE_PREF_SIZE);
        button.setGraphic(graphic);
        button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        button.setGraphicTextGap(0);
        button.setPadding(Insets.EMPTY);
        button.getStyleClass().addAll("nx-btn", "nx-btn-sm");
        button.setMinSize(32, 30);
        button.setPrefSize(32, 30);
        button.setMaxSize(32, 30);
        button.setAccessibleText(tooltip);
        Tooltip.install(button, new Tooltip(tooltip));
        button.setOnAction(event -> action.run());
        return button;
    }

    private Label bigNum(String s) {
        return styled(s, "nx-big-num");
    }

    private Label unit(String s) { return colored(s, Fluent.SCALE_VALUE, N500); }

    private HBox statBit(String glyph, String glyphColor, String key, Label value) {
        HBox h = new HBox(4);
        h.setAlignment(Pos.CENTER_LEFT);
        if (glyph != null) h.getChildren().add(icon(glyph, 12, glyphColor));
        h.getChildren().addAll(colored(key, Fluent.SCALE_TAG, N400), value);
        return h;
    }

    private Label boldValue(String s) {
        return styled(s, "nx-bold-value");
    }
}
