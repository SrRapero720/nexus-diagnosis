package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.boot.Installation;
import mx.nexus.diagnosis.model.IpAddress;
import mx.nexus.diagnosis.model.PathMtu;
import mx.nexus.diagnosis.model.Computer;
import mx.nexus.diagnosis.model.Wan;
import mx.nexus.diagnosis.model.WanPath;

import mx.nexus.diagnosis.backend.result.*;
import mx.nexus.diagnosis.backend.result.WifiState.AccessPoint;
import mx.nexus.diagnosis.backend.result.WifiState.BandSignal;
import mx.nexus.diagnosis.backend.*;
import mx.nexus.diagnosis.report.PathVerdict;
import mx.nexus.diagnosis.report.State;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.*;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.Node;

import static mx.nexus.diagnosis.ui.components.Components.*;

// VISTA DE RUTA Y ENLACE: DOBLE PILA, ADAPTADORES, RUTAS, MTU, WI-FI Y ANOMALÍAS LAN.
// CONSTRUYE EL ÁRBOL UNA VEZ Y EXPONE NODOS MUTABLES QUE EL CONTROLADOR ACTUALIZA EN VIVO.
public final class NetworkPathPane {

    // TABLA DE CONEXION POR FAMILIA DE HAPPY EYEBALLS: UN ANCLA POR FILA CON SUS PIERNAS v4/v6
    private static final TableColumnSpec[] EYE_COLS = {
            new TableColumnSpec("Host", 0, Pos.CENTER_LEFT, true),
            new TableColumnSpec("IPv4", 0, Pos.CENTER_LEFT, true),
            new TableColumnSpec("IPv6", 0, Pos.CENTER_LEFT, true)
    };
    private static final TableColumnSpec[] WIFI_AP_COLS = {
            new TableColumnSpec("SSID", 120, Pos.CENTER_LEFT, true),
            new TableColumnSpec("BSSID", 135, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Señal", 100, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Bandas", 104, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Canales", 56, Pos.CENTER_RIGHT, false)
    };
    private static final List<String> WIFI_BANDS = List.of("2.4 GHz", "5 GHz", "6 GHz");

    private final VBox root;
    private final Components.NoticeSink notices;
    private final GridPane pathGrid;
    private int pathBucket = -1, adapterCols = 3;
    private final VBox cardDual;
    private final VBox cardAdapters;
    private final VBox cardWifi;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VerdictRow dualV, dualGlobalV, dualGatewayV, dualDnsV, dualEgressV, eyeV, pmtuV, wifiV;
    private FlowPane dualSignals;
    private Label routeConflict, deviceProblem;
    private VBox eyeTable, adaptersTable, wifiPage;
    private ToggleGroup wifiTabs;
    private ComboBox<WifiChoice> wifiPicker;
    private ScrollPane wifiApScroll;
    private VBox wifiApTable, wifiApRows, wifiSignalRoot, wifiSignalContent;
    private Label wifiSignalEmpty, wifiPercent, wifiDbm, wifiChannels, wifiQuality;
    private ProgressBar wifiMeter;
    private State wifiMeterState;
    private VBox wifiChannelsRoot;
    private HBox wifiBands;
    private Label wifiCongestion;
    private List<BandUsage> displayedBands = List.of();
    private final Map<String, WifiRow> wifiRows = new HashMap<>();
    private WifiState lastWifi;
    private List<AccessPoint> wifiPoints = List.of();
    private long lastWifiAt;
    private String selectedWifiId;
    private boolean wifiChoicesUpdating;
    private List<WifiChoice> pendingWifiChoices;
    // ESTADO DE LA TABLA DE ADAPTADORES: SE RECONSTRUYE CUANDO LLEGAN LOS ADAPTADORES, LOS DRIVERS O LOS CONTADORES
    private AdapterFacts.Snapshot lastSnap;
    private List<Iphlp.IfStats> lastIfStats;
    private List<NicHardware.NicDevice> lastDevices;
    private SystemInfo.NicHealth lastHealth;
    private LanAnomalies lastLan;
    private AdapterHeaderModel.Snapshot headerSnapshot;
    private final Map<String, AdapterRowView> adapterRows = new HashMap<>();
    private boolean showDisconnected;
    private long lastHeaderAt;
    private String publicV4 = "", publicV6 = "", identitySource = "", egressAsn = "";
    private Map<String, Asn> publicProviders = Map.of();
    private String identityGuid = "", identityV6Guid = "", pmtuGuid = "";
    private Pmtu.PathMtu lastPmtu;
    private Iphlp.PathSnapshot pathMtus = new Iphlp.PathSnapshot(false, List.of());
    private final EnumSet<TopologyUpstream.CgnatCriterion> cgnatReasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
    private MultiWan.Result multiWan;
    private Computer.Snapshot networkSnapshot = new Computer.Snapshot(0, 0, List.of());
    private String testAdapterGuid = "";
    private Button automaticTests;
    private Label signatureLabel;
    private Consumer<AdapterFacts.Nic> testAdapterAction = nic -> {};
    private Consumer<AdapterFacts.Nic> ipEditAction = nic -> {};
    private Consumer<AdapterFacts.Nic> adapterSettingsAction = nic -> {}, adapterReportAction = nic -> {};
    private State lanAccessState = State.NEUTRAL, lanGatewayState = State.NEUTRAL,
            lanDhcpState = State.NEUTRAL, lanTrafficState = State.NEUTRAL;
    private String lanDhcpText = "Respondedores DHCP inmedibles", lanDhcpTip = "Auditoría DHCP sin medir";
    private State pmtuState = State.NEUTRAL, routesState = State.NEUTRAL, nicState = State.NEUTRAL;

    public NetworkPathPane(Components.NoticeSink notices) {
        this.notices = notices;
        FxmlView view = new FxmlView("/ui/components/network-path.fxml");
        root = view.root();
        pathGrid = view.node("cards");
        cardDual = dualCard();
        cardAdapters = adaptersCard();
        cardWifi = wifiCard();
        for (VBox c: new VBox[]{cardDual, cardAdapters, cardWifi}) {
            boxState(c, State.NEUTRAL);
            c.setMinWidth(0);
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        reflow(1300);

    }

    public Node node() {
        return root;
    }

    public Node adaptersNode() {
        return cardAdapters;
    }

    public void setIpEditAction(Consumer<AdapterFacts.Nic> action) {
        ipEditAction = action == null ? nic -> {} : action;
    }

    public void setAdapterActions(Consumer<AdapterFacts.Nic> settings, Consumer<AdapterFacts.Nic> report) {
        adapterSettingsAction = settings == null ? nic -> {} : settings;
        adapterReportAction = report == null ? nic -> {} : report;
    }

    public void setTestAdapterAction(Consumer<AdapterFacts.Nic> action) {
        testAdapterAction = action == null ? nic -> {} : action;
    }

    // LA SELECCION ES GLOBAL; LAS FILAS CONSERVAN SUS NODOS AL ACTUALIZAR EL ESTADO DEL LATCH.
    public void updateTestAdapter(String guid) {
        String next = guid == null ? "" : guid;
        boolean changed = !testAdapterGuid.equalsIgnoreCase(next);
        testAdapterGuid = next;
        automaticTests.setVisible(!next.isBlank());
        automaticTests.setManaged(!next.isBlank());
        if (changed && lastSnap != null) {
            rebuildAdapterTable();
            return;
        }
        for (AdapterRowView row: adapterRows.values()) {
            ToggleButton button = (ToggleButton) row.node().lookup("#adapter-test-egress");
            AdapterFacts.Nic nic = (AdapterFacts.Nic) button.getUserData();
            boolean selected = !testAdapterGuid.isBlank() && testAdapterGuid.equalsIgnoreCase(nic.guid());
            button.setSelected(selected);
            String hint = selected ? "Interfaz de salida de las pruebas: " + Text.dash(nic.friendly()) + " · clic para volver a automático"
                    : "Usar " + Text.dash(nic.friendly()) + " como interfaz de salida de las pruebas";
            button.getTooltip().setText(hint);
            button.setAccessibleText(hint);
        }
    }

    // EL INVENTARIO FUSIONADO ABRE LA SECCION; CONFLICTOS YA VIVEN EN LA FRANJA DE INFORMACION GENERAL
    public void reflow(double width) {
        if (pathGrid == null) return;
        signatureLabel.setVisible(width >= 760);
        signatureLabel.setManaged(width >= 760);
        int nextAdapterCols = width >= 1120 ? 3 : (width >= 620 ? 2 : 1);
        if (adapterCols != nextAdapterCols) {
            adapterCols = nextAdapterCols;
            if (lastSnap != null) rebuildAdapterTable();
        }
        int cols = width >= 1120 ? 2 : 1;
        if (cols == pathBucket) return;
        pathBucket = cols;
        applyGridColumns(pathGrid, cols);
        if (cols == 2) {
            pathGrid.add(cardWifi, 0, 0);
            pathGrid.add(cardDual, 1, 0);
        } else {
            VBox[] stack = {cardWifi, cardDual};
            for (int i = 0; i < stack.length; i++) pathGrid.add(stack[i], 0, i);
        }
    }

    // CUERPO: TARJETAS DE DOBLE PILA, INVENTARIO Y RADIO WI-FI.

    // BADGE IPv6: null = SIN MEDIR, true = PRESENTE, false = AUSENTE
    private void setSignal(VerdictRow line, String label, Boolean ok) {
        State state = ok == null ? State.NEUTRAL : ok ? State.GOOD : State.BAD;
        updateVerdict(line, state, label, label + ": " + (ok == null ? "Sin medir" : ok ? "Disponible" : "No disponible"));
    }

    private VBox dualCard() {
        FxmlView view = new FxmlView("/ui/components/network-dual-stack.fxml");
        dualV = verdictRow();
        dualGlobalV = verdictRow();
        dualGatewayV = verdictRow();
        dualDnsV = verdictRow();
        dualEgressV = verdictRow();
        eyeV = verdictRow();
        dualSignals = view.node("signals");
        dualSignals.getChildren().addAll(dualV.pill().node, dualGlobalV.pill().node,
                dualGatewayV.pill().node, dualDnsV.pill().node, dualEgressV.pill().node);
        setSignal(dualGlobalV, "Global", null);
        setSignal(dualGatewayV, "Puerta de enlace", null);
        setSignal(dualDnsV, "DNS", null);
        setSignal(dualEgressV, "Egreso", null);
        eyeTable = view.node("rows");
        eyeTable.getChildren().add(hint("Sin datos de Happy Eyeballs"));
        view.<VBox>node("table").getChildren().addFirst(headerRow(EYE_COLS));
        view.<HBox>node("eyeballs").getChildren().add(eyeV.pill().node);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_GLOBE, "Doble pila / IPv6", "Veredicto y conexión por familia"));
        return card;
    }

    // CABECERA FUSIONADA: UNA TARJETA POR DISPOSITIVO, CON LA FIRMA DE LA RUTA EFECTIVA EN EL ENCABEZADO
    private VBox adaptersCard() {
        FxmlView view = new FxmlView("/ui/components/network-adapters.fxml");
        pmtuV = verdictRow();
        updateVerdict(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
        routeConflict = view.node("routeConflict");
        deviceProblem = view.node("deviceProblem");
        adaptersTable = view.node("adapters");
        adaptersTable.getChildren().add(hint("Sin inventario de adaptadores"));

        Button visibility = iconButton(I_EYE_SLASH, "Mostrar adaptadores desconectados", () -> {});
        visibility.setId("adapter-visibility");
        visibility.setOnAction(event -> {
            showDisconnected = !showDisconnected;
            ((Label) visibility.getGraphic()).setText(showDisconnected ? I_EYE : I_EYE_SLASH);
            String tooltip = showDisconnected ? "Ocultar adaptadores desconectados" : "Mostrar adaptadores desconectados";
            visibility.getTooltip().setText(tooltip);
            visibility.setAccessibleText(tooltip);
            rebuildAdapterTable();
        });
        automaticTests = iconButton(I_REFRESH, "Volver a la selección automática de interfaz para las pruebas",
                () -> testAdapterAction.accept(null));
        automaticTests.setId("adapter-test-auto");
        automaticTests.setTooltip(tooltip("Volver a la selección automática de interfaz para las pruebas"));
        automaticTests.setVisible(false);
        automaticTests.setManaged(false);
        signatureLabel = view.node("signatureLabel");
        HBox signature = view.node("signature");
        signature.setMinWidth(Region.USE_PREF_SIZE);
        signature.getChildren().addAll(automaticTests, pmtuV.pill().node, visibility);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_NETWORK, "Conexión y adaptadores",
                styled("Todos los dispositivos de red · identidad, direccionamiento y diagnóstico por adaptador", "nx-sub"), signature));
        return card;
    }

    private VBox wifiCard() {
        FxmlView view = new FxmlView("/ui/components/network-wifi.fxml");
        wifiV = verdictRow();
        wifiV.value().setWrapText(true);
        wifiV.pill().node.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(wifiV.value(), Priority.ALWAYS);
        wifiTabs = new ToggleGroup();
        ToggleButton aps = view.node("aps"), channels = view.node("channels"), signal = view.node("signal");
        ToggleButton[] buttons = {aps, channels, signal};
        WifiTab[] tabs = WifiTab.values();
        for (int i = 0; i < buttons.length; i++) {
            buttons[i].setToggleGroup(wifiTabs);
            buttons[i].setUserData(tabs[i]);
        }
        aps.setSelected(true);
        // SOPORTE DE CAPTURA VISUAL: PERMITE ABRIR UNA PESTANA SIN AUTOMATIZAR LA VENTANA JAVAFX
        String requestedTab = Installation.env("NEXUS_WIFI_TAB");
        if ("channels".equalsIgnoreCase(requestedTab)) channels.setSelected(true);
        else if ("signal".equalsIgnoreCase(requestedTab)) signal.setSelected(true);
        wifiPicker = view.node("picker");
        wifiPicker.setCellFactory(v -> new WifiChoiceCell());
        wifiPicker.setButtonCell(new WifiChoiceCell());
        wifiPicker.getSelectionModel().selectedItemProperty().addListener((obs, old, choice) -> {
            if (wifiChoicesUpdating) return;
            selectedWifiId = choice == null ? null : choice.ap().id();
            if (selectedWifiTab() == WifiTab.SIGNAL) renderWifiPage();
        });
        wifiPicker.showingProperty().addListener((obs, wasShowing, showing) -> {
            if (showing || pendingWifiChoices == null) return;
            List<WifiChoice> pending = pendingWifiChoices;
            pendingWifiChoices = null;
            applyWifiChoices(pending, lastWifi);
            if (selectedWifiTab() == WifiTab.SIGNAL) renderWifiPage();
        });

        wifiPage = view.node("page");
        wifiTabs.selectedToggleProperty().addListener((obs, old, selected) -> {
            if (selected == null && old != null) {
                old.setSelected(true);
                return;
            }
            renderWifiPage();
        });
        view.<VBox>node("body").getChildren().addFirst(wifiV.pill().node);
        renderWifiPage();
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_WIFI, "Wi-Fi", "Radio, enlace, espectro y señal"));
        return card;
    }

    // ---- ACTUALIZACIONES ----

    // FUSIONA LAS SEÑALES DE CONEXION EN EL BLOQUE DEL ADAPTADOR CORRESPONDIENTE
    public void updateLan(LanAnomalies lan) {
        if (lan != null && lastLan != null && lan.at() < lastLan.at()) return;
        if (sameLanDisplay(lastLan, lan)) {
            lastLan = lan;
            return;
        }
        lastLan = lan;
        if (lan == null) {
            lanAccessState = State.NEUTRAL;
            lanGatewayState = State.NEUTRAL;
            lanDhcpState = State.NEUTRAL;
            lanTrafficState = State.NEUTRAL;
            lanDhcpText = "Respondedores DHCP inmedibles";
            lanDhcpTip = "Auditoría DHCP sin medir";
            notice("connection-ipv4", "Asignación IPv4", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-gateway", "Puerta de enlace", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-dhcp", "Respondedores DHCP", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-traffic", "Tráfico LAN", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-conflicts", "Conflictos IP", State.NEUTRAL, false, cardAdapters, null);
            rebuildAdapterTable();
            updateAdaptersState();
            return;
        }

        LanAnomalies.Access worstDhcp = null, worstGateway = null;
        for (LanAnomalies.Access access: lan.access()) {
            if (worstDhcp == null || levelRank(access.dhcpLevel()) > levelRank(worstDhcp.dhcpLevel()))
                worstDhcp = access;
            if (worstGateway == null || levelRank(access.gatewayLevel()) > levelRank(worstGateway.gatewayLevel()))
                worstGateway = access;
        }
        lanAccessState = worstDhcp == null ? State.NEUTRAL : levelState(worstDhcp.dhcpLevel());
        lanGatewayState = worstGateway == null ? State.NEUTRAL : levelState(worstGateway.gatewayLevel());
        notice("connection-ipv4", "Asignación IPv4", lanAccessState,
                worstDhcp != null && worstDhcp.dhcpLevel() != LanAnomalies.Level.UNKNOWN, cardAdapters, null);
        notice("connection-gateway", "Puerta de enlace", lanGatewayState,
                worstGateway != null && worstGateway.gatewayLevel() != LanAnomalies.Level.UNKNOWN, cardAdapters, null);

        LanAnomalies.DhcpScan dhcp = lan.dhcp();
        int responders = dhcp == null ? 0 : dhcp.servers().size();
        boolean configurationsDiffer = DhcpProbe.divergent(dhcp);
        lanDhcpText = dhcp != null && dhcp.attempted() && dhcp.error().isBlank()
                ? responders + " Respondedores DHCP" : "Respondedores DHCP inmedibles";
        if (dhcp == null || !dhcp.attempted()) {
            lanDhcpState = State.NEUTRAL;
            lanDhcpTip = "La auditoría DHCP necesita el diagnóstico profundo automático y permisos de administrador";
        } else if (!dhcp.error().isBlank()) {
            lanDhcpState = State.NEUTRAL;
            lanDhcpTip = dhcp.error();
        } else if (responders == 0) {
            lanDhcpState = State.NEUTRAL;
            lanDhcpTip = "La ausencia de respuesta no prueba que no exista otro servidor";
        } else if (dhcp.identityConflict()) {
            lanDhcpState = State.BAD;
            lanDhcpTip = "Un identificador de servidor respondió con configuraciones incompatibles";
        } else if (responders == 1) {
            lanDhcpState = State.GOOD;
            lanDhcpTip = "Una configuración DHCP observada";
        } else {
            lanDhcpState = configurationsDiffer ? State.BAD : State.AMBER;
            lanDhcpTip = configurationsDiffer ? "Máscara, puerta de enlace, DNS, dominio, rutas o WPAD difieren entre respuestas"
                    : "Múltiples servidores anunciaron la misma configuración de red";
        }
        notice("connection-dhcp", "Respondedores DHCP", lanDhcpState, dhcp != null && dhcp.attempted(),
                cardAdapters, null);

        LanAnomalies.Traffic worst = null;
        for (LanAnomalies.Traffic traffic: lan.traffic()) {
            if (worst == null || levelRank(traffic.level()) > levelRank(worst.level())) worst = traffic;
        }
        lanTrafficState = worst == null ? State.NEUTRAL : levelState(worst.level());
        notice("connection-traffic", "Tráfico LAN", lanTrafficState,
                worst != null && worst.level() != LanAnomalies.Level.UNKNOWN, cardAdapters, null);

        notice("connection-conflicts", "Conflictos IP", levelState(lan.conflictLevel()),
                lan.conflictLevel() != LanAnomalies.Level.UNKNOWN, cardAdapters, null);
        rebuildAdapterTable();
        updateAdaptersState();
    }

    // IGNORA SELLOS Y CONTADORES NO MOSTRADOS: EVITA RECREAR TODA LA CABECERA EN CADA MUESTRA LAN DE UN SEGUNDO
    private static boolean sameLanDisplay(LanAnomalies first, LanAnomalies second) {
        if (first == second) return true;
        if (first == null || second == null || first.access().size() != second.access().size()
                || first.traffic().size() != second.traffic().size()
                || first.conflictLevel() != second.conflictLevel()
                || !Objects.equals(first.conflictReason(), second.conflictReason())
                || !Objects.equals(first.conflicts(), second.conflicts())) return false;
        LanAnomalies.DhcpScan firstDhcp = first.dhcp(), secondDhcp = second.dhcp();
        if (firstDhcp == null != (secondDhcp == null)) return false;
        if (firstDhcp != null && (firstDhcp.attempted() != secondDhcp.attempted()
                || firstDhcp.identityConflict() != secondDhcp.identityConflict()
                || !Objects.equals(firstDhcp.error(), secondDhcp.error())
                || !Objects.equals(firstDhcp.servers(), secondDhcp.servers()))) return false;
        for (int i = 0; i < first.access().size(); i++) {
            LanAnomalies.Access a = first.access().get(i), b = second.access().get(i);
            if (a.ifIndex() != b.ifIndex() || a.primary() != b.primary() || a.dhcpEnabled() != b.dhcpEnabled()
                    || a.dhcpLevel() != b.dhcpLevel() || a.gatewayLevel() != b.gatewayLevel()
                    || !Objects.equals(a.ipv4(), b.ipv4()) || !Objects.equals(a.dhcpServer(), b.dhcpServer())
                    || !Objects.equals(a.gateway(), b.gateway()) || !Objects.equals(a.dhcpReason(), b.dhcpReason())
                    || !Objects.equals(a.gatewayReason(), b.gatewayReason())) return false;
        }
        for (int i = 0; i < first.traffic().size(); i++) {
            LanAnomalies.Traffic a = first.traffic().get(i), b = second.traffic().get(i);
            if (a.ifIndex() != b.ifIndex() || a.level() != b.level() || !Objects.equals(a.reason(), b.reason()))
                return false;
        }
        return true;
    }

    // DOBLE PILA (VEREDICTO GRUESO) + Eyeballs (VEREDICTO FINO ACCIONABLE) + TABLA POR ANCLA
    public void updateDualStack(Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            updateVerdict(dualV, State.NEUTRAL, "Sin medir", "Doble pila sin medir");
            setSignal(dualGlobalV, "Global", null);
            setSignal(dualGatewayV, "Puerta de enlace", null);
            setSignal(dualDnsV, "DNS", null);
            setSignal(dualEgressV, "Egreso", null);
            updateVerdict(eyeV, State.NEUTRAL, "Sin medir", "Happy Eyeballs sin medir");
            eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
            boxState(cardDual, State.NEUTRAL);
            notice("dual-stack", "Doble pila", State.NEUTRAL, false, cardDual, null);
            return;
        }
        State dualState = PathVerdict.dualStackState(ds.verdict());
        updateVerdict(dualV, dualState, dualText(ds.verdict()),
                "IPv6 global: " + yesNo(ds.hasGlobalV6()) + " · puerta de enlace IPv6: " + yesNo(ds.hasV6Gateway())
                        + " · DNS IPv6: " + yesNo(ds.hasV6Dns()) + " · egreso IPv6: " + yesNo(ds.v6Egress()));
        setSignal(dualGlobalV, "Global", ds.hasGlobalV6());
        setSignal(dualGatewayV, "Puerta de enlace", ds.hasV6Gateway());
        setSignal(dualDnsV, "DNS", ds.hasV6Dns());
        setSignal(dualEgressV, "Egreso", ds.v6Egress());
        Eyeballs.Verdict ev = ds.eye();
        State eyeState = PathVerdict.eyeState(ev);
        updateVerdict(eyeV, eyeState, eyeText(ev),
                eye != null ? "IPv4 " + Text.msOrDash(eye.v4AvgMs()) + " · IPv6 " + Text.msOrDash(eye.v6AvgMs())
                              + " (IPv4 correctas: " + eye.v4Ok() + " · IPv6 correctas: " + eye.v6Ok() + "/" + eye.v6Resolved() + ")"
                        : "Sin reporte de Happy Eyeballs");
        List<Node> rows = new ArrayList<>();
        if (eye != null && !eye.races().isEmpty()) for (Eyeballs.Race race : eye.races()) rows.add(eyeRow(race));
        if (rows.isEmpty()) rows.add(hint("Sin carreras registradas"));
        eyeTable.getChildren().setAll(rows);
        State overall = worse(dualState, eyeState);
        boxState(cardDual, overall);
        notice("dual-stack", "Doble pila", overall, true, cardDual, null);
    }

    private HBox eyeRow(Eyeballs.Race race) {
        Label host = colored(race.host(), SCALE_LABEL, TEXT);
        Tooltip.install(host, Components.tooltip(race.host()));
        return columnRow(true, EYE_COLS, host, legCell(race.v4()), legCell(race.v6()));
    }

    // CELDA DE PIERNA (RECONSTRUIDA, NO CONMUTADA): GLIFO DE FORMA + TEXTO, AMBOS CON COLOR DE ESTADO
    private HBox legCell(Eyeballs.Leg l) {
        State st = PathVerdict.legState(l);
        String detail = PathVerdict.legText(l);
        Label g = glyph(stateGlyph(st), 18);
        g.getStyleClass().add(stateClass(st));
        String compact = l == null || !l.resolved() ? "—" : l.connected() ? l.connectMs() + " ms" : "Sin conexión";
        Label t = styled(compact, "nx-cell");
        t.getStyleClass().add(stateClass(st));
        HBox h = new HBox(5, g, t);
        h.setAlignment(Pos.CENTER_LEFT);
        h.setAccessibleText(detail);
        Tooltip.install(h, Components.tooltip(detail));
        return h;
    }

    // PMTU: null = SIN MEDIR; UNKNOWN = NO DISPONIBLE (OFFLINE/SIN ICMP); RESTO = MEDIDO CON NARRATIVA PPPoE SI APLICA
    public void updatePmtu(Pmtu.PathMtu pm, int mtuV4, int mtuV6, String guid, long stamp) {
        lastPmtu = pm;
        pmtuGuid = guid == null ? "" : guid;
        if (pm == null) {
            updateVerdict(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
            pmtuState = State.NEUTRAL;
            updateAdaptersState();
            notice("pmtu", "MTU de ruta", State.NEUTRAL, false, cardAdapters, null);
            refreshSignature();
            return;
        }
        boolean measured = !Pmtu.UNKNOWN.equals(pm.verdict());
        // FIRMA = VEREDICTO DE LA MTU DE RUTA (limpia/reducida/agujero negro) + LA MTU MEDIDA; EL ADAPTADOR VA EN LA TABLA
        String val = measured ? PathVerdict.pmtuText(pm, mtuV4) : "No disponible";
        State state = PathVerdict.pmtuState(pm, mtuV4);
        pmtuState = state;
        updateVerdict(pmtuV, state, val, "Hacia " + pm.target() + " · " + PathVerdict.pmtuText(pm, mtuV4) + " · "
                + Text.dash(pm.reason()) + " · MTU " + pm.mtu()
                + " · adaptador v4 " + mtu(mtuV4) + " / v6 " + mtu(mtuV6));
        updateAdaptersState();
        notice("pmtu", "MTU de ruta", state, measured, cardAdapters, null);
        refreshSignature();
    }

    // CACHE PMTU DEL KERNEL: ACTUALIZA LAS IP SIN CONFUNDIRLA CON NlMtu DEL ADAPTADOR.
    public void updatePathMtus(Iphlp.PathSnapshot snapshot) {
        pathMtus = snapshot == null ? new Iphlp.PathSnapshot(false, List.of()) : snapshot;
        rebuildAdapterTable();
    }

    // ALMACENA LOS DRIVERS, LA SALUD DEL NIC PRIMARIO (TASAS DE ERROR) Y EL AÑO, Y RECONSTRUYE LA TABLA
    public void updateNic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long stamp) {
        lastHealth = primary;
        lastDevices = devices;
        rebuildAdapterTable();
    }

    public void updateIdentity(String publicV4, String publicV6, String guid, String v6Guid) {
        String nextGuid = guid == null ? "" : guid;
        if (!identityGuid.isBlank() && !identityGuid.equalsIgnoreCase(nextGuid)) cgnatReasons.clear();
        this.publicV4 = publicV4 == null ? "" : publicV4;
        this.publicV6 = publicV6 == null ? "" : publicV6;
        identityGuid = nextGuid;
        identityV6Guid = v6Guid == null ? "" : v6Guid;
        rebuildAdapterTable();
    }

    public void setCgnat(TopologyUpstream.CgnatCriterion reason) {
        if (reason != null) cgnatReasons.add(reason);
        rebuildAdapterTable();
    }

    public void updateAsnDetail(String source) {
        identitySource = source == null ? "" : source;
        rebuildAdapterTable();
    }

    public void updateEgressAsn(String label) {
        egressAsn = label == null ? "" : label;
        rebuildAdapterTable();
    }

    public void updateMultiWan(MultiWan.Result result) {
        multiWan = result;
        rebuildAdapterTable();
    }

    public void updatePublicProviders(Map<String, Asn> providers) {
        Map<String, Asn> normalized = new LinkedHashMap<>(providers == null ? Map.of() : publicProviders);
        if (providers != null) providers.forEach((ip, provider) -> {
            InetAddress address = IpTools.parseIp(ip);
            if (address != null && provider != null) normalized.put(address.getHostAddress(), provider);
        });
        publicProviders = Map.copyOf(normalized);
        rebuildAdapterTable();
    }

    // WIFI: RESUMEN EN VIVO Y TRES VISTAS QUE CONSERVAN TAB Y BSSID SELECCIONADO ENTRE REFRESCOS
    public void updateWifi(WifiState w, long stamp) {
        if (stamp < lastWifiAt) return;
        lastWifiAt = stamp;
        lastWifi = w;
        wifiPoints = w == null || !w.present() ? List.of() : w.accessPoints();
        refreshWifiChoices(w);
        if (w == null || !w.present()) {
            updateVerdict(wifiV, State.NEUTRAL, w == null ? "Sin datos" : "No disponible", "No hay interfaz WLAN presente");
            renderWifiPage();
            boxState(cardWifi, State.NEUTRAL);
            notice("wifi", "Wi-Fi", State.NEUTRAL, w != null, cardWifi, null);
            return;
        }
        State congestion = State.NEUTRAL;
        if (w.connected() && w.link() != null) {
            WifiLink l = w.link();
            Integer rssi = w.rssi(l.bssid());
            String signal = rssi == null ? "" : " · " + WifiState.signalPercent(rssi) + "% (" + rssi + " dBm)";
            updateVerdict(wifiV, State.GOOD, l.ssid() + " · " + l.phy() + signal + " · RX/TX "
                            + formatRate(l.rxKbps()) + "/" + formatRate(l.txKbps()) + " · " + l.auth() + " / " + l.cipher(),
                    "BSSID " + l.bssid() + " · " + l.auth() + "/" + l.cipher() + " · canal " + l.channel() + " " + l.band());
            congestion = PathVerdict.congestionState(w.currentContention());
        } else {
            updateVerdict(wifiV, State.NEUTRAL, "Sin asociar", "Interfaz WLAN presente pero no conectada");
        }
        renderWifiPage();
        boxState(cardWifi, congestion);
        notice("wifi", "Congestión Wi-Fi", congestion, true, cardWifi, null);
    }

    private void renderWifiPage() {
        if (wifiPage == null) return;
        WifiTab tab = selectedWifiTab();
        Node page = tab == WifiTab.CHANNELS ? wifiChannelsPage()
                : tab == WifiTab.SIGNAL ? wifiSignalPage() : wifiApsPage();
        if (wifiPage.getChildren().size() != 1 || wifiPage.getChildren().getFirst() != page)
            wifiPage.getChildren().setAll(page);
    }

    private WifiTab selectedWifiTab() {
        return wifiTabs == null || wifiTabs.getSelectedToggle() == null
                ? WifiTab.APS : (WifiTab) wifiTabs.getSelectedToggle().getUserData();
    }

    private Node wifiApsPage() {
        if (lastWifi == null || !lastWifi.present()) return hint("Sin datos del radio Wi-Fi");
        if (wifiPoints.isEmpty()) return hint("Sin puntos de acceso en la caché de Windows");
        if (wifiApScroll == null) {
            FxmlView view = new FxmlView("/ui/components/wifi-access-points.fxml");
            wifiApScroll = view.root();
            wifiApTable = view.node("table");
            wifiApRows = view.node("rows");
            wifiApTable.getChildren().addFirst(headerRow(WIFI_AP_COLS));
        }
        List<Node> rows = new ArrayList<>();
        Set<String> present = new HashSet<>();
        for (AccessPoint ap: wifiPoints) {
            boolean current = lastWifi.connected() && lastWifi.link() != null
                    && ap.containsBssid(lastWifi.link().bssid());
            present.add(ap.id());
            WifiRow previous = wifiRows.get(ap.id());
            if (previous == null || !previous.data().equals(ap) || previous.current() != current) {
                Label ssid = styled(displaySsid(ap), current ? "nx-wifi-current-text" : "nx-cell");
                ssid.setTextOverrun(OverrunStyle.ELLIPSIS);
                ssid.setTooltip(tooltip((current ? "AP asociado actualmente\n" : "")
                        + String.join(" / ", ap.ssids()) + "\n" + String.join("\n", ap.bssids())));
                Label signal = styled(ap.rssiDbm() + " dBm · " + WifiState.signalPercent(ap.rssiDbm()) + "%", "nx-cell");
                signal.getStyleClass().add(stateClass(signalState(ap.rssiDbm())));
                HBox row = columnRow(true, WIFI_AP_COLS, ssid, bssidCell(ap), signal,
                        bandBadge(ap.bands()), styled(channelsText(ap.bands()), "nx-cell"));
                if (current) row.getStyleClass().add("nx-wifi-ap-current");
                previous = new WifiRow(ap, current, row);
                wifiRows.put(ap.id(), previous);
            }
            rows.add(previous.node());
        }
        wifiRows.keySet().retainAll(present);
        if (!wifiApRows.getChildren().equals(rows)) wifiApRows.getChildren().setAll(rows);
        return wifiApScroll;
    }

    private Node wifiChannelsPage() {
        if (lastWifi == null || !lastWifi.present()) return hint("Sin datos del radio Wi-Fi");
        if (wifiChannelsRoot == null) {
            FxmlView view = new FxmlView("/ui/components/wifi-channels.fxml");
            wifiChannelsRoot = view.root();
            wifiBands = view.node("bands");
            wifiCongestion = view.node("congestion");
        }
        List<BandUsage> usages = new ArrayList<>();
        for (String band: WIFI_BANDS) {
            Map<Integer, Integer> load = lastWifi.channelLoad(band);
            if (load.isEmpty()) continue;
            Map<Integer, Integer> overlap = "2.4 GHz".equals(band) ? lastWifi.channelOverlap(band) : load;
            int current = lastWifi.connected() && lastWifi.link() != null && band.equals(lastWifi.link().band())
                    ? lastWifi.link().channel() : -1;
            usages.add(new BandUsage(band, load, overlap, lastWifi.emitterCount(band), current));
        }
        if (usages.isEmpty()) return hint("Sin canales visibles en la caché de Windows");
        if (usages.equals(displayedBands)) return wifiChannelsRoot;
        displayedBands = usages;
        List<Node> bands = new ArrayList<>();
        int overallOverlap = 0;
        String overallBand = "";
        int overallChannel = 0;
        for (BandUsage usage: usages) {
            String band = usage.band();
            Map<Integer, Integer> load = usage.load(), overlap = usage.overlap();
            int maxOverlap = overlap.values().stream().max(Integer::compareTo).orElse(1);
            int emitters = usage.emitters();
            HBox title = new HBox(7, styled(band, "nx-wifi-band-title"),
                    badge(emitters + (emitters == 1 ? " emisor" : " emisores")));
            title.setAlignment(Pos.CENTER_LEFT);
            VBox channels = new VBox(6, title);
            for (var entry: load.entrySet()) {
                int channel = entry.getKey();
                int affecting = overlap.getOrDefault(channel, entry.getValue());
                boolean current = channel == usage.currentChannel();
                channels.getChildren().add(channelBar(band, channel, entry.getValue(), affecting,
                        maxOverlap, current, maxOverlap > 1 && affecting == maxOverlap));
                if (affecting > overallOverlap) {
                    overallOverlap = affecting;
                    overallBand = band;
                    overallChannel = channel;
                }
            }
            channels.getStyleClass().add("nx-panel");
            channels.setMinWidth(208);
            channels.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(channels, Priority.ALWAYS);
            bands.add(channels);
        }
        wifiBands.getChildren().setAll(bands);
        wifiBands.setMinWidth(bands.size() * 218.0);
        wifiCongestion.getStyleClass().removeAll("nx-good", "nx-bad");
        if (overallOverlap > 1) {
            wifiCongestion.setText("Mayor ocupación estimada: " + overallBand + " · canal " + overallChannel
                    + " · " + overallOverlap + " emisores influyen");
            wifiCongestion.getStyleClass().add("nx-bad");
        } else {
            wifiCongestion.setText("Sin solape/co-canal entre los emisores estimados");
            wifiCongestion.getStyleClass().add("nx-good");
        }
        return wifiChannelsRoot;
    }

    private HBox channelBar(String band, int channel, int count, int overlap, int maxOverlap,
                            boolean current, boolean worst) {
        Label ch = styled("canal " + channel + (current ? " · actual" : ""), "nx-cell");
        ch.setMinWidth(current ? 105 : 65);
        ch.getStyleClass().add(worst ? "nx-bad" : current ? "nx-good" : "nx-neutral");
        ProgressBar bar = new ProgressBar(Math.min(1.0, (double) overlap / Math.max(1, maxOverlap)));
        bar.setMinWidth(54);
        bar.setMaxWidth(Double.MAX_VALUE);
        bar.getStyleClass().add("nx-wifi-channel-bar");
        if (worst) bar.getStyleClass().add("nx-wifi-channel-worst");
        else if (current) bar.getStyleClass().add("nx-wifi-channel-current");
        HBox.setHgrow(bar, Priority.ALWAYS);
        Label value = styled(Integer.toString(overlap), "nx-micro");
        value.setMinWidth(48);
        HBox row = new HBox(7, ch, bar, value);
        row.setAlignment(Pos.CENTER_LEFT);
        Tooltip.install(row, Components.tooltip(band + " · canal " + channel + " · " + count
                + (count == 1 ? " emisor estimado" : " emisores estimados") + " en el canal · "
                + overlap + " influyen en su ocupación"));
        return row;
    }

    private Node wifiSignalPage() {
        if (wifiSignalRoot == null) {
            FxmlView view = new FxmlView("/ui/components/wifi-signal.fxml");
            wifiSignalRoot = view.root();
            view.<VBox>node("selector").getChildren().add(wifiPicker);
            wifiSignalContent = view.node("reading");
            wifiSignalEmpty = view.node("empty");
            wifiPercent = view.node("percent");
            wifiDbm = view.node("dbm");
            wifiChannels = view.node("channels");
            wifiQuality = view.node("quality");
            wifiMeter = view.node("meter");
        }
        AccessPoint ap = selectedWifiAccessPoint();
        boolean available = lastWifi != null && lastWifi.present() && ap != null;
        Node shown = available ? wifiSignalContent : wifiSignalEmpty;
        Node hidden = available ? wifiSignalEmpty : wifiSignalContent;
        wifiSignalRoot.getChildren().remove(hidden);
        if (!wifiSignalRoot.getChildren().contains(shown)) wifiSignalRoot.getChildren().add(shown);
        if (!wifiPicker.isShowing()) wifiPicker.setDisable(!available);
        if (!available) return wifiSignalRoot;
        int percent = WifiState.signalPercent(ap.rssiDbm());
        State state = signalState(ap.rssiDbm());
        wifiQuality.setText(signalQuality(ap.rssiDbm()));
        wifiPercent.setText(percent + "%");
        wifiDbm.setText(ap.rssiDbm() + " dBm");
        wifiChannels.setText(bandDetails(ap.bands()));
        if (wifiChannels.getTooltip() == null) wifiChannels.setTooltip(tooltip(""));
        wifiChannels.getTooltip().setText("Canales por banda: " + wifiChannels.getText());
        wifiMeter.setProgress(percent / 100.0);
        if (wifiMeterState != state) {
            if (wifiMeterState != null) {
                wifiQuality.getStyleClass().remove(stateClass(wifiMeterState));
                wifiMeter.getStyleClass().remove(stateSurfaceClass(wifiMeterState));
            }
            wifiQuality.getStyleClass().add(stateClass(state));
            wifiMeter.getStyleClass().add(stateSurfaceClass(state));
            wifiMeterState = state;
        }
        return wifiSignalRoot;
    }

    private void refreshWifiChoices(WifiState state) {
        if (wifiPicker == null) return;
        List<WifiChoice> choices = new ArrayList<>();
        for (AccessPoint ap: wifiPoints) choices.add(new WifiChoice(ap));
        if (sameWifiChoices(wifiPicker.getItems(), choices)) return;
        if (wifiPicker.isShowing()) {
            pendingWifiChoices = List.copyOf(choices);
            return;
        }
        applyWifiChoices(choices, state);
    }

    private void applyWifiChoices(List<WifiChoice> choices, WifiState state) {
        String wanted = selectedWifiId;
        if (wanted == null && state != null && state.connected() && state.link() != null) {
            for (WifiChoice choice: choices) {
                if (choice.ap().containsBssid(state.link().bssid())) {
                    wanted = choice.ap().id();
                    break;
                }
            }
        }
        WifiChoice selected = null;
        if (wanted != null) {
            for (WifiChoice choice: choices) {
                if (wanted.equalsIgnoreCase(choice.ap().id())) {
                    selected = choice;
                    break;
                }
            }
        }
        if (selected == null && !choices.isEmpty()) selected = choices.getFirst();
        wifiChoicesUpdating = true;
        try {
            wifiPicker.getItems().setAll(choices);
            wifiPicker.getSelectionModel().select(selected);
            selectedWifiId = selected == null ? null : selected.ap().id();
            wifiPicker.setDisable(selected == null);
        } finally {
            wifiChoicesUpdating = false;
        }
    }

    private AccessPoint selectedWifiAccessPoint() {
        if (lastWifi == null || selectedWifiId == null) return null;
        for (AccessPoint point: wifiPoints) if (point.id().equalsIgnoreCase(selectedWifiId)) return point;
        return null;
    }

    private static boolean sameWifiChoices(List<WifiChoice> current, List<WifiChoice> next) {
        if (current.size() != next.size()) return false;
        for (int i = 0; i < current.size(); i++) {
            WifiChoice left = current.get(i), right = next.get(i);
            if (!left.ap().id().equalsIgnoreCase(right.ap().id()) || !left.label().equals(right.label())) return false;
        }
        return true;
    }

    private static String displaySsid(AccessPoint ap) {
        return ap.ssids().isEmpty() ? "Red oculta" : String.join(" / ", ap.ssids());
    }

    private static State signalState(int rssiDbm) {
        if (rssiDbm >= -67) return State.GOOD;
        if (rssiDbm >= -75) return State.AMBER;
        return State.BAD;
    }

    private static String signalQuality(int rssiDbm) {
        if (rssiDbm >= -55) return "Excelente";
        if (rssiDbm >= -67) return "Buena";
        if (rssiDbm >= -75) return "Aceptable";
        if (rssiDbm >= -85) return "Débil";
        return "Muy débil";
    }


    private static Label bandBadge(List<BandSignal> bands) {
        boolean band24 = hasBand(bands, "2.4 GHz"), band5 = hasBand(bands, "5 GHz"), band6 = hasBand(bands, "6 GHz");
        Label badge = badge(bandNames(bands), bands.size() == 1 ? bandVariant(bands.getFirst().band())
                : Components.BadgeVariant.AMBER);
        if (band24 && band5 && band6) badge.getStyleClass().add("nx-badge-wifi-24-5-6");
        else if (band24 && band5) badge.getStyleClass().add("nx-badge-wifi-24-5");
        else if (band24 && band6) badge.getStyleClass().add("nx-badge-wifi-24-6");
        else if (band5 && band6) badge.getStyleClass().add("nx-badge-wifi-5-6");
        return badge;
    }

    private static boolean hasBand(List<BandSignal> bands, String wanted) {
        for (BandSignal band: bands) if (band.band().equals(wanted)) return true;
        return false;
    }

    private static Components.BadgeVariant bandVariant(String band) {
        return switch (band) {
            case "5 GHz" -> Components.BadgeVariant.GREEN;
            case "6 GHz" -> Components.BadgeVariant.BLUE;
            default -> Components.BadgeVariant.AMBER;
        };
    }

    private static String shortBand(String band) {
        return switch (band) {
            case "2.4 GHz" -> "2.4G";
            case "5 GHz" -> "5G";
            case "6 GHz" -> "6G";
            default -> band.replace(" GHz", "G");
        };
    }

    private static String bandNames(List<BandSignal> bands) {
        List<String> names = new ArrayList<>(bands.size());
        for (BandSignal band: bands) names.add(shortBand(band.band()));
        return String.join(" / ", names);
    }

    private static String channelsText(List<BandSignal> bands) {
        List<String> channels = new ArrayList<>();
        for (BandSignal band: bands) for (int channel : band.channels()) channels.add(Integer.toString(channel));
        return String.join(" / ", channels);
    }

    private static String bandDetails(List<BandSignal> bands) {
        List<String> details = new ArrayList<>();
        for (BandSignal band: bands)
            details.add(shortBand(band.band()) + ": " + (band.channels().isEmpty() ? "—" : joinChannels(band.channels())));
        return String.join(" · ", details);
    }

    private static Node bssidCell(AccessPoint ap) {
        if (ap.bssids().size() == 1) return copyCell(ap.bssids().getFirst(), SCALE_TAG, N400);
        Label cell = styled(ap.bssids().size() + " BSSID", "nx-cell");
        cell.setTooltip(Components.tooltip(String.join("\n", ap.bssids())));
        return cell;
    }

    private static String bssidSummary(AccessPoint ap) {
        return ap.bssids().size() == 1 ? ap.bssids().getFirst() : ap.bssids().size() + " BSSID";
    }

    private static String joinChannels(List<Integer> channels) {
        List<String> values = new ArrayList<>(channels.size());
        for (int channel: channels) values.add(Integer.toString(channel));
        return String.join("/", values);
    }

    private static String formatRate(long kbps) {
        if (kbps < 1_000) return kbps + " kbps";
        return Math.round(kbps / 1_000.0) + " Mbps";
    }

    // ADAPTADORES ACTIVOS + RUTAS POR DEFECTO Y AVISO DE CONFLICTO MULTI-GATEWAY
    public void updateRoutes(AdapterFacts.Snapshot snap, List<Iphlp.IfStats> ifStats, long stamp) {
        if (stamp < lastHeaderAt) return;
        lastHeaderAt = stamp;
        lastSnap = snap;
        lastIfStats = ifStats;
        if (snap == null) {
            routeConflict.setVisible(false);
            routeConflict.setManaged(false);
            deviceProblem.setVisible(false);
            deviceProblem.setManaged(false);
            adaptersTable.getChildren().setAll(hint("Sin inventario de adaptadores"));
            routesState = State.NEUTRAL;
            updateAdaptersState();
            notice("routes", "Rutas por defecto", State.NEUTRAL, false, cardAdapters, null);
            return;
        }
        boolean conflict = snap.defaultRouteConflictV4();
        routeConflict.setText(conflict ? "Conflicto: varias rutas por defecto IPv4 con distinto salto (varias puertas de enlace)" : "");
        routeConflict.setVisible(conflict);
        routeConflict.setManaged(conflict);
        boolean hasDefault = AdapterFacts.effectiveDefaultIfIndex(snap, ifStats, false) >= 0
                || AdapterFacts.effectiveDefaultIfIndex(snap, ifStats, true) >= 0;
        routesState = conflict || !hasDefault ? State.BAD : State.GOOD;
        updateAdaptersState();
        notice("routes", "Ruta por defecto", routesState, true, cardAdapters, null);
        rebuildAdapterTable();
    }

    // FUSIONA LA ULTIMA FOTO DE RED CON HARDWARE Y ANOMALIAS; EL GUID IDENTIFICA LA FILA ENTRE REFRESCOS
    private void rebuildAdapterTable() {
        if (lastSnap == null) return;
        headerSnapshot = AdapterHeaderModel.map(lastSnap, lastIfStats, lastDevices, lastLan, lastHeaderAt);
        List<Node> rows = new ArrayList<>();
        List<NicHardware.NicDevice> bound = new ArrayList<>();
        Set<String> present = new HashSet<>();
        AdapterHealth health = lastHealth == null ? null : new AdapterHealth(
                lastHealth.nic() == null ? "" : lastHealth.nic().guid(), lastHealth.inErrorsPerSec(),
                lastHealth.outErrorsPerSec(), lastHealth.inDiscardsPerSec(), lastHealth.outDiscardsPerSec());
        AdapterContext context = new AdapterContext(publicV4, publicV6, identityGuid, identityV6Guid,
                identitySource, egressAsn, publicProviders, Set.copyOf(cgnatReasons), multiWan, health,
                lanDhcpState, lanDhcpText, lanDhcpTip, lastLan == null ? null : lastLan.conflictLevel(),
                lastLan == null ? "" : lastLan.conflictReason(), adapterCols);
        for (AdapterHeaderModel.Adapter row: headerSnapshot.adapters()) {
            NicHardware.NicDevice dev = row.hardware();
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            Iphlp.IfStats stats = row.stats();
            boolean disconnected = stats != null && stats.disconnected()
                    || !row.nic().up() && (stats == null || !stats.connected());
            if (!showDisconnected && disconnected && !row.guid().equalsIgnoreCase(testAdapterGuid)) continue;
            String key = row.guid() + "|" + row.nic().ifIndex();
            present.add(key);
            AdapterRowView previous = adapterRows.get(key);
            if (previous == null || !previous.context().equals(context) || !sameAdapterDisplay(previous.data(), row)) {
                previous = new AdapterRowView(row, context, adapterRow(row));
                adapterRows.put(key, previous);
            }
            rows.add(previous.node());
        }
        adapterRows.keySet().retainAll(present);
        NicHardware.NicDevice problem = null;
        for (NicHardware.NicDevice dev: bound) {
            if (!dev.healthy()) {
                problem = dev;
                break;
            }
        }
        boolean hasProblem = problem != null;
        nicState = hasProblem ? State.BAD : State.GOOD;
        deviceProblem.setText(hasProblem ? "Problema del dispositivo: " + problem.problemText()
                                           + " (código " + problem.problemCode() + ")" : "");
        deviceProblem.setVisible(hasProblem);
        deviceProblem.setManaged(hasProblem);
        updateAdaptersState();
        notice("nic", "Adaptador de red", nicState, true, cardAdapters, null);
        if (rows.isEmpty()) rows.add(hint(headerSnapshot.adapters().isEmpty() ? "Sin adaptadores"
                : "Sin adaptadores conectados. Usa el ojo para mostrar los desconectados."));
        if (!adaptersTable.getChildren().equals(rows)) adaptersTable.getChildren().setAll(rows);
        refreshSignature();
        updateTestAdapter(testAdapterGuid);
    }

    // SOLO CAMBIOS VISIBLES INVALIDAN LA FILA: LOS OCTETOS Y PAQUETES ACUMULADOS NO SON PARTE DE ESTA VISTA.
    private static boolean sameAdapterDisplay(AdapterHeaderModel.Adapter previous, AdapterHeaderModel.Adapter next) {
        if (!Objects.equals(previous.nic(), next.nic()) || !Objects.equals(previous.hardware(), next.hardware())
                || !Objects.equals(previous.access(), next.access()) || !previous.conflicts().equals(next.conflicts())
                || !previous.routes().equals(next.routes()) || previous.category() != next.category()
                || previous.effectiveV4() != next.effectiveV4() || previous.effectiveV6() != next.effectiveV6()) return false;
        LanAnomalies.Traffic first = previous.traffic(), second = next.traffic();
        if (first == null != (second == null)) return false;
        if (first != null && (first.level() != second.level() || !Objects.equals(first.reason(), second.reason()))) return false;
        Iphlp.IfStats before = previous.stats(), after = next.stats();
        if (before == null || after == null) return before == after;
        return before.mediaConnectState() == after.mediaConnectState() && before.txSpeed() == after.txSpeed()
                && before.rxSpeed() == after.rxSpeed() && before.inErrors() == after.inErrors()
                && before.outErrors() == after.outErrors() && before.inDiscards() == after.inDiscards()
                && before.outDiscards() == after.outDiscards();
    }

    private GridPane adapterRow(AdapterHeaderModel.Adapter row) {
        FxmlView view = new FxmlView("/ui/components/adapter-panel.fxml");
        AdapterFacts.Nic n = row.nic();
        NicHardware.NicDevice dev = row.hardware();
        Iphlp.IfStats st = row.stats();
        int media = st != null ? st.mediaConnectState() : -1;
        State mediaState = st == null ? n.up() ? State.GOOD : State.NEUTRAL : PathVerdict.mediaState(media);
        String mediaText = media == 1 ? "Conectado" : n.up() ? "Activo" : "Desconectado";
        String bus = dev != null && !dev.busType().isBlank() ? dev.busType() : "—";
        long tx = st != null && st.txSpeed() > 0 ? st.txSpeed() : n.txSpeed();
        long rx = st != null && st.rxSpeed() > 0 ? st.rxSpeed() : n.rxSpeed();
        String link = linkRate(tx, rx);
        boolean identityOwner = row.effectiveV4() && !identityGuid.isBlank()
                && identityGuid.equalsIgnoreCase(row.guid());
        Map<String, IphlpUnicast> publicAddresses = publicAddresses(row, identityOwner);
        Map<String, List<String>> providerAddresses = new LinkedHashMap<>();
        for (String ip: publicAddresses.keySet())
            providerAddresses.computeIfAbsent(providerText(ip), ignored -> new ArrayList<>()).add(ip);
        VBox providers = new VBox(3);
        for (Map.Entry<String, List<String>> entry: providerAddresses.entrySet()) {
            String provider = entry.getKey();
            List<String> ips = entry.getValue();
            String addressesText = String.join("\n", ips);
            HBox line = valueLine(null, provider, N300);
            line.getStyleClass().add("nx-provider-row");
            line.setUserData(ips);
            line.setAccessibleText("ISP de " + String.join(", ", ips) + ": " + provider);
            Label value = (Label) line.getChildren().getLast();
            value.setWrapText(true);
            value.setTooltip(Components.tooltip(addressesText + "\nISP: " + provider
                    + (identityOwner && ips.contains(publicV4) ? "\n"
                    + (identitySource.isBlank() ? "Origen sin datos" : "vía " + identitySource)
                    + (egressAsn.isBlank() ? "" : " · salida " + egressAsn) : "")));
            providers.getChildren().add(line);
        }
        if (providers.getChildren().isEmpty()) providers.getChildren().add(valueLine(null,
                row.effectiveV4() || row.effectiveV6() ? "Detectando ISP y ASN…" : "Sin IP pública observada", N500));
        SystemInfo.NicHealth health = lastHealth != null && lastHealth.nic() != null
                && row.guid().equalsIgnoreCase(lastHealth.nic().guid()) ? lastHealth : null;
        VBox gateways = gatewayStack(n);
        VBox routes = routeStack(row);
        view.<VBox>node("identity").getChildren().addFirst(
                valueLine(categoryGlyph(row.category()), Text.dash(n.friendly()) + " - Bus " + bus + " | " + link, TEXT));
        Node[] values = {providers, valueLine(null, "IPv4 " + mtu(n.mtuV4()) + " / IPv6 " + mtu(n.mtuV6()), N300),
                counterCell(st, health, true), counterCell(st, health, false), gateways, routes};
        String[] fields = {"isp", "mtu", "errors", "discards", "gateways", "routes"};
        for (int i = 0; i < fields.length; i++) {
            Node value = values[i];
            if (value instanceof Region region) {
                region.setMinWidth(0);
                region.setMaxWidth(Double.MAX_VALUE);
            }
            if (value instanceof HBox box) box.setAlignment(Pos.CENTER_RIGHT);
            else if (value instanceof Label text) text.setAlignment(Pos.CENTER_RIGHT);
            HBox.setHgrow(value, Priority.ALWAYS);
            view.<HBox>node(fields[i]).getChildren().add(value);
        }
        view.<FlowPane>node("status").getChildren().addAll(
                stateBadge(row.effectiveV4() || row.effectiveV6() ? mediaState : State.NEUTRAL,
                        connectionText(row, mediaText), roleTip(row)),
                stateBadge(multiWanState(row), statusText("MultiWAN", multiWanText(row)), multiWanTip(row)),
                stateBadge(tunnelState(row), statusText("VPN / túnel", tunnelText(row)), tunnelTip(row)),
                stateBadge(lanState(row), statusText("LAN", lanText(row)), lanTip(row)),
                stateBadge(lanDhcpState(row), dhcpText(row), dhcpTip(row)));

        Button edit = editButton(n);
        Button settings = iconButton(I_SETTING, "Ajustes del adaptador " + Text.dash(n.friendly()),
                () -> adapterSettingsAction.accept(n));
        settings.setId("adapter-driver-settings");
        settings.setUserData(n);
        Button report = iconButton(I_STREAM, "Informe del adaptador " + Text.dash(n.friendly()),
                () -> adapterReportAction.accept(n));
        report.setId("adapter-driver-report");
        report.setUserData(n);
        ToggleButton egress = iconToggleButton(I_NETWORK, "Usar " + Text.dash(n.friendly()) + " como interfaz de salida de las pruebas");
        egress.setId("adapter-test-egress");
        egress.setUserData(n);
        egress.setOnAction(event -> testAdapterAction.accept(egress.isSelected() ? n : null));
        view.<HBox>node("actions").getChildren().addAll(egress, settings, report);
        view.<HBox>node("addressHeader").getChildren().add(edit);
        view.<VBox>node("addressMetric").getChildren().add(addresses(row, identityOwner, publicAddresses));
        view.<ScrollPane>node("conflicts").setContent(conflictsBlock(row));
        GridPane panel = view.root();
        reflowAdapterPanel(panel, new Node[]{view.node("identityMetric"), view.node("addressMetric"),
                view.node("conflictMetric"), view.node("stateMetric")}, adapterCols);
        return panel;
    }

    private void reflowAdapterPanel(GridPane panel, Node[] metrics, int cols) {
        applyGridColumns(panel, cols);
        panel.getRowConstraints().clear();
        if (cols == 3 && metrics.length == 4) {
            VBox stateColumn = new VBox(8, metrics[2], metrics[3]);
            stateColumn.setMinWidth(0);
            stateColumn.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
            GridPane.setHgrow(stateColumn, Priority.ALWAYS);
            GridPane.setVgrow(stateColumn, Priority.ALWAYS);
            VBox.setVgrow(metrics[2], Priority.ALWAYS);
            VBox.setVgrow(metrics[3], Priority.NEVER);
            if (metrics[3] instanceof Region state) state.setMaxHeight(Region.USE_PREF_SIZE);
            panel.add(metrics[0], 0, 0);
            panel.add(metrics[1], 1, 0);
            panel.add(stateColumn, 2, 0);
            return;
        }
        for (int i = 0; i < metrics.length; i++) panel.add(metrics[i], i % cols, i / cols);
    }

    private HBox valueLine(String glyph, String text, String color) {
        HBox line = new HBox(6);
        line.setAlignment(Pos.CENTER_LEFT);
        if (glyph != null) line.getChildren().add(icon(glyph, 16, ACCENT_300));
        Label value = colored(text, SCALE_TAG, color);
        value.setAlignment(Pos.CENTER_RIGHT);
        value.setMinWidth(0);
        value.setMaxWidth(Double.MAX_VALUE);
        value.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox.setHgrow(value, Priority.ALWAYS);
        Tooltip.install(value, Components.tooltip(text));
        line.getChildren().add(value);
        line.setMinWidth(0);
        line.setMaxWidth(Double.MAX_VALUE);
        return line;
    }

    // CADA SALIDA CONSERVA SU NIC; LAS GUA ASIGNADAS NO IMPLICAN EGRESO VERIFICADO.
    private Map<String, IphlpUnicast> publicAddresses(AdapterHeaderModel.Adapter row, boolean identityOwner) {
        Map<String, IphlpUnicast> addresses = new LinkedHashMap<>();
        if (identityOwner && !publicV4.isBlank()) addresses.put(publicV4, null);
        MultiWan.Path path = multiWanPath(multiWan, row);
        WanPath canonical = wanPath(row);
        if (canonical != null) for (Wan exit: canonical.exits()) addresses.putIfAbsent(exit.publicIp(), null);
        else if (networkSnapshot.revision() == 0 && path != null)
            for (MultiWan.Exit exit: path.exits()) addresses.putIfAbsent(exit.publicIp(), null);
        InetAddress measuredV6 = row.effectiveV6() && row.guid().equalsIgnoreCase(identityV6Guid)
                ? IpTools.parseIp(publicV6) : null;
        if (measuredV6 instanceof Inet6Address) addresses.put(publicV6, null);
        for (IphlpUnicast address: v6Addresses(row.nic().unicastV6(), true)) {
            if (measuredV6 != null && measuredV6.equals(IpTools.parseIp(address.ip()))) addresses.put(publicV6, address);
            else addresses.putIfAbsent(address.ip(), address);
        }
        return addresses;
    }

    private String providerText(String ip) {
        InetAddress address = IpTools.parseIp(ip);
        Asn provider = address == null ? null : publicProviders.get(address.getHostAddress());
        if (provider != null) {
            String name = provider.name() == null || provider.name().isBlank() ? "ISP no identificado" : provider.name();
            return name + (provider.label().isBlank() ? "" : " | " + provider.label());
        }
        return "ISP no identificado";
    }

    private VBox addresses(AdapterHeaderModel.Adapter row, boolean identityOwner, Map<String, IphlpUnicast> publicAddresses) {
        AdapterFacts.Nic nic = row.nic();
        MultiWan.Path path = multiWanPath(multiWan, row);
        WanPath canonical = wanPath(row);
        List<Node> publicLines = new ArrayList<>(), localLines = new ArrayList<>();
        for (boolean v6: new boolean[]{false, true}) {
            int before = publicLines.size();
            for (Map.Entry<String, IphlpUnicast> entry: publicAddresses.entrySet()) {
                String ip = entry.getKey();
                if ((ip.indexOf(':') >= 0) != v6) continue;
                IphlpUnicast assignment = entry.getValue();
                boolean cgnat = !v6 && identityOwner && ip.equals(publicV4) && !cgnatReasons.isEmpty();
                MultiWan.Exit exit = networkSnapshot.revision() == 0 && path != null ? path.exits().stream()
                        .filter(value -> IpTools.sameIp(value.publicIp(), ip)).findFirst().orElse(null) : null;
                Wan canonicalExit = canonical == null ? null : canonical.exits().stream()
                        .filter(value -> IpTools.sameIp(value.publicIp(), ip)).findFirst().orElse(null);
                boolean pending = canonicalExit != null ? canonicalExit.freshness() == Wan.Freshness.HISTORICAL
                        : exit != null && !exit.revalidated();
                PathMtu pathMtu = IpAddress.observed(ip).pathMtu(v6 && row.nic().ipv6IfIndex() > 0 ? row.nic().ipv6IfIndex() : row.nic().ifIndex(), pathMtus);
                HBox line = addressLine(ip, pathMtu, v6 ? assignmentText(assignment) : cgnat ? "CGNAT"
                                : canonicalExit != null && canonicalExit.freshness() == Wan.Freshness.HISTORICAL ? "HISTÓRICA"
                                : pending ? "HISTÓRICA" : null,
                        v6 ? assignmentVariant(assignment) : cgnat ? Components.BadgeVariant.AMBER : Components.BadgeVariant.BLUE,
                        v6 ? assignmentTip(assignment) : cgnatEvidence());
                line.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                Label field = (Label) line.getChildren().getFirst();
                InetAddress measured = IpTools.parseIp(publicV6);
                boolean verified = v6 && row.effectiveV6() && row.guid().equalsIgnoreCase(identityV6Guid)
                        && measured != null && measured.equals(IpTools.parseIp(ip));
                field.setTooltip(Components.tooltip(ip + "\n" + pmtuTip(pathMtu) + "\nISP: " + providerText(ip)
                        + (canonicalExit != null ? "\nÚltima observación: " + Text.human(canonicalExit.lastObservedAt())
                        + (canonicalExit.confirmed() ? " · confirmada" : " · provisional")
                        : exit != null ? "\nÚltima observación: " + Text.human(exit.seenAt())
                        + (pending ? " · observación histórica" : " · observación reciente") : "")
                        + (v6 ? "\n" + (verified ? "Salida IPv6 observada" : "GUA asignada; egreso individual sin verificar") : "")
                        + "\nClic o Intro para copiar"));
                publicLines.add(line);
            }
            if (publicLines.size() == before) {
                boolean restricted = v6 ? nic.defaultV6Disabled() : nic.defaultV4Disabled();
                HBox missing = addressLine("", restricted ? "RESTRINGIDA" : "SIN OBSERVAR", Components.BadgeVariant.BLUE,
                        restricted ? "Windows deshabilitó las rutas predeterminadas de esta interfaz; una VPN puede restringir la salida directa"
                                : v6 ? "Sin direcciones IPv6 globales asignadas ni salida observada" : "Sin salida pública IPv4 observada en este adaptador");
                missing.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                publicLines.add(missing);
            }
        }
        for (IphlpUnicast address: nic.unicastV4()) {
            HBox line = addressLine(address.ip(), IpAddress.observed(address.ip()).pathMtu(row.nic().ifIndex(), pathMtus),
                    nic.category() == AdapterFacts.Category.TUNNEL ? "TÚNEL" : nic.dhcpV4Enabled() ? "DHCP" : "FIJA",
                    nic.dhcpV4Enabled() ? Components.BadgeVariant.AMBER : Components.BadgeVariant.GREEN,
                    nic.category() == AdapterFacts.Category.TUNNEL ? "Dirección IPv4 asignada a la interfaz del túnel"
                            : nic.dhcpV4Enabled() ? "Configuración IPv4 automática" : "Configuración IPv4 fija");
            line.getStyleClass().add("nx-ipv4-local");
            localLines.add(line);
        }
        if (nic.unicastV4().isEmpty()) localLines.add(addressLine("", "NO HAY", Components.BadgeVariant.RED,
                "No existe una dirección IPv4 asignada"));
        List<IphlpUnicast> localV6 = v6Addresses(nic.unicastV6(), false);
        for (IphlpUnicast address: localV6) {
            HBox line = addressLine(address.ip(), IpAddress.observed(address.ip()).pathMtu(row.nic().ipv6IfIndex() > 0 ? row.nic().ipv6IfIndex() : row.nic().ifIndex(), pathMtus), assignmentText(address),
                    assignmentVariant(address), assignmentTip(address));
            line.getStyleClass().add("nx-ipv6-local");
            localLines.add(line);
        }
        if (localV6.isEmpty()) localLines.add(addressLine("", "NO HAY", Components.BadgeVariant.RED,
                "No existe una dirección IPv6 de enlace local o ULA"));
        HBox publicAddress = ipGroup("Pública", publicLines.toArray(Node[]::new));
        HBox local = ipGroup("Local", localLines.toArray(Node[]::new));
        HBox prefix = ipGroup("Prefijo GUA",
                addressLine(nic.guaPrefix(), null, null, "Prefijo de enlace local de la dirección GUA"));
        HBox dns = ipGroup("DNS", dnsLine(nic.dnsV4(), false), dnsLine(nic.dnsV6(), true));
        for (HBox group: List.of(local, prefix, dns)) group.getStyleClass().add("nx-ip-group-separated");
        return new VBox(0, publicAddress, local, prefix, dns);
    }

    private HBox dnsLine(List<String> servers, boolean missingBadge) {
        List<String> safe = servers == null ? List.of() : servers;
        String shown = safe.isEmpty() ? "—" : String.join(" / ", safe.subList(0, Math.min(2, safe.size())));
        Label value = safe.isEmpty() ? colored(shown, SCALE_TAG, N500) : copyCell(shown, SCALE_TAG, N300);
        value.setAlignment(Pos.CENTER_RIGHT);
        value.setMinWidth(0);
        value.setMaxWidth(Double.MAX_VALUE);
        value.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox.setHgrow(value, Priority.ALWAYS);
        HBox line = new HBox(7, value);
        line.setAlignment(Pos.CENTER_RIGHT);
        line.getStyleClass().add("nx-ip-value-row");
        if (missingBadge && safe.isEmpty()) line.getChildren().add(badge("NO HAY", Components.BadgeVariant.RED));
        if (!safe.isEmpty())
            Tooltip.install(value, Components.tooltip("DNS: " + String.join(" / ", safe) + "\nClic o Intro para copiar"));
        return line;
    }

    private VBox gatewayStack(AdapterFacts.Nic nic) {
        return familyStack(
                pairValue("IPv4", nic.gatewayV4(), "No existe puerta de enlace IPv4"),
                pairValue("IPv6", nic.gatewayV6(), "No existe puerta de enlace IPv6"));
    }

    private VBox routeStack(AdapterHeaderModel.Adapter row) {
        return familyStack(
                routeValue("IPv4", firstFamily(row.routes(), false), row.nic().ipv4Metric(), "No existe ruta por defecto IPv4"),
                routeValue("IPv6", firstFamily(row.routes(), true), row.nic().ipv6Metric(), "No existe ruta por defecto IPv6"));
    }

    private HBox routeValue(String family, IphlpRoute route, int interfaceMetric, String missingTip) {
        if (route == null) return pairValue(family, "", missingTip);
        String next = route.nextHop() == null || route.nextHop().isBlank() ? "enlace local" : route.nextHop();
        long routeMetric = Math.max(0, route.metric()), nicMetric = Math.max(0, (long) interfaceMetric);
        long totalMetric = Long.MAX_VALUE - routeMetric < nicMetric ? Long.MAX_VALUE : routeMetric + nicMetric;
        return pairValue(family, next + " · m" + totalMetric, missingTip);
    }

    private VBox familyStack(HBox ipv4, HBox ipv6) {
        ipv4.setMinWidth(0);
        ipv4.setMaxWidth(Double.MAX_VALUE);
        ipv6.setMinWidth(0);
        ipv6.setMaxWidth(Double.MAX_VALUE);
        VBox stack = new VBox(4, ipv4, ipv6);
        stack.setAlignment(Pos.CENTER_RIGHT);
        stack.setMinWidth(0);
        stack.setMaxWidth(Double.MAX_VALUE);
        return stack;
    }

    private HBox pairValue(String family, String raw, String missingTip) {
        String value = raw == null || raw.isBlank() ? "—" : raw;
        Label text = value.equals("—") ? colored(value, SCALE_TAG, N500) : copyCell(value, SCALE_TAG, N300);
        text.setAlignment(Pos.CENTER_RIGHT);
        text.setMinWidth(0);
        text.setMaxWidth(Double.MAX_VALUE);
        text.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox.setHgrow(text, Priority.ALWAYS);
        HBox result = new HBox(5, text);
        result.setAlignment(Pos.CENTER_RIGHT);
        result.setAccessibleText(family + " " + (value.equals("—") ? "no hay" : value));
        if (value.equals("—")) {
            Label marker = badge("NO HAY", Components.BadgeVariant.RED);
            Tooltip.install(marker, Components.tooltip(missingTip));
            result.getChildren().add(marker);
        } else {
            text.setAccessibleText(family + " " + value + ". Copiar");
            Tooltip.install(text, Components.tooltip(value + "\nClic o Intro para copiar"));
        }
        return result;
    }

    private VBox conflictsBlock(AdapterHeaderModel.Adapter row) {
        VBox box = new VBox(5);
        if (!lanApplicable(row)) {
            box.getChildren().add(stateBadge(State.NEUTRAL, "No aplica", "El monitoreo LAN no se ejecuta sobre este tipo de interfaz"));
            return box;
        }
        if (lastLan == null || lastLan.conflictLevel() == LanAnomalies.Level.UNKNOWN) {
            box.getChildren().add(stateBadge(State.NEUTRAL, "Sin medir", lastLan == null
                    ? "Conflictos IP sin medir" : Text.dash(lastLan.conflictReason())));
            return box;
        }
        if (row.conflicts().isEmpty()) {
            box.getChildren().add(stateBadge(State.GOOD, "No detectados", "Sin evidencia DAD, ARP o TCPIP 4199 en este adaptador"));
            return box;
        }
        for (LanAnomalies.IpConflict conflict: row.conflicts()) {
            String macs = conflict.macs().isEmpty() ? "sin MAC" : String.join(" / ", conflict.macs());
            Label ip = colored(Text.dash(conflict.ip()), SCALE_TAG, levelColor(conflict.level()));
            Label evidence = colored(macs + " · " + Text.dash(conflict.evidence()), SCALE_MICRO, N400);
            evidence.setMinWidth(0);
            evidence.setMaxWidth(Double.MAX_VALUE);
            evidence.setWrapText(true);
            VBox detail = new VBox(1, ip, evidence);
            detail.setMinWidth(0);
            detail.setMaxWidth(Double.MAX_VALUE);
            Tooltip.install(detail, Components.tooltip(Text.dash(conflict.ip()) + " · " + macs + " · " + Text.dash(conflict.evidence())));
            box.getChildren().add(detail);
        }
        return box;
    }

    private HBox ipGroup(String title, Node... lines) {
        Label label = colored(title, SCALE_TAG, TEXT);
        label.setMinWidth(102);
        VBox values = new VBox(1, lines);
        values.getStyleClass().add("nx-ip-values");
        values.setMinWidth(0);
        values.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(values, Priority.ALWAYS);
        HBox group = new HBox(9, label, values);
        group.setAlignment(Pos.CENTER_LEFT);
        group.getStyleClass().add("nx-ip-group");
        return group;
    }

    private HBox addressLine(String value, String badgeText, Components.BadgeVariant variant, String tip) {
        return addressLine(value, null, false, badgeText, variant, tip);
    }

    public void updateNetwork(Computer.Snapshot snapshot) {
        networkSnapshot = snapshot == null ? new Computer.Snapshot(0, 0, List.of()) : snapshot;
        rebuildAdapterTable();
    }

    private HBox addressLine(String value, PathMtu pathMtu, String badgeText, Components.BadgeVariant variant, String tip) {
        return addressLine(value, pathMtu, true, badgeText, variant, tip);
    }

    private HBox addressLine(String value, PathMtu pathMtu, boolean showPmtu, String badgeText,
                             Components.BadgeVariant variant, String tip) {
        String address = value == null || value.isBlank() ? "—" : value;
        String shown = !address.equals("—") && showPmtu ? address + " / PMTU "
                + (pathMtu == null ? "—" : pathMtu.minimum()) : address;
        Label field = address.equals("—") ? colored(shown, SCALE_TAG, N500) : copyCell(shown, address, SCALE_TAG, N300);
        field.setAlignment(Pos.CENTER_RIGHT);
        field.setMinWidth(0);
        field.setMaxWidth(Double.MAX_VALUE);
        field.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox.setHgrow(field, Priority.ALWAYS);
        HBox line = new HBox(7, field);
        line.setAlignment(Pos.CENTER_RIGHT);
        line.getStyleClass().add("nx-ip-value-row");
        if (!address.equals("—")) Tooltip.install(field, Components.tooltip(address
                + (showPmtu ? "\n" + pmtuTip(pathMtu) : "") + "\nClic o Intro para copiar"));
        if (badgeText != null && !badgeText.isBlank()) {
            Label marker = badge(badgeText, variant);
            marker.setMinWidth(Region.USE_PREF_SIZE);
            Tooltip.install(marker, Components.tooltip(tip == null || tip.isBlank() ? badgeText : tip));
            line.getChildren().add(marker);
        }
        return line;
    }

    public static String pmtuTip(PathMtu pathMtu) {
        if (pathMtu == null) return "PMTU sin observar en la caché de rutas de Windows";
        String range = pathMtu.minimum() == pathMtu.maximum() ? Integer.toString(pathMtu.minimum())
                : pathMtu.minimum() + "–" + pathMtu.maximum();
        return "PMTU mínima observada: " + pathMtu.minimum() + " · rango " + range + " · "
                + pathMtu.destinations() + " destinos · "
                + (pathMtu.exactSource() ? "origen IP exacto" : "asociada solo por interfaz/familia")
                + (pathMtu.targets().isEmpty() ? "" : "\nDestinos: " + String.join(", ", pathMtu.targets()));
    }

    private Button editButton(AdapterFacts.Nic nic) {
        Button button = iconButton(I_EDIT, "Editar IP, puerta de enlace, DNS y opciones IPv6 de " + Text.dash(nic.friendly()),
                () -> ipEditAction.accept(nic));
        button.setId("adapter-edit-ip");
        return button;
    }

    private String connectionText(AdapterHeaderModel.Adapter row, String mediaText) {
        return row.effectiveV4() || row.effectiveV6() ? mediaText : mediaText + " · secundario";
    }

    private static String statusText(String prefix, String state) {
        if (state == null || state.isBlank()) return prefix;
        return prefix + " " + Character.toLowerCase(state.charAt(0)) + state.substring(1);
    }

    private String roleTip(AdapterHeaderModel.Adapter row) {
        String route = row.effectiveV4() || row.effectiveV6()
                ? "Windows prefiere este adaptador para al menos una familia"
                : row.nic().up() ? "Otro adaptador ya cumple el rol de ruta predeterminada"
                  : "El adaptador no está operativo";
        return route + "\nEste estado describe la ruta automática de Windows; el botón de pruebas selecciona su interfaz de salida.";
    }

    private State multiWanState(AdapterHeaderModel.Adapter row) {
        WanPath canonical = wanPath(row);
        if (canonical != null) return canonical.confirmedCount() > 1 ? State.AMBER : State.NEUTRAL;
        if (networkSnapshot.revision() > 0) return State.NEUTRAL;
        MultiWan.Path path = multiWanPath(multiWan, row);
        return path != null && path.multipleEgress() ? State.AMBER : State.NEUTRAL;
    }

    private int publicExitCount(AdapterHeaderModel.Adapter row) {
        boolean owner = row.effectiveV4() && row.guid().equalsIgnoreCase(identityGuid);
        return (int) publicAddresses(row, owner).keySet().stream().filter(IpTools::isV4Literal).count();
    }

    private String multiWanText(AdapterHeaderModel.Adapter row) {
        if (row.nic().defaultV4Disabled() && row.routes().stream().noneMatch(route -> route.prefixLen() == 1)) return "Salida restringida";
        if (!multiWanEligible(row)) return "No aplica";
        MultiWan.Path path = multiWanPath(multiWan, row);
        WanPath canonical = wanPath(row);
        if (canonical != null) return canonical.observedCount() + " IP públicas · " + canonical.confirmedCount() + " confirmadas"
                + (canonical.exits().stream().filter(exit -> exit.freshness() == Wan.Freshness.HISTORICAL).count() > 0
                ? " · histórico pendiente" : "");
        if (networkSnapshot.revision() > 0) return "No observado";
        if (path == null) return "Comprobando…";
        return multiWanSummary(path, publicExitCount(row));
    }

    public static String multiWanSummary(MultiWan.Path path) {
        return multiWanSummary(path, path.observedCount());
    }

    private static String multiWanSummary(MultiWan.Path path, int observed) {
        int pending = path.observedCount() - path.revalidatedCount();
        if (observed > 1) return observed + " observadas · " + path.confirmedCount() + " confirmadas"
                + (pending > 0 ? " · " + pending + " pendiente" + (pending == 1 ? "" : "s") : "");
        if (observed == 1 && pending == 1) return "1 observada · pendiente";
        if (path.provisionalCount() > 0) return "Provisional: " + path.provisionalCount() + " IP pública";
        return path.sufficient() ? "No observado" : "Inconcluso";
    }

    private String multiWanTip(AdapterHeaderModel.Adapter row) {
        if (row.nic().defaultV4Disabled()) return "Windows deshabilitó las rutas IPv4 predeterminadas de esta interfaz; no es posible validar una salida directa mientras siga esa restricción";
        if (!multiWanEligible(row)) return "Requiere una conexión activa con dirección y ruta IPv4 a Internet";
        WanPath canonical = wanPath(row);
        if (canonical != null) return canonical.source() + " → " + canonical.exits().stream().map(exit ->
                (exit.localIp().isBlank() ? "local no observable" : exit.localIp()) + " → " + exit.publicIp()
                        + " (" + exit.flows() + " flujos, " + (exit.confirmed() ? "confirmada" : "provisional") + ")")
                .reduce((first, next) -> first + " · " + next).orElse("Sin salidas observadas")
                + "\nLas IP públicas no cuentan puertos WAN ni dispositivos. El mapa muestra únicamente las rutas privadas observadas; una salida puede seguir sin correlación.";
        if (networkSnapshot.revision() > 0) return "Sin salidas públicas observadas en la foto canónica";
        MultiWan.Path path = multiWanPath(multiWan, row);
        if (path == null) return "Buscando distintas IP públicas de salida detrás de esta conexión";
        String ips = path.exits().stream().map(exit -> exit.publicIp() + " (" + exit.flows() + " flujos"
                        + (exit.revalidated() ? ", reciente" : ", histórica") + ")")
                .reduce((first, next) -> first + " · " + next).orElse("Sin respuestas STUN estables");
        return path.candidate().localIp() + " → " + ips + "\n"
                + path.answered() + "/" + path.attempted() + " flujos estables · " + path.destinations() + " destinos IPv4\n"
                + "Se conservan las salidas observadas y sus flujos para revalidarlas; una ronda parcial no las elimina.\n"
                + "Varias IP de salida sugieren reparto WAN; un grupo de direcciones NAT/CGNAT también puede producirlas.\n"
                + "Una sola IP no descarta otras WAN: la afinidad por cliente o el respaldo inactivo pueden ocultarlas.";
    }

    private static boolean multiWanEligible(AdapterHeaderModel.Adapter row) {
        return row.nic().up() && (row.stats() == null || !row.stats().disconnected())
                && (!row.nic().defaultV4Disabled() || row.routes().stream().anyMatch(route -> route.prefixLen() == 1))
                && !row.nic().unicastV4().isEmpty()
                && row.routes().stream().anyMatch(route -> !route.loopback()
                && route.destPrefix().indexOf(':') < 0);
    }

    // LA FILA SOLO CONSUME EVIDENCIA DE SU IP Y RUTA ACTUALES, AUNQUE OTRA NIC SEA LA PREFERIDA DE WINDOWS.
    public static MultiWan.Path multiWanPath(MultiWan.Result result, AdapterHeaderModel.Adapter row) {
        if (result == null || !row.nic().up()) return null;
        IphlpRoute route = row.routes().stream().filter(candidate -> !candidate.loopback()
                && candidate.destPrefix().indexOf(':') < 0).min(Comparator.comparingInt(IphlpRoute::prefixLen).reversed()
                .thenComparingLong(IphlpRoute::metric)).orElse(null);
        String gateway = route == null || route.nextHop() == null || route.nextHop().isBlank()
                ? row.nic().gatewayV4() : route.nextHop().trim();
        for (MultiWan.Path path: result.paths()) {
            MultiWan.Candidate candidate = path.candidate();
            if (candidate.ifIndex() == row.nic().ifIndex() && row.guid().equalsIgnoreCase(candidate.guid())
                    && Objects.equals(candidate.gateway(), gateway)
                    && row.nic().unicastV4().stream().anyMatch(ip -> ip.ip().equals(candidate.localIp()))) return path;
        }
        return null;
    }

    private State tunnelState(AdapterHeaderModel.Adapter row) {
        if (row.nic().up() && row.category() == AdapterHeaderModel.Category.TUNNEL) return State.AMBER;
        if (!row.effectiveV4() && !row.effectiveV6()) return State.NEUTRAL;
        return row.category() == AdapterHeaderModel.Category.TUNNEL ? State.AMBER : State.GOOD;
    }

    private String tunnelText(AdapterHeaderModel.Adapter row) {
        if (row.nic().up() && row.category() == AdapterHeaderModel.Category.TUNNEL) return "Detectado";
        if (!row.effectiveV4() && !row.effectiveV6()) return "No aplica";
        return row.category() == AdapterHeaderModel.Category.TUNNEL ? "Detectado" : "No detectado";
    }

    private String tunnelTip(AdapterHeaderModel.Adapter row) {
        if (row.category() == AdapterHeaderModel.Category.TUNNEL)
            return "Interfaz VPN/túnel " + (row.nic().up() ? "activa" : "desconectada")
                    + "; las direcciones y salidas se atribuyen a esta conexión";
        String bus = row.hardware() == null ? "" : row.hardware().busType();
        if ("ROOT".equalsIgnoreCase(bus)) return "Interfaz virtual ROOT; no basta para afirmar que sea una VPN";
        return row.effectiveV4() || row.effectiveV6() ? "La ruta efectiva no usa un adaptador clasificado como túnel"
                : "Este adaptador no transporta la ruta predeterminada";
    }

    private State lanState(AdapterHeaderModel.Adapter row) {
        if (!lanApplicable(row)) return State.NEUTRAL;
        State result = State.NEUTRAL;
        boolean measured = false;
        if (row.access() != null) {
            result = worst(levelState(row.access().dhcpLevel()), levelState(row.access().gatewayLevel()));
            measured = row.access().dhcpLevel() != LanAnomalies.Level.UNKNOWN
                    || row.access().gatewayLevel() != LanAnomalies.Level.UNKNOWN;
        }
        if (row.traffic() != null) {
            State traffic = levelState(row.traffic().level());
            result = measured ? worse(result, traffic) : traffic;
            measured = measured || row.traffic().level() != LanAnomalies.Level.UNKNOWN;
        }
        for (LanAnomalies.IpConflict conflict: row.conflicts()) {
            State conflictState = levelState(conflict.level());
            result = measured ? worse(result, conflictState) : conflictState;
            measured = true;
        }
        return measured ? result : State.NEUTRAL;
    }

    private String lanText(AdapterHeaderModel.Adapter row) {
        if (!lanApplicable(row)) return "No aplica";
        return switch (lanState(row)) {
            case GOOD -> "Correcto";
            case AMBER -> "Con observaciones";
            case BAD -> "Problema detectado";
            case NEUTRAL -> "Sin medir";
        };
    }

    private String lanTip(AdapterHeaderModel.Adapter row) {
        if (!lanApplicable(row)) return "ARP, DAD y la auditoría DHCP solo se ejecutan sobre Ethernet y Wi-Fi";
        List<String> detail = new ArrayList<>();
        if (row.access() != null) {
            detail.add(Text.dash(row.access().dhcpReason()));
            detail.add(Text.dash(row.access().gatewayReason()));
        }
        if (row.traffic() != null) detail.add(trafficEvidence(row.traffic()));
        return detail.isEmpty() ? "Diagnóstico LAN sin medir" : String.join(" · ", detail);
    }

    private WanPath wanPath(AdapterHeaderModel.Adapter row) {
        return networkSnapshot.adapters().stream().filter(adapter -> adapter.index() == row.nic().ifIndex()
                && adapter.id().equalsIgnoreCase(row.guid())).flatMap(adapter -> adapter.wanPaths().stream())
                .filter(path -> row.nic().unicastV4().stream().anyMatch(ip -> ip.ip().equals(path.source())))
                .findFirst().orElse(null);
    }

    private static String trafficEvidence(LanAnomalies.Traffic traffic) {
        return Text.dash(traffic.reason()) + " · total ↓/↑ " + Text.rateLine(traffic.inBps() / 1e6)
                + " / " + Text.rateLine(traffic.outBps() / 1e6) + " · "
                + traffic.inPps() + "/" + traffic.outPps() + " pps · descartes "
                + traffic.inDiscardPps() + "/" + traffic.outDiscardPps() + " pps · errores "
                + traffic.inErrorPps() + "/" + traffic.outErrorPps() + " pps";
    }

    private boolean lanApplicable(AdapterHeaderModel.Adapter row) {
        return row.category() == AdapterHeaderModel.Category.ETHERNET || row.category() == AdapterHeaderModel.Category.WIFI;
    }

    private State lanDhcpState(AdapterHeaderModel.Adapter row) {
        if (!lanApplicable(row) || !row.effectiveV4()) return State.NEUTRAL;
        return lanDhcpState;
    }

    private String dhcpText(AdapterHeaderModel.Adapter row) {
        if (!lanApplicable(row) || !row.effectiveV4()) return "Respondedores DHCP inmedibles";
        return lanDhcpText;
    }

    private String dhcpTip(AdapterHeaderModel.Adapter row) {
        if (!lanApplicable(row)) return "La auditoría DHCP no se ejecuta sobre este tipo de interfaz";
        if (!row.effectiveV4()) return "La auditoría activa corresponde a la ruta IPv4 efectiva";
        return lanDhcpTip;
    }

    private static IphlpRoute firstFamily(List<IphlpRoute> routes, boolean v6) {
        for (IphlpRoute route: routes) if ((route.destPrefix().indexOf(':') >= 0) == v6) return route;
        return null;
    }

    public static List<IphlpUnicast> v6Addresses(List<IphlpUnicast> addresses, boolean globalOnly) {
        if (addresses == null) return List.of();
        Map<InetAddress, IphlpUnicast> found = new LinkedHashMap<>();
        for (IphlpUnicast address: addresses) {
            if (address == null) continue;
            InetAddress parsed = IpTools.parseIp(address.ip());
            boolean ula = parsed instanceof Inet6Address && (parsed.getAddress()[0] & 0xFE) == 0xFC;
            if (globalOnly && IpTools.isGlobalV6(address.ip())
                    || !globalOnly && parsed instanceof Inet6Address v6 && (v6.isLinkLocalAddress() || ula))
                found.putIfAbsent(parsed, address);
        }
        return List.copyOf(found.values());
    }

    private static String assignmentText(IphlpUnicast address) {
        if (address == null) return null;
        String label = address.assignment().label();
        return label.isBlank() ? "SIN CLASIFICAR" : label;
    }

    private static Components.BadgeVariant assignmentVariant(IphlpUnicast address) {
        if (address == null) return Components.BadgeVariant.RED;
        return address.assignment() == IphlpUnicast.Assignment.DHCPV6
                || address.assignment() == IphlpUnicast.Assignment.UNKNOWN
                ? Components.BadgeVariant.AMBER : Components.BadgeVariant.GREEN;
    }

    private static String assignmentTip(IphlpUnicast address) {
        return address == null ? "No existe una dirección IPv6" : address.assignmentDetail();
    }

    private static String linkRate(long tx, long rx) {
        if (tx <= 0 && rx <= 0) return "—";
        if (tx > 0 && rx > 0 && tx != rx)
            return "↓ " + Text.rateLine(rx / 1e6) + " | ↑ " + Text.rateLine(tx / 1e6);
        return Text.rateLine(Math.max(tx, rx) / 1e6);
    }

    private String cgnatEvidence() {
        if (cgnatReasons.isEmpty()) return "NAT del operador no detectada";
        List<String> parts = new ArrayList<>();
        for (TopologyUpstream.CgnatCriterion criterion: cgnatReasons)
            parts.add(PathVerdict.cgnatCriterionText(criterion));
        return "NAT del operador (RFC 6598): " + String.join(" · ", parts);
    }

    private void refreshSignature() {
        AdapterHeaderModel.Adapter primary = null;
        if (headerSnapshot != null) for (AdapterHeaderModel.Adapter row : headerSnapshot.adapters())
            if (row.effectiveV4()) {
                primary = row;
                break;
            }
        if (lastPmtu == null) {
            updateVerdict(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
        } else if (primary == null || pmtuGuid.isBlank() || !pmtuGuid.equalsIgnoreCase(primary.guid())) {
            updateVerdict(pmtuV, State.NEUTRAL, "No asociada", "La firma fue medida sobre otra ruta predeterminada");
        } else {
            boolean measured = !Pmtu.UNKNOWN.equals(lastPmtu.verdict());
            updateVerdict(pmtuV, PathVerdict.pmtuState(lastPmtu, primary.nic().mtuV4()), measured
                            ? PathVerdict.pmtuText(lastPmtu, primary.nic().mtuV4()) : "No disponible",
                    "Hacia " + lastPmtu.target() + " · " + PathVerdict.pmtuText(lastPmtu, primary.nic().mtuV4()) + " · "
                            + Text.dash(lastPmtu.reason()));
        }
    }

    private Node stateBadge(State state, String text, String tip) {
        VerdictRow line = verdictRow();
        updateVerdict(line, state, text, tip);
        return line.pill().node;
    }

    // CONTADOR POR TIPO E IN/OUT: ROJO CON TASA ACTUAL, AMBAR CON ACUMULADO HISTORICO Y VERDE EN CERO
    private Node counterCell(Iphlp.IfStats st, SystemInfo.NicHealth h, boolean errors) {
        if (st == null) return colored("—", SCALE_TAG, N500);
        long in = errors ? st.inErrors() : st.inDiscards();
        long out = errors ? st.outErrors() : st.outDiscards();
        long inRate = h == null ? 0 : errors ? h.inErrorsPerSec() : h.inDiscardsPerSec();
        long outRate = h == null ? 0 : errors ? h.outErrorsPerSec() : h.outDiscardsPerSec();
        State state = errors
                ? PathVerdict.counterState(inRate, outRate, 0, 0, in, out, 0, 0)
                : PathVerdict.counterState(0, 0, inRate, outRate, 0, 0, in, out);
        String counters = "entrada " + in + "  salida " + out;
        String rates = h == null ? "tasas no muestreadas en este adaptador"
                : "tasas/s entrada " + inRate + "  salida " + outRate;
        String detail = (errors ? "Errores" : "Descartes") + " acumulados: " + counters + " · " + rates;
        Label text = colored(counters, SCALE_TAG, N400);
        text.setAlignment(Pos.CENTER_RIGHT);
        text.setMinWidth(0);
        text.setMaxWidth(Double.MAX_VALUE);
        text.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox cell = new HBox(6, statusIcon(state, detail), text);
        cell.setAlignment(Pos.CENTER_RIGHT);
        cell.setMinWidth(0);
        cell.setMaxWidth(Double.MAX_VALUE);
        Tooltip.install(cell, Components.tooltip(detail));
        return cell;
    }

    private static String yesNo(boolean value) {
        return value ? "sí" : "no";
    }

    private static int levelRank(LanAnomalies.Level level) {
        if (level == null) return 1;
        return switch (level) {
            case GOOD -> 0;
            case UNKNOWN -> 1;
            case WARNING -> 2;
            case DANGER -> 3;
        };
    }

    private static State levelState(LanAnomalies.Level level) {
        if (level == null) return State.NEUTRAL;
        return switch (level) {
            case GOOD -> State.GOOD;
            case WARNING -> State.AMBER;
            case DANGER -> State.BAD;
            case UNKNOWN -> State.NEUTRAL;
        };
    }

    private static String levelColor(LanAnomalies.Level level) {
        if (level == null) return N500;
        return switch (level) {
            case GOOD -> GREEN;
            case WARNING -> AMBER;
            case DANGER -> RED;
            case UNKNOWN -> N500;
        };
    }

    private void notice(String id, String title, State state, boolean measured, Node target, Runnable reveal) {
        notices.update(id, title, state, measured, target, reveal);
    }

    private void updateAdaptersState() {
        boxState(cardAdapters, worst(pmtuState, routesState, nicState, lanAccessState, lanGatewayState,
                lanDhcpState, lanTrafficState));
    }

    private static State worse(State first, State second) {
        if (first == State.BAD || second == State.BAD) return State.BAD;
        if (first == State.AMBER || second == State.AMBER) return State.AMBER;
        if (first == State.NEUTRAL || second == State.NEUTRAL) return State.NEUTRAL;
        return State.GOOD;
    }

    private static State worst(State... states) {
        State result = states.length == 0 ? State.NEUTRAL : State.GOOD;
        for (State state: states) result = worse(result, state);
        return result;
    }

    private static String dualText(DualStack.Verdict verdict) {
        return switch (verdict) {
            case DUAL_OK -> "Perfecta";
            case V6_BROKEN -> "IPv6 con fallas";
            case V4_ONLY -> "Solo IPv4";
            case V6_ONLY -> "Solo IPv6";
            case V4_BROKEN -> "IPv4 con fallas";
        };
    }

    private static String eyeText(Eyeballs.Verdict verdict) {
        return switch (verdict) {
            case V6_OK -> "Óptima";
            case V6_SLOW -> "IPv6 lenta";
            case V6_CONNECT_FAIL -> "IPv6 sin conexión";
            case V6_TLS_STALL -> "TLS atascado en IPv6";
            case V4_FAIL -> "IPv4 sin salida";
            case NO_V6 -> "Sin IPv6 global";
        };
    }

    private static String categoryGlyph(AdapterHeaderModel.Category c) {
        return switch (c) {
            case WIFI -> I_WIFI;
            case ETHERNET -> I_NETWORK;
            case BLUETOOTH -> I_BLUETOOTH;
            default -> I_STREAM;
        };
    }

    private static String mtu(int v) {
        return v > 0 ? Integer.toString(v) : "—";
    }
    // TIPOS: MODELOS DE PRESENTACION QUE CONSERVAN LAS FILAS Y SUS ACCIONES ENTRE MUESTREOS.
    private record AdapterRowView(AdapterHeaderModel.Adapter data, AdapterContext context, GridPane node) {}

    private record AdapterHealth(String guid, long inErrors, long outErrors, long inDiscards, long outDiscards) {}

    private record AdapterContext(String publicV4, String publicV6, String identityGuid, String identityV6Guid,
                                  String identitySource, String egressAsn, Map<String, Asn> providers,
                                  Set<TopologyUpstream.CgnatCriterion> cgnatReasons, MultiWan.Result multiWan,
                                  AdapterHealth health, State dhcpState, String dhcpText, String dhcpTip,
                                  LanAnomalies.Level conflictLevel, String conflictReason, int columns) {}

    private record BandUsage(String band, Map<Integer, Integer> load, Map<Integer, Integer> overlap,
                             int emitters, int currentChannel) {}

    private static final class WifiChoiceCell extends ListCell<WifiChoice> {
        @Override
        protected void updateItem(WifiChoice item, boolean empty) {
            super.updateItem(item, empty);
            setText(empty || item == null ? null : item.label());
        }
    }

    private record WifiRow(AccessPoint data, boolean current, HBox node) {}

    private enum WifiTab {APS, CHANNELS, SIGNAL}

    private record WifiChoice(AccessPoint ap) {
        String label() {
            return displaySsid(ap) + " · " + bssidSummary(ap) + " · " + bandNames(ap.bands());
        }
    }

}
