package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.data.WifiState.AccessPoint;
import com.nexus.diagnosis.data.WifiState.BandSignal;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NicHardware;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.layout.*;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.*;
import java.util.function.Consumer;

import static com.nexus.diagnosis.ui.Fluent.*;

// VISTA DE RUTA Y ENLACE: DOBLE PILA, ADAPTADORES, RUTAS, MTU, WI-FI Y ANOMALÍAS LAN.
// CONSTRUYE EL ÁRBOL UNA VEZ Y EXPONE NODOS MUTABLES QUE EL CONTROLADOR ACTUALIZA EN VIVO.
final class PathView {

    // TABLA DE CONEXION POR FAMILIA DE HAPPY EYEBALLS: UN ANCLA POR FILA CON SUS PIERNAS v4/v6
    private static final Col[] EYE_COLS = {
            new Col("Host", 0, Pos.CENTER_LEFT, true),
            new Col("IPv4", 0, Pos.CENTER_LEFT, true),
            new Col("IPv6", 0, Pos.CENTER_LEFT, true)
    };
    private static final Col[] WIFI_AP_COLS = {
            new Col("SSID", 120, Pos.CENTER_LEFT, true),
            new Col("BSSID", 135, Pos.CENTER_LEFT, false),
            new Col("Señal", 100, Pos.CENTER_LEFT, false),
            new Col("Bandas", 104, Pos.CENTER_LEFT, false),
            new Col("Canales", 56, Pos.CENTER_RIGHT, false)
    };
    private static final List<String> WIFI_BANDS = List.of("2.4 GHz", "5 GHz", "6 GHz");

    private final VBox root;
    private final DashboardView.NoticeSink notices;
    private final GridPane pathGrid;
    private int pathBucket = -1, adapterCols = 3;
    private final VBox cardDual;
    private final VBox cardAdapters;
    private final VBox cardWifi;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VLine dualV, dualGlobalV, dualGatewayV, dualDnsV, dualEgressV, eyeV, pmtuV, wifiV;
    private FlowPane dualSignals;
    private Label routeConflict, deviceProblem;
    private VBox eyeTable, adaptersTable, wifiPage;
    private ToggleGroup wifiTabs;
    private ComboBox<WifiChoice> wifiPicker;
    private ScrollPane wifiApScroll;
    private VBox wifiApTable, wifiSignalRoot, wifiSignalContent;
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
    private boolean showDisconnected;
    private long lastHeaderAt;
    private String publicV4 = "", publicV6 = "", identitySource = "", egressAsn = "";
    private Map<String, Asn> publicProviders = Map.of();
    private String identityGuid = "", identityV6Guid = "", pmtuGuid = "";
    private Pmtu.PathMtu lastPmtu;
    private final EnumSet<TopologyUpstream.CgnatCriterion> cgnatReasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
    private MultiWan.Result multiWan;
    private Consumer<AdapterFacts.Nic> ipEditAction = nic -> {};
    private Consumer<AdapterFacts.Nic> adapterSettingsAction = nic -> {}, adapterReportAction = nic -> {};
    private State lanAccessState = State.NEUTRAL, lanGatewayState = State.NEUTRAL,
            lanDhcpState = State.NEUTRAL, lanTrafficState = State.NEUTRAL;
    private String lanDhcpText = "Respondedores DHCP inmedibles", lanDhcpTip = "Auditoría DHCP sin medir";
    private State pmtuState = State.NEUTRAL, routesState = State.NEUTRAL, nicState = State.NEUTRAL;

    private enum WifiTab {APS, CHANNELS, SIGNAL}

    private record WifiChoice(AccessPoint ap) {
        String label() {
            return displaySsid(ap) + " · " + bssidSummary(ap) + " · " + bandNames(ap.bands());
        }
    }

    PathView(DashboardView.NoticeSink notices) {
        this.notices = notices;
        cardDual = dualCard();
        cardAdapters = adaptersCard();
        cardWifi = wifiCard();
        for (VBox c: new VBox[]{cardDual, cardAdapters, cardWifi}) {
            boxState(c, State.NEUTRAL);
            c.setMinWidth(0);
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        pathGrid = new GridPane();
        pathGrid.setHgap(14);
        pathGrid.setVgap(14);
        reflow(1300);

        root = new VBox(18, sectionDivider(), pathGrid);
    }

    Node node() {
        return root;
    }

    Node adaptersNode() {
        return cardAdapters;
    }

    void setIpEditAction(Consumer<AdapterFacts.Nic> action) {
        ipEditAction = action == null ? nic -> {} : action;
    }

    void setAdapterActions(Consumer<AdapterFacts.Nic> settings, Consumer<AdapterFacts.Nic> report) {
        adapterSettingsAction = settings == null ? nic -> {} : settings;
        adapterReportAction = report == null ? nic -> {} : report;
    }

    // EL INVENTARIO FUSIONADO ABRE LA SECCION; CONFLICTOS YA VIVEN EN LA FRANJA DE INFORMACION GENERAL
    void reflow(double width) {
        if (pathGrid == null) return;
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

    // ---- TARJETAS ----

    // BADGE IPv6: null = SIN MEDIR, true = PRESENTE, false = AUSENTE
    private void setSignal(VLine line, String label, Boolean ok) {
        State state = ok == null ? State.NEUTRAL : ok ? State.GOOD : State.BAD;
        setV(line, state, label, label + ": " + (ok == null ? "Sin medir" : ok ? "Disponible" : "No disponible"));
    }

    private VBox dualCard() {
        dualV = vline();
        dualGlobalV = vline();
        dualGatewayV = vline();
        dualDnsV = vline();
        dualEgressV = vline();
        eyeV = vline();
        dualSignals = new FlowPane(6, 6, styled("IPv6:", "nx-sub"), dualV.pill().node, dualGlobalV.pill().node,
                dualGatewayV.pill().node, dualDnsV.pill().node, dualEgressV.pill().node);
        dualSignals.setAlignment(Pos.CENTER_LEFT);
        setSignal(dualGlobalV, "Global", null);
        setSignal(dualGatewayV, "Puerta de enlace", null);
        setSignal(dualDnsV, "DNS", null);
        setSignal(dualEgressV, "Egreso", null);
        eyeTable = new VBox();
        eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
        VBox eyeBlock = new VBox(headerRow(EYE_COLS), eyeTable);
        ScrollPane eyeScroll = new ScrollPane(eyeBlock);
        eyeScroll.setFitToWidth(true);
        eyeScroll.setFitToHeight(true);
        eyeScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        eyeScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        eyeScroll.getStyleClass().add("nx-inline-scroll");
        VBox body = new VBox(8, dualSignals, metric("Happy Eyeballs", eyeV.pill().node), eyeScroll);
        return card(12, head(I_GLOBE, "Doble pila / IPv6", styled("Veredicto y conexión por familia", "nx-sub"), null), body);
    }

    // CABECERA FUSIONADA: UNA TARJETA POR DISPOSITIVO, CON LA FIRMA DE LA RUTA EFECTIVA EN EL ENCABEZADO
    private VBox adaptersCard() {
        pmtuV = vline();
        setV(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
        routeConflict = styled("", "nx-banner");
        routeConflict.setVisible(false);
        routeConflict.setManaged(false);
        deviceProblem = styled("", "nx-banner");
        deviceProblem.setVisible(false);
        deviceProblem.setManaged(false);
        adaptersTable = new VBox(10);
        adaptersTable.getChildren().setAll(hint("Sin inventario de adaptadores"));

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
        HBox signature = new HBox(7, styled("Firma del enlace", "nx-sub"), pmtuV.pill().node, visibility);
        signature.setAlignment(Pos.CENTER_RIGHT);
        signature.setMinWidth(Region.USE_PREF_SIZE);
        VBox body = new VBox(10, routeConflict, deviceProblem, adaptersTable);
        return card(12, head(I_NETWORK, "Conexión y adaptadores",
                styled("Todos los dispositivos de red · identidad, direccionamiento y diagnóstico por adaptador", "nx-sub"),
                signature), body);
    }

    private VBox wifiCard() {
        wifiV = vline();
        wifiV.value().setWrapText(true);
        wifiV.pill().node.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(wifiV.value(), Priority.ALWAYS);
        wifiTabs = new ToggleGroup();
        ToggleButton aps = wifiTab("Lista de APs", WifiTab.APS);
        ToggleButton channels = wifiTab("Ocupación por canal", WifiTab.CHANNELS);
        ToggleButton signal = wifiTab("Señal", WifiTab.SIGNAL);
        aps.setSelected(true);
        // SOPORTE DE CAPTURA VISUAL: PERMITE ABRIR UNA PESTANA SIN AUTOMATIZAR LA VENTANA JAVAFX
        String requestedTab = System.getenv("NEXUS_WIFI_TAB");
        if ("channels".equalsIgnoreCase(requestedTab)) channels.setSelected(true);
        else if ("signal".equalsIgnoreCase(requestedTab)) signal.setSelected(true);
        HBox tabs = new HBox(aps, channels, signal);
        tabs.getStyleClass().addAll("nx-seg", "nx-wifi-tabs");
        for (Node tab: tabs.getChildren()) HBox.setHgrow(tab, Priority.ALWAYS);

        wifiPicker = new ComboBox<>();
        wifiPicker.setMaxWidth(Double.MAX_VALUE);
        wifiPicker.setPromptText("Selecciona un AP visible");
        wifiPicker.setCellFactory(v -> wifiChoiceCell());
        wifiPicker.setButtonCell(wifiChoiceCell());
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

        wifiPage = new VBox();
        wifiPage.setMinHeight(218);
        wifiPage.setMaxWidth(Double.MAX_VALUE);
        wifiTabs.selectedToggleProperty().addListener((obs, old, selected) -> {
            if (selected == null && old != null) {
                old.setSelected(true);
                return;
            }
            renderWifiPage();
        });
        VBox body = new VBox(11, wifiV.pill().node, tabs, wifiPage);
        renderWifiPage();
        return card(12, head(I_WIFI, "Wi-Fi", styled("Radio, enlace, espectro y señal", "nx-sub"), null), body);
    }

    private ToggleButton wifiTab(String text, WifiTab tab) {
        ToggleButton button = new ToggleButton(text);
        button.setToggleGroup(wifiTabs);
        button.setUserData(tab);
        button.setMaxWidth(Double.MAX_VALUE);
        button.setFocusTraversable(false);
        return button;
    }

    private ListCell<WifiChoice> wifiChoiceCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(WifiChoice item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    // ---- ACTUALIZACIONES ----

    // FUSIONA LAS SEÑALES DE CONEXION EN EL BLOQUE DEL ADAPTADOR CORRESPONDIENTE
    void updateLan(LanAnomalies lan) {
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
    void updateDualStack(Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            setV(dualV, State.NEUTRAL, "Sin medir", "Doble pila sin medir");
            setSignal(dualGlobalV, "Global", null);
            setSignal(dualGatewayV, "Puerta de enlace", null);
            setSignal(dualDnsV, "DNS", null);
            setSignal(dualEgressV, "Egreso", null);
            setV(eyeV, State.NEUTRAL, "Sin medir", "Happy Eyeballs sin medir");
            eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
            boxState(cardDual, State.NEUTRAL);
            notice("dual-stack", "Doble pila", State.NEUTRAL, false, cardDual, null);
            return;
        }
        State dualState = PathVerdict.dualStackState(ds.verdict());
        setV(dualV, dualState, dualText(ds.verdict()),
                "IPv6 global: " + yesNo(ds.hasGlobalV6()) + " · puerta de enlace IPv6: " + yesNo(ds.hasV6Gateway())
                        + " · DNS IPv6: " + yesNo(ds.hasV6Dns()) + " · egreso IPv6: " + yesNo(ds.v6Egress()));
        setSignal(dualGlobalV, "Global", ds.hasGlobalV6());
        setSignal(dualGatewayV, "Puerta de enlace", ds.hasV6Gateway());
        setSignal(dualDnsV, "DNS", ds.hasV6Dns());
        setSignal(dualEgressV, "Egreso", ds.v6Egress());
        Eyeballs.Verdict ev = ds.eye();
        State eyeState = PathVerdict.eyeState(ev);
        setV(eyeV, eyeState, eyeText(ev),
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
        Tooltip.install(host, new Tooltip(race.host()));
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
        Tooltip.install(h, new Tooltip(detail));
        return h;
    }

    // PMTU: null = SIN MEDIR; UNKNOWN = NO DISPONIBLE (OFFLINE/SIN ICMP); RESTO = MEDIDO CON NARRATIVA PPPoE SI APLICA
    void updatePmtu(Pmtu.PathMtu pm, int mtuV4, int mtuV6, String guid, long stamp) {
        lastPmtu = pm;
        pmtuGuid = guid == null ? "" : guid;
        if (pm == null) {
            setV(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
            pmtuState = State.NEUTRAL;
            updateAdaptersState();
            notice("pmtu", "MTU de ruta", State.NEUTRAL, false, cardAdapters, null);
            refreshSignature();
            return;
        }
        boolean measured = !Pmtu.UNKNOWN.equals(pm.verdict());
        // FIRMA = VEREDICTO DE LA MTU DE RUTA (limpia/reducida/agujero negro) + LA MTU MEDIDA; EL ADAPTADOR VA EN LA TABLA
        String val = measured ? pmtuText(pm) : "No disponible";
        State state = PathVerdict.pmtuState(pm.verdict());
        pmtuState = state;
        setV(pmtuV, state, val, "Hacia " + pm.target() + " · " + PathVerdict.pmtuText(pm.verdict()) + " · MTU " + pm.mtu()
                + " · adaptador v4 " + mtu(mtuV4) + " / v6 " + mtu(mtuV6));
        updateAdaptersState();
        notice("pmtu", "MTU de ruta", state, measured, cardAdapters, null);
        refreshSignature();
    }

    // ALMACENA LOS DRIVERS, LA SALUD DEL NIC PRIMARIO (TASAS DE ERROR) Y EL AÑO, Y RECONSTRUYE LA TABLA
    void updateNic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long stamp) {
        lastHealth = primary;
        lastDevices = devices;
        rebuildAdapterTable();
    }

    void updateIdentity(String publicV4, String publicV6, String guid, String v6Guid) {
        String nextGuid = guid == null ? "" : guid;
        if (!identityGuid.isBlank() && !identityGuid.equalsIgnoreCase(nextGuid)) cgnatReasons.clear();
        this.publicV4 = publicV4 == null ? "" : publicV4;
        this.publicV6 = publicV6 == null ? "" : publicV6;
        identityGuid = nextGuid;
        identityV6Guid = v6Guid == null ? "" : v6Guid;
        rebuildAdapterTable();
    }

    void setCgnat(TopologyUpstream.CgnatCriterion reason) {
        if (reason != null) cgnatReasons.add(reason);
        rebuildAdapterTable();
    }

    void updateAsnDetail(String source) {
        identitySource = source == null ? "" : source;
        rebuildAdapterTable();
    }

    void updateEgressAsn(String label) {
        egressAsn = label == null ? "" : label;
        rebuildAdapterTable();
    }

    void updateMultiWan(MultiWan.Result result) {
        multiWan = result;
        rebuildAdapterTable();
    }

    void updatePublicProviders(Map<String, Asn> providers) {
        Map<String, Asn> normalized = new LinkedHashMap<>(providers == null ? Map.of() : publicProviders);
        if (providers != null) providers.forEach((ip, provider) -> {
            InetAddress address = IpTools.parseIp(ip);
            if (address != null && provider != null) normalized.put(address.getHostAddress(), provider);
        });
        publicProviders = Map.copyOf(normalized);
        rebuildAdapterTable();
    }

    // WIFI: RESUMEN EN VIVO Y TRES VISTAS QUE CONSERVAN TAB Y BSSID SELECCIONADO ENTRE REFRESCOS
    void updateWifi(WifiState w, long stamp) {
        if (stamp < lastWifiAt) return;
        lastWifiAt = stamp;
        lastWifi = w;
        wifiPoints = w == null || !w.present() ? List.of() : w.accessPoints();
        refreshWifiChoices(w);
        if (w == null || !w.present()) {
            setV(wifiV, State.NEUTRAL, w == null ? "Sin datos" : "No disponible", "No hay interfaz WLAN presente");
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
            setV(wifiV, State.GOOD, l.ssid() + " · " + l.phy() + signal + " · RX/TX "
                            + formatRate(l.rxKbps()) + "/" + formatRate(l.txKbps()) + " · " + l.auth() + " / " + l.cipher(),
                    "BSSID " + l.bssid() + " · " + l.auth() + "/" + l.cipher() + " · canal " + l.channel() + " " + l.band());
            congestion = PathVerdict.congestionState(w.currentContention());
        } else {
            setV(wifiV, State.NEUTRAL, "Sin asociar", "Interfaz WLAN presente pero no conectada");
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

        VBox rows = new VBox();
        for (AccessPoint ap: wifiPoints) {
            boolean current = lastWifi.connected() && lastWifi.link() != null
                    && ap.containsBssid(lastWifi.link().bssid());
            Label ssid = styled(displaySsid(ap), current ? "nx-wifi-current-text" : "nx-cell");
            ssid.setTextOverrun(OverrunStyle.ELLIPSIS);
            ssid.setTooltip(new Tooltip((current ? "AP asociado actualmente\n" : "")
                    + String.join(" / ", ap.ssids()) + "\n" + String.join("\n", ap.bssids())));
            Label signal = styled(ap.rssiDbm() + " dBm · " + WifiState.signalPercent(ap.rssiDbm()) + "%", "nx-cell");
            signal.getStyleClass().add(stateClass(signalState(ap.rssiDbm())));
            HBox row = columnRow(true, WIFI_AP_COLS, ssid,
                    bssidCell(ap), signal, bandBadge(ap.bands()), styled(channelsText(ap.bands()), "nx-cell"));
            if (current) row.getStyleClass().add("nx-wifi-ap-current");
            rows.getChildren().add(row);
        }
        if (wifiApScroll == null) {
            wifiApTable = new VBox();
            wifiApTable.setMinWidth(555);
            wifiApScroll = new ScrollPane();
            wifiApScroll.setContent(wifiApTable);
            wifiApScroll.setFitToWidth(true);
            wifiApScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
            wifiApScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
            wifiApScroll.setMaxHeight(218);
            wifiApScroll.getStyleClass().addAll("nx-inline-scroll", "nx-wifi-ap-scroll");
        }
        wifiApTable.getChildren().setAll(headerRow(WIFI_AP_COLS), rows);
        return wifiApScroll;
    }

    private Node wifiChannelsPage() {
        if (lastWifi == null || !lastWifi.present()) return hint("Sin datos del radio Wi-Fi");
        HBox bandRow = new HBox(10);
        int overallOverlap = 0;
        String overallBand = "";
        int overallChannel = 0;
        for (String band: WIFI_BANDS) {
            Map<Integer, Integer> load = lastWifi.channelLoad(band);
            if (load.isEmpty()) continue;
            Map<Integer, Integer> overlap = "2.4 GHz".equals(band) ? lastWifi.channelOverlap(band) : load;
            int maxOverlap = overlap.values().stream().max(Integer::compareTo).orElse(1);
            int emitters = lastWifi.emitterCount(band);
            HBox title = new HBox(7, styled(band, "nx-wifi-band-title"),
                    badge(emitters + (emitters == 1 ? " emisor" : " emisores")));
            title.setAlignment(Pos.CENTER_LEFT);
            VBox channels = new VBox(6, title);
            for (var entry: load.entrySet()) {
                int channel = entry.getKey();
                int affecting = overlap.getOrDefault(channel, entry.getValue());
                boolean current = lastWifi.connected() && lastWifi.link() != null
                        && band.equals(lastWifi.link().band()) && channel == lastWifi.link().channel();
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
            bandRow.getChildren().add(channels);
        }
        if (bandRow.getChildren().isEmpty()) return hint("Sin canales visibles en la caché de Windows");
        bandRow.setMinWidth(bandRow.getChildren().size() * 218.0);
        Label congestion = styled("", "nx-sub");
        if (overallOverlap > 1) {
            congestion.setText("Mayor ocupación estimada: " + overallBand + " · canal " + overallChannel
                    + " · " + overallOverlap + " emisores influyen");
            congestion.getStyleClass().add("nx-bad");
        } else {
            congestion.setText("Sin solape/co-canal entre los emisores estimados");
            congestion.getStyleClass().add("nx-good");
        }
        ScrollPane scroll = new ScrollPane(bandRow);
        scroll.setFitToWidth(true);
        scroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        scroll.getStyleClass().add("nx-inline-scroll");
        return new VBox(8, scroll, congestion);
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
        Tooltip.install(row, new Tooltip(band + " · canal " + channel + " · " + count
                + (count == 1 ? " emisor estimado" : " emisores estimados") + " en el canal · "
                + overlap + " influyen en su ocupación"));
        return row;
    }

    private Node wifiSignalPage() {
        if (wifiSignalRoot == null) {
            VBox selector = new VBox(5, styled("Punto de acceso", "nx-field-label"), wifiPicker);
            wifiSignalContent = new VBox(11);
            wifiSignalRoot = new VBox(10, selector, wifiSignalContent);
        }
        AccessPoint ap = selectedWifiAccessPoint();
        if (lastWifi == null || !lastWifi.present() || ap == null) {
            if (!wifiPicker.isShowing()) wifiPicker.setDisable(true);
            wifiSignalContent.getChildren().setAll(hint("Sin AP disponible para medir"));
            return wifiSignalRoot;
        }
        wifiPicker.setDisable(false);
        int percent = WifiState.signalPercent(ap.rssiDbm());
        State state = signalState(ap.rssiDbm());
        Label quality = styled(signalQuality(ap.rssiDbm()), "nx-wifi-signal-quality");
        quality.getStyleClass().add(stateClass(state));
        Label percentLabel = styled(percent + "%", "nx-wifi-signal-value");
        Label dbm = styled(ap.rssiDbm() + " dBm", "nx-wifi-signal-dbm");
        Label channels = styled(bandDetails(ap.bands()), "nx-sub");
        channels.setTooltip(new Tooltip("Canales por banda: " + channels.getText()));
        HBox reading = new HBox(10, percentLabel, dbm, channels, hgrow(), quality);
        reading.setAlignment(Pos.BASELINE_LEFT);

        ProgressBar meter = new ProgressBar(percent / 100.0);
        meter.setMaxWidth(Double.MAX_VALUE);
        meter.setMinHeight(18);
        meter.getStyleClass().addAll("nx-wifi-signal-meter", stateSurfaceClass(state));
        HBox marks = new HBox(styled("−120", "nx-micro"), hgrow(), styled("−90", "nx-micro"),
                hgrow(), styled("−60", "nx-micro"), hgrow(), styled("−30 dBm", "nx-micro"));
        wifiSignalContent.getChildren().setAll(reading, meter, marks);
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
                : Fluent.BadgeVariant.AMBER);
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

    private static Fluent.BadgeVariant bandVariant(String band) {
        return switch (band) {
            case "5 GHz" -> Fluent.BadgeVariant.GREEN;
            case "6 GHz" -> Fluent.BadgeVariant.BLUE;
            default -> Fluent.BadgeVariant.AMBER;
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
        cell.setTooltip(new Tooltip(String.join("\n", ap.bssids())));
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
    void updateRoutes(AdapterFacts.Snapshot snap, List<Iphlp.IfStats> ifStats, long stamp) {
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
        for (AdapterHeaderModel.Adapter row: headerSnapshot.adapters()) {
            NicHardware.NicDevice dev = row.hardware();
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            Iphlp.IfStats stats = row.stats();
            boolean disconnected = stats != null && stats.disconnected()
                    || !row.nic().up() && (stats == null || !stats.connected());
            if (!showDisconnected && disconnected) continue;
            rows.add(adapterRow(row));
        }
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
        adaptersTable.getChildren().setAll(rows);
        refreshSignature();
    }

    private GridPane adapterRow(AdapterHeaderModel.Adapter row) {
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
        boolean mtuDiff = n.mtuV4() > 0 && n.mtuV6() > 0 && n.mtuV4() != n.mtuV6();
        String mtuColor = mtuDiff ? AMBER : N300;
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
            value.setTooltip(new Tooltip(addressesText + "\nISP: " + provider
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
        VBox adapter = new VBox(6,
                valueLine(categoryGlyph(row.category()), Text.dash(n.friendly()) + " - Bus " + bus + " | " + link, TEXT),
                detailGroup("ISP", providers),
                detailGroup("MTU", valueLine(null, "IPv4 " + mtu(n.mtuV4()) + " / IPv6 " + mtu(n.mtuV6()), mtuColor)),
                detailGroup("Errores", counterCell(st, health, true)),
                detailGroup("Descartes", counterCell(st, health, false)),
                detailGroup("Puerta de enlace", gateways),
                detailGroup("Rutas por defecto", routes));

        FlowPane status = new FlowPane(6, 6,
                stateBadge(row.effectiveV4() || row.effectiveV6() ? mediaState : State.NEUTRAL,
                        connectionText(row, mediaText), roleTip(row)),
                stateBadge(multiWanState(row), statusText("MultiWAN", multiWanText(row)), multiWanTip(row)),
                stateBadge(tunnelState(row), statusText("VPN / túnel", tunnelText(row)), tunnelTip(row)),
                stateBadge(lanState(row), statusText("LAN", lanText(row)), lanTip(row)),
                stateBadge(lanDhcpState(row), dhcpText(row), dhcpTip(row)));
        status.setAlignment(Pos.CENTER_LEFT);

        Button edit = editButton(n);
        Button settings = iconButton(I_SETTING, "Ajustes del adaptador " + Text.dash(n.friendly()),
                () -> adapterSettingsAction.accept(n));
        settings.setId("adapter-driver-settings");
        settings.setUserData(n);
        Button report = iconButton(I_STREAM, "Informe del adaptador " + Text.dash(n.friendly()),
                () -> adapterReportAction.accept(n));
        report.setId("adapter-driver-report");
        report.setUserData(n);
        HBox actions = new HBox(4, settings, report);
        actions.setAlignment(Pos.CENTER_RIGHT);
        VBox addresses = addresses(row, identityOwner, publicAddresses);
        Node conflicts = conflictViewport(conflictsBlock(row));
        return adapterPanel(
                adapterMetric("Adaptador", actions, adapter),
                adapterMetric("IP", edit, addresses),
                adapterMetric("Conflictos IP / DAD / ARP", null, conflicts),
                adapterMetric("Estado", null, status));
    }

    private VBox adapterMetric(String title, Node action, Node value) {
        HBox header = new HBox(6, styled(title, "nx-table-head"));
        header.setAlignment(Pos.CENTER_LEFT);
        if (action != null) header.getChildren().addAll(hgrow(), action);
        VBox tile = new VBox(7, header, value);
        if (value instanceof ScrollPane) VBox.setVgrow(value, Priority.ALWAYS);
        tile.getStyleClass().add("nx-adapter-metric");
        tile.setMinWidth(0);
        tile.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
        GridPane.setHgrow(tile, Priority.ALWAYS);
        GridPane.setVgrow(tile, Priority.ALWAYS);
        return tile;
    }

    private GridPane adapterPanel(Node... metrics) {
        GridPane panel = new GridPane();
        panel.setHgap(8);
        panel.setVgap(8);
        panel.getStyleClass().add("nx-adapter-panel");
        reflowAdapterPanel(panel, metrics, adapterCols);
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
        Tooltip.install(value, new Tooltip(text));
        line.getChildren().add(value);
        line.setMinWidth(0);
        line.setMaxWidth(Double.MAX_VALUE);
        return line;
    }

    private HBox detailGroup(String title, Node value) {
        Label label = colored(title, SCALE_TAG, TEXT);
        label.setMinWidth(128);
        HBox line = new HBox(8, label, value);
        line.setAlignment(Pos.CENTER_RIGHT);
        if (value instanceof Region region) {
            region.setMinWidth(0);
            region.setMaxWidth(Double.MAX_VALUE);
        }
        if (value instanceof HBox box) box.setAlignment(Pos.CENTER_RIGHT);
        else if (value instanceof Label text) text.setAlignment(Pos.CENTER_RIGHT);
        HBox.setHgrow(value, Priority.ALWAYS);
        return line;
    }

    // CADA SALIDA CONSERVA SU NIC; LAS GUA ASIGNADAS NO IMPLICAN EGRESO VERIFICADO.
    private Map<String, IphlpUnicast> publicAddresses(AdapterHeaderModel.Adapter row, boolean identityOwner) {
        Map<String, IphlpUnicast> addresses = new LinkedHashMap<>();
        if (identityOwner && !publicV4.isBlank()) addresses.put(publicV4, null);
        MultiWan.Path path = multiWanPath(multiWan, row);
        if (path != null) for (MultiWan.Exit exit: path.exits()) addresses.putIfAbsent(exit.publicIp(), null);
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
        List<Node> publicLines = new ArrayList<>(), localLines = new ArrayList<>();
        for (boolean v6: new boolean[]{false, true}) {
            int before = publicLines.size();
            for (Map.Entry<String, IphlpUnicast> entry: publicAddresses.entrySet()) {
                String ip = entry.getKey();
                if ((ip.indexOf(':') >= 0) != v6) continue;
                IphlpUnicast assignment = entry.getValue();
                boolean cgnat = !v6 && identityOwner && ip.equals(publicV4) && !cgnatReasons.isEmpty();
                HBox line = addressLine(ip, v6 ? assignmentText(assignment) : cgnat ? "CGNAT" : null,
                        v6 ? assignmentVariant(assignment) : Fluent.BadgeVariant.AMBER,
                        v6 ? assignmentTip(assignment) : cgnatEvidence());
                line.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                Label field = (Label) line.getChildren().getFirst();
                InetAddress measured = IpTools.parseIp(publicV6);
                boolean verified = v6 && row.effectiveV6() && row.guid().equalsIgnoreCase(identityV6Guid)
                        && measured != null && measured.equals(IpTools.parseIp(ip));
                field.setTooltip(new Tooltip(ip + "\nISP: " + providerText(ip)
                        + (v6 ? "\n" + (verified ? "Salida IPv6 observada" : "GUA asignada; egreso individual sin verificar") : "")
                        + "\nClic o Intro para copiar"));
                publicLines.add(line);
            }
            if (publicLines.size() == before) {
                HBox missing = addressLine("", "NO HAY", Fluent.BadgeVariant.RED,
                        v6 ? "Sin direcciones IPv6 globales asignadas" : "Sin salida pública IPv4 observada en este adaptador");
                missing.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                publicLines.add(missing);
            }
        }
        for (IphlpUnicast address: nic.unicastV4()) {
            HBox line = addressLine(address.ip(), nic.dhcpV4Enabled() ? "DHCP" : "FIJA",
                    nic.dhcpV4Enabled() ? Fluent.BadgeVariant.AMBER : Fluent.BadgeVariant.GREEN,
                    nic.dhcpV4Enabled() ? "Configuración IPv4 automática" : "Configuración IPv4 fija");
            line.getStyleClass().add("nx-ipv4-local");
            localLines.add(line);
        }
        if (nic.unicastV4().isEmpty()) localLines.add(addressLine("", "NO HAY", Fluent.BadgeVariant.RED,
                "No existe una dirección IPv4 asignada"));
        List<IphlpUnicast> localV6 = v6Addresses(nic.unicastV6(), false);
        for (IphlpUnicast address: localV6) {
            HBox line = addressLine(address.ip(), assignmentText(address), assignmentVariant(address), assignmentTip(address));
            line.getStyleClass().add("nx-ipv6-local");
            localLines.add(line);
        }
        if (localV6.isEmpty()) localLines.add(addressLine("", "NO HAY", Fluent.BadgeVariant.RED,
                "No existe una dirección IPv6 de enlace local o ULA"));
        HBox publicAddress = ipGroup("Pública", publicLines.toArray(Node[]::new));
        HBox local = ipGroup("Local", localLines.toArray(Node[]::new));
        HBox prefix = ipGroup("Prefijo GUA",
                addressLine(nic.guaPrefix(), null, null, "Prefijo de enlace local de la dirección GUA"));
        HBox dns = ipGroup("DNS", dnsLine(nic.dnsV4(), false), dnsLine(nic.dnsV6(), true));
        return new VBox(4, publicAddress, local, prefix, dns);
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
        if (missingBadge && safe.isEmpty()) line.getChildren().add(badge("NO HAY", Fluent.BadgeVariant.RED));
        if (!safe.isEmpty())
            Tooltip.install(value, new Tooltip("DNS: " + String.join(" / ", safe) + "\nClic o Intro para copiar"));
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
            Label marker = badge("NO HAY", Fluent.BadgeVariant.RED);
            Tooltip.install(marker, new Tooltip(missingTip));
            result.getChildren().add(marker);
        } else {
            text.setAccessibleText(family + " " + value + ". Copiar");
            Tooltip.install(text, new Tooltip(value + "\nClic o Intro para copiar"));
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
            Tooltip.install(detail, new Tooltip(Text.dash(conflict.ip()) + " · " + macs + " · " + Text.dash(conflict.evidence())));
            box.getChildren().add(detail);
        }
        return box;
    }

    private ScrollPane conflictViewport(VBox conflicts) {
        ScrollPane viewport = new ScrollPane(conflicts);
        viewport.setFitToWidth(true);
        viewport.setMinHeight(0);
        viewport.setPrefHeight(96);
        viewport.setMaxHeight(Double.MAX_VALUE);
        viewport.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        viewport.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        viewport.getStyleClass().add("nx-inline-scroll");
        return viewport;
    }

    private HBox ipGroup(String title, Node... lines) {
        Label label = colored(title, SCALE_TAG, TEXT);
        label.setMinWidth(102);
        VBox values = new VBox(3, lines);
        values.getStyleClass().add("nx-ip-values");
        values.setMinWidth(0);
        values.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(values, Priority.ALWAYS);
        HBox group = new HBox(9, label, values);
        group.setAlignment(Pos.CENTER_LEFT);
        group.getStyleClass().add("nx-ip-group");
        return group;
    }

    private HBox addressLine(String value, String badgeText, Fluent.BadgeVariant variant, String tip) {
        String address = value == null || value.isBlank() ? "—" : value;
        Label field = address.equals("—") ? colored(address, SCALE_TAG, N500) : copyCell(address, SCALE_TAG, N300);
        field.setAlignment(Pos.CENTER_RIGHT);
        field.setMinWidth(0);
        field.setMaxWidth(Double.MAX_VALUE);
        field.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox.setHgrow(field, Priority.ALWAYS);
        HBox line = new HBox(7, field);
        line.setAlignment(Pos.CENTER_RIGHT);
        line.getStyleClass().add("nx-ip-value-row");
        if (!address.equals("—")) Tooltip.install(field, new Tooltip(address + "\nClic o Intro para copiar"));
        if (badgeText != null && !badgeText.isBlank()) {
            Label marker = badge(badgeText, variant);
            Tooltip.install(marker, new Tooltip(tip == null || tip.isBlank() ? badgeText : tip));
            line.getChildren().add(marker);
        }
        return line;
    }

    private Button editButton(AdapterFacts.Nic nic) {
        Button button = iconButton(I_EDIT, "Editar IP, puerta de enlace, DNS y opciones IPv6 de " + Text.dash(nic.friendly()),
                () -> ipEditAction.accept(nic));
        button.setId("adapter-edit-ip");
        return button;
    }

    private String connectionText(AdapterHeaderModel.Adapter row, String mediaText) {
        return row.effectiveV4() || row.effectiveV6() ? mediaText : mediaText + " · no usado";
    }

    private static String statusText(String prefix, String state) {
        if (state == null || state.isBlank()) return prefix;
        return prefix + " " + Character.toLowerCase(state.charAt(0)) + state.substring(1);
    }

    private String roleTip(AdapterHeaderModel.Adapter row) {
        return row.effectiveV4() || row.effectiveV6()
                ? "Windows prefiere este adaptador para al menos una familia"
                : row.nic().up() ? "Otro adaptador ya cumple el rol de ruta predeterminada"
                  : "El adaptador no está operativo";
    }

    private State multiWanState(AdapterHeaderModel.Adapter row) {
        MultiWan.Path path = multiWanPath(multiWan, row);
        return path != null && path.multipleEgress() ? State.AMBER : State.NEUTRAL;
    }

    private String multiWanText(AdapterHeaderModel.Adapter row) {
        if (!multiWanEligible(row)) return "No aplica";
        MultiWan.Path path = multiWanPath(multiWan, row);
        if (path == null) return "Comprobando…";
        if (path.multipleEgress()) return "Probable: " + path.confirmedCount() + " IP públicas";
        return path.sufficient() ? "No observado" : "Inconcluso";
    }

    private String multiWanTip(AdapterHeaderModel.Adapter row) {
        if (!multiWanEligible(row)) return "Requiere una conexión Ethernet o Wi-Fi activa con ruta IPv4 predeterminada";
        MultiWan.Path path = multiWanPath(multiWan, row);
        if (path == null) return "Buscando distintas IP públicas de salida detrás de esta conexión";
        String ips = path.exits().stream().map(exit -> exit.publicIp() + " (" + exit.flows() + " flujos)")
                .reduce((first, next) -> first + " · " + next).orElse("Sin respuestas STUN estables");
        return path.candidate().localIp() + " → " + ips + "\n"
                + path.answered() + "/" + path.attempted() + " flujos estables · " + path.destinations() + " destinos IPv4\n"
                + "Cada IP confirmada requiere dos flujos independientes, revalidados en la misma ronda.\n"
                + "Varias IP de salida sugieren reparto WAN; un grupo de direcciones NAT/CGNAT también puede producirlas.\n"
                + "Una sola IP no descarta otras WAN: la afinidad por cliente o el respaldo inactivo pueden ocultarlas.";
    }

    private static boolean multiWanEligible(AdapterHeaderModel.Adapter row) {
        return row.nic().up() && (row.stats() == null || row.stats().connected())
                && (row.category() == AdapterHeaderModel.Category.ETHERNET || row.category() == AdapterHeaderModel.Category.WIFI)
                && !row.nic().unicastV4().isEmpty()
                && row.routes().stream().anyMatch(route -> route.isDefault() && !route.loopback()
                && route.destPrefix().indexOf(':') < 0);
    }

    // LA FILA SOLO CONSUME EVIDENCIA DE SU IP Y RUTA ACTUALES, AUNQUE OTRA NIC SEA LA PREFERIDA DE WINDOWS.
    static MultiWan.Path multiWanPath(MultiWan.Result result, AdapterHeaderModel.Adapter row) {
        if (result == null || !multiWanEligible(row)) return null;
        IphlpRoute route = row.routes().stream().filter(candidate -> candidate.isDefault() && !candidate.loopback()
                && candidate.destPrefix().indexOf(':') < 0).min(Comparator.comparingLong(IphlpRoute::metric)).orElse(null);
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
        if (!row.effectiveV4() && !row.effectiveV6()) return State.NEUTRAL;
        return row.category() == AdapterHeaderModel.Category.TUNNEL ? State.AMBER : State.GOOD;
    }

    private String tunnelText(AdapterHeaderModel.Adapter row) {
        if (!row.effectiveV4() && !row.effectiveV6()) return "No aplica";
        return row.category() == AdapterHeaderModel.Category.TUNNEL ? "Detectado" : "No detectado";
    }

    private String tunnelTip(AdapterHeaderModel.Adapter row) {
        if (row.category() == AdapterHeaderModel.Category.TUNNEL) return "La ruta efectiva usa una interfaz de túnel";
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
        if (row.traffic() != null) detail.add(Text.dash(row.traffic().reason()));
        return detail.isEmpty() ? "Diagnóstico LAN sin medir" : String.join(" · ", detail);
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

    static List<IphlpUnicast> v6Addresses(List<IphlpUnicast> addresses, boolean globalOnly) {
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

    private static Fluent.BadgeVariant assignmentVariant(IphlpUnicast address) {
        if (address == null) return Fluent.BadgeVariant.RED;
        return address.assignment() == IphlpUnicast.Assignment.DHCPV6
                || address.assignment() == IphlpUnicast.Assignment.UNKNOWN
                ? Fluent.BadgeVariant.AMBER : Fluent.BadgeVariant.GREEN;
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
            setV(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
        } else if (primary == null || pmtuGuid.isBlank() || !pmtuGuid.equalsIgnoreCase(primary.guid())) {
            setV(pmtuV, State.NEUTRAL, "No asociada", "La firma fue medida sobre otra ruta predeterminada");
        } else {
            boolean measured = !Pmtu.UNKNOWN.equals(lastPmtu.verdict());
            setV(pmtuV, PathVerdict.pmtuState(lastPmtu.verdict()), measured ? pmtuText(lastPmtu) : "No disponible",
                    "Hacia " + lastPmtu.target() + " · " + PathVerdict.pmtuText(lastPmtu.verdict()));
        }
    }

    private Node stateBadge(State state, String text, String tip) {
        VLine line = vline();
        setV(line, state, text, tip);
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
        Tooltip.install(cell, new Tooltip(detail));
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

    private static String pmtuText(Pmtu.PathMtu mtu) {
        return switch (mtu.verdict()) {
            case Pmtu.CLEAN -> "MTU " + mtu.mtu() + " · Perfecta";
            case Pmtu.REDUCED -> "MTU " + mtu.mtu() + " · Reducida";
            case Pmtu.BLACK_HOLE -> "MTU " + mtu.mtu() + " · Agujero negro";
            default -> "No disponible";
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
}
