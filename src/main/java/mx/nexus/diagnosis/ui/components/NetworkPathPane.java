package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.WifiState.AccessPoint;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.WifiState.BandSignal;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.DhcpProbe;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.CachedMtu;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.boot.Installation;

import mx.nexus.diagnosis.report.PathVerdict;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.data.Adapter;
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
    // SSID Y BSSID APILADOS: LA TABLA DE PUNTOS DE ACCESO CABE A 560 px SIN DESPLAZAMIENTO HORIZONTAL
    private static final TableColumnSpec[] WIFI_AP_COLS = {
            new TableColumnSpec("SSID / BSSID", 150, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Señal", 100, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Bandas", 104, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Canales", 56, Pos.CENTER_RIGHT, false)
    };
    private static final List<String> WIFI_BANDS = List.of("2.4 GHz", "5 GHz", "6 GHz");

    private final NoticeSink notices;
    private final ResponsiveGrid pathGrid;
    private int adapterCols = 3;
    private final VBox cardDual;
    private final VBox cardAdapters;
    private final VBox cardWifi;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VerdictRow dualV, dualGlobalV, dualGatewayV, dualDnsV, dualEgressV, eyeV, pmtuV, wifiV;
    private FlowPane dualSignals;
    private Label routeConflict, deviceProblem;
    private VBox eyeTable, adaptersTable, wifiPage;
    private Segmented<WifiTab> wifiTabs;
    private ComboBox<WifiChoice> wifiPicker;
    private Table wifiApTable;
    private VBox wifiSignalRoot, wifiSignalContent;
    private Label wifiSignalEmpty, wifiPercent, wifiDbm, wifiChannels, wifiQuality;
    private ProgressBar wifiMeter;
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
    private Adapter.Snapshot lastSnap;
    private List<Iphlp.IfStats> lastIfStats;
    private List<NicHardware.NicDevice> lastDevices;
    private SystemInfo.NicHealth lastHealth;
    private LanAnomalies lastLan;
    private List<AdapterHeaderModel.Row> headerSnapshot;
    private final Map<String, AdapterRowView> adapterRows = new HashMap<>();
    private boolean showDisconnected;
    private long lastHeaderAt;
    private PublicIdentity identity;
    private String egressAsn = "";
    private Map<Ip, Asn> publicProviders = Map.of();
    private String identityGuid = "", identityV6Guid = "", pmtuGuid = "";
    private Pmtu.PathMtu lastPmtu;
    private Iphlp.PathSnapshot pathMtus = new Iphlp.PathSnapshot(false, List.of());
    private final EnumSet<TopologyUpstream.CgnatCriterion> cgnatReasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
    private Computer networkSnapshot = new Computer(0, 0, List.of());
    private String testAdapterGuid = "";
    private Button automaticTests;
    private Label signatureLabel;
    private Consumer<Adapter> testAdapterAction = nic -> {};
    private Consumer<Adapter> ipEditAction = nic -> {};
    private Consumer<Adapter> adapterSettingsAction = nic -> {}, adapterReportAction = nic -> {};
    private State lanAccessState = State.NEUTRAL, lanGatewayState = State.NEUTRAL,
            lanDhcpState = State.NEUTRAL, lanTrafficState = State.NEUTRAL;
    private String lanDhcpText = "Respondedores DHCP inmedibles", lanDhcpTip = "Auditoría DHCP sin medir";
    private State pmtuState = State.NEUTRAL, routesState = State.NEUTRAL, nicState = State.NEUTRAL;

    public NetworkPathPane(NoticeSink notices) {
        this.notices = notices;
        cardDual = dualCard();
        cardAdapters = adaptersCard();
        cardWifi = wifiCard();
        pathGrid = ResponsiveGrid.cards(cardWifi, cardDual).layout(1120, 2).layout(0, 1);
        reflow(1300);
    }

    public Node node() {
        return pathGrid.node();
    }

    public Node adaptersNode() {
        return cardAdapters;
    }

    public void ipEditAction(Consumer<Adapter> action) {
        ipEditAction = action == null ? nic -> {} : action;
    }

    public void adapterActions(Consumer<Adapter> settings, Consumer<Adapter> report) {
        adapterSettingsAction = settings == null ? nic -> {} : settings;
        adapterReportAction = report == null ? nic -> {} : report;
    }

    public void testAdapterAction(Consumer<Adapter> action) {
        testAdapterAction = action == null ? nic -> {} : action;
    }

    // LA SELECCION ES GLOBAL; LAS FILAS CONSERVAN SUS NODOS AL ACTUALIZAR EL ESTADO DEL LATCH.
    public void updateTestAdapter(String guid) {
        String next = guid == null ? "" : guid;
        boolean changed = !testAdapterGuid.equalsIgnoreCase(next);
        testAdapterGuid = next;
        show(automaticTests, !next.isBlank());
        if (changed && lastSnap != null) {
            rebuildAdapterTable();
            return;
        }
        for (AdapterRowView row: adapterRows.values()) {
            ToggleButton button = (ToggleButton) row.node().lookup("#adapter-test-egress");
            Adapter nic = (Adapter) button.getUserData();
            boolean selected = !testAdapterGuid.isBlank() && testAdapterGuid.equalsIgnoreCase(nic.guid());
            button.setSelected(selected);
            tip(button, selected ? "Interfaz de salida de las pruebas: " + Text.dash(nic.friendly()) + " · clic para volver a automático"
                    : "Usar " + Text.dash(nic.friendly()) + " como interfaz de salida de las pruebas");
        }
    }

    // EL INVENTARIO FUSIONADO ABRE LA SECCION; CONFLICTOS YA VIVEN EN LA FRANJA DE INFORMACION GENERAL
    public void reflow(double width) {
        show(signatureLabel, width >= 760);
        int nextAdapterCols = width >= 1120 ? 3 : (width >= 620 ? 2 : 1);
        if (adapterCols != nextAdapterCols) {
            adapterCols = nextAdapterCols;
            if (lastSnap != null) rebuildAdapterTable();
        }
        pathGrid.reflow(width);
    }

    // CUERPO: TARJETAS DE DOBLE PILA, INVENTARIO Y RADIO WI-FI.

    // BADGE IPv6: null = SIN MEDIR, true = PRESENTE, false = AUSENTE
    private void signal(VerdictRow line, String label, Boolean ok) {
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
        signal(dualGlobalV, "Global", null);
        signal(dualGatewayV, "Puerta de enlace", null);
        signal(dualDnsV, "DNS", null);
        signal(dualEgressV, "Egreso", null);
        Table eyeballs = table(EYE_COLS);
        eyeTable = eyeballs.rows();
        eyeTable.getChildren().add(hint("Sin datos de Happy Eyeballs"));
        view.<VBox>node("body").getChildren().add(eyeballs.node());
        view.<HBox>node("eyeballs").getChildren().add(eyeV.pill().node);
        return card(view.root(), I_GLOBE, "Doble pila / IPv6", styled("Veredicto y conexión por familia", "nx-sub"), null);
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
            tip(visibility, showDisconnected ? "Ocultar adaptadores desconectados" : "Mostrar adaptadores desconectados");
            rebuildAdapterTable();
        });
        automaticTests = iconButton(I_REFRESH, "Volver a la selección automática de interfaz para las pruebas",
                () -> testAdapterAction.accept(null));
        automaticTests.setId("adapter-test-auto");
        show(automaticTests, false);
        signatureLabel = view.node("signatureLabel");
        HBox signature = view.node("signature");
        signature.getChildren().addAll(automaticTests, pmtuV.pill().node, visibility);
        return card(view.root(), I_NETWORK, "Conexión y adaptadores",
                styled("Todos los dispositivos de red · identidad, direccionamiento y diagnóstico por adaptador", "nx-sub"), signature);
    }

    private VBox wifiCard() {
        FxmlView view = new FxmlView("/ui/components/network-wifi.fxml");
        wifiV = verdictRow();
        wifiV.value().setWrapText(true);
        wifiV.pill().node.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(wifiV.value(), Priority.ALWAYS);
        // SOPORTE DE CAPTURA VISUAL: PERMITE ABRIR UNA PESTANA SIN AUTOMATIZAR LA VENTANA JAVAFX
        String requestedTab = Installation.env("NEXUS_WIFI_TAB");
        WifiTab initial = "channels".equalsIgnoreCase(requestedTab) ? WifiTab.CHANNELS
                : "signal".equalsIgnoreCase(requestedTab) ? WifiTab.SIGNAL : WifiTab.APS;
        wifiTabs = segmented(List.of(WifiTab.values()), WifiTab::label, null, initial, tab -> renderWifiPage());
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
        view.<VBox>node("body").getChildren().addAll(0, List.of(wifiV.pill().node, wifiTabs.node()));
        renderWifiPage();
        return card(view.root(), I_WIFI, "Wi-Fi", styled("Radio, enlace, espectro y señal", "nx-sub"), null);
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
            notices.update("connection-ipv4", "Asignación IPv4", State.NEUTRAL, false, cardAdapters);
            notices.update("connection-gateway", "Puerta de enlace", State.NEUTRAL, false, cardAdapters);
            notices.update("connection-dhcp", "Respondedores DHCP", State.NEUTRAL, false, cardAdapters);
            notices.update("connection-traffic", "Tráfico LAN", State.NEUTRAL, false, cardAdapters);
            notices.update("connection-conflicts", "Conflictos IP", State.NEUTRAL, false, cardAdapters);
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
        notices.update("connection-ipv4", "Asignación IPv4", lanAccessState,
                worstDhcp != null && worstDhcp.dhcpLevel() != LanAnomalies.Level.UNKNOWN, cardAdapters);
        notices.update("connection-gateway", "Puerta de enlace", lanGatewayState,
                worstGateway != null && worstGateway.gatewayLevel() != LanAnomalies.Level.UNKNOWN, cardAdapters);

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
        notices.update("connection-dhcp", "Respondedores DHCP", lanDhcpState, dhcp != null && dhcp.attempted(),
                cardAdapters);

        LanAnomalies.Traffic worst = null;
        for (LanAnomalies.Traffic traffic: lan.traffic()) {
            if (worst == null || levelRank(traffic.level()) > levelRank(worst.level())) worst = traffic;
        }
        lanTrafficState = worst == null ? State.NEUTRAL : levelState(worst.level());
        notices.update("connection-traffic", "Tráfico LAN", lanTrafficState,
                worst != null && worst.level() != LanAnomalies.Level.UNKNOWN, cardAdapters);

        notices.update("connection-conflicts", "Conflictos IP", levelState(lan.conflictLevel()),
                lan.conflictLevel() != LanAnomalies.Level.UNKNOWN, cardAdapters);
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
    public void updateDualStack(DualStack.Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            updateVerdict(dualV, State.NEUTRAL, "Sin medir", "Doble pila sin medir");
            signal(dualGlobalV, "Global", null);
            signal(dualGatewayV, "Puerta de enlace", null);
            signal(dualDnsV, "DNS", null);
            signal(dualEgressV, "Egreso", null);
            updateVerdict(eyeV, State.NEUTRAL, "Sin medir", "Happy Eyeballs sin medir");
            eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
            boxState(cardDual, State.NEUTRAL);
            notices.update("dual-stack", "Doble pila", State.NEUTRAL, false, cardDual);
            return;
        }
        State dualState = PathVerdict.dualStackState(ds.verdict());
        updateVerdict(dualV, dualState, dualText(ds.verdict()),
                "IPv6 global: " + yesNo(ds.hasGlobalV6()) + " · puerta de enlace IPv6: " + yesNo(ds.hasV6Gateway())
                        + " · DNS IPv6: " + yesNo(ds.hasV6Dns()) + " · egreso IPv6: " + yesNo(ds.v6Egress()));
        signal(dualGlobalV, "Global", ds.hasGlobalV6());
        signal(dualGatewayV, "Puerta de enlace", ds.hasV6Gateway());
        signal(dualDnsV, "DNS", ds.hasV6Dns());
        signal(dualEgressV, "Egreso", ds.v6Egress());
        Eyeballs.Verdict ev = ds.eye();
        State eyeState = PathVerdict.eyeState(ev);
        updateVerdict(eyeV, eyeState, eyeText(ev),
                eye != null ? "IPv4 " + Text.msOrDash(eye.v4AvgMs()) + " · IPv6 " + Text.msOrDash(eye.v6AvgMs())
                              + " (IPv4 correctas: " + eye.v4Ok() + " · IPv6 correctas: " + eye.v6Ok() + "/" + eye.v6Resolved() + ")"
                        : "Sin reporte de Happy Eyeballs");
        List<Node> rows = new ArrayList<>();
        if (eye != null) for (Eyeballs.Race race: eye.races())
            rows.add(columnRow(true, EYE_COLS, tip(colored(race.host(), SCALE_LABEL, Tone.TEXT), race.host()),
                    legCell(race.v4()), legCell(race.v6())));
        if (rows.isEmpty()) rows.add(hint("Sin carreras registradas"));
        eyeTable.getChildren().setAll(rows);
        State overall = State.worst(true, dualState, eyeState);
        boxState(cardDual, overall);
        notices.update("dual-stack", "Doble pila", overall, true, cardDual);
    }

    // CELDA DE PIERNA (RECONSTRUIDA, NO CONMUTADA): GLIFO DE FORMA + TEXTO, AMBOS CON COLOR DE ESTADO
    private static HBox legCell(Eyeballs.Leg l) {
        State st = PathVerdict.legState(l);
        Label t = styled(l == null || !l.resolved() ? "—" : l.connected() ? l.connectMs() + " ms" : "Sin conexión", "nx-cell");
        tint(t, st);
        HBox h = new HBox(5, icon(stateGlyph(st), 18, Tone.of(st)), t);
        h.setAlignment(Pos.CENTER_LEFT);
        return tip(h, PathVerdict.legText(l));
    }

    // PMTU: null = SIN MEDIR; UNKNOWN = NO DISPONIBLE (OFFLINE/SIN ICMP); RESTO = MEDIDO CON NARRATIVA PPPoE SI APLICA
    public void updatePmtu(Pmtu.PathMtu pm, int mtuV4, int mtuV6, String guid, long stamp) {
        lastPmtu = pm;
        pmtuGuid = guid == null ? "" : guid;
        if (pm == null) {
            updateVerdict(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
            pmtuState = State.NEUTRAL;
            updateAdaptersState();
            notices.update("pmtu", "MTU de ruta", State.NEUTRAL, false, cardAdapters);
            refreshSignature();
            return;
        }
        boolean measured = !Pmtu.UNKNOWN.equals(pm.verdict());
        // FIRMA = VEREDICTO DE LA MTU DE RUTA (LIMPIA/REDUCIDA/AGUJERO NEGRO) + LA MTU MEDIDA; EL ADAPTADOR VA EN LA TABLA
        String val = measured ? PathVerdict.pmtuText(pm, mtuV4) : "No disponible";
        State state = PathVerdict.pmtuState(pm, mtuV4);
        pmtuState = state;
        updateVerdict(pmtuV, state, val, "Hacia " + pm.target() + " · " + PathVerdict.pmtuText(pm, mtuV4) + " · "
                + Text.dash(pm.reason()) + " · MTU " + pm.mtu()
                + " · adaptador v4 " + mtu(mtuV4) + " / v6 " + mtu(mtuV6));
        updateAdaptersState();
        notices.update("pmtu", "MTU de ruta", state, measured, cardAdapters);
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

    public void updateIdentity(PublicIdentity identity, String guid, String v6Guid) {
        String nextGuid = guid == null ? "" : guid;
        if (!identityGuid.isBlank() && !identityGuid.equalsIgnoreCase(nextGuid)) cgnatReasons.clear();
        this.identity = identity;
        identityGuid = nextGuid;
        identityV6Guid = v6Guid == null ? "" : v6Guid;
        rebuildAdapterTable();
    }

    public void cgnat(TopologyUpstream.CgnatCriterion reason) {
        if (reason != null) cgnatReasons.add(reason);
        rebuildAdapterTable();
    }

    public void updateEgressAsn(String label) {
        egressAsn = label == null ? "" : label;
        rebuildAdapterTable();
    }

    public void updatePublicProviders(Map<Ip, Asn> providers) {
        Map<Ip, Asn> normalized = new LinkedHashMap<>(providers == null ? Map.of() : publicProviders);
        if (providers != null) providers.forEach((ip, provider) -> {
            if (ip != null && provider != null) normalized.put(ip.identity(), provider);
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
            notices.update("wifi", "Wi-Fi", State.NEUTRAL, w != null, cardWifi);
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
        notices.update("wifi", "Congestión Wi-Fi", congestion, true, cardWifi);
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
        return wifiTabs == null ? WifiTab.APS : wifiTabs.value();
    }

    private Node wifiApsPage() {
        if (lastWifi == null || !lastWifi.present()) return hint("Sin datos del radio Wi-Fi");
        if (wifiPoints.isEmpty()) return hint("Sin puntos de acceso en la caché de Windows");
        if (wifiApTable == null) wifiApTable = table(WIFI_AP_COLS).vertical(218);
        List<Node> rows = new ArrayList<>();
        Set<String> present = new HashSet<>();
        for (AccessPoint ap: wifiPoints) {
            boolean current = lastWifi.connected() && lastWifi.link() != null
                    && ap.containsBssid(lastWifi.link().bssid());
            present.add(ap.id());
            WifiRow previous = wifiRows.get(ap.id());
            if (previous == null || !previous.data().equals(ap) || previous.current() != current) {
                Label ssid = tip(styled(displaySsid(ap), current ? "nx-wifi-current-text" : "nx-cell"), (current ? "AP asociado actualmente\n" : "")
                        + String.join(" / ", ap.ssids()) + "\n" + String.join("\n", ap.bssids().stream().map(Mac::text).toList()));
                ssid.setTextOverrun(OverrunStyle.ELLIPSIS);
                Label signal = styled(ap.rssiDbm() + " dBm · " + WifiState.signalPercent(ap.rssiDbm()) + "%", "nx-cell");
                tint(signal, signalState(ap.rssiDbm()));
                VBox network = new VBox(1, ssid, ap.bssids().size() == 1 ? copyCell(ap.bssids().getFirst().text(), SCALE_TAG, Tone.MUTED)
                        : tip(styled(ap.bssids().size() + " BSSID", "nx-cell"), String.join("\n", ap.bssids().stream().map(Mac::text).toList())));
                network.setMinWidth(0);
                String channels = String.join(" / ", ap.bands().stream().flatMap(band -> band.channels().stream()).map(String::valueOf).toList());
                HBox row = columnRow(true, WIFI_AP_COLS, network, signal, bandBadge(ap.bands()), styled(channels, "nx-cell"));
                if (current) row.getStyleClass().add("nx-wifi-ap-current");
                previous = new WifiRow(ap, current, row);
                wifiRows.put(ap.id(), previous);
            }
            rows.add(previous.node());
        }
        wifiRows.keySet().retainAll(present);
        if (!wifiApTable.rows().getChildren().equals(rows)) wifiApTable.rows().getChildren().setAll(rows);
        return wifiApTable.node();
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
        wifiCongestion.setText(overallOverlap > 1 ? "Mayor ocupación estimada: " + overallBand + " · canal " + overallChannel
                + " · " + overallOverlap + " emisores influyen" : "Sin solape/co-canal entre los emisores estimados");
        tint(wifiCongestion, overallOverlap > 1 ? State.BAD : State.GOOD);
        return wifiChannelsRoot;
    }

    private HBox channelBar(String band, int channel, int count, int overlap, int maxOverlap,
                            boolean current, boolean worst) {
        Label ch = styled("canal " + channel + (current ? " · actual" : ""), "nx-cell");
        ch.setMinWidth(current ? 105 : 65);
        tint(ch, worst ? State.BAD : current ? State.GOOD : State.NEUTRAL);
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
        return tip(row, band + " · canal " + channel + " · " + count
                + (count == 1 ? " emisor estimado" : " emisores estimados") + " en el canal · "
                + overlap + " influyen en su ocupación");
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
        AccessPoint ap = lastWifi == null || selectedWifiId == null ? null
                : wifiPoints.stream().filter(point -> point.id().equalsIgnoreCase(selectedWifiId)).findFirst().orElse(null);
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
        wifiChannels.setText(String.join(" · ", ap.bands().stream().map(band -> shortBand(band.band()) + ": " + (band.channels().isEmpty()
                ? "—" : String.join("/", band.channels().stream().map(String::valueOf).toList()))).toList()));
        tip(wifiChannels, "Canales por banda: " + wifiChannels.getText());
        wifiMeter.setProgress(percent / 100.0);
        tint(wifiQuality, state);
        surface(wifiMeter, state);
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
        Label badge = badge(bandNames(bands), bands.size() != 1 ? BadgeVariant.AMBER : switch (bands.getFirst().band()) {
            case "5 GHz" -> BadgeVariant.GREEN;
            case "6 GHz" -> BadgeVariant.BLUE;
            default -> BadgeVariant.AMBER;
        });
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

    private static String formatRate(long kbps) {
        if (kbps < 1_000) return kbps + " kbps";
        return Math.round(kbps / 1_000.0) + " Mbps";
    }

    // ADAPTADORES ACTIVOS + RUTAS POR DEFECTO Y AVISO DE CONFLICTO MULTI-GATEWAY
    public void updateRoutes(Adapter.Snapshot snap, List<Iphlp.IfStats> ifStats, long stamp) {
        if (stamp < lastHeaderAt) return;
        lastHeaderAt = stamp;
        lastSnap = snap;
        lastIfStats = ifStats;
        if (snap == null) {
            show(routeConflict, false);
            show(deviceProblem, false);
            adaptersTable.getChildren().setAll(hint("Sin inventario de adaptadores"));
            routesState = State.NEUTRAL;
            updateAdaptersState();
            notices.update("routes", "Rutas por defecto", State.NEUTRAL, false, cardAdapters);
            return;
        }
        boolean conflict = snap.defaultRouteConflictV4();
        routeConflict.setText(conflict ? "Conflicto: varias puertas de enlace IPv4 con la misma métrica; Windows no puede elegir una" : "");
        show(routeConflict, conflict);
        boolean hasDefault = AdapterFacts.owner(snap, ifStats, false) != null || AdapterFacts.owner(snap, ifStats, true) != null;
        routesState = conflict || !hasDefault ? State.BAD : State.GOOD;
        updateAdaptersState();
        notices.update("routes", "Ruta por defecto", routesState, true, cardAdapters);
        rebuildAdapterTable();
    }

    // FUSIONA LA ULTIMA FOTO DE RED CON HARDWARE Y ANOMALIAS; EL GUID IDENTIFICA LA FILA ENTRE REFRESCOS
    private void rebuildAdapterTable() {
        if (lastSnap == null) return;
        headerSnapshot = AdapterHeaderModel.map(lastSnap, lastIfStats, lastDevices, lastLan, lastHealth);
        List<Node> rows = new ArrayList<>();
        List<NicHardware.NicDevice> bound = new ArrayList<>();
        Set<String> present = new HashSet<>();
        AdapterContext context = new AdapterContext(identity, identityGuid, identityV6Guid,
                egressAsn, publicProviders, Set.copyOf(cgnatReasons),
                networkSnapshot.adapters().stream().flatMap(adapter -> adapter.wanPaths().stream()).toList(),
                lanDhcpState, lanDhcpText, lanDhcpTip, lastLan == null ? null : lastLan.conflictLevel(),
                lastLan == null ? "" : lastLan.conflictReason(), adapterCols);
        for (AdapterHeaderModel.Row row: headerSnapshot) {
            NicHardware.NicDevice dev = row.health().device();
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            Iphlp.IfStats stats = row.health().stats();
            boolean disconnected = stats != null && stats.disconnected()
                    || !row.health().nic().up() && (stats == null || !stats.connected());
            if (!showDisconnected && disconnected && !row.health().nic().guid().equalsIgnoreCase(testAdapterGuid)) continue;
            String key = row.health().nic().guid() + "|" + row.health().nic().ifIndex();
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
        show(deviceProblem, hasProblem);
        updateAdaptersState();
        notices.update("nic", "Adaptador de red", nicState, true, cardAdapters);
        if (rows.isEmpty()) rows.add(hint(headerSnapshot.isEmpty() ? "Sin adaptadores"
                : "Sin adaptadores conectados. Usa el ojo para mostrar los desconectados."));
        if (!adaptersTable.getChildren().equals(rows)) adaptersTable.getChildren().setAll(rows);
        refreshSignature();
        updateTestAdapter(testAdapterGuid);
    }

    // SOLO CAMBIOS VISIBLES INVALIDAN LA FILA: LOS OCTETOS Y PAQUETES ACUMULADOS NO SON PARTE DE ESTA VISTA.
    private static boolean sameAdapterDisplay(AdapterHeaderModel.Row previous, AdapterHeaderModel.Row next) {
        SystemInfo.NicHealth was = previous.health(), now = next.health();
        if (!Objects.equals(was.nic(), now.nic()) || !Objects.equals(was.device(), now.device())
                || was.inErrorsPerSec() != now.inErrorsPerSec() || was.outErrorsPerSec() != now.outErrorsPerSec()
                || was.inDiscardsPerSec() != now.inDiscardsPerSec() || was.outDiscardsPerSec() != now.outDiscardsPerSec()
                || !Objects.equals(previous.access(), next.access()) || !previous.conflicts().equals(next.conflicts())
                || !previous.routes().equals(next.routes()) || previous.category() != next.category()
                || previous.effectiveV4() != next.effectiveV4() || previous.effectiveV6() != next.effectiveV6()) return false;
        LanAnomalies.Traffic first = previous.traffic(), second = next.traffic();
        if (first == null != (second == null)) return false;
        if (first != null && (first.level() != second.level() || !Objects.equals(first.reason(), second.reason()))) return false;
        Iphlp.IfStats before = was.stats(), after = now.stats();
        if (before == null || after == null) return before == after;
        return before.mediaConnectState() == after.mediaConnectState() && before.txSpeed() == after.txSpeed()
                && before.rxSpeed() == after.rxSpeed() && before.inErrors() == after.inErrors()
                && before.outErrors() == after.outErrors() && before.inDiscards() == after.inDiscards()
                && before.outDiscards() == after.outDiscards();
    }

    private GridPane adapterRow(AdapterHeaderModel.Row row) {
        FxmlView view = new FxmlView("/ui/components/adapter-panel.fxml");
        Adapter n = row.health().nic();
        NicHardware.NicDevice dev = row.health().device();
        Iphlp.IfStats st = row.health().stats();
        int media = st != null ? st.mediaConnectState() : -1;
        State mediaState = st == null ? n.up() ? State.GOOD : State.NEUTRAL : PathVerdict.mediaState(media);
        String mediaText = media == 1 ? "Conectado" : n.up() ? "Activo" : "Desconectado";
        String bus = dev != null && !dev.busType().isBlank() ? dev.busType() : "—";
        long tx = st != null && st.txSpeed() > 0 ? st.txSpeed() : n.txSpeed();
        long rx = st != null && st.rxSpeed() > 0 ? st.rxSpeed() : n.rxSpeed();
        String link = tx <= 0 && rx <= 0 ? "—" : tx > 0 && rx > 0 && tx != rx
                ? "↓ " + Text.rateLine(rx / 1e6) + " | ↑ " + Text.rateLine(tx / 1e6) : Text.rateLine(Math.max(tx, rx) / 1e6);
        boolean identityOwner = row.effectiveV4() && !identityGuid.isBlank()
                && identityGuid.equalsIgnoreCase(row.health().nic().guid());
        Map<Ip, AssignedIp> publicAddresses = publicAddresses(row, identityOwner);
        Map<String, List<String>> providerAddresses = new LinkedHashMap<>();
        for (Ip ip: publicAddresses.keySet())
            providerAddresses.computeIfAbsent(providerText(ip), ignored -> new ArrayList<>()).add(ip.text());
        VBox providers = new VBox(3);
        for (Map.Entry<String, List<String>> entry: providerAddresses.entrySet()) {
            String provider = entry.getKey();
            List<String> ips = entry.getValue();
            HBox line = valueLine(provider, null, String.join("\n", ips) + "\nISP: " + provider
                    + (identityOwner && identity != null && identity.publicV4() != null && ips.contains(identity.publicV4().text()) ? "\n"
                    + (identity.source().isBlank() ? "Origen sin datos" : "vía " + identity.source())
                    + (egressAsn.isBlank() ? "" : " · salida " + egressAsn) : ""), Tone.SOFT, null);
            line.getStyleClass().add("nx-provider-row");
            line.setUserData(ips);
            line.setAccessibleText("ISP de " + String.join(", ", ips) + ": " + provider);
            ((Label) line.getChildren().getLast()).setWrapText(true);
            providers.getChildren().add(line);
        }
        if (providers.getChildren().isEmpty()) providers.getChildren().add(valueLine(row.effectiveV4() || row.effectiveV6()
                ? "Detectando ISP y ASN…" : "Sin IP pública observada", null, null, Tone.SUBTLE, null));
        String identityText = Text.dash(n.friendly()) + " - Bus " + bus + " | " + link;
        HBox identityLine = valueLine(identityText, null, identityText, Tone.TEXT, null);
        String glyph = switch (row.category()) {
            case WIFI -> I_WIFI;
            case ETHERNET -> I_NETWORK;
            case BLUETOOTH -> I_BLUETOOTH;
            default -> I_STREAM;
        };
        identityLine.getChildren().addFirst(icon(glyph, 16, Tone.ACCENT));
        view.<VBox>node("identity").getChildren().addFirst(identityLine);
        String mtuText = "IPv4 " + mtu(n.mtuV4()) + " / IPv6 " + mtu(n.mtuV6());
        Route routeV4 = firstFamily(row.routes(), false), routeV6 = firstFamily(row.routes(), true);
        Node[] values = {providers, valueLine(mtuText, null, mtuText, Tone.SOFT, null),
                counterCell(row.health(), true), counterCell(row.health(), false),
                new VBox(4, pairValue("IPv4", Objects.toString(n.gatewayV4(), ""), "No existe puerta de enlace IPv4"),
                        pairValue("IPv6", Objects.toString(n.gatewayV6(), ""), "No existe puerta de enlace IPv6")),
                new VBox(4, pairValue("IPv4", routeText(routeV4, n.ipv4Metric()), "No existe ruta por defecto IPv4"),
                        pairValue("IPv6", routeText(routeV6, n.ipv6Metric()), "No existe ruta por defecto IPv6"))};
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
        // EL ROL DESCRIBE LA RUTA AUTOMATICA DE WINDOWS; UN TUNEL ACTIVO O CON RUTA EFECTIVA SE MARCA COMO DETECTADO
        boolean routed = row.effectiveV4() || row.effectiveV6();
        String role = routed ? "Windows prefiere este adaptador para al menos una familia"
                : n.up() ? "Otro adaptador ya cumple el rol de ruta predeterminada" : "El adaptador no está operativo";
        WanPath wan = wanPath(row);
        boolean tunnel = row.category() == Adapter.Category.TUNNEL && (n.up() || routed);
        State lan = lanState(row);
        boolean dhcpMeasurable = lanApplicable(row) && row.effectiveV4();
        String lanText = !lanApplicable(row) ? "No aplica" : switch (lan) {
            case GOOD -> "Correcto";
            case AMBER -> "Con observaciones";
            case BAD -> "Problema detectado";
            case NEUTRAL -> "Sin medir";
        };
        view.<FlowPane>node("status").getChildren().addAll(
                pill(routed ? mediaState : State.NEUTRAL, routed ? mediaText : mediaText + " · secundario", role
                        + "\nEste estado describe la ruta automática de Windows; el botón de pruebas selecciona su interfaz de salida."),
                pill(wan != null && wan.multipleEgress() ? State.AMBER : State.NEUTRAL, statusText("MultiWAN", multiWanText(row)), multiWanTip(row)),
                pill(tunnel ? State.AMBER : routed ? State.GOOD : State.NEUTRAL,
                        statusText("VPN / túnel", tunnel ? "Detectado" : routed ? "No detectado" : "No aplica"), tunnelTip(row)),
                pill(lan, statusText("LAN", lanText), lanTip(row)),
                pill(dhcpMeasurable ? lanDhcpState : State.NEUTRAL, dhcpMeasurable ? lanDhcpText : "Respondedores DHCP inmedibles",
                        dhcpTip(row)));

        Button edit = iconButton(I_EDIT, "Editar IP, puerta de enlace, DNS y opciones IPv6 de " + Text.dash(n.friendly()),
                () -> ipEditAction.accept(n));
        edit.setId("adapter-edit-ip");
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

    // NO USA ResponsiveGrid: EN TRES COLUMNAS CONFLICTOS Y ESTADO SE APILAN EN UNA SOLA COLUMNA QUE LLENA LA ALTURA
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

    // CADA SALIDA CONSERVA SU NIC; LAS GUA ASIGNADAS NO IMPLICAN EGRESO VERIFICADO.
    private Map<Ip, AssignedIp> publicAddresses(AdapterHeaderModel.Row row, boolean identityOwner) {
        Map<Ip, AssignedIp> addresses = new LinkedHashMap<>();
        Ip publicV4 = identity == null ? null : identity.publicV4(), publicV6 = identity == null ? null : identity.publicV6();
        if (identityOwner && publicV4 != null) addresses.put(publicV4, null);
        WanPath path = wanPath(row);
        if (path != null) for (Ip ip: path.publics()) addresses.putIfAbsent(ip, null);
        Ip measuredV6 = row.effectiveV6() && row.health().nic().guid().equalsIgnoreCase(identityV6Guid) && publicV6 != null && publicV6.v6()
                ? publicV6 : null;
        if (measuredV6 != null) addresses.put(measuredV6, null);
        for (AssignedIp address: v6Addresses(row.health().nic().unicastV6(), true)) {
            if (address.ip().same(measuredV6)) addresses.put(measuredV6, address);
            else addresses.putIfAbsent(address.ip().identity(), address);
        }
        return addresses;
    }

    private String providerText(Ip ip) {
        Asn provider = publicProviders.get(ip.identity());
        if (provider != null) {
            String name = provider.name() == null || provider.name().isBlank() ? "ISP no identificado" : provider.name();
            return name + (provider.label().isBlank() ? "" : " | " + provider.label());
        }
        return "ISP no identificado";
    }

    private VBox addresses(AdapterHeaderModel.Row row, boolean identityOwner, Map<Ip, AssignedIp> publicAddresses) {
        Adapter nic = row.health().nic();
        WanPath path = wanPath(row);
        String cgnatTip = cgnatReasons.isEmpty() ? "NAT del operador no detectada" : "NAT del operador (RFC 6598): "
                + String.join(" · ", cgnatReasons.stream().map(PathVerdict::cgnatCriterionText).toList());
        List<Node> publicLines = new ArrayList<>(), localLines = new ArrayList<>();
        for (boolean v6: new boolean[]{false, true}) {
            int before = publicLines.size();
            for (Map.Entry<Ip, AssignedIp> entry: publicAddresses.entrySet()) {
                Ip ip = entry.getKey();
                if (ip.v6() != v6) continue;
                AssignedIp assignment = entry.getValue();
                boolean cgnat = !v6 && identityOwner && identity != null && ip.same(identity.publicV4()) && !cgnatReasons.isEmpty();
                // CADA WAN QUE SALE POR ESTA IP MUESTRA SU RUTA PRIVADA Y LA ULTIMA VEZ QUE EL VALIDADOR LA CONFIRMO
                StringBuilder validation = new StringBuilder();
                if (path != null) for (Wan wan: path.wans()) if (ip.same(wan.publicIp()))
                    validation.append('\n').append(wan.hop() == null ? "Ruta privada no observada" : "Ruta privada " + wan.hop())
                            .append(" · validada ").append(Text.human(wan.validatedAt()));
                CachedMtu pathMtu = Pmtu.cached(ip, nic.index(v6), pathMtus);
                boolean verified = v6 && row.effectiveV6() && row.health().nic().guid().equalsIgnoreCase(identityV6Guid)
                        && identity != null && ip.same(identity.publicV6());
                HBox line = addressLine(ip.text(), pathMtu, true, ip + "\n" + pmtuTip(pathMtu) + "\nISP: " + providerText(ip) + validation
                                + (v6 ? "\n" + (verified ? "Salida IPv6 observada" : "GUA asignada; egreso individual sin verificar") : ""),
                        v6 ? assignmentText(assignment) : cgnat ? "CGNAT" : null,
                        v6 ? assignmentVariant(assignment) : cgnat ? BadgeVariant.AMBER : BadgeVariant.BLUE,
                        v6 ? assignmentTip(assignment) : cgnatTip);
                line.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                publicLines.add(line);
            }
            if (publicLines.size() == before) {
                boolean restricted = v6 ? nic.defaultV6Disabled() : nic.defaultV4Disabled();
                HBox missing = addressLine("", null, false, null, restricted ? "RESTRINGIDA" : "SIN OBSERVAR", BadgeVariant.BLUE,
                        restricted ? "Windows deshabilitó las rutas predeterminadas de esta interfaz; una VPN puede restringir la salida directa"
                                : v6 ? "Sin direcciones IPv6 globales asignadas ni salida observada" : "Sin salida pública IPv4 observada en este adaptador");
                missing.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                publicLines.add(missing);
            }
        }
        for (AssignedIp address: nic.unicastV4()) {
            HBox line = addressLine(address.ip().text(), Pmtu.cached(address.ip(), nic.ifIndex(), pathMtus), true, null,
                    nic.category() == Adapter.Category.TUNNEL ? "TÚNEL" : nic.dhcpV4Enabled() ? "DHCP" : "FIJA",
                    nic.dhcpV4Enabled() ? BadgeVariant.AMBER : BadgeVariant.GREEN,
                    nic.category() == Adapter.Category.TUNNEL ? "Dirección IPv4 asignada a la interfaz del túnel"
                            : nic.dhcpV4Enabled() ? "Configuración IPv4 automática" : "Configuración IPv4 fija");
            line.getStyleClass().add("nx-ipv4-local");
            localLines.add(line);
        }
        if (nic.unicastV4().isEmpty()) localLines.add(addressLine("", null, false, null, "NO HAY", BadgeVariant.RED,
                "No existe una dirección IPv4 asignada"));
        List<AssignedIp> localV6 = v6Addresses(nic.unicastV6(), false);
        for (AssignedIp address: localV6) {
            HBox line = addressLine(address.ip().text(), Pmtu.cached(address.ip(), nic.index(true), pathMtus), true, null,
                    assignmentText(address), assignmentVariant(address), assignmentTip(address));
            line.getStyleClass().add("nx-ipv6-local");
            localLines.add(line);
        }
        if (localV6.isEmpty()) localLines.add(addressLine("", null, false, null, "NO HAY", BadgeVariant.RED,
                "No existe una dirección IPv6 de enlace local o ULA"));
        String prefix = Objects.toString(nic.guaPrefix(), "");
        List<String> dnsV4 = nic.dnsV4().stream().map(Ip::text).toList(), dnsV6 = nic.dnsV6().stream().map(Ip::text).toList();
        List<HBox> groups = List.of(ipGroup("Pública", publicLines), ipGroup("Local", localLines),
                ipGroup("Prefijo GUA", List.of(addressLine(prefix, null, false, prefix + "\nPrefijo de enlace local de la dirección GUA",
                        null, null, null))),
                ipGroup("DNS", List.of(dnsLine(dnsV4, null), dnsLine(dnsV6, badge("NO HAY", BadgeVariant.RED)))));
        for (HBox group: groups.subList(1, groups.size())) group.getStyleClass().add("nx-ip-group-separated");
        return new VBox(0, groups.toArray(Node[]::new));
    }

    // HASTA DOS SERVIDORES VISIBLES; EL TOOLTIP Y LA COPIA LLEVAN LA LISTA COMPLETA. missing MARCA UNA FAMILIA VACIA
    private static HBox dnsLine(List<String> servers, Label missing) {
        String shown = servers.isEmpty() ? "—" : String.join(" / ", servers.subList(0, Math.min(2, servers.size())));
        HBox line = valueLine(shown, servers.isEmpty() ? null : String.join(" / ", servers),
                servers.isEmpty() ? null : "DNS: " + String.join(" / ", servers), servers.isEmpty() ? Tone.SUBTLE : Tone.SOFT,
                servers.isEmpty() ? missing : null);
        line.getStyleClass().add("nx-ip-value-row");
        return line;
    }

    // RUTA POR DEFECTO COMO SIGUIENTE SALTO Y METRICA EFECTIVA (RUTA + INTERFAZ); VACIA SI NO EXISTE
    private static String routeText(Route route, int interfaceMetric) {
        if (route == null) return "";
        long routeMetric = Math.max(0, route.metric()), nicMetric = Math.max(0, (long) interfaceMetric);
        long totalMetric = Long.MAX_VALUE - routeMetric < nicMetric ? Long.MAX_VALUE : routeMetric + nicMetric;
        return (route.gateway() == null ? "enlace local" : route.gateway().text()) + " · m" + totalMetric;
    }

    private static HBox pairValue(String family, String raw, String missingTip) {
        boolean missing = raw == null || raw.isBlank();
        HBox line = valueLine(missing ? "—" : raw, raw, null, missing ? Tone.SUBTLE : Tone.SOFT,
                missing ? tip(badge("NO HAY", BadgeVariant.RED), missingTip) : null);
        line.setAccessibleText(family + " " + (missing ? "no hay" : raw));
        return line;
    }

    private VBox conflictsBlock(AdapterHeaderModel.Row row) {
        VBox box = new VBox(5);
        if (!lanApplicable(row)) {
            box.getChildren().add(pill(State.NEUTRAL, "No aplica", "El monitoreo LAN no se ejecuta sobre este tipo de interfaz"));
            return box;
        }
        if (lastLan == null || lastLan.conflictLevel() == LanAnomalies.Level.UNKNOWN) {
            box.getChildren().add(pill(State.NEUTRAL, "Sin medir", lastLan == null
                    ? "Conflictos IP sin medir" : Text.dash(lastLan.conflictReason())));
            return box;
        }
        if (row.conflicts().isEmpty()) {
            box.getChildren().add(pill(State.GOOD, "No detectados", "Sin evidencia DAD, ARP o TCPIP 4199 en este adaptador"));
            return box;
        }
        for (LanAnomalies.IpConflict conflict: row.conflicts()) {
            String macs = conflict.macs().isEmpty() ? "sin MAC" : String.join(" / ", conflict.macs().stream().map(Mac::text).toList());
            Label evidence = colored(macs + " · " + Text.dash(conflict.evidence()), SCALE_MICRO, Tone.MUTED);
            evidence.setMinWidth(0);
            evidence.setMaxWidth(Double.MAX_VALUE);
            evidence.setWrapText(true);
            VBox detail = new VBox(1, colored(conflict.ip().text(), SCALE_TAG, Tone.of(levelState(conflict.level()))), evidence);
            detail.setMinWidth(0);
            detail.setMaxWidth(Double.MAX_VALUE);
            box.getChildren().add(tip(detail, conflict.ip().text() + " · " + macs + " · " + Text.dash(conflict.evidence())));
        }
        return box;
    }

    private static HBox ipGroup(String title, List<? extends Node> lines) {
        Label label = styled(title, "nx-key");
        VBox values = new VBox(1);
        values.getChildren().addAll(lines);
        values.getStyleClass().add("nx-ip-values");
        values.setMinWidth(0);
        values.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(values, Priority.ALWAYS);
        HBox group = new HBox(9, label, values);
        group.setAlignment(Pos.CENTER_LEFT);
        group.getStyleClass().add("nx-ip-group");
        return group;
    }

    public void updateNetwork(Computer snapshot) {
        networkSnapshot = snapshot == null ? new Computer(0, 0, List.of()) : snapshot;
        rebuildAdapterTable();
    }

    // LINEA DE UNA IP: SOLO LA DIRECCION SE COPIA AUNQUE SE MUESTRE CON SU PMTU; detail NULO DESCRIBE IP Y PMTU
    private static HBox addressLine(String value, CachedMtu pathMtu, boolean showPmtu, String detail, String badgeText,
                                    BadgeVariant variant, String tip) {
        boolean missing = value == null || value.isBlank();
        String shown = missing ? "—" : showPmtu ? value + " / PMTU " + (pathMtu == null ? "—" : pathMtu.minimum()) : value;
        Label marker = null;
        if (badgeText != null && !badgeText.isBlank()) {
            marker = tip(badge(badgeText, variant), tip == null || tip.isBlank() ? badgeText : tip);
            marker.setMinWidth(Region.USE_PREF_SIZE);
        }
        HBox line = valueLine(shown, value, missing ? null : detail != null ? detail : value + (showPmtu ? "\n" + pmtuTip(pathMtu) : ""),
                missing ? Tone.SUBTLE : Tone.SOFT, marker);
        line.getStyleClass().add("nx-ip-value-row");
        return line;
    }

    public static String pmtuTip(CachedMtu pathMtu) {
        if (pathMtu == null) return "PMTU sin observar en la caché de rutas de Windows";
        String range = pathMtu.minimum() == pathMtu.maximum() ? Integer.toString(pathMtu.minimum())
                : pathMtu.minimum() + "–" + pathMtu.maximum();
        return "PMTU mínima observada: " + pathMtu.minimum() + " · rango " + range + " · "
                + pathMtu.destinations() + " destinos · "
                + (pathMtu.exactSource() ? "origen IP exacto" : "asociada solo por interfaz/familia")
                + (pathMtu.targets().isEmpty() ? "" : "\nDestinos: " + String.join(", ", pathMtu.targets().stream().map(Ip::text).toList()));
    }

    private static String statusText(String prefix, String state) {
        if (state == null || state.isBlank()) return prefix;
        return prefix + " " + Character.toLowerCase(state.charAt(0)) + state.substring(1);
    }

    private String multiWanText(AdapterHeaderModel.Row row) {
        if (row.health().nic().defaultV4Disabled() && row.routes().stream().noneMatch(route -> route.destination().length() == 1)) return "Salida restringida";
        if (!multiWanEligible(row)) return "No aplica";
        WanPath path = wanPath(row);
        if (path == null) return "Comprobando…";
        int publics = path.publics().size();
        if (publics == 0) return path.sufficient() ? "No observado" : "Inconcluso";
        long branches = path.wans().stream().map(Wan::branchId).filter(id -> !id.isEmpty()).distinct().count();
        return publics + (publics == 1 ? " IP pública" : " IP públicas")
                + (branches == 0 ? "" : " · " + branches + (branches == 1 ? " ruta privada" : " rutas privadas"));
    }

    private String multiWanTip(AdapterHeaderModel.Row row) {
        if (row.health().nic().defaultV4Disabled()) return "Windows deshabilitó las rutas IPv4 predeterminadas de esta interfaz; no es posible validar una salida directa mientras siga esa restricción";
        if (!multiWanEligible(row)) return "Requiere una conexión activa con dirección y ruta IPv4 a Internet";
        WanPath path = wanPath(row);
        if (path == null) return "El validador WAN aún no mide esta conexión";
        StringBuilder tip = new StringBuilder("Origen ").append(path.connection().source());
        for (Wan wan: path.wans()) tip.append('\n').append(wan.hop() == null ? "Ruta privada no observada" : wan.hop().text())
                .append(" → ").append(wan.publicIp()).append(" (").append(wan.flows()).append(" flujos, validada ")
                .append(Text.human(wan.validatedAt())).append(')');
        if (path.wans().isEmpty()) tip.append(" · sin IP públicas validadas");
        return tip + "\nÚltima ronda: " + path.answered() + "/" + path.attempted() + " flujos estables · "
                + path.destinations() + " destinos STUN\n"
                + "Cada IP pública se valida con el mismo flujo UDP antes y después de trazar su ruta; una ronda parcial no la retira.\n"
                + "Varias IP públicas sugieren reparto WAN; un grupo de direcciones NAT/CGNAT también puede producirlas.\n"
                + "Una sola IP no descarta otras WAN: la afinidad por cliente o el respaldo inactivo pueden ocultarlas.\n"
                + "Las IP públicas no cuentan puertos WAN ni dispositivos; el mapa solo muestra las rutas privadas observadas.";
    }

    private static boolean multiWanEligible(AdapterHeaderModel.Row row) {
        return row.health().nic().up() && (row.health().stats() == null || !row.health().stats().disconnected())
                && (!row.health().nic().defaultV4Disabled() || row.routes().stream().anyMatch(route -> route.destination().length() == 1))
                && !row.health().nic().unicastV4().isEmpty()
                && row.routes().stream().anyMatch(route -> !route.loopback()
                && !route.v6());
    }

    private String tunnelTip(AdapterHeaderModel.Row row) {
        if (row.category() == Adapter.Category.TUNNEL)
            return "Interfaz VPN/túnel " + (row.health().nic().up() ? "activa" : "desconectada")
                    + "; las direcciones y salidas se atribuyen a esta conexión";
        String bus = row.health().device() == null ? "" : row.health().device().busType();
        if ("ROOT".equalsIgnoreCase(bus)) return "Interfaz virtual ROOT; no basta para afirmar que sea una VPN";
        return row.effectiveV4() || row.effectiveV6() ? "La ruta efectiva no usa un adaptador clasificado como túnel"
                : "Este adaptador no transporta la ruta predeterminada";
    }

    private State lanState(AdapterHeaderModel.Row row) {
        if (!lanApplicable(row)) return State.NEUTRAL;
        State result = State.NEUTRAL;
        boolean measured = false;
        if (row.access() != null) {
            result = State.worst(true, levelState(row.access().dhcpLevel()), levelState(row.access().gatewayLevel()));
            measured = row.access().dhcpLevel() != LanAnomalies.Level.UNKNOWN
                    || row.access().gatewayLevel() != LanAnomalies.Level.UNKNOWN;
        }
        if (row.traffic() != null) {
            State traffic = levelState(row.traffic().level());
            result = measured ? State.worst(true, result, traffic) : traffic;
            measured = measured || row.traffic().level() != LanAnomalies.Level.UNKNOWN;
        }
        for (LanAnomalies.IpConflict conflict: row.conflicts()) {
            State conflictState = levelState(conflict.level());
            result = measured ? State.worst(true, result, conflictState) : conflictState;
            measured = true;
        }
        return measured ? result : State.NEUTRAL;
    }

    private String lanTip(AdapterHeaderModel.Row row) {
        if (!lanApplicable(row)) return "ARP, DAD y la auditoría DHCP solo se ejecutan sobre Ethernet y Wi-Fi";
        List<String> detail = new ArrayList<>();
        if (row.access() != null) {
            detail.add(Text.dash(row.access().dhcpReason()));
            detail.add(Text.dash(row.access().gatewayReason()));
        }
        LanAnomalies.Traffic traffic = row.traffic();
        if (traffic != null) detail.add(Text.dash(traffic.reason()) + " · total ↓/↑ " + Text.rateLine(traffic.inBps() / 1e6)
                + " / " + Text.rateLine(traffic.outBps() / 1e6) + " · " + traffic.inPps() + "/" + traffic.outPps()
                + " pps · descartes " + traffic.inDiscardPps() + "/" + traffic.outDiscardPps() + " pps · errores "
                + traffic.inErrorPps() + "/" + traffic.outErrorPps() + " pps");
        return detail.isEmpty() ? "Diagnóstico LAN sin medir" : String.join(" · ", detail);
    }

    // LA FILA SOLO CONSUME LAS WAN DE SU PROPIA CONEXION, AUNQUE OTRA NIC SEA LA PREFERIDA DE WINDOWS
    private WanPath wanPath(AdapterHeaderModel.Row row) {
        return networkSnapshot.adapters().stream().filter(link -> link.adapter().ifIndex() == row.health().nic().ifIndex()
                && link.adapter().guid().equalsIgnoreCase(row.health().nic().guid())).flatMap(link -> link.wanPaths().stream())
                .filter(path -> row.health().nic().unicastV4().stream().anyMatch(ip -> ip.ip().same(path.connection().source())))
                .findFirst().orElse(null);
    }

    private boolean lanApplicable(AdapterHeaderModel.Row row) {
        return row.category() == Adapter.Category.ETHERNET || row.category() == Adapter.Category.WIFI;
    }

    private String dhcpTip(AdapterHeaderModel.Row row) {
        if (!lanApplicable(row)) return "La auditoría DHCP no se ejecuta sobre este tipo de interfaz";
        if (!row.effectiveV4()) return "La auditoría activa corresponde a la ruta IPv4 efectiva";
        return lanDhcpTip;
    }

    private static Route firstFamily(List<Route> routes, boolean v6) {
        for (Route route: routes) if (route.v6() == v6) return route;
        return null;
    }

    // IPV6 PUBLICAS (globalOnly) O LOCALES (CUALQUIER OTRA ASIGNABLE: ENLACE, ULA Y RESERVADAS, COMO EN DeviceTable)
    // SIN REPETIR LA MISMA DIRECCION VISTA CON OTRA ZONA
    public static List<AssignedIp> v6Addresses(List<AssignedIp> addresses, boolean globalOnly) {
        if (addresses == null) return List.of();
        Map<Ip, AssignedIp> found = new LinkedHashMap<>();
        for (AssignedIp address: addresses) {
            if (address == null || !address.ip().v6() || !address.ip().assignable() || address.ip().global() != globalOnly) continue;
            found.putIfAbsent(address.ip().identity(), address);
        }
        return List.copyOf(found.values());
    }

    private static String assignmentText(AssignedIp address) {
        if (address == null) return null;
        return switch (address.origin()) {
            case SLAAC, TEMPORARY -> "SLAAC";
            case DHCP -> "DHCPv6";
            case FIXED -> "FIJA";
            case UNKNOWN -> "SIN CLASIFICAR";
        };
    }

    private static BadgeVariant assignmentVariant(AssignedIp address) {
        if (address == null) return BadgeVariant.RED;
        return address.origin() == AssignedIp.Origin.DHCP || address.origin() == AssignedIp.Origin.UNKNOWN
                ? BadgeVariant.AMBER : BadgeVariant.GREEN;
    }

    private static String assignmentTip(AssignedIp address) {
        return address == null ? "No existe una dirección IPv6" : address.originDetail();
    }

    private void refreshSignature() {
        AdapterHeaderModel.Row primary = null;
        if (headerSnapshot != null) for (AdapterHeaderModel.Row row: headerSnapshot)
            if (row.effectiveV4()) {
                primary = row;
                break;
            }
        if (lastPmtu == null) {
            updateVerdict(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
        } else if (primary == null || pmtuGuid.isBlank() || !pmtuGuid.equalsIgnoreCase(primary.health().nic().guid())) {
            updateVerdict(pmtuV, State.NEUTRAL, "No asociada", "La firma fue medida sobre otra ruta predeterminada");
        } else {
            boolean measured = !Pmtu.UNKNOWN.equals(lastPmtu.verdict());
            updateVerdict(pmtuV, PathVerdict.pmtuState(lastPmtu, primary.health().nic().mtuV4()), measured
                            ? PathVerdict.pmtuText(lastPmtu, primary.health().nic().mtuV4()) : "No disponible",
                    "Hacia " + lastPmtu.target() + " · " + PathVerdict.pmtuText(lastPmtu, primary.health().nic().mtuV4()) + " · "
                            + Text.dash(lastPmtu.reason()));
        }
    }

    // CONTADOR POR TIPO E IN/OUT: ROJO CON TASA ACTUAL, AMBAR CON ACUMULADO HISTORICO Y VERDE EN CERO
    private Node counterCell(SystemInfo.NicHealth h, boolean errors) {
        Iphlp.IfStats st = h.stats();
        if (st == null) return colored("—", SCALE_TAG, Tone.SUBTLE);
        long in = errors ? st.inErrors() : st.inDiscards();
        long out = errors ? st.outErrors() : st.outDiscards();
        long inRate = errors ? h.inErrorsPerSec() : h.inDiscardsPerSec();
        long outRate = errors ? h.outErrorsPerSec() : h.outDiscardsPerSec();
        State state = errors
                ? PathVerdict.counterState(inRate, outRate, 0, 0, in, out, 0, 0)
                : PathVerdict.counterState(0, 0, inRate, outRate, 0, 0, in, out);
        String counters = "entrada " + in + "  salida " + out;
        String rates = inRate < 0 || outRate < 0 ? "tasas no muestreadas en este adaptador"
                : "tasas/s entrada " + inRate + "  salida " + outRate;
        String detail = (errors ? "Errores" : "Descartes") + " acumulados: " + counters + " · " + rates;
        HBox cell = valueLine(counters, null, detail, Tone.MUTED, null);
        cell.getChildren().addFirst(statusIcon(state, detail));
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

    // UNA PARTE SIN MEDIR DEJA LA TARJETA NEUTRAL: LA CONEXION NO SE DA POR BUENA CON EVIDENCIA INCOMPLETA
    private void updateAdaptersState() {
        boxState(cardAdapters, State.worst(true, pmtuState, routesState, nicState, lanAccessState, lanGatewayState,
                lanDhcpState, lanTrafficState));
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

    private static String mtu(int v) {
        return v > 0 ? Integer.toString(v) : "—";
    }
    // TIPOS: MODELOS DE PRESENTACION QUE CONSERVAN LAS FILAS Y SUS ACCIONES ENTRE MUESTREOS.
    private record AdapterRowView(AdapterHeaderModel.Row data, AdapterContext context, GridPane node) {}

    private record AdapterContext(PublicIdentity identity, String identityGuid, String identityV6Guid,
                                  String egressAsn, Map<Ip, Asn> providers,
                                  Set<TopologyUpstream.CgnatCriterion> cgnatReasons, List<WanPath> wanPaths,
                                  State dhcpState, String dhcpText, String dhcpTip,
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

    private enum WifiTab {
        APS("Lista de APs"), CHANNELS("Ocupación por canal"), SIGNAL("Señal");

        private final String label;

        WifiTab(String label) {
            this.label = label;
        }

        String label() {
            return label;
        }
    }

    private record WifiChoice(AccessPoint ap) {
        String label() {
            return displaySsid(ap) + " · " + (ap.bssids().size() == 1 ? ap.bssids().getFirst().text() : ap.bssids().size() + " BSSID")
                    + " · " + bandNames(ap.bands());
        }
    }

}
