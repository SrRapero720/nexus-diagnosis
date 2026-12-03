package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.WifiState.AccessPoint;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.WifiState.BandSignal;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.DhcpProbe;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.CachedMtu;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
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
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.data.Adapter;
import java.util.*;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.shape.Circle;
import javafx.scene.Node;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Vista de ruta y enlace con doble pila, adaptadores, rutas, MTU, Wi-Fi y anomalías LAN, cuyos nodos mutables actualiza el controlador en vivo. */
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
    private int adapterCols = 2;
    private final VBox cardDual;
    private final VBox cardAdapters;
    private final VBox cardWifi;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VerdictRow dualV, dualGlobalV, dualGatewayV, dualDnsV, dualEgressV, eyeV, wifiV;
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
    // ESTADO DEL INVENTARIO: SE RECONSTRUYE CUANDO LLEGAN LOS ADAPTADORES, LOS TUNELES, LOS DRIVERS O LOS CONTADORES
    private Adapter.Snapshot lastSnap;
    private List<Iphlp.IfStats> lastIfStats;
    private List<Ras.Connection> lastTunnels = List.of();
    private List<NicHardware.NicDevice> lastDevices;
    private SystemInfo.NicHealth lastHealth;
    private LanAnomalies lastLan;
    private ProxyConfig.ProxyState proxy;
    // UN PANEL A LA VEZ: EL SELECTOR LISTA LAS FILAS POR CLAVE guid|ifIndex Y CADA PANEL SE CONSERVA MIENTRAS NO CAMBIE
    private Label adapterSummary;
    private Segmented<String> adapterSelector;
    private boolean showDisconnected;
    private List<String> selectorKeys = List.of();
    private Map<String, AdapterHeaderModel.Row> rowsByKey = Map.of();
    private AdapterContext adapterContext;
    private Adapter egressV4, egressV6;
    private final Map<String, AdapterRowView> adapterRows = new HashMap<>();
    private double statusWrap; // ULTIMO ANCHO MEDIDO DE LA TIRA DE ESTADO, 0 SIN MEDIR
    private long lastHeaderAt;
    private PublicIdentity identity;
    private String egressAsn = "";
    private Map<Ip, Asn> publicProviders = Map.of();
    private String identityGuid = "", identityV6Guid = "";
    private Iphlp.PathSnapshot pathMtus = new Iphlp.PathSnapshot(false, List.of());
    private final EnumSet<TopologyUpstream.CgnatCriterion> cgnatReasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
    private Computer networkSnapshot = new Computer(0, 0, List.of());
    private String testAdapterGuid = "";
    private Button automaticTests, adapterVisibility;
    private Consumer<Adapter> testAdapterAction = nic -> {};
    private Consumer<Adapter> ipEditAction = nic -> {};
    private Consumer<Adapter> adapterSettingsAction = nic -> {}, adapterReportAction = nic -> {};
    private Consumer<Detail> detailAction = detail -> {};
    private State lanAccessState = State.NEUTRAL, lanGatewayState = State.NEUTRAL,
            lanDhcpState = State.NEUTRAL, lanTrafficState = State.NEUTRAL;
    private String lanDhcpText = "DHCP: -", lanDhcpTip = "Auditoría DHCP sin medir";
    private State pmtuState = State.NEUTRAL, routesState = State.NEUTRAL, nicState = State.NEUTRAL;

    /** Crea el panel y reporta avisos al destino indicado. */
    public NetworkPathPane(NoticeSink notices) {
        this.notices = notices;
        cardDual = dualCard();
        cardAdapters = adaptersCard();
        cardWifi = wifiCard();
    }

    /** Devuelve el nodo de adaptadores. */
    public Node adaptersNode() {
        return cardAdapters;
    }

    /** Devuelve el nodo de doble pila. */
    public Node dualNode() {
        return cardDual;
    }

    /** Devuelve el nodo de Wi-Fi. */
    public Node wifiNode() {
        return cardWifi;
    }

    /** Registra la acción de editar la IP de un adaptador. */
    public void ipEditAction(Consumer<Adapter> action) {
        ipEditAction = action == null ? nic -> {} : action;
    }

    /** Registra las acciones de ajustes y de informe de un adaptador. */
    public void adapterActions(Consumer<Adapter> settings, Consumer<Adapter> report) {
        adapterSettingsAction = settings == null ? nic -> {} : settings;
        adapterReportAction = report == null ? nic -> {} : report;
    }

    /** Registra la acción de elegir el adaptador de pruebas. */
    public void testAdapterAction(Consumer<Adapter> action) {
        testAdapterAction = action == null ? nic -> {} : action;
    }

    /** Recibe el título y el cuerpo del detalle que abren las píldoras de estado del adaptador. */
    public void detailAction(Consumer<Detail> action) {
        detailAction = action == null ? detail -> {} : action;
    }

    /** Marca el adaptador de pruebas, una selección global que conserva los nodos de los paneles. */
    public void updateTestAdapter(String guid) {
        String nextGuid = guid == null ? "" : guid;
        boolean changed = !testAdapterGuid.equals(nextGuid);
        testAdapterGuid = nextGuid;
        show(automaticTests, !testAdapterGuid.isBlank());
        for (AdapterRowView row: adapterRows.values()) {
            ToggleButton button = (ToggleButton) row.node().lookup("#adapter-test-egress");
            Adapter nic = (Adapter) button.getUserData();
            // UN TUNEL EMBEBIDO ELEGIDO COMO SALIDA (POR MCP) SE REFLEJA EN EL BOTON DE SU PORTADOR
            boolean selected = !testAdapterGuid.isBlank() && row.data().owns(testAdapterGuid);
            button.setSelected(selected);
            tip(button, selected ? "Interfaz de salida de las pruebas: " + Text.dash(nic.friendly()) + " · clic para volver a automático"
                    : "Usar " + Text.dash(nic.friendly()) + " como interfaz de salida de las pruebas");
        }
        if (changed) rebuildAdapterTable();
    }

    /** Reacomoda las divisiones del panel visible en 2 o 1 columnas solo al cruzar el umbral. */
    public void reflow(double width) {
        int nextAdapterCols = width >= 620 ? 2 : 1;
        if (adapterCols == nextAdapterCols) return;
        adapterCols = nextAdapterCols;
        if (lastSnap != null) rebuildAdapterTable();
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
        // HAPPY EYEBALLS CIERRA EL GRUPO "IPv6:" CON TEXTO FIJO: SU COLOR LLEVA EL VEREDICTO Y EL TOOLTIP LO DETALLA
        view.<FlowPane>node("signals").getChildren().addAll(dualV.pill().node, dualGlobalV.pill().node,
                dualGatewayV.pill().node, dualDnsV.pill().node, dualEgressV.pill().node, eyeV.pill().node);
        signal(dualGlobalV, "Global", null);
        signal(dualGatewayV, "Puerta de enlace", null);
        signal(dualDnsV, "DNS", null);
        signal(dualEgressV, "Egreso", null);
        updateVerdict(eyeV, State.NEUTRAL, "Happy Eyeballs", "Happy Eyeballs: Sin medir");
        Table eyeballs = table(EYE_COLS);
        eyeTable = eyeballs.rows();
        eyeTable.getChildren().add(hint("Sin datos"));
        view.<VBox>node("body").getChildren().add(eyeballs.node());
        return info(card(view.root(), I_GLOBE, "Doble pila / IPv6", null, null),
                "Salud de la IPv6: conexiones TCP y TLS por IPv4 e IPv6 (Happy Eyeballs), puerta de enlace, DNS y salida pública.");
    }

    // UN SOLO BLOQUE: CABECERA CON EL CONTEO DE CONECTADOS, SELECTOR DE DISPOSITIVO Y EL PANEL DEL ELEGIDO
    private VBox adaptersCard() {
        FxmlView view = new FxmlView("/ui/components/network-adapters.fxml");
        routeConflict = view.node("routeConflict");
        deviceProblem = view.node("deviceProblem");
        adaptersTable = view.node("adapters");
        adaptersTable.getChildren().add(hint("Sin inventario de adaptadores"));
        adapterSummary = styled("Adaptadores: sin inventario", "nx-sub");
        automaticTests = iconButton(I_REFRESH, "Volver a la selección automática de interfaz para las pruebas",
                () -> testAdapterAction.accept(null));
        automaticTests.setId("adapter-test-auto");
        show(automaticTests, false);
        adapterVisibility = iconButton(I_EYE_SLASH, "Mostrar adaptadores desconectados", () -> {
            showDisconnected = !showDisconnected;
            ((Label) adapterVisibility.getGraphic()).setText(showDisconnected ? I_EYE : I_EYE_SLASH);
            tip(adapterVisibility, showDisconnected ? "Ocultar adaptadores desconectados" : "Mostrar adaptadores desconectados");
            rebuildAdapterTable();
        });
        adapterVisibility.setId("adapter-visibility");
        return card(view.root(), I_NETWORK, "Conexión y adaptadores", adapterSummary, new HBox(6, automaticTests, adapterVisibility));
    }

    private VBox wifiCard() {
        FxmlView view = new FxmlView("/ui/components/network-wifi.fxml");
        wifiV = verdictRow();
        wifiV.value().setWrapText(true);
        wifiV.pill().node.setMaxWidth(Double.MAX_VALUE);
        // A TODO EL ANCHO Y CON TEXTO QUE SE PARTE, UNA CAPSULA SE DEFORMA: ESTE VEREDICTO USA ESQUINAS DE CAJA
        wifiV.pill().node.getStyleClass().add("nx-wide");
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
        return info(card(view.root(), I_WIFI, "Wi-Fi", null, null), "Radio, enlace, espectro y señal leídos de la caché WLAN de Windows.");
    }

    // ---- ACTUALIZACIONES ----

    /** Fusiona las señales de conexión de la LAN en el bloque del adaptador correspondiente. */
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
            lanDhcpText = "DHCP: -";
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
        lanDhcpText = dhcp != null && dhcp.attempted() && dhcp.error().isBlank() ? "DHCP: " + responders : "DHCP: -";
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
            if (a.ifIndex() != b.ifIndex() || a.level() != b.level() || a.nonUnicastLevel() != b.nonUnicastLevel()
                    || !Objects.equals(a.reason(), b.reason())) return false;
        }
        return true;
    }

    /** Actualiza la doble pila con su veredicto grueso, el fino de Happy Eyeballs y la tabla por ancla. */
    public void updateDualStack(DualStack.Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            updateVerdict(dualV, State.NEUTRAL, "Sin medir", "Doble pila sin medir");
            signal(dualGlobalV, "Global", null);
            signal(dualGatewayV, "Puerta de enlace", null);
            signal(dualDnsV, "DNS", null);
            signal(dualEgressV, "Egreso", null);
            updateVerdict(eyeV, State.NEUTRAL, "Happy Eyeballs", "Happy Eyeballs: Sin medir");
            eyeTable.getChildren().setAll(hint("Sin datos"));
            boxState(cardDual, State.NEUTRAL);
            notices.update("internet", "Internet", State.NEUTRAL, false, cardDual, "Sin medir");
            notices.update("ipv6", "IPv6", State.NEUTRAL, false, cardDual, "Sin medir");
            notices.update("dual-stack", "Doble pila", State.NEUTRAL, false, cardDual, "Sin medir");
            notices.update("eyeballs", "Happy Eyeballs", State.NEUTRAL, false, eyeV.pill().node, "Sin medir");
            return;
        }
        // INTERNET POR IPv4: BASTA UN CONNECT TCP:443. SIN NINGUNA PIERNA IPv4 RESUELTA FALLA EL DNS, NO LA SALIDA
        final boolean v4Resolved = eye != null && eye.races().stream().anyMatch(race -> race.v4() != null && race.v4().resolved());
        final boolean internetMeasured = eye != null && (eye.v4Ok() > 0 || v4Resolved);
        final State internet = !internetMeasured ? State.NEUTRAL : eye.v4Ok() > 0 ? State.GOOD : State.BAD;
        // IPv6: SIN DIRECCION GLOBAL LA RED NO LA OFRECE (NO APLICA, NUNCA ES ERROR). CON DIRECCION PERO SIN RUTA ESTA ROTA
        final boolean offered = ds.hasGlobalV6();
        final State ipv6 = !offered ? State.DISABLED : ds.hasV6Gateway() ? State.GOOD : State.BAD;
        final String ipv6Text = !offered ? "La red no ofrece IPv6" : ds.hasV6Gateway() ? "IPv6 global con ruta" : "IPv6 sin ruta por defecto";
        final State dualState = PathVerdict.dualStackState(ds.verdict());
        final Eyeballs.Verdict ev = ds.eye();
        final State eyeState = PathVerdict.eyeState(ev);
        final String eyeSummary = ev == null ? "Sin medir" : eyeText(ev);
        // EL MISMO ARBOL DE PRUEBAS DECIDE QUE PILDORAS QUEDAN EN GRIS: DOBLE PILA DEPENDE DE LA IPv6 Y HAPPY EYEBALLS ADEMAS
        // DE INTERNET POR IPv4
        final Map<Check, CheckStatus> local = Check.resolve(Map.of(
                Check.INTERNET, CheckStatus.of(Check.INTERNET, internet, internetMeasured, "Sin salida IPv4"),
                Check.IPV6, CheckStatus.of(Check.IPV6, ipv6, true, ipv6Text),
                Check.DUAL_STACK, CheckStatus.of(Check.DUAL_STACK, dualState, true, dualText(ds.verdict())),
                Check.EYEBALLS, CheckStatus.of(Check.EYEBALLS, eyeState, ev != null, eyeSummary)));
        final CheckStatus dualStatus = local.get(Check.DUAL_STACK), eyeStatus = local.get(Check.EYEBALLS);
        final String dualTip = "IPv6 global: " + yesNo(ds.hasGlobalV6()) + " · puerta de enlace IPv6: " + yesNo(ds.hasV6Gateway())
                + " · DNS IPv6: " + yesNo(ds.hasV6Dns()) + " · egreso IPv6: " + yesNo(ds.v6Egress());
        updateVerdict(dualV, dualStatus.blocked() ? State.DISABLED : dualState, dualText(ds.verdict()),
                dualStatus.blocked() ? dualStatus.summary() + " · " + dualTip : dualTip);
        if (offered) {
            signal(dualGlobalV, "Global", true);
            signal(dualGatewayV, "Puerta de enlace", ds.hasV6Gateway());
            signal(dualDnsV, "DNS", ds.hasV6Dns());
            signal(dualEgressV, "Egreso", ds.v6Egress());
        } else for (final VerdictRow line: List.of(dualGlobalV, dualGatewayV, dualDnsV, dualEgressV))
            updateVerdict(line, State.DISABLED, line.value().getText(), line.value().getText() + ": " + ipv6Text);
        updateVerdict(eyeV, eyeStatus.blocked() ? State.DISABLED : eyeState, "Happy Eyeballs", eyeStatus.blocked()
                ? "Happy Eyeballs: " + eyeStatus.summary()
                : "Happy Eyeballs: " + eyeSummary + "\n" + (eye != null ? "IPv4 " + Text.msOrDash(eye.v4AvgMs()) + " · IPv6 "
                        + Text.msOrDash(eye.v6AvgMs()) + " (IPv4 correctas: " + eye.v4Ok() + " · IPv6 correctas: " + eye.v6Ok()
                        + "/" + eye.v6Resolved() + ")" : "Sin reporte de Happy Eyeballs"));
        List<Node> rows = new ArrayList<>();
        if (eye != null) for (Eyeballs.Race race: eye.races())
            rows.add(columnRow(true, EYE_COLS, tip(colored(race.host(), SCALE_LABEL, Tone.TEXT), race.host()),
                    legCell(race.v4()), legCell(race.v6())));
        if (rows.isEmpty()) rows.add(hint("Sin carreras registradas"));
        eyeTable.getChildren().setAll(rows);
        // SIN IPv6 LA TARJETA QUEDA GRIS SALVO QUE LA SALIDA IPv4 FALLE. CON IPv6 PINTA EL PEOR DE SUS PRUEBAS
        boxState(cardDual, !offered ? (internet == State.BAD ? State.BAD : State.DISABLED) : internetMeasured
                ? State.worst(true, internet, ipv6, dualState, eyeState) : State.worst(true, ipv6, dualState, eyeState));
        notices.update("internet", "Internet", internet, internetMeasured, cardDual,
                !internetMeasured ? "Sin medir" : internet == State.GOOD ? "Salida IPv4 correcta" : "Sin salida IPv4");
        notices.update("ipv6", "IPv6", ipv6, true, cardDual, ipv6Text);
        notices.update("dual-stack", "Doble pila", dualState, true, cardDual, dualText(ds.verdict()));
        notices.update("eyeballs", "Happy Eyeballs", eyeState, ev != null, eyeV.pill().node, eyeSummary);
    }

    // CELDA DE PIERNA (RECONSTRUIDA, NO CONMUTADA): GLIFO DE FORMA + TEXTO, AMBOS CON COLOR DE ESTADO
    private static HBox legCell(Eyeballs.Leg l) {
        State st = PathVerdict.legState(l);
        Label t = styled(l == null || !l.resolved() ? "-" : l.connected() ? l.connectMs() + " ms" : "Sin conexión", "nx-cell");
        tint(t, st);
        HBox h = new HBox(5, icon(stateGlyph(st), 18, Tone.of(st)), t);
        h.setAlignment(Pos.CENTER_LEFT);
        return tip(h, PathVerdict.legText(l));
    }

    /** Actualiza la MTU de ruta, donde null es sin medir y UNKNOWN es no disponible. */
    public void updatePmtu(Pmtu.PathMtu pm, int mtuV4) {
        pmtuState = pm == null ? State.NEUTRAL : PathVerdict.pmtuState(pm, mtuV4);
        updateAdaptersState();
        notices.update("pmtu", "MTU de ruta", pmtuState, pm != null && !Pmtu.UNKNOWN.equals(pm.verdict()), cardAdapters);
    }

    /** Actualiza la caché PMTU del kernel por IP, distinta de la MTU del adaptador. */
    public void updatePathMtus(Iphlp.PathSnapshot snapshot) {
        pathMtus = snapshot == null ? new Iphlp.PathSnapshot(false, List.of()) : snapshot;
        rebuildAdapterTable();
    }

    /** Actualiza el NIC primario con sus tasas de error, los dispositivos y el año del driver, y reconstruye la tabla. */
    public void updateNic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long stamp) {
        lastHealth = primary;
        lastDevices = devices;
        rebuildAdapterTable();
    }

    /** Actualiza la identidad pública asociada al adaptador. */
    public void updateIdentity(PublicIdentity identity, String guid, String v6Guid) {
        String nextGuid = guid == null ? "" : guid;
        if (!identityGuid.isBlank() && !identityGuid.equalsIgnoreCase(nextGuid)) cgnatReasons.clear();
        this.identity = identity;
        identityGuid = nextGuid;
        identityV6Guid = v6Guid == null ? "" : v6Guid;
        rebuildAdapterTable();
    }

    /** Agrega un criterio CGNAT cumplido. */
    public void cgnat(TopologyUpstream.CgnatCriterion reason) {
        if (reason != null) cgnatReasons.add(reason);
        rebuildAdapterTable();
    }

    /** Actualiza la etiqueta del ASN de salida. */
    public void updateEgressAsn(String label) {
        egressAsn = label == null ? "" : label;
        rebuildAdapterTable();
    }

    /** Actualiza los proveedores públicos por IP. */
    public void updatePublicProviders(Map<Ip, Asn> providers) {
        Map<Ip, Asn> normalized = new LinkedHashMap<>(providers == null ? Map.of() : publicProviders);
        if (providers != null) providers.forEach((ip, provider) -> {
            if (ip != null && provider != null) normalized.put(ip.identity(), provider);
        });
        publicProviders = Map.copyOf(normalized);
        rebuildAdapterTable();
    }

    /** Actualiza el proxy del sistema, que es global y activa la píldora VPN y proxy de todos los adaptadores. */
    public void updateProxy(ProxyConfig.ProxyState state) {
        if (Objects.equals(proxy, state)) return;
        proxy = state;
        rebuildAdapterTable();
    }

    /** Actualiza el Wi-Fi con su resumen en vivo y tres vistas que conservan la pestaña y el BSSID seleccionados. */
    public void updateWifi(WifiState w, long stamp) {
        if (stamp < lastWifiAt) return;
        lastWifiAt = stamp;
        lastWifi = w;
        wifiPoints = w == null || !w.present() ? List.of() : w.accessPoints();
        refreshWifiChoices(w);
        if (w == null || !w.present()) {
            // UN EQUIPO SOLO CABLEADO NO TIENE WI-FI QUE PROBAR: LA TARJETA QUEDA GRIS, NUNCA COMO ERROR
            final State absent = w == null ? State.NEUTRAL : State.DISABLED;
            updateVerdict(wifiV, absent, w == null ? "Sin datos" : "No disponible", "No hay interfaz WLAN presente");
            renderWifiPage();
            boxState(cardWifi, absent);
            notices.update("wifi", "Wi-Fi", absent, w != null, cardWifi, w == null ? "Sin medir" : "Sin adaptador Wi-Fi");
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
        notices.update("wifi", "Congestión Wi-Fi", congestion, true, cardWifi, !w.connected() || w.link() == null ? "Sin asociar"
                : congestion == State.GOOD ? "Canal sin congestión" : "Canal congestionado");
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
        if (lastWifi == null || !lastWifi.present()) return hint("Sin datos");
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
        if (lastWifi == null || !lastWifi.present()) return hint("Sin datos");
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
                ? "-" : String.join("/", band.channels().stream().map(String::valueOf).toList()))).toList()));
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

    /** Actualiza los adaptadores, los túneles RAS, las rutas por defecto y el aviso de conflicto multi-gateway. */
    public void updateRoutes(Adapter.Snapshot snap, List<Iphlp.IfStats> ifStats, List<Ras.Connection> tunnels, long stamp) {
        if (stamp < lastHeaderAt) return;
        lastHeaderAt = stamp;
        lastSnap = snap;
        lastIfStats = ifStats;
        lastTunnels = tunnels == null ? List.of() : tunnels;
        if (snap == null) {
            adapterSummary.setText("Adaptadores: sin inventario");
            show(routeConflict, false);
            show(deviceProblem, false);
            adaptersTable.getChildren().setAll(hint("Sin inventario de adaptadores"));
            routesState = State.NEUTRAL;
            updateAdaptersState();
            notices.update("routes", "Rutas por defecto", State.NEUTRAL, false, cardAdapters);
            return;
        }
        boolean conflict = snap.defaultRouteConflictV4();
        routeConflict.setText(conflict ? "Conflicto: varias puertas de enlace IPv4 con la misma métrica. Windows no puede elegir una" : "");
        show(routeConflict, conflict);
        boolean hasDefault = AdapterFacts.owner(snap, ifStats, false) != null || AdapterFacts.owner(snap, ifStats, true) != null;
        routesState = conflict || !hasDefault ? State.BAD : State.GOOD;
        updateAdaptersState();
        notices.update("routes", "Ruta por defecto", routesState, true, cardAdapters);
        rebuildAdapterTable();
    }

    // FUSIONA LA ULTIMA FOTO DE RED CON HARDWARE, TUNELES Y ANOMALIAS. LA CLAVE guid|ifIndex IDENTIFICA LA FILA ENTRE REFRESCOS
    private void rebuildAdapterTable() {
        if (lastSnap == null) return;
        egressV4 = AdapterFacts.effective(lastSnap, lastIfStats, false);
        egressV6 = AdapterFacts.effective(lastSnap, lastIfStats, true);
        adapterContext = new AdapterContext(identity, identityGuid, identityV6Guid,
                egressAsn, publicProviders, Set.copyOf(cgnatReasons),
                networkSnapshot.adapters().stream().flatMap(adapter -> adapter.wanPaths().stream()).toList(),
                lanDhcpState, lanDhcpText, lanDhcpTip, lastLan == null ? null : lastLan.conflictLevel(),
                lastLan == null ? "" : lastLan.conflictReason(), adapterCols, proxy, egressV4, egressV6, pathMtus);
        Map<String, AdapterHeaderModel.Row> rows = new LinkedHashMap<>();
        Set<String> online = new HashSet<>();
        List<NicHardware.NicDevice> bound = new ArrayList<>();
        for (AdapterHeaderModel.Row row: AdapterHeaderModel.map(lastSnap, lastIfStats, lastDevices, lastLan, lastHealth, lastTunnels)) {
            NicHardware.NicDevice dev = row.health().device();
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            String key = row.health().nic().guid() + "|" + row.health().nic().ifIndex();
            rows.put(key, row);
            // CONECTADO: MEDIO CONECTADO O INTERFAZ ACTIVA, SALVO QUE LOS CONTADORES DIGAN QUE EL MEDIO SE DESCONECTO
            Iphlp.IfStats stats = row.health().stats();
            if ((stats == null || !stats.disconnected()) && (row.health().nic().up() || stats != null && stats.connected()))
                online.add(key);
        }
        rowsByKey = rows;
        adapterSummary.setText("Adaptadores: " + online.size() + " de " + rows.size() + " conectados");
        adapterRows.keySet().retainAll(rows.keySet());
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
        if (rows.isEmpty()) {
            adapterSelector = null;
            selectorKeys = List.of();
            adaptersTable.getChildren().setAll(hint("Sin adaptadores"));
            return;
        }
        // EL SELECTOR SOLO SE RECREA SI CAMBIAN LAS CLAVES. LA SELECCION SIGUE A SU CLAVE O VUELVE A LA PRIMERA (SALIDA IPv4)
        List<String> keys = rows.keySet().stream().filter(key -> showDisconnected || online.isEmpty()
                || online.contains(key) || rows.get(key).owns(testAdapterGuid)).toList();
        boolean marked = showDisconnected || keys.stream().anyMatch(key -> !online.contains(key));
        if (!keys.equals(selectorKeys)) {
            String kept = adapterSelector == null ? null : adapterSelector.value();
            selectorKeys = keys;
            adapterSelector = segmented(keys, key -> Text.dash(rows.get(key).health().nic().friendly()), null,
                    keys.stream().filter(key -> key.equals(kept)).findFirst().orElse(keys.getFirst()), key -> showAdapter());
            adapterSelector.node().setId("adapter-selector");
        }
        show(adapterSelector.node(), selectorKeys.size() > 1);
        // LOS MARCADORES SOLO APARECEN AL MOSTRAR DESCONECTADOS. SE REFRESCAN AUN SI LAS CLAVES NO CAMBIAN
        for (String key: selectorKeys) {
            ToggleButton option = adapterSelector.button(key);
            String name = Text.dash(rows.get(key).health().nic().friendly());
            boolean on = online.contains(key);
            option.setText(name);
            tip(option, name + (marked ? on ? " · conectado" : " · desconectado" : ""));
            if (!marked) option.setGraphic(null);
            else if (option.getGraphic() == null) {
                Circle thumb = new Circle(4);
                thumb.getStyleClass().add("nx-seg-thumb");
                option.setGraphic(thumb);
            }
            if (option.getGraphic() == null) continue;
            List<String> thumb = option.getGraphic().getStyleClass();
            String wanted = on ? "nx-seg-thumb-on" : "nx-seg-thumb-off";
            if (!thumb.contains(wanted)) {
                thumb.removeAll(List.of("nx-seg-thumb-on", "nx-seg-thumb-off"));
                thumb.add(wanted);
            }
        }
        showAdapter();
    }

    // MUESTRA SOLO EL PANEL ELEGIDO. LO RECREA SI CAMBIO LO QUE MUESTRA Y REFRESCA EN SITIO LOS PAQUETES ACUMULADOS
    private void showAdapter() {
        String key = adapterSelector.value();
        AdapterHeaderModel.Row row = rowsByKey.get(key);
        AdapterRowView view = adapterRows.get(key);
        if (view == null || !view.context().equals(adapterContext) || !sameAdapterDisplay(view.data(), row)) {
            view = adapterRow(row, key);
        } else if (!view.data().equals(row)) {
            view.unicast().getChildren().set(1, unicastCell(row));
            view = new AdapterRowView(row, adapterContext, view.node(), view.unicast());
        }
        adapterRows.put(key, view);
        List<Node> shown = List.of(adapterSelector.node(), view.node());
        if (!adaptersTable.getChildren().equals(shown)) adaptersTable.getChildren().setAll(shown);
        updateTestAdapter(testAdapterGuid);
    }

    // SOLO CAMBIOS VISIBLES INVALIDAN EL PANEL: LOS OCTETOS NO SE MUESTRAN Y LOS PAQUETES UNICAST SE REFRESCAN EN SITIO.
    private static boolean sameAdapterDisplay(AdapterHeaderModel.Row previous, AdapterHeaderModel.Row next) {
        SystemInfo.NicHealth was = previous.health(), now = next.health();
        if (!Objects.equals(was.nic(), now.nic()) || !Objects.equals(was.device(), now.device())
                || was.inErrorsPerSec() != now.inErrorsPerSec() || was.outErrorsPerSec() != now.outErrorsPerSec()
                || was.inDiscardsPerSec() != now.inDiscardsPerSec() || was.outDiscardsPerSec() != now.outDiscardsPerSec()
                || !Objects.equals(previous.access(), next.access()) || !previous.conflicts().equals(next.conflicts())
                || !previous.routes().equals(next.routes()) || previous.category() != next.category()
                || previous.effectiveV4() != next.effectiveV4() || previous.effectiveV6() != next.effectiveV6()
                || !previous.tunnels().equals(next.tunnels())) return false;
        LanAnomalies.Traffic first = previous.traffic(), second = next.traffic();
        if (first == null != (second == null)) return false;
        if (first != null && (first.level() != second.level() || first.nonUnicastLevel() != second.nonUnicastLevel()
                || !Objects.equals(first.reason(), second.reason()))) return false;
        Iphlp.IfStats before = was.stats(), after = now.stats();
        if (before == null || after == null) return before == after;
        return before.mediaConnectState() == after.mediaConnectState() && before.txSpeed() == after.txSpeed()
                && before.rxSpeed() == after.rxSpeed() && before.inErrors() == after.inErrors()
                && before.outErrors() == after.outErrors() && before.inDiscards() == after.inDiscards()
                && before.outDiscards() == after.outDiscards();
    }

    // UN PANEL POR ADAPTADOR CON DOS DIVISIONES (ADAPTADOR E IP). LOS TUNELES EMBEBIDOS SUMAN SUS IP, DEGRADAN LA MTU
    // Y, SI LLEVAN LA SALIDA, SOBRESCRIBEN PUERTAS DE ENLACE Y RUTAS. MEDIO, BUS, ENLACE Y CONTADORES SON DEL PORTADOR
    private AdapterRowView adapterRow(AdapterHeaderModel.Row row, String key) {
        FxmlView view = new FxmlView("/ui/components/adapter-panel.fxml");
        Adapter n = row.health().nic();
        String name = Text.dash(n.friendly());
        NicHardware.NicDevice dev = row.health().device();
        Iphlp.IfStats st = row.health().stats();
        int media = st != null ? st.mediaConnectState() : -1;
        State mediaState = st == null ? n.up() ? State.GOOD : State.NEUTRAL : PathVerdict.mediaState(media);
        String mediaText = media == 1 ? "Conectado" : n.up() ? "Activo" : "Desconectado";
        String bus = dev != null && !dev.busType().isBlank() ? dev.busType() : "-";
        Adapter tunnelV4 = egressTunnel(row, false), tunnelV6 = egressTunnel(row, true);
        Adapter ownerV4 = tunnelV4 == null ? n : tunnelV4, ownerV6 = tunnelV6 == null ? n : tunnelV6;
        boolean identityOwner = row.effectiveV4() && row.owns(identityGuid);
        Map<Ip, AssignedIp> publicAddresses = publicAddresses(row, identityOwner);
        Map<String, List<Ip>> providerAddresses = new LinkedHashMap<>();
        for (Ip ip: publicAddresses.keySet())
            providerAddresses.computeIfAbsent(providerText(ip), ignored -> new ArrayList<>()).add(ip);
        VBox providers = new VBox(3);
        for (Map.Entry<String, List<Ip>> entry: providerAddresses.entrySet()) {
            String provider = entry.getKey();
            List<String> ips = entry.getValue().stream().map(Ip::text).toList();
            // EL ASN SOLO VIVE EN EL TOOLTIP, JUNTO A CADA IP DEL PROVEEDOR
            StringBuilder detail = new StringBuilder();
            for (Ip ip: entry.getValue()) detail.append(ip.text()).append(asnSuffix(ip)).append('\n');
            detail.append("ISP: ").append(provider);
            if (identityOwner && identity != null && identity.publicV4() != null && ips.contains(identity.publicV4().text()))
                detail.append('\n').append(identity.source().isBlank() ? "Origen sin datos" : "vía " + identity.source())
                        .append(egressAsn.isBlank() ? "" : " · salida " + egressAsn);
            HBox line = valueLine(provider, null, detail.toString(), Tone.SOFT, null);
            line.getStyleClass().add("nx-provider-row");
            line.setUserData(ips);
            line.setAccessibleText("ISP de " + String.join(", ", ips) + ": " + provider);
            ((Label) line.getChildren().getLast()).setWrapText(true);
            providers.getChildren().add(line);
        }
        if (providers.getChildren().isEmpty()) providers.getChildren().add(valueLine(row.effectiveV4() || row.effectiveV6()
                ? "Detectando ISP…" : "Sin IP pública observada", null, null, Tone.SUBTLE, null));
        String identityText = name + " - Bus " + bus + " | " + linkSpeed(row);
        HBox identityLine = valueLine(identityText, null, identityText, Tone.TEXT, null);
        String glyph = switch (row.category()) {
            case WIFI -> I_WIFI;
            case ETHERNET -> I_NETWORK;
            case BLUETOOTH -> I_BLUETOOTH;
            default -> I_STREAM;
        };
        identityLine.getChildren().addFirst(icon(glyph, 16, Tone.ACCENT));
        view.<VBox>node("identity").getChildren().addFirst(identityLine);
        // EL TUNEL VIAJA DENTRO DEL PORTADOR: CADA FAMILIA MUESTRA LA MENOR MTU Y EL TOOLTIP NOMBRA AL TUNEL QUE LA DEGRADA
        int mtuV4 = n.mtuV4(), mtuV6 = n.mtuV6();
        List<String> degraded = new ArrayList<>();
        for (Adapter tunnel: row.tunnels()) {
            if (tunnel.mtuV4() > 0 && (mtuV4 <= 0 || tunnel.mtuV4() < mtuV4)) mtuV4 = tunnel.mtuV4();
            if (tunnel.mtuV6() > 0 && (mtuV6 <= 0 || tunnel.mtuV6() < mtuV6)) mtuV6 = tunnel.mtuV6();
            if (n.mtuV4() > 0 && tunnel.mtuV4() > 0 && tunnel.mtuV4() < n.mtuV4()) degraded.add("MTU degradada por "
                    + Text.dash(tunnel.friendly()) + ": " + n.mtuV4() + " → " + tunnel.mtuV4() + " (IPv4)");
            if (n.mtuV6() > 0 && tunnel.mtuV6() > 0 && tunnel.mtuV6() < n.mtuV6()) degraded.add("MTU degradada por "
                    + Text.dash(tunnel.friendly()) + ": " + n.mtuV6() + " → " + tunnel.mtuV6() + " (IPv6)");
        }
        String mtuText = "IPv4 " + mtu(mtuV4) + " / IPv6 " + mtu(mtuV6);
        Node[] values = {n.mac() == null ? valueLine("-", null, "Sin MAC de 48 bits", Tone.SUBTLE, null)
                : valueLine(n.mac().text(), n.mac().text(), null, Tone.SOFT, null), providers,
                valueLine(mtuText, null, degraded.isEmpty() ? mtuText : mtuText + "\n" + String.join("\n", degraded), Tone.SOFT, null),
                counterCell(row.health(), true), counterCell(row.health(), false), unicastCell(row),
                new VBox(4, pairValue("IPv4", Objects.toString(ownerV4.gatewayV4(), ""), "No existe puerta de enlace IPv4",
                        tunnelV4 == null ? null : Objects.toString(n.gatewayV4(), "")),
                        pairValue("IPv6", Objects.toString(ownerV6.gatewayV6(), ""), "No existe puerta de enlace IPv6",
                                tunnelV6 == null ? null : Objects.toString(n.gatewayV6(), ""))),
                new VBox(4, pairValue("IPv4", routeText(ownRoute(row.routes(), ownerV4, false), ownerV4.ipv4Metric()),
                        "No existe ruta por defecto IPv4", tunnelV4 == null ? null : routeText(ownRoute(row.routes(), n, false), n.ipv4Metric())),
                        pairValue("IPv6", routeText(ownRoute(row.routes(), ownerV6, true), ownerV6.ipv6Metric()),
                                "No existe ruta por defecto IPv6", tunnelV6 == null ? null : routeText(ownRoute(row.routes(), n, true), n.ipv6Metric())))};
        String[] fields = {"mac", "isp", "mtu", "errors", "discards", "unicast", "gateways", "routes"};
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

        // ESTADO: CADA PILDORA ABRE SU DETALLE CON LA FILA VIGENTE DE ESTA CLAVE (EL PANEL SE REUTILIZA ENTRE MUESTRAS).
        // LAS CUATRO VAN EN SU PROPIA TIRA AL PIE DE LA DIVISION Y ENVUELVEN SEGUN EL ANCHO DISPONIBLE.
        boolean routed = row.effectiveV4() || row.effectiveV6();
        String role = routed ? "Windows prefiere este adaptador para al menos una familia"
                : n.up() ? "Otro adaptador ya cumple el rol de ruta predeterminada" : "El adaptador no está operativo";
        FlowPane status = view.node("status");
        // LA REJILLA MIDE LA DIVISION CON prefHeight(-1) Y LA TIRA ESTIMARIA SUS FILAS A 400 px. EL PANEL NUEVO HEREDA EL
        // ANCHO DEL ANTERIOR PARA QUE SU PRIMER PULSO MIDA LO MISMO Y LA TARJETA NO CREZCA Y SE ENCOJA UN FRAME
        if (this.statusWrap > 0) status.setPrefWrapLength(this.statusWrap);
        status.widthProperty().addListener((observable, before, width) -> {
            if (width.doubleValue() <= 0) return;
            this.statusWrap = width.doubleValue();
            if (Math.abs(status.getPrefWrapLength() - width.doubleValue()) > 0.5) status.setPrefWrapLength(width.doubleValue());
        });
        status.getChildren().add(detailPill("adapter-link", routed ? mediaState : State.NEUTRAL,
                routed ? mediaText : mediaText + " · secundario", role
                        + "\nEste estado describe la ruta automática de Windows. El botón de pruebas selecciona su interfaz de salida.",
                () -> detailAction.accept(new Detail(I_NETWORK, "Conexión · " + name, null,
                        linkDetail(rowsByKey.getOrDefault(key, row)), 620, 480))));
        boolean ownTunnel = row.category() == Adapter.Category.TUNNEL && (n.up() || routed);
        List<String> vpnTip = new ArrayList<>();
        for (Adapter tunnel: row.tunnels()) vpnTip.add("Túnel " + Text.dash(tunnel.friendly()) + " sobre este adaptador");
        if (ownTunnel) vpnTip.add("Interfaz VPN/túnel " + (n.up() ? "activa" : "desconectada")
                + "; las direcciones y salidas se atribuyen a esta conexión");
        if (proxy != null) for (ProxyConfig.Proxy config: proxy.configs())
            if (config.enabled()) vpnTip.add("Proxy del sistema " + config.source() + " → " + Text.dash(config.server()));
        boolean vpn = !vpnTip.isEmpty();
        if (!vpn) vpnTip.add(proxy == null ? "Sin túneles. El proxy del sistema aún no se mide"
                : routed ? "La salida a Internet no usa túneles ni proxy del sistema" : "Sin túneles ni proxy del sistema");
        boolean dhcpMeasurable = lanApplicable(row) && row.effectiveV4();
        // CONFLICTOS: SIN MEDIR O FUERA DE ETHERNET/WI-FI QUEDA NEUTRAL. MEDIDO VALE EL PEOR NIVEL O VERDE SIN EVIDENCIA
        State conflictState = State.NEUTRAL;
        String conflictCount = "-", conflictTip;
        if (!lanApplicable(row)) conflictTip = "El monitoreo LAN no se ejecuta sobre este tipo de interfaz";
        else if (row.conflicts().isEmpty() && (lastLan == null || lastLan.conflictLevel() == LanAnomalies.Level.UNKNOWN))
            conflictTip = lastLan == null ? "Conflictos IP sin medir" : Text.dash(lastLan.conflictReason());
        else {
            conflictCount = Integer.toString(row.conflicts().size());
            conflictState = State.GOOD;
            List<String> lines = new ArrayList<>();
            for (LanAnomalies.IpConflict conflict: row.conflicts()) {
                conflictState = State.worst(false, conflictState, levelState(conflict.level()));
                lines.add(conflict.ip().text() + " · " + (conflict.macs().isEmpty() ? "sin MAC"
                        : String.join(" / ", conflict.macs().stream().map(Mac::text).toList())) + " · " + Text.dash(conflict.evidence()));
            }
            conflictTip = lines.isEmpty() ? "Sin evidencia DAD, ARP o TCPIP 4199 en este adaptador" : String.join("\n", lines);
        }
        status.getChildren().addAll(
                detailPill("adapter-vpn", vpn ? State.AMBER : routed && proxy != null ? State.GOOD : State.NEUTRAL,
                        "VPN / Proxy: " + (vpn ? "Activo" : "No"), String.join("\n", vpnTip),
                        () -> detailAction.accept(new Detail(I_NETWORK, "VPN y proxy · " + name, null,
                                vpnDetail(rowsByKey.getOrDefault(key, row)), 620, 480))),
                detailPill("adapter-dhcp", dhcpMeasurable ? lanDhcpState : State.NEUTRAL, dhcpMeasurable ? lanDhcpText : "DHCP: -",
                        dhcpTip(row), () -> detailAction.accept(new Detail(I_NETWORK, "Auditoría DHCP · " + name,
                                null, dhcpDetail(rowsByKey.getOrDefault(key, row)), 620, 480))),
                detailPill("adapter-conflicts", conflictState, "Conflictos IP / DAD / ARP: " + conflictCount, conflictTip,
                        () -> detailAction.accept(new Detail(I_NETWORK, "Conflictos IP / DAD / ARP · " + name,
                                null, conflictDetail(rowsByKey.getOrDefault(key, row)), 620, 480))));

        Button edit = iconButton(I_EDIT, "Editar IP, puerta de enlace, DNS y opciones IPv6 de " + name, () -> ipEditAction.accept(n));
        edit.setId("adapter-edit-ip");
        Button settings = iconButton(I_SETTING, "Ajustes del adaptador " + name, () -> adapterSettingsAction.accept(n));
        settings.setId("adapter-driver-settings");
        settings.setUserData(n);
        Button report = iconButton(I_STREAM, "Informe del adaptador " + name, () -> adapterReportAction.accept(n));
        report.setId("adapter-driver-report");
        report.setUserData(n);
        ToggleButton egress = iconToggleButton(I_NETWORK, "Usar " + name + " como interfaz de salida de las pruebas");
        egress.setId("adapter-test-egress");
        egress.setUserData(n);
        egress.setOnAction(event -> testAdapterAction.accept(egress.isSelected() ? n : null));
        view.<HBox>node("actions").getChildren().addAll(egress, settings, report);
        view.<HBox>node("addressHeader").getChildren().add(edit);
        view.<VBox>node("addressMetric").getChildren().add(addresses(row, identityOwner, publicAddresses));
        // DOS COLUMNAS IGUALES O UNA SOLA COLUMNA CON AMBAS DIVISIONES APILADAS
        GridPane panel = view.root();
        Node[] metrics = {view.node("identityMetric"), view.node("addressMetric")};
        applyGridColumns(panel, adapterCols);
        for (int i = 0; i < metrics.length; i++)
            panel.add(metrics[i], i % adapterCols, i / adapterCols);
        return new AdapterRowView(row, adapterContext, panel, view.node("unicast"));
    }

    // DETALLE DE LA CONEXION: IDENTIDAD, ROL, TUNELES, PUERTAS Y RUTAS (CON LAS DEL PORTADOR) Y LA VALIDACION WAN
    private Region linkDetail(AdapterHeaderModel.Row row) {
        Adapter n = row.health().nic();
        Iphlp.IfStats st = row.health().stats();
        NicHardware.NicDevice dev = row.health().device();
        int media = st == null ? -1 : st.mediaConnectState();
        boolean routed = row.effectiveV4() || row.effectiveV6();
        List<Node> body = new ArrayList<>(List.of(styled("Identidad", "nx-table-head"),
                detailRow("Nombre", n.friendly(), false),
                detailRow("Descripción", n.description(), false),
                detailRow("GUID", n.guid(), true),
                detailRow("Índice", "IPv4 " + n.ifIndex() + " · IPv6 " + (n.ipv6IfIndex() > 0 ? n.ipv6IfIndex() : "-"), false),
                detailRow("MAC", n.mac() == null ? "Sin MAC de 48 bits" : n.mac().text(), n.mac() != null),
                detailRow("Bus", dev == null ? "" : dev.busType(), false),
                detailRow("Velocidad", linkSpeed(row), false),
                detailRow("Medio", media == 1 ? "Conectado" : media == 2 ? "Desconectado" : "Sin dato del medio", false),
                detailRow("Estado operativo", st == null ? n.up() ? "Activo" : "Inactivo" : switch (st.operStatus()) {
                    case 1 -> "Operativo";
                    case 2 -> "Inactivo";
                    case 3 -> "En prueba";
                    case 5 -> "En espera";
                    case 6 -> "No presente";
                    case 7 -> "Capa inferior caída";
                    default -> "Desconocido";
                }, false),
                styled("Rol en Windows", "nx-table-head"),
                detailText((routed ? "Windows prefiere este adaptador para al menos una familia"
                        : n.up() ? "Otro adaptador ya cumple el rol de ruta predeterminada" : "El adaptador no está operativo")
                        + ". El botón de pruebas elige aparte la interfaz de salida.")));
        for (Adapter tunnel: row.tunnels()) body.addAll(tunnelRows(tunnel));

        body.add(styled("Puertas de enlace y rutas", "nx-table-head"));
        for (boolean v6: new boolean[]{false, true}) {
            String family = v6 ? "IPv6" : "IPv4";
            Adapter tunnel = egressTunnel(row, v6), owner = tunnel == null ? n : tunnel;
            body.add(detailRow("Puerta " + family, Objects.toString(v6 ? owner.gatewayV6() : owner.gatewayV4(), ""), true));
            if (tunnel != null) body.add(detailRow("Portador " + family, Objects.toString(v6 ? n.gatewayV6() : n.gatewayV4(), ""), true));
        }
        for (Route route: row.routes()) {
            Adapter owner = row.adapters().stream().filter(adapter -> adapter.index(route.v6()) == route.ifIndex()).findFirst().orElse(n);
            body.add(detailRow(route.destination().text(), routeText(route, route.v6() ? owner.ipv6Metric() : owner.ipv4Metric())
                    + " · " + Text.dash(owner.friendly()), false));
        }
        if (row.routes().isEmpty()) body.add(detailText("Sin rutas a Internet en este adaptador"));

        // VALIDACION WAN DE LA SALIDA IPv4 (EL TUNEL EFECTIVO O EL PORTADOR): IP PUBLICAS, RUTAS PRIVADAS Y COBERTURA DE LA RONDA
        body.add(styled("Validación WAN", "nx-table-head"));
        Adapter tunnelV4 = egressTunnel(row, false), wanOwner = tunnelV4 == null ? n : tunnelV4;
        WanPath path = wanPath(row);
        boolean halves = row.routes().stream().anyMatch(route -> !route.v6() && route.ifIndex() == wanOwner.ifIndex()
                && route.destination().length() == 1);
        boolean eligible = wanOwner.up() && (st == null || !st.disconnected()) && !wanOwner.unicastV4().isEmpty()
                && (!wanOwner.defaultV4Disabled() || halves) && row.routes().stream().anyMatch(route -> !route.v6());
        String summary;
        if (wanOwner.defaultV4Disabled() && !halves) summary = "Salida restringida: Windows deshabilitó las rutas IPv4 "
                + "predeterminadas de esta interfaz. No es posible validar una salida directa mientras siga esa restricción";
        else if (!eligible) summary = "No aplica: requiere una conexión activa con dirección y ruta IPv4 a Internet";
        else if (path == null) summary = "Comprobando: el validador WAN aún no mide esta conexión";
        else {
            int publics = path.publics().size();
            long branches = path.wans().stream().map(Wan::branchId).filter(id -> !id.isEmpty()).distinct().count();
            summary = publics == 0 ? path.sufficient() ? "No observado" : "Inconcluso"
                    : publics + (publics == 1 ? " IP pública" : " IP públicas")
                      + (branches == 0 ? "" : " · " + branches + (branches == 1 ? " ruta privada" : " rutas privadas"))
                      + (path.multipleEgress() ? " · salida múltiple" : "");
        }
        body.add(detailRow("Resumen", summary, false));
        if (path != null) {
            body.add(detailRow("Origen", Objects.toString(path.connection().source(), ""), true));
            int index = 1;
            for (Wan wan: path.wans()) body.add(detailRow("WAN " + index++, (wan.hop() == null ? "Ruta privada no observada"
                    : "Ruta privada " + wan.hop().text()) + " → " + wan.publicIp() + " · " + wan.flows() + " flujos · validada "
                    + Text.human(wan.validatedAt()), false));
            if (path.wans().isEmpty()) body.add(detailText("Sin IP públicas validadas"));
            body.add(detailRow("Última ronda", path.answered() + "/" + path.attempted() + " flujos estables · "
                    + path.destinations() + " destinos STUN", false));
            body.add(detailText("Cada IP pública se valida con el mismo flujo UDP antes y después de trazar su ruta.\n"
                    + "Varias IP públicas sugieren reparto WAN o un grupo NAT/CGNAT.\n"
                    + "Una sola IP no descarta otras WAN ocultas por afinidad o respaldo inactivo."));
        }
        return detailBody(body);
    }

    // DETALLE VPN / PROXY: LOS TUNELES DEL ADAPTADOR Y CADA ORIGEN DE PROXY DEL SISTEMA CON WPAD Y EL SONDEO DEL PAC
    private Region vpnDetail(AdapterHeaderModel.Row row) {
        List<Node> body = new ArrayList<>();
        List<Adapter> tunnels = row.category() == Adapter.Category.TUNNEL ? row.adapters() : row.tunnels();
        for (Adapter tunnel: tunnels) body.addAll(tunnelRows(tunnel));
        if (tunnels.isEmpty()) body.addAll(List.of(styled("Túneles", "nx-table-head"),
                detailText("Ninguna VPN ni túnel con salida a Internet viaja sobre este adaptador")));
        if (proxy == null) body.addAll(List.of(styled("Proxy del sistema", "nx-table-head"), detailText("Proxy del sistema sin medir")));
        else {
            for (ProxyConfig.Proxy config: proxy.configs()) body.addAll(List.of(styled("Proxy " + config.source(), "nx-table-head"),
                    detailRow("Estado", config.enabled() ? "Activo" : "Directo (sin proxy)", false),
                    detailRow("Servidor", config.server(), true),
                    detailRow("Excepciones", config.bypass(), false),
                    detailRow("PAC", config.pacUrl(), true),
                    detailRow("WPAD", config.autoDetect() ? "Detección automática activa" : "Detección automática inactiva", false)));
            body.addAll(List.of(styled("WPAD y PAC", "nx-table-head"),
                    detailRow("Resolución", proxy.wpadResolves() ? "wpad resuelve en esta red: quien lo conteste puede imponer un proxy"
                            : "wpad no resuelve en esta red", false),
                    detailRow("Sondeo PAC", proxy.pacProbe(), false)));
        }
        return detailBody(body);
    }

    // DETALLE DHCP: LA AUDITORIA DHCPINFORM CON CADA RESPONDEDOR, EL CONFLICTO DE IDENTIDAD Y LA DIVERGENCIA DE CONFIGURACIONES
    private Region dhcpDetail(AdapterHeaderModel.Row row) {
        LanAnomalies.DhcpScan dhcp = lastLan == null ? null : lastLan.dhcp();
        List<Node> body = new ArrayList<>(List.of(styled("Auditoría", "nx-table-head"), detailText(dhcpTip(row))));
        if (dhcp != null) {
            body.addAll(List.of(detailRow("Intentada", dhcp.attempted() ? "Sí" : "No", false),
                    detailRow("Error", dhcp.error(), false),
                    detailRow("Medida", dhcp.at() > 0 ? Text.human(dhcp.at()) : "", false),
                    detailRow("Respondedores", Integer.toString(dhcp.servers().size()), false),
                    detailRow("Identidad", dhcp.identityConflict() ? "Un identificador de servidor respondió con configuraciones incompatibles"
                            : "Sin conflicto de identificador", false),
                    detailRow("Divergencia", DhcpProbe.divergent(dhcp) ? "Máscara, puerta de enlace, DNS, dominio, rutas o WPAD difieren entre respuestas"
                            : dhcp.servers().size() > 1 ? "Todas las respuestas anuncian la misma configuración" : "Sin respuestas que comparar", false)));
            for (LanAnomalies.DhcpServer server: dhcp.servers()) body.addAll(List.of(
                    styled("Servidor " + Objects.toString(server.serverId(), "sin identificador"), "nx-table-head"),
                    detailRow("Identificador", Objects.toString(server.serverId(), ""), true),
                    detailRow("Origen", Objects.toString(server.source(), ""), true),
                    detailRow("IP ofrecida", Objects.toString(server.offeredIp(), ""), true),
                    detailRow("Máscara", Objects.toString(server.subnetMask(), ""), false),
                    detailRow("Puerta de enlace", Objects.toString(server.gateway(), ""), true),
                    detailRow("DNS", String.join(" / ", server.dns().stream().map(Ip::text).toList()), false),
                    detailRow("Dominio", server.domain(), false),
                    detailRow("Búsqueda (119)", server.search(), false),
                    detailRow("WPAD", server.wpad(), false),
                    detailRow("Rutas (121)", String.join(" · ", server.routes()), false),
                    detailRow("Concesión", server.leaseSeconds() > 0 ? server.leaseSeconds() + " s" : "", false)));
        }
        return detailBody(body);
    }

    // DETALLE DE CONFLICTOS: CADA IP CON SUS MAC Y EVIDENCIA, MAS EL ACCESO Y EL TRAFICO LAN DEL ADAPTADOR
    private Region conflictDetail(AdapterHeaderModel.Row row) {
        boolean applicable = lanApplicable(row);
        List<Node> body = new ArrayList<>();
        body.add(styled("Conflictos", "nx-table-head"));
        if (!applicable) body.add(detailText("El monitoreo LAN no se ejecuta sobre este tipo de interfaz"));
        else if (row.conflicts().isEmpty()) body.add(detailText(lastLan == null ? "Conflictos IP sin medir"
                : lastLan.conflictLevel() == LanAnomalies.Level.UNKNOWN ? Text.dash(lastLan.conflictReason())
                : "Sin evidencia DAD, ARP o TCPIP 4199 en este adaptador"));
        for (LanAnomalies.IpConflict conflict: row.conflicts()) body.addAll(List.of(detailRow("IP", conflict.ip().text(), true),
                detailRow("MAC", conflict.macs().isEmpty() ? "sin MAC" : String.join(" / ", conflict.macs().stream().map(Mac::text).toList()), false),
                detailRow("Evidencia", conflict.evidence(), false),
                detailRow("Nivel", switch (conflict.level()) {
                    case DANGER -> "Peligro";
                    case WARNING -> "Advertencia";
                    case GOOD -> "Sin riesgo";
                    case UNKNOWN -> "Sin medir";
                }, false)));
        // ACCESO Y TRAFICO: UNA PARTE SIN MEDIR NO DA LA LAN POR BUENA. SIN NINGUNA MEDIDA QUEDA NEUTRAL
        State lan = State.NEUTRAL;
        boolean measured = false;
        List<Node> reasons = new ArrayList<>();
        if (applicable && row.access() != null) {
            lan = State.worst(true, levelState(row.access().dhcpLevel()), levelState(row.access().gatewayLevel()));
            measured = row.access().dhcpLevel() != LanAnomalies.Level.UNKNOWN || row.access().gatewayLevel() != LanAnomalies.Level.UNKNOWN;
            reasons.add(detailRow("Asignación", row.access().dhcpReason(), false));
            reasons.add(detailRow("Puerta de enlace", row.access().gatewayReason(), false));
        }
        LanAnomalies.Traffic traffic = applicable ? row.traffic() : null;
        if (traffic != null) {
            State state = levelState(traffic.level());
            lan = measured ? State.worst(true, lan, state) : state;
            measured = measured || traffic.level() != LanAnomalies.Level.UNKNOWN;
            reasons.add(detailRow("Tráfico", Text.dash(traffic.reason()) + " · total ↓/↑ " + Text.rateLine(traffic.inBps() / 1e6)
                    + " / " + Text.rateLine(traffic.outBps() / 1e6) + " · " + traffic.inPps() + "/" + traffic.outPps()
                    + " pps · descartes " + traffic.inDiscardPps() + "/" + traffic.outDiscardPps() + " pps · errores "
                    + traffic.inErrorPps() + "/" + traffic.outErrorPps() + " pps", false));
        }
        if (applicable) for (LanAnomalies.IpConflict conflict: row.conflicts()) {
            lan = measured ? State.worst(true, lan, levelState(conflict.level())) : levelState(conflict.level());
            measured = true;
        }
        if (!measured) lan = State.NEUTRAL;
        String lanText = !applicable ? "no aplica" : switch (lan) {
            case GOOD -> "correcta";
            case AMBER -> "con observaciones";
            case BAD -> "con problema detectado";
            case NEUTRAL -> "sin medir";
            case DISABLED -> "no aplica";
        };
        body.add(styled("Acceso y tráfico LAN", "nx-table-head"));
        body.add(pill(lan, "LAN " + lanText, applicable ? "ARP, DAD, asignación IPv4 y presión de tráfico del adaptador"
                : "ARP, DAD y la auditoría DHCP solo se ejecutan sobre Ethernet y Wi-Fi"));
        if (reasons.isEmpty()) reasons.add(detailText(applicable ? "Diagnóstico LAN sin medir"
                : "ARP, DAD y la auditoría DHCP solo se ejecutan sobre Ethernet y Wi-Fi"));
        body.addAll(reasons);
        return detailBody(body);
    }

    // TUNEL: NOMBRE, DIRECCIONES Y MTU. LOS EXTREMOS EXTERIORES SOLO CUANDO RAS CONOCE LA CONEXION
    private List<Node> tunnelRows(Adapter tunnel) {
        Ras.Connection ras = lastTunnels.stream().filter(connection -> connection != null && connection.name() != null
                && connection.name().equalsIgnoreCase(tunnel.friendly())).findFirst().orElse(null);
        List<Node> rows = new ArrayList<>(List.of(styled("Túnel " + Text.dash(tunnel.friendly()), "nx-table-head"),
                detailRow("Descripción", tunnel.description(), false),
                detailRow("Direcciones", String.join(" / ", tunnel.addresses().stream().map(address -> address.ip().text()).toList()), false),
                detailRow("MTU", "IPv4 " + mtu(tunnel.mtuV4()) + " / IPv6 " + mtu(tunnel.mtuV6()), false)));
        if (ras != null && ras.remoteEndpoint() != null) rows.add(detailRow("Servidor", ras.remoteEndpoint().text(), true));
        if (ras != null && ras.localEndpoint() != null) rows.add(detailRow("Origen exterior", ras.localEndpoint().text(), true));
        if (ras != null && ras.peerIp() != null) rows.add(detailRow("Par del túnel", ras.peerIp().text(), true));
        return rows;
    }

    // TUNEL DE LA FILA QUE LLEVA HOY LA SALIDA DE LA FAMILIA. null SI LA LLEVA EL PORTADOR U OTRO ADAPTADOR
    private Adapter egressTunnel(AdapterHeaderModel.Row row, boolean v6) {
        Adapter egress = v6 ? egressV6 : egressV4;
        return egress != null && row.tunnels().contains(egress) ? egress : null;
    }

    // VELOCIDAD DEL ENLACE DEL PORTADOR: UNA SOLA CIFRA SI AMBOS SENTIDOS COINCIDEN
    private static String linkSpeed(AdapterHeaderModel.Row row) {
        Iphlp.IfStats st = row.health().stats();
        Adapter n = row.health().nic();
        long tx = st != null && st.txSpeed() > 0 ? st.txSpeed() : n.txSpeed();
        long rx = st != null && st.rxSpeed() > 0 ? st.rxSpeed() : n.rxSpeed();
        return tx <= 0 && rx <= 0 ? "-" : tx > 0 && rx > 0 && tx != rx
                ? "↓ " + Text.rateLine(rx / 1e6) + " | ↑ " + Text.rateLine(tx / 1e6) : Text.rateLine(Math.max(tx, rx) / 1e6);
    }

    // CADA SALIDA CONSERVA SU NIC O SU TUNEL. LAS GUA ASIGNADAS (DEL PORTADOR Y DE SUS TUNELES) NO IMPLICAN EGRESO VERIFICADO.
    private Map<Ip, AssignedIp> publicAddresses(AdapterHeaderModel.Row row, boolean identityOwner) {
        Map<Ip, AssignedIp> addresses = new LinkedHashMap<>();
        Ip publicV4 = identity == null ? null : identity.publicV4(), publicV6 = identity == null ? null : identity.publicV6();
        if (identityOwner && publicV4 != null) addresses.put(publicV4, null);
        WanPath path = wanPath(row);
        if (path != null) for (Ip ip: path.publics()) addresses.putIfAbsent(ip, null);
        Ip measuredV6 = row.effectiveV6() && row.owns(identityV6Guid) && publicV6 != null && publicV6.v6() ? publicV6 : null;
        if (measuredV6 != null) addresses.put(measuredV6, null);
        for (Adapter adapter: row.adapters()) for (AssignedIp address: v6Addresses(adapter.unicastV6(), true)) {
            if (address.ip().same(measuredV6)) addresses.put(measuredV6, address);
            else addresses.putIfAbsent(address.ip().identity(), address);
        }
        return addresses;
    }

    // NOMBRE DEL ISP. EL ASN SOLO SE MUESTRA EN LOS TOOLTIPS (asnSuffix)
    private String providerText(Ip ip) {
        Asn provider = publicProviders.get(ip.identity());
        return provider == null || provider.name() == null || provider.name().isBlank() ? "ISP no identificado" : provider.name();
    }

    private String asnSuffix(Ip ip) {
        Asn provider = publicProviders.get(ip.identity());
        return provider == null || provider.label().isBlank() ? "" : " · " + provider.label();
    }

    private VBox addresses(AdapterHeaderModel.Row row, boolean identityOwner, Map<Ip, AssignedIp> publicAddresses) {
        Adapter nic = row.health().nic();
        WanPath path = wanPath(row);
        String cgnatTip = cgnatReasons.isEmpty() ? "NAT del operador no detectada" : "NAT del operador (RFC 6598): "
                + String.join(" · ", cgnatReasons.stream().map(PathVerdict::cgnatCriterionText).toList());
        List<Node> publicLines = new ArrayList<>(), localLines = new ArrayList<>();
        for (boolean v6: new boolean[]{false, true}) {
            int before = publicLines.size();
            Adapter egress = egressTunnel(row, v6);
            for (Map.Entry<Ip, AssignedIp> entry: publicAddresses.entrySet()) {
                Ip ip = entry.getKey();
                if (ip.v6() != v6) continue;
                AssignedIp assignment = entry.getValue();
                // UNA GUA DE UN TUNEL LLEVA SU INSIGNIA VPN. UNA IP OBSERVADA SIN ASIGNACION SALE POR EL TUNEL EFECTIVO O EL PORTADOR
                Adapter tunnel = assignment == null ? null
                        : row.tunnels().stream().filter(candidate -> candidate.unicastV6().contains(assignment)).findFirst().orElse(null);
                Adapter owner = tunnel != null ? tunnel : assignment == null && egress != null ? egress : nic;
                boolean cgnat = !v6 && identityOwner && identity != null && ip.same(identity.publicV4()) && !cgnatReasons.isEmpty();
                // CADA WAN QUE SALE POR ESTA IP MUESTRA SU RUTA PRIVADA Y LA ULTIMA VEZ QUE EL VALIDADOR LA CONFIRMO
                StringBuilder validation = new StringBuilder();
                if (path != null) for (Wan wan: path.wans()) if (ip.same(wan.publicIp()))
                    validation.append('\n').append(wan.hop() == null ? "Ruta privada no observada" : "Ruta privada " + wan.hop())
                            .append(" · validada ").append(Text.human(wan.validatedAt()));
                CachedMtu pathMtu = Pmtu.cached(ip, owner.index(v6), pathMtus);
                boolean verified = v6 && row.effectiveV6() && row.owns(identityV6Guid) && identity != null && ip.same(identity.publicV6());
                HBox line = addressLine(ip.text(), pathMtu, true, ip + "\n" + pmtuTip(pathMtu) + "\nISP: " + providerText(ip)
                                + asnSuffix(ip) + validation
                                + (v6 ? "\n" + (verified ? "Salida IPv6 observada" : "GUA asignada, egreso individual sin verificar") : ""),
                        tunnel != null ? "VPN" : v6 ? assignmentText(assignment) : cgnat ? "CGNAT" : null,
                        tunnel != null ? BadgeVariant.BLUE : v6 ? assignmentVariant(assignment) : cgnat ? BadgeVariant.AMBER : BadgeVariant.BLUE,
                        tunnel != null ? "Dirección asignada al túnel " + Text.dash(tunnel.friendly()) : v6 ? assignmentTip(assignment) : cgnatTip);
                line.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                publicLines.add(line);
            }
            if (publicLines.size() == before) {
                Adapter exit = egress == null ? nic : egress;
                boolean restricted = v6 ? exit.defaultV6Disabled() : exit.defaultV4Disabled();
                HBox missing = addressLine("", null, false, null, restricted ? "RESTRINGIDA" : "SIN OBSERVAR", BadgeVariant.BLUE,
                        restricted ? "Windows deshabilitó las rutas predeterminadas de esta interfaz. Una VPN puede restringir la salida directa"
                                : v6 ? "Sin direcciones IPv6 globales asignadas ni salida observada" : "Sin salida pública IPv4 observada en este adaptador");
                missing.getStyleClass().add(v6 ? "nx-ipv6-public" : "nx-ipv4-public");
                publicLines.add(missing);
            }
        }
        // LOCALES: PRIMERO LAS DEL PORTADOR Y DESPUES LAS DE CADA TUNEL CON LA INSIGNIA VPN
        for (Adapter adapter: row.adapters()) {
            boolean riding = row.tunnels().contains(adapter);
            boolean tunnel = adapter.category() == Adapter.Category.TUNNEL;
            for (AssignedIp address: adapter.unicastV4()) {
                HBox line = addressLine(address.ip().text(), Pmtu.cached(address.ip(), adapter.ifIndex(), pathMtus), true, null,
                        riding ? "VPN" : tunnel ? "TÚNEL" : adapter.dhcpV4Enabled() ? "DHCP" : "FIJA",
                        riding ? BadgeVariant.BLUE : adapter.dhcpV4Enabled() ? BadgeVariant.AMBER : BadgeVariant.GREEN,
                        riding ? "Dirección asignada al túnel " + Text.dash(adapter.friendly())
                                : tunnel ? "Dirección IPv4 asignada a la interfaz del túnel"
                                : adapter.dhcpV4Enabled() ? "Configuración IPv4 automática" : "Configuración IPv4 fija");
                line.getStyleClass().add("nx-ipv4-local");
                localLines.add(line);
            }
        }
        if (localLines.isEmpty()) localLines.add(missingLine("No existe una dirección IPv4 asignada"));
        int v4Lines = localLines.size();
        for (Adapter adapter: row.adapters()) {
            boolean riding = row.tunnels().contains(adapter);
            for (AssignedIp address: v6Addresses(adapter.unicastV6(), false)) {
                HBox line = addressLine(address.ip().text(), Pmtu.cached(address.ip(), adapter.index(true), pathMtus), true, null,
                        riding ? "VPN" : assignmentText(address), riding ? BadgeVariant.BLUE : assignmentVariant(address),
                        riding ? "Dirección asignada al túnel " + Text.dash(adapter.friendly()) : assignmentTip(address));
                line.getStyleClass().add("nx-ipv6-local");
                localLines.add(line);
            }
        }
        if (localLines.size() == v4Lines) localLines.add(missingLine("No existe una dirección IPv6 de enlace local o ULA"));
        String prefix = row.adapters().stream().map(Adapter::guaPrefix).filter(Objects::nonNull).map(Prefix::text).findFirst().orElse("");
        List<String> dnsV4 = row.adapters().stream().flatMap(adapter -> adapter.dnsV4().stream()).map(Ip::text).distinct().toList();
        List<String> dnsV6 = row.adapters().stream().flatMap(adapter -> adapter.dnsV6().stream()).map(Ip::text).distinct().toList();
        List<HBox> groups = List.of(ipGroup("Pública", publicLines), ipGroup("Local", localLines),
                ipGroup("Prefijo GUA", List.of(prefix.isEmpty() ? missingLine("Sin dirección IPv6 global con prefijo editable")
                        : addressLine(prefix, null, false, prefix + "\nPrefijo de enlace local de la dirección GUA", null, null, null))),
                ipGroup("DNS", List.of(dnsLine(dnsV4, "Sin servidores DNS IPv4"), dnsLine(dnsV6, "Sin servidores DNS IPv6"))));
        for (HBox group: groups.subList(1, groups.size())) group.getStyleClass().add("nx-ip-group-separated");
        return new VBox(0, groups.toArray(Node[]::new));
    }

    // HASTA DOS SERVIDORES VISIBLES. EL TOOLTIP Y LA COPIA LLEVAN LA LISTA COMPLETA
    private static HBox dnsLine(List<String> servers, String missingTip) {
        if (servers.isEmpty()) return missingLine(missingTip);
        HBox line = valueLine(String.join(" / ", servers.subList(0, Math.min(2, servers.size()))), String.join(" / ", servers),
                "DNS: " + String.join(" / ", servers), Tone.SOFT, null);
        line.getStyleClass().add("nx-ip-value-row");
        return line;
    }

    // VALOR AUSENTE: UN GUION CON SU EXPLICACION EN EL TOOLTIP
    private static HBox missingLine(String tip) {
        HBox line = valueLine("-", null, tip, Tone.SUBTLE, null);
        line.getStyleClass().add("nx-ip-value-row");
        return line;
    }

    // RUTA POR DEFECTO COMO SIGUIENTE SALTO Y METRICA EFECTIVA (RUTA + INTERFAZ). VACIA SI NO EXISTE
    private static String routeText(Route route, int interfaceMetric) {
        if (route == null) return "";
        long routeMetric = Math.max(0, route.metric()), nicMetric = Math.max(0, (long) interfaceMetric);
        long totalMetric = Long.MAX_VALUE - routeMetric < nicMetric ? Long.MAX_VALUE : routeMetric + nicMetric;
        return (route.gateway() == null ? "enlace local" : route.gateway().text()) + " · m" + totalMetric;
    }

    // VALOR POR FAMILIA. carrier (NO NULO CUANDO UN TUNEL SOBRESCRIBE EL VALOR) CONSERVA EL DEL PORTADOR EN EL TOOLTIP
    private static HBox pairValue(String family, String raw, String missingTip, String carrier) {
        boolean missing = raw == null || raw.isBlank();
        String detail = carrier == null ? missing ? missingTip : null
                : (missing ? missingTip : family + " " + raw) + "\nPortador: " + Text.dash(carrier);
        HBox line = valueLine(missing ? "-" : raw, raw, detail, missing ? Tone.SUBTLE : Tone.SOFT, null);
        line.setAccessibleText(family + " " + (missing ? "no hay" : raw));
        return line;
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

    /** Actualiza la foto de la red del equipo. */
    public void updateNetwork(Computer snapshot) {
        networkSnapshot = snapshot == null ? new Computer(0, 0, List.of()) : snapshot;
        rebuildAdapterTable();
    }

    // LINEA DE UNA IP: SOLO LA DIRECCION SE COPIA AUNQUE SE MUESTRE CON SU PMTU. detail NULO DESCRIBE IP Y PMTU
    private static HBox addressLine(String value, CachedMtu pathMtu, boolean showPmtu, String detail, String badgeText,
                                    BadgeVariant variant, String tip) {
        boolean missing = value == null || value.isBlank();
        String shown = missing ? "-" : showPmtu ? value + " / PMTU " + (pathMtu == null ? "-" : pathMtu.minimum()) : value;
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

    /** Devuelve el texto del tooltip de la caché PMTU. */
    public static String pmtuTip(CachedMtu pathMtu) {
        if (pathMtu == null) return "PMTU sin observar en la caché de rutas de Windows";
        String range = pathMtu.minimum() == pathMtu.maximum() ? Integer.toString(pathMtu.minimum())
                : pathMtu.minimum() + "–" + pathMtu.maximum();
        return "PMTU mínima observada: " + pathMtu.minimum() + " · rango " + range + " · "
                + pathMtu.destinations() + " destinos · "
                + (pathMtu.exactSource() ? "origen IP exacto" : "asociada solo por interfaz/familia")
                + (pathMtu.targets().isEmpty() ? "" : "\nDestinos: " + String.join(", ", pathMtu.targets().stream().map(Ip::text).toList()));
    }

    // LA FILA SOLO CONSUME LAS WAN DE SU CONEXION Y DE SUS TUNELES (POR NIC O POR EL GUID DE LA CONEXION MEDIDA), AUNQUE OTRA
    // NIC SEA LA PREFERIDA DE WINDOWS. PRIMERO LA DEL TUNEL QUE LLEVA HOY LA SALIDA IPv4
    private WanPath wanPath(AdapterHeaderModel.Row row) {
        List<Adapter> owners = row.adapters();
        Adapter egress = egressTunnel(row, false);
        if (egress != null && owners.remove(egress)) owners.addFirst(egress);
        for (Adapter owner: owners) for (Computer.Link link: networkSnapshot.adapters()) for (WanPath path: link.wanPaths()) {
            boolean mine = link.adapter().ifIndex() == owner.ifIndex() && link.adapter().guid().equalsIgnoreCase(owner.guid())
                    || owner.guid().equalsIgnoreCase(path.connection().adapterId());
            if (mine && owner.unicastV4().stream().anyMatch(ip -> ip.ip().same(path.connection().source()))) return path;
        }
        return null;
    }

    private boolean lanApplicable(AdapterHeaderModel.Row row) {
        return row.category() == Adapter.Category.ETHERNET || row.category() == Adapter.Category.WIFI;
    }

    private String dhcpTip(AdapterHeaderModel.Row row) {
        if (!lanApplicable(row)) return "La auditoría DHCP no se ejecuta sobre este tipo de interfaz";
        if (!row.effectiveV4()) return "La auditoría activa corresponde a la ruta IPv4 efectiva";
        return lanDhcpTip;
    }

    // PRIMERA RUTA A INTERNET DE LA FAMILIA QUE SALE POR ESE ADAPTADOR (PORTADOR O TUNEL)
    private static Route ownRoute(List<Route> routes, Adapter owner, boolean v6) {
        for (Route route: routes) if (route.v6() == v6 && route.ifIndex() == owner.index(v6)) return route;
        return null;
    }

    /** Devuelve las IPv6 públicas o locales sin repetir la misma dirección vista con otra zona. */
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

    // CONTADOR POR TIPO E IN/OUT: ROJO CON TASA ACTUAL, AMBAR CON ACUMULADO HISTORICO Y VERDE EN CERO
    private Node counterCell(SystemInfo.NicHealth h, boolean errors) {
        Iphlp.IfStats st = h.stats();
        if (st == null) return colored("-", SCALE_TAG, Tone.SUBTLE);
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
        cell.getChildren().addFirst(statusIcon(state, detail, 14));
        return cell;
    }

    // PAQUETES UNICAST/NO UNICAST ACUMULADOS DEL PORTADOR. EL ICONO ES LA TORMENTA BROADCAST/MULTICAST DE LA VENTANA LAN, QUE SOLO
    // SE MIDE EN ETHERNET Y WI-FI ACTIVOS. SE REEMPLAZA EN SITIO CUANDO SOLO CAMBIAN LOS CONTADORES
    private HBox unicastCell(AdapterHeaderModel.Row row) {
        Iphlp.IfStats st = row.health().stats();
        LanAnomalies.Traffic traffic = row.traffic();
        boolean applicable = lanApplicable(row);
        String counters = st == null || !applicable ? "-" : "entrada " + st.inUcastPkts() + "/" + st.inNUcastPkts()
                + "  salida " + st.outUcastPkts() + "/" + st.outNUcastPkts();
        State state = applicable && traffic != null ? levelState(traffic.nonUnicastLevel()) : State.NEUTRAL;
        String detail;
        if (!applicable) detail = "El reparto unicast/no unicast solo se diagnostica en Ethernet y Wi-Fi";
        else {
            detail = (st == null ? "Contadores de paquetes no disponibles" : "Paquetes unicast/no unicast acumulados: " + counters) + "\n";
            if (traffic == null) detail += "Presión broadcast/multicast sin medir: la interfaz no está activa";
            else if (traffic.nonUnicastLevel() == LanAnomalies.Level.UNKNOWN) detail += "Presión broadcast/multicast sin medir: "
                    + Text.dash(traffic.reason());
            else detail += (state == State.GOOD ? "Sin tormenta broadcast/multicast" : Text.dash(traffic.reason()))
                    + "\nNo unicast ↓/↑ " + traffic.inNonUnicastPps() + "/" + traffic.outNonUnicastPps() + " pps · "
                    + String.format(Locale.ROOT, "%.1f", traffic.nonUnicastPct()) + "% de los paquetes"
                    + "\nBroadcast ↓/↑ " + Text.rateLine(traffic.inBroadcastBps() / 1e6) + " / " + Text.rateLine(traffic.outBroadcastBps() / 1e6)
                    + " · " + String.format(Locale.ROOT, "%.1f", traffic.broadcastPct()) + "% del tráfico"
                    + "\nMulticast ↓/↑ " + Text.rateLine(traffic.inMulticastBps() / 1e6) + " / " + Text.rateLine(traffic.outMulticastBps() / 1e6);
        }
        HBox cell = valueLine(counters, null, detail, Tone.MUTED, null);
        cell.getChildren().addFirst(statusIcon(state, detail, 14));
        HBox.setHgrow(cell, Priority.ALWAYS);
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
        return v > 0 ? Integer.toString(v) : "-";
    }
    // TIPOS: MODELOS DE PRESENTACION QUE CONSERVAN LOS PANELES Y SUS ACCIONES ENTRE MUESTREOS. unicast ES LA FILA QUE SE
    // REFRESCA EN SITIO
    private record AdapterRowView(AdapterHeaderModel.Row data, AdapterContext context, GridPane node, HBox unicast) {}

    private record AdapterContext(PublicIdentity identity, String identityGuid, String identityV6Guid,
                                  String egressAsn, Map<Ip, Asn> providers,
                                  Set<TopologyUpstream.CgnatCriterion> cgnatReasons, List<WanPath> wanPaths,
                                  State dhcpState, String dhcpText, String dhcpTip,
                                  LanAnomalies.Level conflictLevel, String conflictReason, int columns,
                                  ProxyConfig.ProxyState proxy, Adapter egressV4, Adapter egressV6, Iphlp.PathSnapshot pathMtus) {}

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
