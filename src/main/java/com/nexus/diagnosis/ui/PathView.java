package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NicHardware;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.Label;
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.RowConstraints;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

import static com.nexus.diagnosis.ui.Fluent.*;

/**
 * Seccion "Ruta y enlace" del dashboard: doble pila IPv6, adaptadores/rutas/MTU, WiFi y anomalias LAN.
 * Construye el arbol una vez, guarda los nodos mutables y expone metodos de actualizacion
 * que el controlador alimenta con datos en vivo.
 */
final class PathView {

    // TABLA DE CONEXION POR FAMILIA DE HAPPY EYEBALLS: UN ANCLA POR FILA CON SUS PIERNAS v4/v6
    private static final Col[] EYE_COLS = {
            new Col("Host", 0, Pos.CENTER_LEFT, true),
            new Col("IPv4", 0, Pos.CENTER_LEFT, true),
            new Col("IPv6", 0, Pos.CENTER_LEFT, true)
    };

    private final VBox root;
    private final DashboardView.NoticeSink notices;
    private GridPane pathGrid;
    private int pathBucket = -1, adapterCols = 3;
    private VBox cardDual, cardAdapters, cardWifi;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VLine dualV, dualGlobalV, dualGatewayV, dualDnsV, dualEgressV, eyeV, pmtuV, wifiV;
    private FlowPane dualSignals;
    private Label wifiSub, wifiCongest, routeConflict, deviceProblem;
    private VBox eyeTable, adaptersTable, wifiHistogram;
    // ESTADO DE LA TABLA DE ADAPTADORES: SE RECONSTRUYE CUANDO LLEGAN LOS ADAPTADORES, LOS DRIVERS O LOS CONTADORES
    private AdapterFacts.Snapshot lastSnap;
    private List<Iphlp.IfStats> lastIfStats;
    private List<NicHardware.NicDevice> lastDevices;
    private SystemInfo.NicHealth lastHealth;
    private LanAnomalies lastLan;
    private AdapterHeaderModel.Snapshot headerSnapshot;
    private long lastHeaderAt;
    private String isp = "", asn = "", publicV4 = "", publicV6 = "", identitySource = "", egressAsn = "";
    private String identityGuid = "", pmtuGuid = "";
    private Pmtu.PathMtu lastPmtu;
    private final EnumSet<TopologyUpstream.CgnatCriterion> cgnatReasons = EnumSet.noneOf(TopologyUpstream.CgnatCriterion.class);
    private int multiWanDetected;
    private boolean multiWanMeasured, multiWanConclusive;
    private String multiWanDetail = "Buscando salidas públicas distintas";
    private Consumer<AdapterFacts.Nic> ipEditAction = nic -> {};
    private State lanAccessState = State.NEUTRAL, lanGatewayState = State.NEUTRAL,
            lanDhcpState = State.NEUTRAL, lanTrafficState = State.NEUTRAL;
    private String lanDhcpText = "Sin medir", lanDhcpTip = "Auditoría DHCP sin medir";
    private State pmtuState = State.NEUTRAL, routesState = State.NEUTRAL, nicState = State.NEUTRAL;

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

        HBox title = new HBox(9, icon(I_ROUTE, 17, ACCENT_300), styled("Conexión y ruta", "nx-section-title"));
        title.setAlignment(Pos.CENTER_LEFT);
        root = new VBox(12, title, pathGrid);
    }

    Node node() { return root; }
    Node adaptersNode() { return cardAdapters; }
    void setIpEditAction(Consumer<AdapterFacts.Nic> action) { ipEditAction = action == null ? nic -> {} : action; }

    // EL INVENTARIO FUSIONADO ABRE LA SECCION; CONFLICTOS YA VIVEN EN LA FRANJA DE INFORMACION GENERAL
    void reflow(double width) {
        if (pathGrid == null) return;
        int nextAdapterCols = width >= 1120 ? 3 : (width >= 620 ? 2 : 1);
        if (adapterCols != nextAdapterCols) {
            adapterCols = nextAdapterCols;
            if (lastSnap != null) rebuildAdapterTable();
        }
        int cols = width >= 1120 ? 4 : (width >= 760 ? 2 : 1);
        if (cols == pathBucket) return;
        pathBucket = cols;
        applyGridColumns(pathGrid, cols);
        if (cols == 4) {
            pathGrid.add(cardWifi, 0, 0, 2, 1);
            pathGrid.add(cardDual, 2, 0, 2, 1);
        } else if (cols == 2) {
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
        setSignal(dualGatewayV, "Gateway", null);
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

        HBox signature = new HBox(7, styled("Firma del enlace", "nx-sub"), pmtuV.pill().node);
        signature.setAlignment(Pos.CENTER_RIGHT);
        VBox body = new VBox(10, routeConflict, deviceProblem, adaptersTable);
        return card(12, head(I_NETWORK, "Conexión y adaptadores",
                styled("Todos los dispositivos de red · identidad, direccionamiento y diagnóstico por adaptador", "nx-sub"),
                signature), body);
    }

    private VBox wifiCard() {
        wifiV = vline();
        wifiSub = styled("radio — sin datos", "nx-sub");
        wifiCongest = styled("", "nx-sub");
        wifiHistogram = new VBox(3);
        VBox body = new VBox(6, wifiV.pill().node, wifiSub,
                styled("Ocupación por canal (2.4/5 GHz)", "nx-sub"), wifiHistogram, wifiCongest);
        return card(12, head(I_WIFI, "Wi-Fi", styled("Radio, enlace y congestión", "nx-sub"), null), body);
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
            lanDhcpText = "Sin medir";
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
        if (dhcp == null || !dhcp.attempted()) {
            lanDhcpState = State.NEUTRAL;
            lanDhcpText = "Sin medir";
            lanDhcpTip = "Ejecuta Diagnóstico profundo para auditar respondedores DHCP";
        } else if (!dhcp.error().isBlank()) {
            lanDhcpState = State.NEUTRAL;
            lanDhcpText = "Inconcluso";
            lanDhcpTip = dhcp.error();
        } else if (responders == 0) {
            lanDhcpState = State.NEUTRAL;
            lanDhcpText = "Sin respuesta";
            lanDhcpTip = "La ausencia de respuesta no prueba que no exista otro servidor";
        } else if (dhcp.identityConflict()) {
            lanDhcpState = State.BAD;
            lanDhcpText = "Identidad inconsistente";
            lanDhcpTip = "Un Server Identifier respondió con configuraciones incompatibles";
        } else if (responders == 1) {
            lanDhcpState = State.GOOD;
            lanDhcpText = "1 respondedor";
            lanDhcpTip = "Una configuración DHCP observada";
        } else {
            lanDhcpState = configurationsDiffer ? State.BAD : State.AMBER;
            lanDhcpText = responders + " respondedores";
            lanDhcpTip = configurationsDiffer ? "Máscara, gateway, DNS, dominio, rutas o WPAD difieren entre respuestas"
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
            if (a.ifIndex() != b.ifIndex() || a.level() != b.level() || !Objects.equals(a.reason(), b.reason())) return false;
        }
        return true;
    }

    // DOBLE PILA (VEREDICTO GRUESO) + Eyeballs (VEREDICTO FINO ACCIONABLE) + TABLA POR ANCLA
    void updateDualStack(Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            setV(dualV, State.NEUTRAL, "Sin medir", "Doble pila sin medir");
            setSignal(dualGlobalV, "Global", null);
            setSignal(dualGatewayV, "Gateway", null);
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
                "globalV6=" + ds.hasGlobalV6() + " · v6Gw=" + ds.hasV6Gateway() + " · v6Dns=" + ds.hasV6Dns() + " · v6Egress=" + ds.v6Egress());
        setSignal(dualGlobalV, "Global", ds.hasGlobalV6());
        setSignal(dualGatewayV, "Gateway", ds.hasV6Gateway());
        setSignal(dualDnsV, "DNS", ds.hasV6Dns());
        setSignal(dualEgressV, "Egreso", ds.v6Egress());
        Eyeballs.Verdict ev = ds.eye();
        State eyeState = PathVerdict.eyeState(ev);
        setV(eyeV, eyeState, eyeText(ev),
                eye != null ? "v4 " + Text.msOrDash(eye.v4AvgMs()) + " · v6 " + Text.msOrDash(eye.v6AvgMs()) + " (v4Ok " + eye.v4Ok()
                        + " · v6Ok " + eye.v6Ok() + "/" + eye.v6Resolved() + ")" : "Sin reporte de Eyeballs");
        List<Node> rows = new ArrayList<>();
        if (eye != null && !eye.races().isEmpty()) for (Eyeballs.Race race: eye.races()) rows.add(eyeRow(race));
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
        Label g = glyph(stateGlyph(st), 15);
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

    void updateIdentity(String isp, String asn, String publicV4, String publicV6, String guid) {
        String nextGuid = guid == null ? "" : guid;
        if (!identityGuid.isBlank() && !identityGuid.equalsIgnoreCase(nextGuid)) cgnatReasons.clear();
        this.isp = isp == null ? "" : isp;
        this.asn = asn == null ? "" : asn;
        this.publicV4 = publicV4 == null ? "" : publicV4;
        this.publicV6 = publicV6 == null ? "" : publicV6;
        identityGuid = nextGuid;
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

    void updateMultiWan(int detected, boolean conclusive, String detail) {
        multiWanMeasured = true;
        multiWanDetected = detected;
        multiWanConclusive = conclusive;
        multiWanDetail = Text.dash(detail);
        rebuildAdapterTable();
    }

    // WIFI: CONEXION ACTUAL O RADIO PRESENTE SIN ASOCIACION, MAS HISTOGRAMA POR CANAL
    void updateWifi(WifiState w, long stamp) {
        if (w == null || !w.present()) {
            setV(wifiV, State.NEUTRAL, w == null ? "Sin datos" : "No disponible", "No hay interfaz WLAN presente");
            wifiSub.setText(w == null ? "Radio sin datos" : "Sin adaptador Wi-Fi");
            wifiCongest.setText("");
            wifiHistogram.getChildren().setAll(hint("Sin escaneo"));
            boxState(cardWifi, State.NEUTRAL);
            notice("wifi", "Wi-Fi", State.NEUTRAL, w != null, cardWifi, null);
            return;
        }
        int cur = -1;
        if (w.connected() && w.link() != null) {
            WifiLink l = w.link();
            cur = l.channel();
            setV(wifiV, State.GOOD, l.ssid() + " · " + l.phy() + " · " + l.signalPct() + "%",
                    "BSSID " + l.bssid() + " · " + l.auth() + "/" + l.cipher() + " · canal " + l.channel() + " " + l.band());
            wifiSub.setText("rx " + l.rxKbps() + " / tx " + l.txKbps() + " kbps · " + l.auth() + " " + l.cipher());
        } else {
            setV(wifiV, State.NEUTRAL, "Sin asociar",
                    "Interfaz WLAN presente pero no conectada · " + w.scan().size() + " APs visibles");
            wifiSub.setText(w.scan().size() + " APs visibles");
        }
        List<Node> bars = new ArrayList<>();
        int maxN = 1;
        for (int n: w.channelLoad().values()) maxN = Math.max(maxN, n);
        for (var e: w.channelLoad().entrySet()) bars.add(channelBar(e.getKey(), e.getValue(), maxN, e.getKey() == cur));
        if (bars.isEmpty()) bars.add(hint("Sin APs visibles"));
        wifiHistogram.getChildren().setAll(bars);
        int overlap = w.overlap24();
        wifiCongest.setText(overlap > 0 ? "Solape 2.4 GHz: " + overlap + " AP" + (overlap == 1 ? "" : "s")
                : "2.4 GHz: Sin solape");
        wifiCongest.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
        State congestion = w.connected() ? PathVerdict.congestionState(overlap) : State.NEUTRAL;
        wifiCongest.getStyleClass().add(stateClass(congestion));
        boxState(cardWifi, congestion);
        notice("wifi", "Congestión Wi-Fi", congestion, true, cardWifi, null);
    }

    private HBox channelBar(int channel, int count, int maxN, boolean current) {
        Label ch = colored("ch " + channel, SCALE_TAG, current ? ACCENT_300 : N400);
        ch.setMinWidth(52);
        Region bar = new Region();
        bar.getStyleClass().add(current ? "nx-wifi-bar-hot" : "nx-wifi-bar");
        double w = 8 + 90.0 * count / maxN;
        bar.setMinWidth(w);
        bar.setPrefWidth(w);
        bar.setMinHeight(10);
        HBox h = new HBox(8, ch, bar, colored(Integer.toString(count), SCALE_TAG, N500));
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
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
        routeConflict.setText(conflict ? "Conflicto: varias rutas por defecto IPv4 con distinto salto (multi-gateway)" : "");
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
            if (!row.nic().up() || row.stats() != null && row.stats().disconnected()) continue;
            NicHardware.NicDevice dev = row.hardware();
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            rows.add(adapterRow(row));
        }
        NicHardware.NicDevice problem = null;
        for (NicHardware.NicDevice dev: bound) {
            if (!dev.healthy()) { problem = dev; break; }
        }
        boolean hasProblem = problem != null;
        nicState = hasProblem ? State.BAD : State.GOOD;
        deviceProblem.setText(hasProblem ? "Problema del dispositivo: " + problem.problemText()
                + " (código " + problem.problemCode() + ")" : "");
        deviceProblem.setVisible(hasProblem);
        deviceProblem.setManaged(hasProblem);
        updateAdaptersState();
        notice("nic", "Adaptador de red", nicState, true, cardAdapters, null);
        if (rows.isEmpty()) rows.add(hint("Sin adaptadores"));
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
        String provider = identityOwner
                ? Text.dash(isp) + (asn.isBlank() ? "" : " | " + asn)
                : row.effectiveV4() ? "Detectando ISP y ASN…" : "No usado como salida pública";
        HBox providerLine = valueLine(null, provider, N300);
        if (identityOwner) Tooltip.install(providerLine, new Tooltip((identitySource.isBlank() ? "Origen sin datos" : "vía " + identitySource)
                + (egressAsn.isBlank() ? "" : " · salida " + egressAsn)));
        SystemInfo.NicHealth health = lastHealth != null && lastHealth.nic() != null
                && row.guid().equalsIgnoreCase(lastHealth.nic().guid()) ? lastHealth : null;
        VBox gateways = gatewayStack(n);
        VBox routes = routeStack(row);
        VBox adapter = new VBox(6,
                valueLine(categoryGlyph(row.category()), Text.dash(n.friendly()) + " - Bus " + bus + " | " + link, TEXT),
                detailGroup("ISP", providerLine),
                detailGroup("MTU", valueLine(null, "IPv4 " + mtu(n.mtuV4()) + " / IPv6 " + mtu(n.mtuV6()), mtuColor)),
                detailGroup("Errores", counterCell(st, health, true)),
                detailGroup("Descartes", counterCell(st, health, false)),
                detailGroup("Puerta de enlace", gateways),
                detailGroup("Rutas por defecto", routes),
                detailGroupLeft("Respondedores DHCP", stateBadge(lanDhcpState(row), dhcpText(row), dhcpTip(row))));

        FlowPane status = new FlowPane(6, 6,
                stateBadge(row.effectiveV4() || row.effectiveV6() ? mediaState : State.NEUTRAL,
                        connectionText(row, mediaText), roleTip(row)),
                stateBadge(multiWanState(row), statusText("MultiWAN", multiWanText(row)), multiWanDetail),
                stateBadge(tunnelState(row), statusText("VPN / túnel", tunnelText(row)), tunnelTip(row)),
                stateBadge(lanState(row), statusText("LAN", lanText(row)), lanTip(row)));
        status.setAlignment(Pos.CENTER_LEFT);

        Button edit = editButton(n);
        VBox addresses = addresses(row, identityOwner);
        Node conflicts = conflictViewport(conflictsBlock(row));
        return adapterPanel(
                adapterMetric("Adaptador", null, adapter),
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
            RowConstraints flexible = new RowConstraints();
            flexible.setVgrow(Priority.ALWAYS);
            flexible.setFillHeight(true);
            RowConstraints natural = new RowConstraints();
            natural.setVgrow(Priority.NEVER);
            natural.setFillHeight(false);
            panel.getRowConstraints().addAll(flexible, natural);
            panel.add(metrics[0], 0, 0, 1, 2);
            panel.add(metrics[1], 1, 0, 1, 2);
            panel.add(metrics[2], 2, 0);
            panel.add(metrics[3], 2, 1);
            GridPane.setVgrow(metrics[2], Priority.ALWAYS);
            GridPane.setVgrow(metrics[3], Priority.NEVER);
            if (metrics[3] instanceof Region state) state.setMaxHeight(Region.USE_PREF_SIZE);
            return;
        }
        for (int i = 0; i < metrics.length; i++) panel.add(metrics[i], i % cols, i / cols);
    }

    private HBox valueLine(String glyph, String text, String color) {
        HBox line = new HBox(6);
        line.setAlignment(Pos.CENTER_LEFT);
        if (glyph != null) line.getChildren().add(icon(glyph, 13, ACCENT_300));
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

    private HBox detailGroupLeft(String title, Node value) {
        Label label = colored(title, SCALE_TAG, TEXT);
        label.setMinWidth(128);
        if (value instanceof Region region) {
            region.setMinWidth(0);
            region.setMaxWidth(Region.USE_PREF_SIZE);
        }
        HBox.setHgrow(value, Priority.NEVER);
        HBox line = new HBox(8, label, value, hgrow());
        line.setAlignment(Pos.CENTER_LEFT);
        return line;
    }

    private VBox addresses(AdapterHeaderModel.Adapter row, boolean identityOwner) {
        AdapterFacts.Nic nic = row.nic();
        IphlpUnicast localV4 = nic.unicastV4().isEmpty() ? null : nic.unicastV4().getFirst();
        IphlpUnicast localV6 = bestV6(nic.unicastV6(), false);
        IphlpUnicast gua = bestV6(nic.unicastV6(), true);

        HBox publicAddress;
        if (!identityOwner) {
            publicAddress = ipGroup("Pública", colored("No consultada para este adaptador", SCALE_TAG, N500));
        } else {
            String verifiedPublicV6 = gua == null ? "" : publicV6;
            publicAddress = ipGroup("Pública",
                    addressLine(publicV4, cgnatReasons.isEmpty() ? null : "CGNAT",
                            Fluent.BadgeVariant.AMBER, cgnatEvidence()),
                    addressLine(verifiedPublicV6, verifiedPublicV6.isBlank() ? "NO HAY" : assignmentText(gua),
                            verifiedPublicV6.isBlank() ? Fluent.BadgeVariant.RED : assignmentVariant(gua), assignmentTip(gua)));
        }

        HBox local = ipGroup("Local",
                addressLine(localV4 == null ? "" : localV4.ip(), localV4 == null ? "NO HAY"
                                : nic.dhcpV4Enabled() ? "DHCP" : "FIJA",
                        localV4 == null ? Fluent.BadgeVariant.RED
                                : nic.dhcpV4Enabled() ? Fluent.BadgeVariant.AMBER : Fluent.BadgeVariant.GREEN,
                        nic.dhcpV4Enabled() ? "Configuración IPv4 automática" : "Configuración IPv4 fija"),
                addressLine(localV6 == null ? "" : localV6.ip(), localV6 == null ? "NO HAY" : assignmentText(localV6),
                        localV6 == null ? Fluent.BadgeVariant.RED : assignmentVariant(localV6), assignmentTip(localV6)));
        HBox prefix = ipGroup("Prefijo GUA",
                addressLine(nic.guaPrefix(), null, null, "Prefijo on-link de la dirección GUA"));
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
        if (!safe.isEmpty()) Tooltip.install(value, new Tooltip("DNS: " + String.join(" / ", safe) + "\nClic o Enter para copiar"));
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
        String next = route.nextHop() == null || route.nextHop().isBlank() ? "on-link" : route.nextHop();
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
            Tooltip.install(text, new Tooltip(value + "\nClic o Enter para copiar"));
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
        if (!address.equals("—")) Tooltip.install(field, new Tooltip(address + "\nClic o Enter para copiar"));
        if (badgeText != null && !badgeText.isBlank()) {
            Label marker = badge(badgeText, variant);
            Tooltip.install(marker, new Tooltip(tip == null || tip.isBlank() ? badgeText : tip));
            line.getChildren().add(marker);
        }
        return line;
    }

    private Button editButton(AdapterFacts.Nic nic) {
        Button button = new Button();
        button.setGraphic(icon(I_EDIT, 14, TEXT));
        button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        button.getStyleClass().addAll("nx-btn", "nx-btn-sm");
        button.setMinSize(30, 28);
        button.setPrefSize(30, 28);
        button.setMaxSize(30, 28);
        button.setAccessibleText("Editar " + Text.dash(nic.friendly()));
        Tooltip.install(button, new Tooltip("Editar IP, gateway, DNS y opciones IPv6 de " + Text.dash(nic.friendly())));
        button.setOnAction(event -> ipEditAction.accept(nic));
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
        if (!row.effectiveV4() || !multiWanMeasured || !multiWanConclusive) return State.NEUTRAL;
        return multiWanDetected > 1 ? State.AMBER : State.GOOD;
    }

    private String multiWanText(AdapterHeaderModel.Adapter row) {
        if (!row.effectiveV4()) return "No aplica";
        if (!multiWanMeasured) return "Comprobando…";
        if (!multiWanConclusive) return "Inconcluso";
        return multiWanDetected > 1 ? "Detectado: " + multiWanDetected : "No detectado";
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
        if (!lanApplicable(row)) return "No aplica";
        if (!row.effectiveV4()) return "No medido en esta interfaz";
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

    private static IphlpUnicast bestV6(List<IphlpUnicast> addresses, boolean globalOnly) {
        IphlpUnicast fallback = null;
        for (IphlpUnicast address: addresses) {
            if (IpTools.isGlobalV6(address.ip())) return address;
            if (!globalOnly && fallback == null && !address.ip().regionMatches(true, 0, "fe80", 0, 4)) fallback = address;
            if (!globalOnly && fallback == null) fallback = address;
        }
        return fallback;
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
        if (headerSnapshot != null) for (AdapterHeaderModel.Adapter row: headerSnapshot.adapters()) if (row.effectiveV4()) {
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
        String counters = "in " + in + "  out " + out;
        String rates = h == null ? "tasas no muestreadas en este adaptador"
                : "tasas/s in " + inRate + "  out " + outRate;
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

    private static String mtu(int v) { return v > 0 ? Integer.toString(v) : "—"; }
}
