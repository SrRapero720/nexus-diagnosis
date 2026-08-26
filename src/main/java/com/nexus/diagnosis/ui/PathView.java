package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NicHardware;
import javafx.geometry.Pos;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.List;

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
    private int pathBucket = -1, adapterCols = 4;
    private VBox cardDual, cardAdapters, cardWifi, cardLan;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VLine dualV, dualGlobalV, dualGatewayV, dualDnsV, dualEgressV, eyeV, pmtuV, wifiV, lanConflictV;
    private FlowPane dualSignals;
    private Label wifiSub, wifiCongest, routeConflict, deviceProblem;
    private VBox eyeTable, adaptersTable, wifiHistogram, lanConflictRows;
    // ESTADO DE LA TABLA DE ADAPTADORES: SE RECONSTRUYE CUANDO LLEGAN LOS ADAPTADORES, LOS DRIVERS O LOS CONTADORES
    private AdapterFacts.Snapshot lastSnap;
    private List<Iphlp.IfStats> lastIfStats;
    private List<NicHardware.NicDevice> lastDevices;
    private SystemInfo.NicHealth lastHealth;
    private LanAnomalies lastLan;
    private State lanAccessState = State.NEUTRAL, lanGatewayState = State.NEUTRAL,
            lanDhcpState = State.NEUTRAL, lanTrafficState = State.NEUTRAL;
    private String lanDhcpText = "Sin medir", lanDhcpTip = "Auditoría DHCP sin medir";
    private State pmtuState = State.NEUTRAL, routesState = State.NEUTRAL, nicState = State.NEUTRAL;

    PathView(DashboardView.NoticeSink notices) {
        this.notices = notices;
        cardDual = dualCard();
        cardAdapters = adaptersCard();
        cardWifi = wifiCard();
        cardLan = lanCard();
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
    VBox conflictsNode() { return cardLan; }

    // EL INVENTARIO FUSIONADO ABRE LA SECCION; CONFLICTOS YA VIVEN EN LA FRANJA DE INFORMACION GENERAL
    void reflow(double width) {
        if (pathGrid == null) return;
        int nextAdapterCols = width >= 1120 ? 4 : (width >= 540 ? 2 : 1);
        if (adapterCols != nextAdapterCols) {
            adapterCols = nextAdapterCols;
            if (lastSnap != null) rebuildAdapterTable();
        }
        int cols = width >= 1120 ? 4 : (width >= 760 ? 2 : 1);
        if (cols == pathBucket) return;
        pathBucket = cols;
        applyGridColumns(pathGrid, cols);
        if (cols == 4) {
            pathGrid.add(cardAdapters, 0, 0, 4, 1);
            pathGrid.add(cardWifi, 0, 1, 2, 1);
            pathGrid.add(cardDual, 2, 1, 2, 1);
        } else if (cols == 2) {
            pathGrid.add(cardAdapters, 0, 0, 2, 1);
            pathGrid.add(cardWifi, 0, 1);
            pathGrid.add(cardDual, 1, 1);
        } else {
            VBox[] stack = {cardAdapters, cardWifi, cardDual};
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

    // CELDA DE DIRECCION COPIABLE; "—" APAGADO SI NO HAY DATO
    private Node addrCell(String v) {
        return v == null || v.isEmpty() || v.equals("—") ? colored("—", SCALE_TAG, N500) : copyCell(v, SCALE_TAG, N300);
    }

    // BLOQUE FUSIONADO: NIC ACTIVOS + ESTADO DE CONEXION + RUTA, MTU, DNS, DHCP, TRAFICO Y CONTADORES
    private VBox adaptersCard() {
        pmtuV = vline();
        routeConflict = styled("", "nx-banner");
        routeConflict.setVisible(false);
        routeConflict.setManaged(false);
        deviceProblem = styled("", "nx-banner");
        deviceProblem.setVisible(false);
        deviceProblem.setManaged(false);
        adaptersTable = new VBox(2);
        adaptersTable.getChildren().setAll(hint("Sin inventario de adaptadores"));

        VBox body = new VBox(10, metric("Firma del enlace", pmtuV.pill().node), routeConflict, deviceProblem,
                adaptersTable);
        return card(12, head(I_NETWORK, "Conexión, adaptadores y MTU",
                styled("Solo interfaces activas · ruta y diagnóstico LAN por adaptador", "nx-sub"), null), body);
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

    private VBox lanCard() {
        lanConflictV = vline();
        lanConflictRows = new VBox(2, hint("Conflictos IP sin medir"));
        HBox header = new HBox(7, icon(I_WARN, 15, ACCENT_300), styled("CONFLICTOS IP / DAD / ARP", "nx-kicker"));
        header.setAlignment(Pos.CENTER_LEFT);
        VBox pane = new VBox(8, header, lanConflictV.pill().node, lanConflictRows);
        pane.setPadding(new Insets(13, 16, 13, 16));
        pane.setMinWidth(0);
        pane.setMaxWidth(Double.MAX_VALUE);
        return pane;
    }

    // ---- ACTUALIZACIONES ----

    // FUSIONA LAS SEÑALES DE CONEXION EN LA FILA DEL ADAPTADOR; SOLO LOS CONFLICTOS CONSERVAN TARJETA PROPIA
    void updateLan(LanAnomalies lan) {
        lastLan = lan;
        if (lan == null) {
            lanAccessState = State.NEUTRAL;
            lanGatewayState = State.NEUTRAL;
            lanDhcpState = State.NEUTRAL;
            lanTrafficState = State.NEUTRAL;
            lanDhcpText = "Sin medir";
            lanDhcpTip = "Auditoría DHCP sin medir";
            setV(lanConflictV, State.NEUTRAL, "Sin medir", "Conflictos IP sin medir");
            lanConflictRows.getChildren().setAll(hint("Conflictos IP sin medir"));
            notice("connection-ipv4", "Asignación IPv4", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-gateway", "Puerta de enlace", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-dhcp", "Respondedores DHCP", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-traffic", "Tráfico LAN", State.NEUTRAL, false, cardAdapters, null);
            notice("connection-conflicts", "Conflictos IP", State.NEUTRAL, false, cardLan, null);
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

        List<Node> conflictRows = new ArrayList<>();
        for (LanAnomalies.IpConflict conflict: lan.conflicts()) {
            String macs = conflict.macs().isEmpty() ? "sin MAC" : String.join(" / ", conflict.macs());
            conflictRows.add(new VBox(1,
                    colored(Text.dash(conflict.ip()) + " · " + Text.dash(conflict.adapter()), SCALE_TAG,
                            levelColor(conflict.level())),
                    colored(macs + " · " + Text.dash(conflict.evidence()), SCALE_MICRO, N400)));
        }
        String conflictText = switch (lan.conflictLevel()) {
            case GOOD -> "No detectados";
            case WARNING -> "Indicio detectado";
            case DANGER -> lan.conflicts().size() + (lan.conflicts().size() == 1
                    ? " conflicto crítico" : " conflictos críticos");
            case UNKNOWN -> "Sin medir";
        };
        setV(lanConflictV, levelState(lan.conflictLevel()), conflictText, Text.dash(lan.conflictReason()));
        if (conflictRows.isEmpty() && lan.conflictLevel() != LanAnomalies.Level.GOOD)
            conflictRows.add(hint(Text.dash(lan.conflictReason())));
        lanConflictRows.getChildren().setAll(conflictRows);
        notice("connection-conflicts", "Conflictos IP", levelState(lan.conflictLevel()),
                lan.conflictLevel() != LanAnomalies.Level.UNKNOWN, cardLan, null);
        rebuildAdapterTable();
        updateAdaptersState();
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
    void updatePmtu(Pmtu.PathMtu pm, int mtuV4, int mtuV6, long stamp) {
        if (pm == null) {
            setV(pmtuV, State.NEUTRAL, "Sin medir", "Firma del enlace sin medir");
            pmtuState = State.NEUTRAL;
            updateAdaptersState();
            notice("pmtu", "MTU de ruta", State.NEUTRAL, false, cardAdapters, null);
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
    }

    // ALMACENA LOS DRIVERS, LA SALUD DEL NIC PRIMARIO (TASAS DE ERROR) Y EL AÑO, Y RECONSTRUYE LA TABLA
    void updateNic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long stamp) {
        lastHealth = primary;
        lastDevices = devices;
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
        boolean hasDefault = !snap.defaultRoutes().isEmpty();
        routesState = conflict || !hasDefault ? State.BAD : State.GOOD;
        updateAdaptersState();
        notice("routes", "Ruta por defecto", routesState, true, cardAdapters, null);
        rebuildAdapterTable();
    }

    // CRUZA SOLO CADA NIC ONLINE CON HARDWARE Y CONTADORES; LOS DESHABILITADOS O SIN ENLACE NO SATURAN LA TABLA
    private void rebuildAdapterTable() {
        if (lastSnap == null) return;
        List<Node> rows = new ArrayList<>();
        List<NicHardware.NicDevice> bound = new ArrayList<>();
        for (AdapterFacts.Nic n: lastSnap.nics()) {
            if (n.category() == AdapterFacts.Category.LOOPBACK) continue;
            Iphlp.IfStats stats = matchStats(n.ifIndex());
            if (!n.up() || stats != null && stats.mediaConnectState() == 2) continue;
            NicHardware.NicDevice dev = matchDevice(n);
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            rows.add(adapterRow(n, dev, stats));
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
    }

    private NicHardware.NicDevice matchDevice(AdapterFacts.Nic nic) {
        if (lastDevices == null || nic.description() == null || nic.description().isBlank()) return null;
        String desc = nic.description();
        for (NicHardware.NicDevice d: lastDevices) if (d.friendly().equalsIgnoreCase(desc)) return d;
        for (NicHardware.NicDevice d: lastDevices) if (d.friendly().contains(desc) || desc.contains(d.friendly())) return d;
        return null;
    }

    private Iphlp.IfStats matchStats(int ifIndex) {
        if (lastIfStats == null) return null;
        for (Iphlp.IfStats s: lastIfStats) if (s.ifIndex() == ifIndex) return s;
        return null;
    }

    private GridPane adapterRow(AdapterFacts.Nic n, NicHardware.NicDevice dev, Iphlp.IfStats st) {
        int media = st != null ? st.mediaConnectState() : -1;
        State mediaState = media == 2 ? State.BAD : n.up() ? State.GOOD : PathVerdict.mediaState(media);
        String mediaText = media == 1 ? "Conectado" : n.up() ? "Activo" : "Desconectado";
        String bus = dev != null && !dev.busType().isBlank() ? dev.busType() : "—";
        String link = n.txSpeed() > 0 ? Text.rateLine(n.txSpeed() / 1e6) : "—";
        VBox nameCol = new VBox(1, colored(n.friendly(), SCALE_TAG, TEXT),
                colored("bus " + bus + " · " + link, SCALE_MICRO, N500));
        HBox name = new HBox(6, icon(categoryGlyph(n.category()), 13, ACCENT_300), nameCol);
        name.setAlignment(Pos.CENTER_LEFT);
        String ipv4 = n.unicastV4().isEmpty() ? "—" : n.unicastV4().get(0).ip();
        // PREFERIR LA GUA/ULA SOBRE LA LINK-LOCAL fe80 EN LA COLUMNA IPv6
        String ipv6 = "—";
        for (IphlpUnicast u: n.unicastV6()) {
            if (ipv6.equals("—")) ipv6 = u.ip();
            if (!u.ip().regionMatches(true, 0, "fe80", 0, 4)) { ipv6 = u.ip(); break; }
        }
        boolean mtuDiff = n.mtuV4() > 0 && n.mtuV6() > 0 && n.mtuV4() != n.mtuV6();
        String mtuColor = mtuDiff ? AMBER : N300;
        VBox mtuByFamily = new VBox(3,
                colored("IPv4 → " + mtu(n.mtuV4()), SCALE_TAG, mtuColor),
                colored("IPv6 → " + mtu(n.mtuV6()), SCALE_TAG, mtuColor));
        LanAnomalies.Access access = accessFor(n.ifIndex());
        State assignmentState = access == null ? State.NEUTRAL : levelState(access.dhcpLevel());
        VBox assignment = new VBox(3, addrCell(ipv4), stateBadge(assignmentState,
                access == null ? "Sin medir" : access.dhcpEnabled() ? "Automática" : "Estática",
                access == null ? "Asignación IPv4 sin medir" : Text.dash(access.dhcpReason())
                        + (access.dhcpServer().isBlank() ? "" : " · DHCP " + access.dhcpServer())));
        VBox routes = routesFor(n.ifIndex(), access);
        VBox dns = new VBox(2);
        if (!n.dnsV4().isEmpty()) dns.getChildren().add(copyCell(String.join(" / ", n.dnsV4()), SCALE_TAG, N300));
        if (!n.dnsV6().isEmpty()) dns.getChildren().add(copyCell(String.join(" / ", n.dnsV6()), SCALE_MICRO, N500));
        if (dns.getChildren().isEmpty()) dns.getChildren().add(colored("—", SCALE_TAG, N500));
        SystemInfo.NicHealth health = lastHealth != null && lastHealth.nic() != null
                && lastHealth.nic().ifIndex() == n.ifIndex() ? lastHealth : null;
        VBox lan = lanCell(n.ifIndex(), access != null && access.primary());
        lan.getChildren().add(countersCell(st, health));
        return adapterPanel(
                adapterMetric("Adaptador", name),
                adapterMetric("Estado", stateBadge(mediaState, mediaText, "Enlace: " + mediaText)),
                adapterMetric("IPv4 / asignación", assignment),
                adapterMetric("IPv6", addrCell(ipv6)),
                adapterMetric("MTU", mtuByFamily),
                adapterMetric("Ruta por defecto", routes),
                adapterMetric("DNS activos", dns),
                adapterMetric("DHCP / LAN / contadores", lan));
    }

    private VBox adapterMetric(String title, Node value) {
        VBox tile = new VBox(6, styled(title, "nx-table-head"), value);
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
        for (int i = 0; i < metrics.length; i++) panel.add(metrics[i], i % cols, i / cols);
        int rows = (metrics.length + cols - 1) / cols;
        panel.setMinHeight(rows * 84 + Math.max(0, rows - 1) * 8 + 16);
    }

    private Node stateBadge(State state, String text, String tip) {
        VLine line = vline();
        setV(line, state, text, tip);
        return line.pill().node;
    }

    private LanAnomalies.Access accessFor(int ifIndex) {
        if (lastLan == null) return null;
        for (LanAnomalies.Access access: lastLan.access()) if (access.ifIndex() == ifIndex) return access;
        return null;
    }

    private VBox routesFor(int ifIndex, LanAnomalies.Access access) {
        VBox box = new VBox(3);
        if (lastSnap != null) for (IphlpRoute route: lastSnap.defaultRoutes()) {
            if (route.ifIndex() != ifIndex) continue;
            String family = route.destPrefix().indexOf(':') < 0 ? "IPv4" : "IPv6";
            String next = route.nextHop() == null || route.nextHop().isBlank() ? "on-link" : route.nextHop();
            box.getChildren().add(copyCell(family + " → " + next + " · m" + route.metric(), SCALE_TAG, N300));
        }
        if (access != null) box.getChildren().add(stateBadge(levelState(access.gatewayLevel()),
                accessText(access.gatewayLevel(), false), Text.dash(access.gatewayReason())));
        if (box.getChildren().isEmpty()) box.getChildren().add(colored("—", SCALE_TAG, N500));
        return box;
    }

    private VBox lanCell(int ifIndex, boolean primary) {
        VBox box = new VBox(3);
        if (primary) box.getChildren().add(stateBadge(lanDhcpState, lanDhcpText, lanDhcpTip));
        LanAnomalies.Traffic measured = null;
        if (lastLan != null) for (LanAnomalies.Traffic traffic: lastLan.traffic()) {
            if (traffic.ifIndex() == ifIndex) { measured = traffic; break; }
        }
        if (measured != null) {
            String detail = "Broadcast in/out " + bitRate(measured.inBroadcastBps()) + " / "
                    + bitRate(measured.outBroadcastBps()) + " · non-unicast " + measured.inNonUnicastPps() + " / "
                    + measured.outNonUnicastPps() + " pps · " + Text.dash(measured.reason());
            box.getChildren().add(stateBadge(levelState(measured.level()), levelText(measured.level()), detail));
        } else if (!primary) {
            box.getChildren().add(colored("—", SCALE_TAG, N500));
        }
        return box;
    }

    // CELDA DE CONTADORES: ERRORES/DESCARTES in/out DEL ifIndex CON EL MISMO VEREDICTO QUE EL PDF (PathVerdict.counterState):
    // ROJO SI HAY TASA ACTUAL (SOLO SE MUESTREA EN EL NIC PRIMARIO), AMBAR SI SOLO HAY ACUMULADO, "—" SIN DATOS
    private Node countersCell(Iphlp.IfStats st, SystemInfo.NicHealth h) {
        if (st == null) return colored("—", SCALE_TAG, N500);
        State s = h != null
                ? PathVerdict.counterState(h.inErrorsPerSec(), h.outErrorsPerSec(), h.inDiscardsPerSec(), h.outDiscardsPerSec(),
                        st.inErrors(), st.outErrors(), st.inDiscards(), st.outDiscards())
                : PathVerdict.counterState(0, 0, 0, 0, st.inErrors(), st.outErrors(), st.inDiscards(), st.outDiscards());
        String counters = "err " + st.inErrors() + "/" + st.outErrors() + " · desc " + st.inDiscards() + "/" + st.outDiscards();
        HBox cell = new HBox(6, statusIcon(s, "Contadores: " + counters), colored(counters, SCALE_TAG, N400));
        cell.setAlignment(Pos.CENTER_LEFT);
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

    private static String levelText(LanAnomalies.Level level) {
        if (level == null) return "Inconcluso";
        return switch (level) {
            case GOOD -> "Normal";
            case WARNING -> "Elevado";
            case DANGER -> "Tormenta detectada";
            case UNKNOWN -> "Inconcluso";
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

    private static String accessText(LanAnomalies.Level level, boolean dhcp) {
        if (level == null) return "Inconcluso";
        return switch (level) {
            case GOOD -> dhcp ? "Correcta" : "Disponible";
            case WARNING -> dhcp ? "Incompleta" : "Alcance incierto";
            case DANGER -> dhcp ? "Sin configuración" : "Sin acceso";
            case UNKNOWN -> "Inconcluso";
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

    private static String bitRate(long bps) {
        return Text.rateLine(Math.max(0, bps) / 1_000_000.0);
    }

    private static String categoryGlyph(AdapterFacts.Category c) {
        return switch (c) {
            case WIFI -> I_WIFI;
            case ETHERNET -> I_NETWORK;
            default -> I_STREAM;
        };
    }

    private static String mtu(int v) { return v > 0 ? Integer.toString(v) : "—"; }
}
