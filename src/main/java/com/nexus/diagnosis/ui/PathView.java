package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NicHardware;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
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

    // COLUMNAS DE LA TABLA DE SEÑALES v6 (UN CHECKMARK POR SEÑAL)
    private static final Col[] V6_SIGNAL_COLS = {
        new Col("Global", 0, Pos.CENTER, true),
        new Col("Gateway", 0, Pos.CENTER, true),
        new Col("DNS", 0, Pos.CENTER, true),
        new Col("Egreso", 0, Pos.CENTER, true),
    };

    // TABLA DE CONEXION POR FAMILIA DE HAPPY EYEBALLS: UN ANCLA POR FILA CON SUS PIERNAS v4/v6
    private static final Col[] EYE_COLS = {
            new Col("Host", 0, Pos.CENTER_LEFT, true),
            new Col("IPv4", 140, Pos.CENTER_LEFT, false),
            new Col("IPv6", 170, Pos.CENTER_LEFT, false)
    };

    // COLUMNAS DE LA TABLA DE ADAPTADORES (UNA FILA POR NIC, CON ESTADO ACTIVO/CAIDO)
    private static final Col[] ADAPTER_COLS = {
        new Col("Adaptador", 170, Pos.CENTER_LEFT, false),
        new Col("Estado", 60, Pos.CENTER_LEFT, false),
        new Col("IPv4", 116, Pos.CENTER_LEFT, false),
        new Col("IPv6", 150, Pos.CENTER_LEFT, false),
        new Col("MTU", 74, Pos.CENTER_LEFT, false),
        new Col("Gateway", 116, Pos.CENTER_LEFT, false),
        new Col("DNS", 116, Pos.CENTER_LEFT, false),
        new Col("Driver", 150, Pos.CENTER_LEFT, false),
        new Col("Contadores", 0, Pos.CENTER_LEFT, true),
    };

    private final VBox root;
    private GridPane pathGrid;
    private int pathBucket = -1;
    private VBox cardDual, cardAdapters, cardWifi, cardLan;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VLine dualV, eyeV, pmtuV, wifiV, lanAccessDhcpV, lanGatewayV, lanDhcpV, lanTrafficV, lanConflictV;
    private Label dualWhen, lanWhen;
    private VBox dualSignals;
    private Label wifiSub, wifiCongest, wifiWhen, routeConflict, deviceProblem, adaptersWhen;
    private VBox eyeTable, adaptersTable, routeList, wifiHistogram, lanAccessRows, lanDhcpRows, lanTrafficRows,
            lanConflictRows;
    // ESTADO DE LA TABLA DE ADAPTADORES: SE RECONSTRUYE CUANDO LLEGAN LOS ADAPTADORES, LOS DRIVERS O LOS CONTADORES
    private AdapterFacts.Snapshot lastSnap;
    private List<Iphlp.IfStats> lastIfStats;
    private List<NicHardware.NicDevice> lastDevices;
    private SystemInfo.NicHealth lastHealth;
    private int lastYear;

    PathView() {
        cardDual = dualCard();
        cardAdapters = adaptersCard();
        cardWifi = wifiCard();
        cardLan = lanCard();
        for (VBox c: new VBox[]{cardDual, cardAdapters, cardWifi, cardLan}) {
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        pathGrid = new GridPane();
        pathGrid.setHgap(14);
        pathGrid.setVgap(14);
        reflow(1300);

        HBox title = new HBox(9, icon(I_ROUTE, 17, ACCENT_300), styled("Ruta y enlace", "nx-section-title"));
        title.setAlignment(Pos.CENTER_LEFT);
        root = new VBox(12, title, pathGrid);
    }

    Node node() { return root; }

    // 2 COLUMNAS EN ANCHO (PAREJAS LADO A LADO), 1 APILADA EN ESTRECHO; CACHEA EL BUCKET COMO reflowMosaic
    void reflow(double width) {
        if (pathGrid == null) return;
        int cols = width >= 760 ? 2 : 1;
        if (cols == pathBucket) return;
        pathBucket = cols;
        applyGridColumns(pathGrid, cols);
        if (cols == 2) {
            // WIFI/DOBLE PILA ARRIBA; ANOMALIAS Y LA TABLA ANCHA DE ADAPTADORES OCUPAN FILAS COMPLETAS
            pathGrid.add(cardWifi, 0, 0);
            pathGrid.add(cardDual, 1, 0);
            pathGrid.add(cardLan, 0, 1, 2, 1);
            pathGrid.add(cardAdapters, 0, 2, 2, 1);
        } else {
            VBox[] stack = {cardWifi, cardDual, cardAdapters, cardLan};
            for (int i = 0; i < stack.length; i++) pathGrid.add(stack[i], 0, i);
        }
    }

    // ---- TARJETAS ----

    // CELDA DE CHECKMARK: null = SIN MEDIR (NEUTRAL), true = PRESENTE (VERDE), false = AUSENTE (ROJO)
    private Label checkCell(Boolean ok) {
        Label g = glyph(ok == null ? I_MORE : ok ? I_CHECK_C : I_X_C, 15);
        g.getStyleClass().add(ok == null ? "nx-neutral" : ok ? "nx-good" : "nx-bad");
        return g;
    }

    private HBox signalRow(Boolean g, Boolean gw, Boolean dns, Boolean eg) {
        return columnRow(false, V6_SIGNAL_COLS, checkCell(g), checkCell(gw), checkCell(dns), checkCell(eg));
    }

    private VBox dualCard() {
        dualV = vline();
        eyeV = vline();
        dualSignals = new VBox(2, headerRow(V6_SIGNAL_COLS), signalRow(null, null, null, null));
        dualWhen = styled("", "nx-micro");
        eyeTable = new VBox();
        eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
        VBox body = new VBox(6, metric("Doble pila", dualV.pill().node),
                styled("Señales v6", "nx-sub"), dualSignals,
                metric("IPv6 fino", eyeV.pill().node), new VBox(headerRow(EYE_COLS), eyeTable), dualWhen);
        return card(12, head(I_GLOBE, "Doble pila / IPv6", styled("Veredicto y conexión por familia", "nx-sub"), null), body);
    }

    // CELDA DE DIRECCION COPIABLE; "—" APAGADO SI NO HAY DATO
    private Node addrCell(String v) {
        return v == null || v.isEmpty() || v.equals("—") ? colored("—", SCALE_TAG, N500) : copyCell(v, SCALE_TAG, N300);
    }

    // BLOQUE FUSIONADO (1x2): PATH MTU + NIC ACTIVO + TABLA DE ADAPTADORES + RUTAS POR DEFECTO + DRIVERS FISICOS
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
        routeList = new VBox(2);
        routeList.getChildren().setAll(hint("Sin rutas por defecto"));
        adaptersWhen = styled("", "nx-micro");

        VBox body = new VBox(10, metric("Firma del enlace", pmtuV.pill().node), routeConflict, deviceProblem,
                new VBox(2, headerRow(ADAPTER_COLS), adaptersTable),
                styled("Rutas por defecto", "nx-sub"), routeList, adaptersWhen);
        return card(12, head(I_NETWORK, "Adaptadores, rutas y MTU",
                styled("Por adaptador: estado, IP, MTU, driver y contadores · firma del enlace", "nx-sub"), null), body);
    }

    private VBox wifiCard() {
        wifiV = vline();
        wifiSub = styled("radio — sin datos", "nx-sub");
        wifiCongest = styled("", "nx-sub");
        wifiHistogram = new VBox(3);
        wifiWhen = styled("", "nx-micro");
        VBox body = new VBox(6, wifiV.pill().node, wifiSub,
                styled("Ocupación por canal (2.4/5 GHz)", "nx-sub"), wifiHistogram, wifiCongest, wifiWhen);
        return card(12, head(I_WIFI, "WiFi — radio y congestión", styled("Enlace y APs visibles", "nx-sub"), null), body);
    }

    private VBox lanCard() {
        lanAccessDhcpV = vline();
        lanGatewayV = vline();
        lanDhcpV = vline();
        lanTrafficV = vline();
        lanConflictV = vline();
        lanAccessRows = new VBox(2, hint("Acceso Ethernet/WiFi sin medir"));
        lanDhcpRows = new VBox(2, hint("Sondeo DHCP sin medir"));
        lanTrafficRows = new VBox(2, hint("Tráfico broadcast/non-unicast sin medir"));
        lanConflictRows = new VBox(2, hint("Conflictos IP sin medir"));
        lanWhen = styled("", "nx-micro");
        VBox body = new VBox(10,
                metric("Asignación IPv4 / DHCP", lanAccessDhcpV.pill().node),
                metric("Puerta de enlace", lanGatewayV.pill().node), lanAccessRows,
                metric("Respondedores DHCP", lanDhcpV.pill().node), lanDhcpRows,
                metric("Broadcast / non-unicast", lanTrafficV.pill().node), lanTrafficRows,
                metric("Conflictos IP / DAD / ARP", lanConflictV.pill().node), lanConflictRows, lanWhen);
        return card(12, head(I_WARN, "Estado Ethernet / WiFi",
                styled("Acceso Ethernet/WiFi, DHCP, tráfico y direcciones duplicadas", "nx-sub"), null), body);
    }

    // ---- ACTUALIZACIONES ----

    // ACTUALIZA LOS TRES RESULTADOS Y SUS LISTAS RETENIDAS; LA TARJETA Y EL GRID NO SE RECONSTRUYEN
    void updateLan(LanAnomalies lan) {
        if (lan == null) {
            setV(lanAccessDhcpV, State.NEUTRAL, "sin medir", "Asignación IPv4/DHCP sin medir");
            setV(lanGatewayV, State.NEUTRAL, "sin medir", "Puerta de enlace sin medir");
            setV(lanDhcpV, State.NEUTRAL, "sin medir", "Sondeo DHCP sin medir");
            setV(lanTrafficV, State.NEUTRAL, "sin medir", "Tráfico broadcast/non-unicast sin medir");
            setV(lanConflictV, State.NEUTRAL, "sin medir", "Conflictos IP sin medir");
            lanAccessRows.getChildren().setAll(hint("Acceso Ethernet/WiFi sin medir"));
            lanDhcpRows.getChildren().setAll(hint("Sondeo DHCP sin medir"));
            lanTrafficRows.getChildren().setAll(hint("Tráfico broadcast/non-unicast sin medir"));
            lanConflictRows.getChildren().setAll(hint("Conflictos IP sin medir"));
            lanWhen.setText("");
            return;
        }

        LanAnomalies.Access worstDhcp = null, worstGateway = null;
        List<Node> accessRows = new ArrayList<>();
        for (LanAnomalies.Access access: lan.access()) {
            if (worstDhcp == null || levelRank(access.dhcpLevel()) > levelRank(worstDhcp.dhcpLevel()))
                worstDhcp = access;
            if (worstGateway == null || levelRank(access.gatewayLevel()) > levelRank(worstGateway.gatewayLevel()))
                worstGateway = access;
            LanAnomalies.Level rowLevel = levelRank(access.dhcpLevel()) >= levelRank(access.gatewayLevel())
                    ? access.dhcpLevel() : access.gatewayLevel();
            String medium = ("WIFI".equals(access.category()) ? "WiFi" : "Ethernet")
                    + (access.primary() ? " · ruta activa" : "");
            String address = access.ipv4().isBlank() ? "sin IPv4" : access.ipv4();
            String gateway = access.gateway().isBlank() ? "sin gateway" : "gateway " + access.gateway();
            accessRows.add(new VBox(1,
                    colored(medium + " · " + Text.dash(access.adapter()) + " · " + address + " · " + gateway,
                            SCALE_TAG, levelColor(rowLevel)),
                    colored("DHCP: " + Text.dash(access.dhcpReason()), SCALE_MICRO,
                            levelColor(access.dhcpLevel())),
                    colored("Gateway: " + Text.dash(access.gatewayReason()), SCALE_MICRO,
                            levelColor(access.gatewayLevel()))));
        }
        if (worstDhcp == null) {
            setV(lanAccessDhcpV, State.NEUTRAL, "sin enlace activo", "No hay Ethernet o WiFi conectado");
            setV(lanGatewayV, State.NEUTRAL, "sin enlace activo", "No hay Ethernet o WiFi conectado");
            accessRows.add(hint("No hay interfaces Ethernet/WiFi conectadas"));
        } else {
            setV(lanAccessDhcpV, levelState(worstDhcp.dhcpLevel()), accessText(worstDhcp.dhcpLevel(), true),
                    worstDhcp.adapter() + " · " + Text.dash(worstDhcp.dhcpReason()));
            setV(lanGatewayV, levelState(worstGateway.gatewayLevel()), accessText(worstGateway.gatewayLevel(), false),
                    worstGateway.adapter() + " · " + Text.dash(worstGateway.gatewayReason()));
        }
        lanAccessRows.getChildren().setAll(accessRows);

        LanAnomalies.DhcpScan dhcp = lan.dhcp();
        List<Node> dhcpRows = new ArrayList<>();
        int responders = dhcp == null ? 0 : dhcp.servers().size();
        boolean configurationsDiffer = DhcpProbe.divergent(dhcp);
        State dhcpState;
        String dhcpText;
        String dhcpDetail;
        if (dhcp == null || !dhcp.attempted()) {
            dhcpState = State.NEUTRAL;
            dhcpText = "sin medir";
            dhcpDetail = "Ejecuta Diagnóstico profundo para auditar respondedores DHCP";
        } else if (!dhcp.error().isBlank()) {
            dhcpState = State.NEUTRAL;
            dhcpText = "inconcluso";
            dhcpDetail = dhcp.error();
        } else if (responders == 0) {
            dhcpState = State.NEUTRAL;
            dhcpText = "0 respondedores · inconcluso";
            dhcpDetail = "No se recibió respuesta DHCP; la ausencia de respuesta no prueba que no exista otro servidor";
        } else if (dhcp.identityConflict()) {
            dhcpState = State.BAD;
            dhcpText = "identidad DHCP inconsistente";
            dhcpDetail = "Un mismo Server Identifier respondió con configuraciones incompatibles";
        } else if (responders == 1) {
            dhcpState = State.GOOD;
            dhcpText = "1 respondedor observado";
            dhcpDetail = "Una configuración DHCP observada";
        } else {
            dhcpState = configurationsDiffer ? State.BAD : State.AMBER;
            dhcpText = responders + " respondedores · "
                    + (configurationsDiffer ? "configuraciones diferentes" : "configuración coincidente");
            dhcpDetail = configurationsDiffer ? "Máscara, gateway, DNS, dominio, rutas o WPAD difieren entre respuestas"
                    : "Múltiples servidores anunciaron la misma configuración de red";
        }
        if (dhcp != null && dhcp.at() > 0) dhcpDetail += " · " + Text.measuredAt(dhcp.at());
        setV(lanDhcpV, dhcpState, dhcpText, dhcpDetail);
        if (dhcp != null) for (LanAnomalies.DhcpServer server: dhcp.servers()) {
            String network = Text.dash(server.subnetMask()) + " · gw " + Text.dash(server.gateway());
            String dns = server.dns().isEmpty() ? "—" : String.join(" / ", server.dns());
            String address = server.offeredIp() == null || server.offeredIp().isBlank()
                    ? "respuesta a DHCPINFORM" : "oferta " + server.offeredIp();
            String options = (!server.domain().isBlank() ? "dominio " + server.domain() + " · " : "")
                    + (!server.wpad().isBlank() ? "WPAD " + server.wpad() + " · " : "")
                    + (!server.routes().isEmpty() ? server.routes().size() + " ruta(s) classless" : "");
            VBox row = new VBox(1,
                    colored(Text.dash(server.serverId()) + " · origen " + Text.dash(server.source()), SCALE_TAG, TEXT),
                    colored(address + " · " + network + " · DNS " + dns,
                            SCALE_MICRO, N500));
            if (!options.isBlank()) row.getChildren().add(colored(options, SCALE_MICRO, N500));
            dhcpRows.add(row);
        }
        if (dhcpRows.isEmpty()) dhcpRows.add(hint(dhcpDetail));
        lanDhcpRows.getChildren().setAll(dhcpRows);

        LanAnomalies.Traffic worst = null;
        List<Node> trafficRows = new ArrayList<>();
        for (LanAnomalies.Traffic traffic: lan.traffic()) {
            if (worst == null || levelRank(traffic.level()) > levelRank(worst.level())) worst = traffic;
            String broadcast = "broadcast in/out " + bitRate(traffic.inBroadcastBps()) + " / "
                    + bitRate(traffic.outBroadcastBps());
            String packets = "non-unicast in/out " + traffic.inNonUnicastPps() + " / "
                    + traffic.outNonUnicastPps() + " pps";
            trafficRows.add(new VBox(1,
                    colored(Text.dash(traffic.adapter()) + " · " + levelText(traffic.level()), SCALE_TAG,
                            levelColor(traffic.level())),
                    colored(broadcast + " · " + packets, SCALE_MICRO, N400),
                    colored(Text.dash(traffic.reason()), SCALE_MICRO, N500)));
        }
        if (worst == null) {
            setV(lanTrafficV, State.NEUTRAL, "sin interfaces medidas", "Se requiere una ventana de contadores");
            trafficRows.add(hint("Sin interfaces medidas"));
        } else {
            setV(lanTrafficV, levelState(worst.level()), levelText(worst.level()),
                    Text.dash(worst.reason()) + " · muestra " + worst.sampleMs() + " ms");
        }
        lanTrafficRows.getChildren().setAll(trafficRows);

        List<Node> conflictRows = new ArrayList<>();
        for (LanAnomalies.IpConflict conflict: lan.conflicts()) {
            String macs = conflict.macs().isEmpty() ? "sin MAC" : String.join(" / ", conflict.macs());
            conflictRows.add(new VBox(1,
                    colored(Text.dash(conflict.ip()) + " · " + Text.dash(conflict.adapter()), SCALE_TAG,
                            levelColor(conflict.level())),
                    colored(macs + " · " + Text.dash(conflict.evidence()), SCALE_MICRO, N400)));
        }
        String conflictText = switch (lan.conflictLevel()) {
            case GOOD -> "sin evidencia observada";
            case WARNING -> "indicio de conflicto";
            case DANGER -> lan.conflicts().size() + (lan.conflicts().size() == 1
                    ? " conflicto crítico" : " conflictos críticos");
            case UNKNOWN -> "sin medir";
        };
        setV(lanConflictV, levelState(lan.conflictLevel()), conflictText, Text.dash(lan.conflictReason()));
        if (conflictRows.isEmpty()) conflictRows.add(hint(Text.dash(lan.conflictReason())));
        lanConflictRows.getChildren().setAll(conflictRows);
        lanWhen.setText(Text.measuredAt(lan.at()));
    }

    // DOBLE PILA (VEREDICTO GRUESO) + Eyeballs (VEREDICTO FINO ACCIONABLE) + TABLA POR ANCLA
    void updateDualStack(Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            setV(dualV, State.NEUTRAL, "sin medir", "Doble pila sin medir");
            setV(eyeV, State.NEUTRAL, "sin medir", "Happy Eyeballs sin medir");
            dualSignals.getChildren().set(1, signalRow(null, null, null, null));
            eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
            dualWhen.setText("");
            return;
        }
        setV(dualV, PathVerdict.dualStackState(ds.verdict()), PathVerdict.dualStackText(ds.verdict()),
                "globalV6=" + ds.hasGlobalV6() + " · v6Gw=" + ds.hasV6Gateway() + " · v6Dns=" + ds.hasV6Dns() + " · v6Egress=" + ds.v6Egress());
        dualSignals.getChildren().set(1, signalRow(ds.hasGlobalV6(), ds.hasV6Gateway(), ds.hasV6Dns(), ds.v6Egress()));
        Eyeballs.Verdict ev = ds.eye();
        setV(eyeV, PathVerdict.eyeState(ev), PathVerdict.eyeText(ev),
                eye != null ? "v4 " + Text.msOrDash(eye.v4AvgMs()) + " · v6 " + Text.msOrDash(eye.v6AvgMs()) + " (v4Ok " + eye.v4Ok()
                        + " · v6Ok " + eye.v6Ok() + "/" + eye.v6Resolved() + ")" : "Sin reporte de Eyeballs");
        List<Node> rows = new ArrayList<>();
        if (eye != null && !eye.races().isEmpty()) for (Eyeballs.Race race: eye.races()) rows.add(eyeRow(race));
        if (rows.isEmpty()) rows.add(hint("Sin carreras registradas"));
        eyeTable.getChildren().setAll(rows);
        dualWhen.setText(Text.measuredAt(stamp));
    }

    private HBox eyeRow(Eyeballs.Race race) {
        return columnRow(true, EYE_COLS, colored(race.host(), SCALE_LABEL, TEXT), legCell(race.v4()), legCell(race.v6()));
    }

    // CELDA DE PIERNA (RECONSTRUIDA, NO CONMUTADA): GLIFO DE FORMA + TEXTO, AMBOS CON COLOR DE ESTADO
    private HBox legCell(Eyeballs.Leg l) {
        State st = PathVerdict.legState(l);
        Label g = glyph(stateGlyph(st), 15);
        g.getStyleClass().add(stateClass(st));
        Label t = styled(PathVerdict.legText(l), "nx-cell");
        t.getStyleClass().add(stateClass(st));
        HBox h = new HBox(5, g, t);
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
    }

    // PMTU: null = SIN MEDIR; UNKNOWN = NO DISPONIBLE (OFFLINE/SIN ICMP); RESTO = MEDIDO CON NARRATIVA PPPoE SI APLICA
    void updatePmtu(Pmtu.PathMtu pm, int mtuV4, int mtuV6, long stamp) {
        if (pm == null) {
            setV(pmtuV, State.NEUTRAL, "sin medir", "Firma del enlace sin medir");
            return;
        }
        boolean measured = !Pmtu.UNKNOWN.equals(pm.verdict());
        // FIRMA = VEREDICTO DE LA MTU DE RUTA (limpia/reducida/agujero negro) + LA MTU MEDIDA; EL ADAPTADOR VA EN LA TABLA
        String val = measured ? PathVerdict.pmtuText(pm.verdict()) + " · MTU " + pm.mtu() : "no disponible (offline / sin ICMP)";
        setV(pmtuV, PathVerdict.pmtuState(pm.verdict()), val, "Hacia " + pm.target() + " · MTU de ruta " + pm.mtu()
                + " · adaptador v4 " + mtu(mtuV4) + " / v6 " + mtu(mtuV6));
        adaptersWhen.setText(Text.measuredAt(stamp));
    }

    // ALMACENA LOS DRIVERS, LA SALUD DEL NIC PRIMARIO (TASAS DE ERROR) Y EL AÑO, Y RECONSTRUYE LA TABLA
    void updateNic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long stamp) {
        lastHealth = primary;
        lastDevices = devices;
        lastYear = year;
        rebuildAdapterTable();
        adaptersWhen.setText(Text.measuredAt(stamp));
    }

    // WIFI: CONEXION ACTUAL O RADIO PRESENTE SIN ASOCIACION, MAS HISTOGRAMA POR CANAL
    void updateWifi(WifiState w, long stamp) {
        if (w == null || !w.present()) {
            setV(wifiV, State.NEUTRAL, w == null ? "sin datos" : "sin radio WiFi", "No hay interfaz WLAN presente");
            wifiSub.setText(w == null ? "radio — sin datos" : "sin adaptador WiFi en el equipo");
            wifiCongest.setText("");
            wifiHistogram.getChildren().setAll(hint("Sin escaneo"));
            wifiWhen.setText("");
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
            setV(wifiV, State.NEUTRAL, "radio encendido, sin asociar",
                    "Interfaz WLAN presente pero no conectada · " + w.scan().size() + " APs visibles");
            wifiSub.setText("no asociado · " + w.scan().size() + " APs visibles");
        }
        List<Node> bars = new ArrayList<>();
        int maxN = 1;
        for (int n: w.channelLoad().values()) maxN = Math.max(maxN, n);
        for (var e: w.channelLoad().entrySet()) bars.add(channelBar(e.getKey(), e.getValue(), maxN, e.getKey() == cur));
        if (bars.isEmpty()) bars.add(hint("Sin APs visibles"));
        wifiHistogram.getChildren().setAll(bars);
        int overlap = w.overlap24();
        wifiCongest.setText(overlap > 0 ? overlap + " AP(s) en 2.4 GHz fuera de 1/6/11 (solape)" : "2.4 GHz sin solape (1/6/11)");
        wifiCongest.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
        wifiCongest.getStyleClass().add(stateClass(PathVerdict.congestionState(overlap)));
        wifiWhen.setText(Text.measuredAt(stamp));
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

    // ADAPTADORES, DRIVERS FISICOS + RUTAS POR DEFECTO Y AVISO DE CONFLICTO MULTI-GATEWAY
    void updateRoutes(AdapterFacts.Snapshot snap, List<Iphlp.IfStats> ifStats, long stamp) {
        lastSnap = snap;
        lastIfStats = ifStats;
        if (snap == null) {
            routeConflict.setVisible(false);
            routeConflict.setManaged(false);
            deviceProblem.setVisible(false);
            deviceProblem.setManaged(false);
            adaptersTable.getChildren().setAll(hint("Sin inventario de adaptadores"));
            routeList.getChildren().setAll(hint("Sin rutas por defecto"));
            return;
        }
        boolean conflict = snap.defaultRouteConflictV4();
        routeConflict.setText(conflict ? "Conflicto: varias rutas por defecto IPv4 con distinto salto (multi-gateway)" : "");
        routeConflict.setVisible(conflict);
        routeConflict.setManaged(conflict);
        List<Node> routes = new ArrayList<>();
        for (IphlpRoute r: snap.defaultRoutes()) routes.add(routeRow(r));
        if (routes.isEmpty()) routes.add(hint("Sin rutas por defecto"));
        routeList.getChildren().setAll(routes);
        rebuildAdapterTable();
        adaptersWhen.setText(Text.measuredAt(stamp));
    }

    // CRUZA CADA NIC CON DRIVER/CONTADORES Y ANEXA LOS DRIVERS FISICOS QUE NO TIENEN ADAPTADOR BINDEADO
    private void rebuildAdapterTable() {
        if (lastSnap == null) return;
        List<Node> rows = new ArrayList<>();
        List<NicHardware.NicDevice> bound = new ArrayList<>();
        for (AdapterFacts.Nic n: lastSnap.nics()) {
            if (n.category() == AdapterFacts.Category.LOOPBACK) continue;
            NicHardware.NicDevice dev = matchDevice(n);
            if (dev != null && !bound.contains(dev)) bound.add(dev);
            rows.add(adapterRow(n, dev, matchStats(n.ifIndex())));
        }
        if (lastDevices != null) for (NicHardware.NicDevice dev: lastDevices) {
            if (dev != null && PathVerdict.physicalBus(dev.busType()) && !bound.contains(dev)) {
                rows.add(orphanDriverRow(dev));
                bound.add(dev);
            }
        }
        NicHardware.NicDevice problem = null;
        for (NicHardware.NicDevice dev: bound) {
            if (!dev.healthy()) { problem = dev; break; }
        }
        boolean hasProblem = problem != null;
        deviceProblem.setText(hasProblem ? "Problema del dispositivo: " + problem.problemText()
                + " (código " + problem.problemCode() + ")" : "");
        deviceProblem.setVisible(hasProblem);
        deviceProblem.setManaged(hasProblem);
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

    private HBox adapterRow(AdapterFacts.Nic n, NicHardware.NicDevice dev, Iphlp.IfStats st) {
        int media = st != null ? st.mediaConnectState() : -1;
        State mediaState = PathVerdict.mediaState(media);
        String mediaText = switch (media) {
            case 1 -> "conectado";
            case 2 -> "desconectado";
            default -> "desconocido";
        };
        String bus = dev != null && !dev.busType().isBlank() ? dev.busType() : "—";
        String link = n.txSpeed() > 0 ? Text.rateLine(n.txSpeed() / 1e6) : "—";
        VBox nameCol = new VBox(1, colored(n.friendly(), SCALE_TAG, mediaState == State.BAD ? N500 : TEXT),
                colored("bus " + bus + " · " + link, SCALE_MICRO, N500));
        HBox name = new HBox(6, icon(categoryGlyph(n.category()), 13, mediaState == State.GOOD ? ACCENT_300 : N500), nameCol);
        name.setAlignment(Pos.CENTER_LEFT);
        String ipv4 = n.unicastV4().isEmpty() ? "—" : n.unicastV4().get(0).ip();
        // PREFERIR LA GUA/ULA SOBRE LA LINK-LOCAL fe80 EN LA COLUMNA IPv6
        String ipv6 = "—";
        for (IphlpUnicast u: n.unicastV6()) {
            if (ipv6.equals("—")) ipv6 = u.ip();
            if (!u.ip().regionMatches(true, 0, "fe80", 0, 4)) { ipv6 = u.ip(); break; }
        }
        boolean mtuDiff = n.mtuV4() > 0 && n.mtuV6() > 0 && n.mtuV4() != n.mtuV6();
        String dns = n.dnsV4().isEmpty() ? "—" : n.dnsV4().get(0);
        return columnRow(true, ADAPTER_COLS, name, styled(mediaText, stateClass(mediaState)),
                addrCell(ipv4), addrCell(ipv6),
                colored(mtu(n.mtuV4()) + "/" + mtu(n.mtuV6()), SCALE_TAG, mtuDiff ? AMBER : N400),
                addrCell(n.gatewayV4()), addrCell(dns), driverCell(dev),
                countersCell(st, lastHealth != null && lastHealth.nic() != null && lastHealth.nic().ifIndex() == n.ifIndex() ? lastHealth : null));
    }

    // DRIVER FISICO SIN ADAPTADOR IPHLPAPI BINDEADO: CONSERVA VISIBLES LOS NIC DESHABILITADOS EN EL ADMINISTRADOR
    private HBox orphanDriverRow(NicHardware.NicDevice dev) {
        String bus = dev.busType() == null || dev.busType().isBlank() ? "—" : dev.busType();
        VBox nameCol = new VBox(1, colored(dev.friendly(), SCALE_TAG, N500),
                colored("bus " + bus + " · sin adaptador enlazado", SCALE_MICRO, N500));
        HBox name = new HBox(6, icon(I_NETWORK, 13, N500), nameCol);
        name.setAlignment(Pos.CENTER_LEFT);
        return columnRow(true, ADAPTER_COLS, name, styled("sin adaptador", "nx-neutral"),
                addrCell("—"), addrCell("—"), colored("—/—", SCALE_TAG, N500),
                addrCell("—"), addrCell("—"), driverCell(dev), colored("—", SCALE_TAG, N500));
    }

    // CELDA DE DRIVER: PROVEEDOR/VERSION + ESTADO (DESACTUALIZADO EN AMBAR, PROBLEMA CM_PROB_* EN ROJO); "—" SIN CASAR
    private Node driverCell(NicHardware.NicDevice dev) {
        if (dev == null) return colored("—", SCALE_TAG, N500);
        State state = PathVerdict.driverState(dev.driverDate(), lastYear);
        String sub = !dev.healthy() ? "problema · código " + dev.problemCode()
                : state == State.AMBER ? "desactualizado · " + dev.driverDate()
                : state == State.GOOD ? "vigente · " + dev.driverDate() : "fecha desconocida";
        String color = !dev.healthy() ? RED : state == State.AMBER ? AMBER : state == State.GOOD ? GREEN : N500;
        return new VBox(1, colored(dev.driverProvider() + " " + dev.driverVersion(), SCALE_TAG, N300),
                colored(sub, SCALE_MICRO, color));
    }

    // CELDA DE CONTADORES: ERRORES/DESCARTES in/out DEL ifIndex CON EL MISMO VEREDICTO QUE EL PDF (PathVerdict.counterState):
    // ROJO SI HAY TASA ACTUAL (SOLO SE MUESTREA EN EL NIC PRIMARIO), AMBAR SI SOLO HAY ACUMULADO, "—" SIN DATOS
    private Node countersCell(Iphlp.IfStats st, SystemInfo.NicHealth h) {
        if (st == null) return colored("—", SCALE_TAG, N500);
        State s = h != null
                ? PathVerdict.counterState(h.inErrorsPerSec(), h.outErrorsPerSec(), h.inDiscardsPerSec(), h.outDiscardsPerSec(),
                        st.inErrors(), st.outErrors(), st.inDiscards(), st.outDiscards())
                : PathVerdict.counterState(0, 0, 0, 0, st.inErrors(), st.outErrors(), st.inDiscards(), st.outDiscards());
        return colored("err " + st.inErrors() + "/" + st.outErrors() + " · desc " + st.inDiscards() + "/" + st.outDiscards(),
                SCALE_TAG, s == State.BAD ? RED : s == State.AMBER ? AMBER : N400);
    }

    private HBox routeRow(IphlpRoute r) {
        String dst = r.destPrefix().indexOf(':') < 0 ? "0.0.0.0/0" : "::/0";
        String next = r.nextHop() == null || r.nextHop().isBlank() ? "on-link" : r.nextHop();
        HBox row = new HBox(8, icon(I_ROUTE, 12, N500),
                colored(dst + " → " + next + " · métrica " + r.metric() + " · if " + r.ifIndex(), SCALE_TAG, N400));
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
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
        if (level == null) return "inconcluso";
        return switch (level) {
            case GOOD -> "tráfico normal";
            case WARNING -> "tráfico elevado";
            case DANGER -> "tormenta detectada";
            case UNKNOWN -> "muestra inconclusa";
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
        if (level == null) return "inconcluso";
        return switch (level) {
            case GOOD -> dhcp ? "configuración válida" : "acceso disponible";
            case WARNING -> dhcp ? "configuración incompleta" : "alcance incierto";
            case DANGER -> dhcp ? "sin configuración DHCP" : "sin acceso al gateway";
            case UNKNOWN -> "inconcluso";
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
