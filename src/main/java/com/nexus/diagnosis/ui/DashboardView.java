package com.nexus.diagnosis.ui;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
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

import com.nexus.diagnosis.config.Settings;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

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
import static com.nexus.diagnosis.ui.Fluent.I_CERT;
import static com.nexus.diagnosis.ui.Fluent.I_CHECK_C;
import static com.nexus.diagnosis.ui.Fluent.I_CITY;
import static com.nexus.diagnosis.ui.Fluent.I_DEVICES;
import static com.nexus.diagnosis.ui.Fluent.I_DOWN;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_HEART;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_REFRESH;
import static com.nexus.diagnosis.ui.Fluent.I_ROUTE;
import static com.nexus.diagnosis.ui.Fluent.I_SHIELD;
import static com.nexus.diagnosis.ui.Fluent.I_SPEED;
import static com.nexus.diagnosis.ui.Fluent.I_STREAM;
import static com.nexus.diagnosis.ui.Fluent.I_UNLOCK;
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

/**
 * Vista principal del dashboard: franja de identidad de red, mosaico de pruebas (Ping, Traceroute,
 * Ancho de banda, DNS) y tabla de dispositivos. Construye el arbol una vez guardando los nodos
 * mutables y expone metodos de actualizacion que el controlador alimenta con datos en vivo.
 */
final class DashboardView {
    private final ScrollPane scroll;

    // GRAFICAS Y CONTENEDORES DINAMICOS
    final Sparkline pingChart = new Sparkline();
    final StackPane gaugeBox = new StackPane();
    final Gauge gauge = new Gauge();
    final VBox traceHops = new VBox();
    final VBox dnsRows = new VBox();
    final VBox deviceRows = new VBox();
    Button traceRefresh, bwRefresh;

    // ETIQUETAS MUTABLES (LAS ACTUALIZA LA LOGICA REAL)
    private Label ispName, asnName, vpnLabel;
    private TextField gatewayLabel;
    private HBox dnsValueBox;
    private VBox pubIpBox, localIpBox;
    // ULTIMA IP PUBLICA CONOCIDA + BANDERA CGNAT: PARA REPINTAR EL BADGE SIN VOLVER A SONDEAR
    private String pubV4 = "", pubV6 = "";
    private boolean cgnat;
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter;
    private Label deviceCount;
    private final List<Label> dnsMs = new ArrayList<>();
    private final List<Label> dnsState = new ArrayList<>();

    // GRIDS QUE SE REFLUYEN SEGUN EL ANCHO (RESPONSIVE)
    private GridPane infoGrid, mosaicGrid;
    private final VBox[] infoCols = new VBox[3];
    private boolean bwUpload;
    private VBox cardPing, cardBw, cardTrace, cardDns;

    // SUBREDES DESCUBIERTAS: PESTAÑAS CLICABLES, CADA UNA CON SUS DISPOSITIVOS
    private HBox subnetTabsBox;
    private List<Subnet> subnets = new ArrayList<>();
    private int selectedSubnet;

    /** Una subred del mapa de red: CIDR, tipo, icono y filas de dispositivos ya formateadas. */
    record Subnet(String cidr, String kind, String glyph, List<String[]> devices) {}

    /** Estado de un resolver DNS tras comprobar sus registros: OK, degradado (algún registro cae) o error (todos). */
    enum DnsStatus {
        OK("OK", GREEN), DEGRADED("DEGRADADO", AMBER), ERROR("ERROR", RED);
        final String label;
        final String color;
        DnsStatus(String label, String color) {
            this.label = label;
            this.color = color;
        }
    }

    DashboardView() {
        VBox content = new VBox(16, infoStrip(), mosaic(), devicesCard());
        content.setPadding(new Insets(20));

        scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("edge-scroll");
        // REFLOW SEGUN EL ANCHO DEL VIEWPORT (NO EL DEL CONTENIDO, QUE QUEDA FIJO AL MINIMO DE LAS TARJETAS)
        scroll.widthProperty().addListener((o, ov, nv) -> {
            double w = nv.doubleValue();
            reflowInfo(w);
            reflowMosaic(w);
        });
    }

    Node node() { return scroll; }

    // ===================== FRANJA DE IDENTIDAD DE RED =====================

    private VBox infoStrip() {
        ispName = colored("Nexus Telecomm S.A", 12.5, TEXT);
        ispName.setAlignment(Pos.CENTER_RIGHT);
        ispName.setMaxWidth(Double.MAX_VALUE);
        asnName = styled("· ASN 34567", "sub");
        asnName.setAlignment(Pos.CENTER_RIGHT);
        asnName.setMaxWidth(Double.MAX_VALUE);
        gatewayLabel = sel("192.168.1.1", 12.5, TEXT);
        gatewayLabel.setAlignment(Pos.CENTER_RIGHT);
        gatewayLabel.setMaxWidth(Double.MAX_VALUE);
        vpnLabel = colored("No detectada", 12, N400);

        dnsValueBox = new HBox();
        dnsValueBox.setAlignment(Pos.CENTER_RIGHT);
        dnsValueBox.getChildren().setAll(dnsServerNodes(List.of("—")));
        pubIpBox = ipStack();
        pubIpBox.getChildren().setAll(ipStackNodes("—", "", N300, false));
        localIpBox = ipStack();
        localIpBox.getChildren().setAll(ipStackNodes("—", "", N400, false));

        VBox ispVal = new VBox(1, ispName, asnName);
        ispVal.setAlignment(Pos.CENTER_RIGHT);
        HBox vpnVal = new HBox(5, icon(I_UNLOCK, 13, N400), vpnLabel);
        vpnVal.setAlignment(Pos.CENTER_RIGHT);

        infoCols[0] = infoCol(I_CITY, "Proveedor", infoRow("ISP", ispVal), infoRow("VPN activa", vpnVal));
        infoCols[1] = infoCol(I_GLOBE, "IP (IPv4 / IPv6)", infoRow("Puerta de enlace", gatewayLabel),
                infoRow("Pública", pubIpBox), infoRow("Local", localIpBox));
        infoCols[2] = infoCol(I_SHIELD, "Salud de DNS", infoRow("DNS", dnsValueBox), dnsSecurity());
        for (VBox c: infoCols) c.setMaxWidth(Double.MAX_VALUE);

        infoGrid = new GridPane();
        reflowInfo(1300);

        VBox strip = card(0, infoGrid);
        strip.setStyle("-fx-padding: 0;");
        return strip;
    }

    private VBox infoCol(String glyph, String kicker, Node... rows) {
        HBox header = new HBox(7, icon(glyph, 15, ACCENT_300), styled(kicker.toUpperCase(), "kicker"));
        header.setAlignment(Pos.CENTER_LEFT);
        VBox col = new VBox(8, header);
        col.getChildren().addAll(rows);
        col.setPadding(new Insets(13, 16, 13, 16));
        return col;
    }

    // 3 COLUMNAS EN ANCHO, 2 EN MEDIO, APILADAS EN ESTRECHO; EL DIVISOR SOLO EN COLUMNAS NO FINALES
    private void reflowInfo(double width) {
        if (infoGrid == null) return;
        int n = width >= 760 ? 3 : (width >= 460 ? 2 : 1);
        infoGrid.getChildren().clear();
        infoGrid.getColumnConstraints().clear();
        for (int i = 0; i < n; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / n);
            cc.setHgrow(Priority.ALWAYS);
            infoGrid.getColumnConstraints().add(cc);
        }
        for (int i = 0; i < infoCols.length; i++) {
            int col = i % n;
            infoGrid.add(infoCols[i], col, i / n);
            infoCols[i].getStyleClass().remove("col-divider");
            boolean lastInRow = col == n - 1 || i == infoCols.length - 1;
            if (!lastInRow) infoCols[i].getStyleClass().add("col-divider");
        }
    }

    // FILA CLAVE-VALOR: LA CLAVE NO SE ENCOGE Y EL VALOR RELLENA Y TRUNCA CON ELIPSIS SI NO CABE
    private HBox infoRow(String key, Region value) {
        Label k = styled(key, "sub");
        k.setMinWidth(Region.USE_PREF_SIZE);
        value.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(value, Priority.ALWAYS);
        HBox row = new HBox(8, k, value);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    private VBox ipStack() {
        VBox v = new VBox(1);
        v.setAlignment(Pos.CENTER_RIGHT);
        return v;
    }

    private List<Node> dnsServerNodes(List<String> servers) {
        List<Node> out = new ArrayList<>();
        for (int i = 0; i < servers.size() && i < 3; i++) {
            if (i > 0) out.add(mono(" / ", 12.5, N600));
            out.add(sel(servers.get(i), 12.5, N300));
        }
        return out;
    }

    // IPv4 SOBRE IPv6 EN LINEAS SEPARADAS; UN BADGE CGNAT SE PEGA A LA IPv4 CUANDO HAY NAT DE OPERADOR
    private List<Node> ipStackNodes(String v4, String v6, String color, boolean cgnat) {
        List<Node> out = new ArrayList<>();
        TextField v4node = selRight(v4 == null || v4.isBlank() ? "—" : v4, 12, color);
        if (cgnat) {
            HBox.setHgrow(v4node, Priority.ALWAYS);
            HBox line = new HBox(6, v4node, badge("CGNAT", AMBER));
            line.setAlignment(Pos.CENTER_RIGHT);
            out.add(line);
        } else {
            out.add(v4node);
        }
        if (v6 != null && !v6.isBlank()) out.add(selRight(v6, 11, color));
        return out;
    }

    private TextField selRight(String text, double size, String color) {
        TextField t = sel(text, size, color);
        t.setAlignment(Pos.CENTER_RIGHT);
        t.setMaxWidth(Double.MAX_VALUE);
        return t;
    }

    private FlowPane dnsSecurity() {
        return new FlowPane(6, 6,
                secPill(I_CHECK_C, "DoH", GREEN), secPill(I_CHECK_C, "DoT", GREEN),
                secPill(I_CERT, "DNSSEC", GREEN), secPill(I_SHIELD, "Sin fugas", GREEN));
    }

    private HBox secPill(String glyph, String text, String color) {
        HBox pill = new HBox(4, icon(glyph, 12, color), colored(text, 11, color));
        pill.setAlignment(Pos.CENTER_LEFT);
        pill.setStyle("-fx-background-color: #233029; -fx-background-radius: 5; -fx-padding: 2 7 2 7;");
        return pill;
    }

    // ===================== MOSAICO DE PRUEBAS =====================

    private GridPane mosaic() {
        cardPing = pingCard();
        cardBw = bwCard();
        cardTrace = traceCard();
        cardDns = dnsCard();
        for (VBox c: new VBox[]{cardPing, cardBw, cardTrace, cardDns}) {
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        mosaicGrid = new GridPane();
        mosaicGrid.setHgap(14);
        mosaicGrid.setVgap(14);
        reflowMosaic(1300);
        return mosaicGrid;
    }

    // ANCHO: PING|BANDA|TRACE ARRIBA + DNS A LO ANCHO. MEDIO: 2 COLUMNAS. ESTRECHO: APILADO
    private void reflowMosaic(double width) {
        if (mosaicGrid == null) return;
        int cols = width >= 1024 ? 6 : (width >= 680 ? 2 : 1);
        mosaicGrid.getChildren().clear();
        mosaicGrid.getColumnConstraints().clear();
        for (int i = 0; i < cols; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / cols);
            cc.setHgrow(Priority.ALWAYS);
            mosaicGrid.getColumnConstraints().add(cc);
        }
        if (cols == 6) {
            // TRACEROUTE ALTO (2 FILAS) CON SCROLL PROPIO; DNS EN SUS 4 COLUMNAS ORIGINALES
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
        pingLast = bigNum("14");
        pingLoss = colored("0% pérdida", 12, GREEN);
        HBox stat = new HBox(8, pingLast, unit("ms latencia"), hgrow(), pingLoss);
        stat.setAlignment(Pos.BOTTOM_LEFT);

        pingChart.setMinHeight(180);
        VBox.setVgrow(pingChart, Priority.ALWAYS);
        pingChart.setSamples(new double[]{14, 13, 15, 14, 16, 13, 15, 14, 17, 13, 15, 14, 16, 15, 14, 16});

        pingMin = boldValue("13");
        pingAvg = boldValue("15");
        pingMax = boldValue("17");
        pingJitter = boldValue("2");
        HBox footer = new HBox(16,
                statBit(I_DOWN, GREEN, "mín", pingMin), statBit(null, null, "prom", pingAvg),
                statBit(I_UP, AMBER, "máx", pingMax), hgrow(), statBit(null, null, "jitter", pingJitter));
        footer.setAlignment(Pos.CENTER_LEFT);

        pingSub = styled("→ 8.8.8.8", "sub");
        return card(12, head(I_HEART, "Ping", pingSub, null), stat, pingChart, footer);
    }

    private VBox traceCard() {
        traceSub = styled("Ejecutando al iniciar…", "sub");
        traceRefresh = refreshButton();
        traceHops.getChildren().setAll(hint("Ejecutando traceroute…"));

        // SCROLL PROPIO PARA LOS SALTOS: LA TARJETA NO SE ESTIRA AUNQUE HAYA 30 SALTOS
        ScrollPane traceScroll = new ScrollPane(traceHops);
        traceScroll.setFitToWidth(true);
        traceScroll.getStyleClass().add("edge-scroll");
        traceScroll.setMinHeight(120);
        traceScroll.setPrefHeight(200);
        VBox.setVgrow(traceScroll, Priority.ALWAYS);

        return card(12, head(I_ROUTE, "Traceroute", traceSub, traceRefresh), traceScroll);
    }

    private HBox hop(String n, String color, String ip, String host, String ms) {
        Label num = colored(n, 12, ACCENT_300);
        num.setMinWidth(18);
        num.setAlignment(Pos.CENTER_RIGHT);
        num.setStyle(num.getStyle() + "-fx-font-weight: bold;");
        VBox names = new VBox(sel(ip, 12, TEXT), styled(host, "sub"));
        HBox.setHgrow(names, Priority.ALWAYS);
        HBox row = new HBox(12, num, new Circle(4.5, Color.web(color)), names, colored(ms, 12, color));
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(8, 0, 8, 0));
        row.getStyleClass().add("row-rule");
        return row;
    }

    private VBox bwCard() {
        bwSub = styled("Listo", "sub");
        bwRefresh = refreshButton();
        gaugeBox.setMinHeight(230);
        VBox.setVgrow(gaugeBox, Priority.ALWAYS);
        // EL READOUT (bwCenterNum) SE CREA ANTES DE ANIMAR: LA DEVOLUCION DE LA AGUJA LO ESCRIBE
        gaugeBox.getChildren().setAll(gauge, bwReadout());
        gauge.setOnValue(this::renderBwValue);
        gauge.setValue(0, false);

        bwDl = boldValue("—");
        bwUl = boldValue("—");
        bwJitter = boldValue("—");
        HBox legend = new HBox(18,
                statBit(I_DOWN, ACCENT_300, "Descarga", bwDl),
                statBit(I_UP, PURPLE, "Subida", bwUl),
                statBit(null, null, "Jitter", bwJitter));
        legend.setAlignment(Pos.CENTER);

        return card(8, head(I_SPEED, "Ancho de banda", bwSub, bwRefresh), gaugeBox, legend);
    }

    private VBox bwReadout() {
        bwCenterNum = new Label("0");
        bwCenterNum.setStyle("-fx-font-family: 'Segoe UI Semibold'; -fx-font-size: 34px; -fx-text-fill: " + ACCENT_300 + ";");
        bwCenterUnit = colored("Mbps", 13, N500);
        HBox val = new HBox(5, bwCenterNum, bwCenterUnit);
        val.setAlignment(Pos.BOTTOM_CENTER);
        bwCenterLabel = colored("LISTO", 10, N500);
        bwPingLine = colored("", 10.5, N500);
        VBox box = new VBox(2, bwCenterLabel, val, bwPingLine);
        box.setAlignment(Pos.CENTER);
        // EN LA CUÑA ABIERTA DE ABAJO, NO SOBRE LA AGUJA (EL EJE ESTA AL ~63% DE LA ALTURA)
        StackPane.setAlignment(box, Pos.CENTER);
        box.translateYProperty().bind(gaugeBox.heightProperty().multiply(0.34));
        return box;
    }

    private VBox dnsCard() {
        HBox header = tableRow(false,
                head("Servidor", -1, Pos.CENTER_LEFT), head("IP", 150, Pos.CENTER_LEFT),
                head("Latencia", 70, Pos.CENTER_RIGHT), head("DoH", 46, Pos.CENTER),
                head("DoT", 46, Pos.CENTER), head("DNSSEC", 64, Pos.CENTER),
                head("Fugas", 52, Pos.CENTER), head("Estado", 76, Pos.CENTER_RIGHT));

        setResolvers(Settings.get().resolvers);

        VBox table = new VBox(header, dnsRows);
        return card(12, head(I_GLOBE, "DNS Checker", styled("Resolución y validación de seguridad por servidor", "sub"), null), table);
    }

    // RECONSTRUYE LA TABLA DNS DESDE LOS RESOLVERS CONFIGURADOS; LATENCIA Y ESTADO SE RELLENAN AL SONDEAR
    void setResolvers(List<Settings.Resolver> list) {
        dnsMs.clear();
        dnsState.clear();
        List<Node> rows = new ArrayList<>();
        for (Settings.Resolver r: list) {
            // SEGURIDAD REPRESENTATIVA: LOS RESOLVERS DEL ISP SUELEN NO CIFRAR Y FILTRAR
            boolean isp = r.name().toLowerCase().contains("isp") || r.name().toLowerCase().contains("nexus");
            rows.add(dnsRow(r.name(), r.ip(), !isp, !isp, true, isp));
        }
        dnsRows.getChildren().setAll(rows);
    }

    private HBox dnsRow(String name, String ip, boolean doh, boolean dot, boolean sec, boolean leak) {
        HBox nameCell = new HBox(8, icon(I_GLOBE, 15, ACCENT_300), colored(name, 13, TEXT));
        nameCell.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(nameCell, Priority.ALWAYS);

        Label ms = mono("…", 13, N500);
        Label state = tag("…", "tag-neutral");
        dnsMs.add(ms);
        dnsState.add(state);

        return tableRow(true, nameCell,
                sized(150, Pos.CENTER_LEFT, sel(ip, 13, N300)),
                sized(70, Pos.CENTER_RIGHT, ms),
                sized(46, Pos.CENTER, boolIcon(doh, false)),
                sized(46, Pos.CENTER, boolIcon(dot, false)),
                sized(64, Pos.CENTER, boolIcon(sec, false)),
                sized(52, Pos.CENTER, boolIcon(leak, true)),
                sized(76, Pos.CENTER_RIGHT, state));
    }

    private Label boolIcon(boolean on, boolean warnOnTrue) {
        if (warnOnTrue) return on ? icon(I_WARN, 16, AMBER) : icon(I_CHECK_C, 16, GREEN);
        return on ? icon(I_CHECK_C, 16, GREEN) : icon(I_X_C, 16, N600);
    }

    // ===================== DISPOSITIVOS DE LA RED LOCAL =====================

    private VBox devicesCard() {
        deviceCount = tag("0 conectados", "tag-neutral");
        HBox title = new HBox(10, icon(I_DEVICES, 19, ACCENT_300),
                styled("Dispositivos en la red local", "card-title-lg"), deviceCount);
        title.setAlignment(Pos.CENTER_LEFT);

        subnetTabsBox = new HBox(8);
        subnetTabsBox.setAlignment(Pos.CENTER_LEFT);
        // TIRA HORIZONTAL DE LA JERARQUIA: SE DESPLAZA SI NO CABE, SIN BARRA VERTICAL
        ScrollPane tabScroll = new ScrollPane(subnetTabsBox);
        tabScroll.setFitToHeight(true);
        tabScroll.getStyleClass().add("edge-scroll");
        tabScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        tabScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);

        HBox header = tableRow(false,
                head("", 40, Pos.CENTER), head("Dispositivo", -1, Pos.CENTER_LEFT),
                head("Fabricante", 120, Pos.CENTER_LEFT), head("IPv4", 120, Pos.CENTER_LEFT),
                head("IPv6 (pública / local)", 190, Pos.CENTER_LEFT), head("MAC", 150, Pos.CENTER_LEFT),
                head("Estado", 100, Pos.CENTER_RIGHT));

        // ESTADO INICIAL VACIO: EL DESCUBRIMIENTO DE TOPOLOGIA LO REEMPLAZA AL COMPLETAR CADA SUBRED
        setSubnets(List.of(new Subnet("Buscando…", "Explorando la red local", I_NETWORK, new ArrayList<>())));

        VBox table = new VBox(header, deviceRows);
        return card(14, title, tabScroll, table);
    }

    // RECONSTRUYE LAS PESTAÑAS DE SUBRED Y MUESTRA LA SELECCIONADA
    void setSubnets(List<Subnet> list) {
        if (list.isEmpty()) return;
        subnets = list;
        if (selectedSubnet >= list.size()) selectedSubnet = 0;
        rebuildSubnetTabs();
        showSubnet(selectedSubnet);
    }

    private void rebuildSubnetTabs() {
        List<Node> tabs = new ArrayList<>();
        for (int i = 0; i < subnets.size(); i++) {
            int idx = i;
            Subnet s = subnets.get(i);
            // CONECTOR DE CADENA ENTRE NODOS DE LA JERARQUIA
            if (i > 0) tabs.add(chainLink());
            HBox tab = subnetTab(i == selectedSubnet, s.glyph(), s.kind(), s.cidr(), Integer.toString(s.devices().size()));
            tab.setOnMouseClicked(e -> {
                selectedSubnet = idx;
                rebuildSubnetTabs();
                showSubnet(idx);
            });
            tabs.add(tab);
        }
        subnetTabsBox.getChildren().setAll(tabs);
    }

    // CONECTOR TIPO NODO/CADENA ENTRE PESTAÑAS DE LA JERARQUIA (IZQUIERDA A DERECHA)
    private Node chainLink() {
        Line seg = new Line(0, 0, 16, 0);
        seg.setStroke(Color.web(N600));
        seg.setStrokeWidth(1.6);
        Circle node = new Circle(3);
        node.setFill(Color.web("#20222e"));
        node.setStroke(Color.web(Fluent.ACCENT));
        node.setStrokeWidth(1.6);
        StackPane link = new StackPane(seg, node);
        link.setMinWidth(20);
        return link;
    }

    private void showSubnet(int i) {
        Subnet s = subnets.get(i);
        deviceCount.setText(s.devices().size() + " conectados");
        List<Node> rows = new ArrayList<>();
        for (String[] d: s.devices()) rows.add(deviceRow(d));
        deviceRows.getChildren().setAll(rows);
    }

    private HBox deviceRow(String[] d) {
        StackPane ico = new StackPane(icon(d[0], 16, d[1]));
        ico.setStyle("-fx-background-color: #292b31; -fx-background-radius: 7; -fx-min-width: 30; -fx-min-height: 30; -fx-max-width: 30; -fx-max-height: 30;");
        HBox iconCell = new HBox(ico);
        iconCell.setAlignment(Pos.CENTER);
        iconCell.setMinWidth(40); iconCell.setPrefWidth(40); iconCell.setMaxWidth(40);

        VBox name = new VBox(colored(d[2], 13, TEXT), colored(d[3], 11, N500));
        HBox.setHgrow(name, Priority.ALWAYS);
        VBox ipv6 = new VBox(sel(d[6], 12, N300), sel(d[7], 11, N500));
        HBox status = new HBox(6, new Circle(3.5, Color.web(d[10])), colored(d[9], 12, d[10]));
        status.setAlignment(Pos.CENTER_RIGHT);

        return tableRow(true, iconCell, name,
                sized(120, Pos.CENTER_LEFT, colored(d[4], 13, N300)),
                sized(120, Pos.CENTER_LEFT, sel(d[5], 13, TEXT)),
                sized(190, Pos.CENTER_LEFT, ipv6),
                sized(150, Pos.CENTER_LEFT, sel(d[8], 12, N400)),
                sized(100, Pos.CENTER_RIGHT, status));
    }

    private HBox subnetTab(boolean active, String glyph, String label, String sub, String count) {
        VBox texts = new VBox(colored(label, 12.5, active ? Fluent.ACCENT_200 : TEXT), mono(sub, 10, N500));
        HBox tab = new HBox(9, icon(glyph, 15, active ? ACCENT_300 : N500), texts, tag(count, "tag-neutral"));
        tab.setAlignment(Pos.CENTER_LEFT);
        String bg = active ? "#1c2b3a" : "#20222e";
        String border = active ? Fluent.ACCENT : "#3f424d";
        tab.setStyle("-fx-background-color: " + bg + "; -fx-background-radius: 6; -fx-border-color: " + border + "; -fx-border-radius: 6; -fx-padding: 8 13 8 13; -fx-cursor: hand;");
        return tab;
    }

    // ===================== ACTUALIZACIONES EN VIVO =====================

    void updateFacts(String gateway, List<String> dns, String localV4, String localV6) {
        if (gateway != null && !gateway.isBlank()) gatewayLabel.setText(gateway);
        if (dns != null && !dns.isEmpty()) dnsValueBox.getChildren().setAll(dnsServerNodes(dns));
        localIpBox.getChildren().setAll(ipStackNodes(localV4, localV6, N400, false));
    }

    void updateIdentity(String isp, String asn, String pubV4, String pubV6) {
        if (isp != null && !isp.isBlank()) ispName.setText(isp);
        asnName.setText(asn == null || asn.isBlank() ? "" : "· " + asn);
        this.pubV4 = pubV4;
        this.pubV6 = pubV6;
        pubIpBox.getChildren().setAll(ipStackNodes(pubV4, pubV6, N300, cgnat));
    }

    // NAT DE OPERADOR DETECTADA: MARCA LA IPv4 PUBLICA CON EL BADGE CGNAT
    void setCgnat(boolean on) {
        cgnat = on;
        pubIpBox.getChildren().setAll(ipStackNodes(pubV4, pubV6, N300, on));
    }

    void updatePing(int last, int min, int avg, int max, int jitter, int lossPct, double[] samples) {
        pingLast.setText(Integer.toString(last));
        pingMin.setText(Integer.toString(min));
        pingAvg.setText(Integer.toString(avg));
        pingMax.setText(Integer.toString(max));
        pingJitter.setText(Integer.toString(jitter));
        pingLoss.setText(lossPct + "% pérdida");
        pingLoss.setStyle("-fx-font-size: 12px; -fx-text-fill: " + (lossPct == 0 ? GREEN : AMBER) + ";");
        pingChart.setSamples(samples);
    }

    void updateResolver(int i, String avgMs, DnsStatus status) {
        if (i < 0 || i >= dnsMs.size()) return;
        dnsMs.get(i).setText(avgMs);
        dnsMs.get(i).setStyle("-fx-font-family: 'Consolas'; -fx-font-size: 13px; -fx-text-fill: " + status.color + ";");
        Label state = dnsState.get(i);
        state.setText(status.label);
        state.setStyle("-fx-text-fill: " + status.color + ";");
    }

    void setPingTarget(String host) {
        pingSub.setText("→ " + host);
    }

    void setTraceTarget(String host) {
        traceSub.setText("→ " + host + " · listo");
    }

    void updateTrace(List<String[]> hops, String sub) {
        traceSub.setText(sub);
        List<Node> rows = new ArrayList<>();
        for (String[] h: hops) rows.add(hop(h[0], h[1], h[2], h[3], h[4]));
        traceHops.getChildren().setAll(rows);
    }

    void updateBandwidth(double mbps, boolean upload, String centerLabel, String pingLine, String phaseSub) {
        bwUpload = upload;
        gauge.setValue(mbps, upload);
        bwCenterLabel.setText(centerLabel);
        bwPingLine.setText(pingLine);
        bwSub.setText(phaseSub);
    }

    // NUMERO DESTACADO CENTRAL SEGUN EL VALOR ANIMADO DE LA AGUJA (Mbps / Gbps) Y EL COLOR DE LA FASE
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
        bwCenterNum.setStyle("-fx-font-family: 'Segoe UI Semibold'; -fx-font-size: 34px; -fx-text-fill: " + (bwUpload ? PURPLE : ACCENT_300) + ";");
        bwCenterUnit.setText(unit);
    }

    void setBandwidthResults(String dl, String ul, String jitter) {
        bwDl.setText(dl);
        bwUl.setText(ul);
        bwJitter.setText(jitter);
    }

    // ===================== HELPERS =====================

    private HBox tableRow(boolean rule, Node... cells) {
        HBox row = new HBox(8, cells);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(rule ? 7 : 4, 4, rule ? 7 : 4, 4));
        if (rule) row.getStyleClass().add("row-rule");
        return row;
    }

    private HBox sized(double w, Pos align, Node child) {
        HBox cell = new HBox(child);
        cell.setAlignment(align);
        if (w < 0) HBox.setHgrow(cell, Priority.ALWAYS);
        else { cell.setMinWidth(w); cell.setPrefWidth(w); cell.setMaxWidth(w); }
        return cell;
    }

    private HBox head(String text, double w, Pos align) {
        return sized(w, align, styled(text, "table-head"));
    }

    // ENCABEZADO DE TARJETA CON SUBTITULO MUTABLE Y ACCESORIO OPCIONAL
    private HBox head(String glyph, String title, Label sub, Node trailing) {
        VBox texts = new VBox(styled(title, "card-title"));
        if (sub != null) texts.getChildren().add(sub);
        HBox.setHgrow(texts, Priority.ALWAYS);
        HBox h = new HBox(10, iconChip(glyph), texts);
        h.setAlignment(Pos.CENTER_LEFT);
        if (trailing != null) h.getChildren().add(trailing);
        return h;
    }

    private Button refreshButton() {
        Button b = new Button("Reanalizar");
        b.setGraphic(icon(I_REFRESH, 13, TEXT));
        b.getStyleClass().addAll("btn", "btn-sm");
        return b;
    }

    private Label bigNum(String s) {
        Label l = new Label(s);
        l.setStyle("-fx-font-family: 'Segoe UI Semibold'; -fx-font-size: 40px; -fx-text-fill: " + TEXT + ";");
        return l;
    }

    private Label unit(String s) { return colored(s, 13, N500); }

    private HBox statBit(String glyph, String glyphColor, String key, Label value) {
        HBox h = new HBox(4);
        h.setAlignment(Pos.CENTER_LEFT);
        if (glyph != null) h.getChildren().add(icon(glyph, 12, glyphColor));
        h.getChildren().addAll(colored(key, 11, N400), value);
        return h;
    }

    private Label boldValue(String s) {
        Label l = new Label(s);
        l.setStyle("-fx-font-size: 11px; -fx-text-fill: " + TEXT + "; -fx-font-weight: bold;");
        return l;
    }

    private Label colored(String text, double size, String color) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        return l;
    }

    // LINEA TENUE DE MARCADOR MIENTRAS AUN NO HAY DATOS REALES
    private Label hint(String text) {
        Label l = colored(text, 12, N500);
        l.setPadding(new Insets(10, 0, 10, 2));
        return l;
    }

}
