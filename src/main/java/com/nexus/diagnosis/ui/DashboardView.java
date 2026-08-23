package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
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

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.report.DnsVerdict;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.State;

import java.util.ArrayList;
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
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_HEART;
import static com.nexus.diagnosis.ui.Fluent.I_MORE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_REFRESH;
import static com.nexus.diagnosis.ui.Fluent.I_ROUTE;
import static com.nexus.diagnosis.ui.Fluent.I_SHIELD;
import static com.nexus.diagnosis.ui.Fluent.I_SPEED;
import static com.nexus.diagnosis.ui.Fluent.I_STREAM;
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
            new Fluent.Col("", 40, Pos.CENTER, false),
            new Fluent.Col("Dispositivo", 200, Pos.CENTER_LEFT, false),
            new Fluent.Col("Host", 150, Pos.CENTER_LEFT, false),
            new Fluent.Col("Fabricante", 120, Pos.CENTER_LEFT, false),
            new Fluent.Col("IPv4", 120, Pos.CENTER_LEFT, false),
            new Fluent.Col("IPv6 (pública / local)", 190, Pos.CENTER_LEFT, false),
            new Fluent.Col("MAC", 150, Pos.CENTER_LEFT, false),
            new Fluent.Col("Estado", 100, Pos.CENTER_RIGHT, true)
    };
    private static final Fluent.Col[] DNS_COLS = {
            new Fluent.Col("Servidor", 0, Pos.CENTER_LEFT, true),
            new Fluent.Col("IP", 150, Pos.CENTER_LEFT, false),
            new Fluent.Col("Latencia", 70, Pos.CENTER_RIGHT, false),
            new Fluent.Col("Latencia (DNSSEC)", 90, Pos.CENTER_RIGHT, false),
            new Fluent.Col("DoH", 46, Pos.CENTER, false),
            new Fluent.Col("DoT", 46, Pos.CENTER, false),
            new Fluent.Col("DNSSEC", 64, Pos.CENTER, false),
            new Fluent.Col("Fugas", 52, Pos.CENTER, false),
            new Fluent.Col("Estado", 76, Pos.CENTER_RIGHT, false)
    };

    private final ScrollPane scroll;
    private final PathView path;
    private final InterferenceView itf;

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
    private VBox gatewayBox;
    private VBox dnsBox;
    private VBox pubIpBox, localIpBox;
    private Label delegatedPrefix;
    // SALTOS DE TRACEROUTE YA PINTADOS: PERMITE AÑADIR INCREMENTALMENTE EN VEZ DE RECONSTRUIR TODA LA LISTA
    private int traceRendered;
    // ULTIMA IP PUBLICA CONOCIDA + BANDERA CGNAT: PARA REPINTAR EL BADGE SIN VOLVER A SONDEAR
    private String pubV4 = "", pubV6 = "";
    private boolean cgnat;
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub, bwAttribution;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter, bwReposo, bwP95, bwGrade;
    private Label deviceCount;
    // LATENCIA Y ESTADO DNS EMPAREJADOS POR IP DE RESOLVER: UN BARRIDO TARDIO NUNCA ESCRIBE EN LA FILA EQUIVOCADA
    private final Map<String, Label> dnsMs = new LinkedHashMap<>();
    private final Map<String, Label> dnsDnssecMs = new LinkedHashMap<>();
    private final Map<String, Label> dnsState = new LinkedHashMap<>();
    // PILDORAS DE SEGURIDAD DNS: RESUMEN DE LA FRANJA (PEOR CASO) Y DETALLE POR FILA, EMPAREJADO POR IP DE RESOLVER
    private Fluent.StatePill secDoh, secDot, secDnssec, secLeaks;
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
    private List<Subnet> subnets = new ArrayList<>();
    // BARRIDOS CONSECUTIVOS SIN RESPUESTA POR "cidr|ip"; SOLO HILO FX, IGUAL QUE subnets
    private static final int MAX_MISSES = 30;
    private final Map<String, Integer> misses = new HashMap<>();
    private int selectedSubnet;
    private static final String PLACEHOLDER_CIDR = "Buscando…";

    /** Una subred del mapa de red: CIDR, tipo, icono y filas de dispositivos ya formateadas. */
    record Subnet(String cidr, String kind, String glyph, List<DeviceRow> devices) {}

    /** Una fila de dispositivo ya formateada para la tabla de la red local; {@code hostname} es el nombre anunciado (NBNS/mDNS). */
    record DeviceRow(String glyph, String glyphColor, String name, String kindLabel, String vendor,
                     String ipv4, String ipv6Public, String ipv6Local, String mac, String status, String statusColor,
                     String hostname) {}

    /** Estado de un resolver DNS tras comprobar sus registros: OK, degradado (algún registro cae) o error (todos). */
    enum DnsStatus {
        OK("OK", "nx-good"), DEGRADED("DEGRADADO", "nx-warn"), ERROR("ERROR", "nx-bad");
        final String label;
        final String styleClass;
        DnsStatus(String label, String styleClass) {
            this.label = label;
            this.styleClass = styleClass;
        }
    }

    // CUATRO PILDORAS DE UNA FILA DNS (DoH, DoT, DNSSEC, FUGAS), REPINTADAS POR IP AL LLEGAR CADA BARRIDO
    private record RowPills(Fluent.StatePill doh, Fluent.StatePill dot, Fluent.StatePill dnssec, Fluent.StatePill leaks) {}

    /** Una fila de dispositivo ya formateada para enriquecimiento: solo identidad, nunca estado de conexion. */
    record DeviceFacts(String ip, String glyph, String glyphColor, String name, String kindLabel, String vendor, String hostname) {}

    DashboardView() {
        path = new PathView();
        itf = new InterferenceView();
        VBox content = new VBox(16, infoStrip(), mosaic(), path.node(), itf.node(), devicesCard());
        content.setPadding(new Insets(20));

        scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("nx-edge-scroll");
        // REFLOW SEGUN EL ANCHO DEL VIEWPORT (NO EL DEL CONTENIDO, QUE QUEDA FIJO AL MINIMO DE LAS TARJETAS)
        scroll.widthProperty().addListener((o, ov, nv) -> {
            double w = nv.doubleValue();
            reflowInfo(w);
            reflowMosaic(w);
            path.reflow(w);
            itf.reflow(w);
        });
    }

    Node node() { return scroll; }
    PathView path() { return path; }
    InterferenceView itf() { return itf; }

    // ===================== FRANJA DE IDENTIDAD DE RED =====================

    private VBox infoStrip() {
        // ESTADO PENDIENTE HONESTO: LA IDENTIDAD REAL LLEGA EN updateIdentity; SIN DATO SE MUESTRA "Sin datos", NO UN SEMBRADO
        ispName = colored("Detectando…", Fluent.SCALE_VALUE, TEXT);
        ispName.setAlignment(Pos.CENTER_RIGHT);
        ispName.setMaxWidth(Double.MAX_VALUE);
        asnName = styled("", "nx-sub");
        asnName.setAlignment(Pos.CENTER_RIGHT);
        asnName.setMaxWidth(Double.MAX_VALUE);
        gatewayBox = ipStack();
        gatewayBox.getChildren().setAll(ipStackNodes("—", "", TEXT, false));
        // ASN DE SALIDA DEL PRIMER SALTO PUBLICO Y ORIGEN DE LA IDENTIDAD
        egressAsn = styled("", "nx-sub");
        egressAsn.setAlignment(Pos.CENTER_RIGHT);
        asnSource = colored("—", Fluent.SCALE_TAG, N500);
        // TUNEL/VPN HONESTO (T4): "Comprobando…" HASTA QUE LA CORRELACION RUTA POR DEFECTO → ADAPTADOR TERMINA
        tunnelV = vline();
        tunnelV.value().setText("Comprobando…");

        dnsBox = new VBox(2);
        dnsBox.setAlignment(Pos.CENTER_RIGHT);
        dnsBox.getChildren().setAll(dnsServerNodes(List.of("—")));
        pubIpBox = ipStack();
        pubIpBox.getChildren().setAll(ipStackNodes("—", "", N300, false));
        localIpBox = ipStack();
        localIpBox.getChildren().setAll(ipStackNodes("—", "", N400, false));
        delegatedPrefix = colored("—", Fluent.SCALE_LABEL, N400);
        HBox guaVal = new HBox(delegatedPrefix);
        guaVal.setAlignment(Pos.CENTER_RIGHT);

        VBox ispVal = new VBox(1, ispName, asnName, egressAsn);
        ispVal.setAlignment(Pos.CENTER_RIGHT);
        HBox originVal = new HBox(6, asnSource);
        originVal.setAlignment(Pos.CENTER_RIGHT);
        HBox tunnelVal = new HBox(tunnelV.pill().node);
        tunnelVal.setAlignment(Pos.CENTER_RIGHT);

        infoCols[0] = infoCol(I_CITY, "Proveedor", infoRow("ISP", ispVal),
                infoRow("Origen", originVal), infoRow("Túnel / VPN", tunnelVal));
        infoCols[1] = infoCol(I_GLOBE, "IP (IPv4 / IPv6)", infoRow("Puerta de enlace", gatewayBox),
                infoRow("Pública", pubIpBox), infoRow("Local", localIpBox), infoRow("Prefijo GUA", guaVal));
        infoCols[2] = infoCol(I_SHIELD, "Salud de DNS", infoRow("DNS", dnsBox), dnsSecurity());
        for (VBox c: infoCols) c.setMaxWidth(Double.MAX_VALUE);

        infoGrid = new GridPane();
        reflowInfo(1300);

        VBox strip = card(0, infoGrid);
        strip.getStyleClass().add("nx-strip");
        return strip;
    }

    private VBox infoCol(String glyph, String kicker, Node... rows) {
        HBox header = new HBox(7, icon(glyph, 15, ACCENT_300), styled(kicker.toUpperCase(), "nx-kicker"));
        header.setAlignment(Pos.CENTER_LEFT);
        VBox col = new VBox(8, header);
        col.getChildren().addAll(rows);
        col.setPadding(new Insets(13, 16, 13, 16));
        return col;
    }

    // 3 COLUMNAS EN ANCHO, 2 EN MEDIO, APILADAS EN ESTRECHO; EL DIVISOR SOLO EN COLUMNAS NO FINALES.
    // CACHEA EL BUCKET Y SALE SIN RECONSTRUIR CUANDO EL ANCHO NO CRUZA UN BREAKPOINT
    private void reflowInfo(double width) {
        if (infoGrid == null) return;
        int n = width >= 760 ? 3 : (width >= 460 ? 2 : 1);
        if (n == infoBucket) return;
        infoBucket = n;
        applyGridColumns(infoGrid, n);
        for (int i = 0; i < infoCols.length; i++) {
            int col = i % n;
            infoGrid.add(infoCols[i], col, i / n);
            infoCols[i].getStyleClass().remove("nx-col-divider");
            boolean lastInRow = col == n - 1 || i == infoCols.length - 1;
            if (!lastInRow) infoCols[i].getStyleClass().add("nx-col-divider");
        }
    }

    // FILA CLAVE-VALOR: LA CLAVE NO SE ENCOGE Y EL VALOR RELLENA Y TRUNCA CON ELIPSIS SI NO CABE
    private HBox infoRow(String key, Region value) {
        Label k = styled(key, "nx-sub");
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

    // SERVIDORES DNS APILADOS EN VERTICAL (v4 ANTES QUE v6), CADA UNO COPIABLE Y ALINEADO A LA DERECHA
    private List<Node> dnsServerNodes(List<String> servers) {
        List<Node> out = new ArrayList<>();
        for (int i = 0; i < servers.size() && i < 4; i++) out.add(selRight(servers.get(i), Fluent.SCALE_LABEL, N300));
        return out;
    }

    // IPv4 SOBRE IPv6 EN LINEAS SEPARADAS; UN BADGE CGNAT SE PEGA A LA IPv4 CUANDO HAY NAT DE OPERADOR
    private List<Node> ipStackNodes(String v4, String v6, String color, boolean cgnat) {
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
        if (v6 != null && !v6.isBlank()) out.add(selRight(v6, Fluent.SCALE_TAG, color));
        return out;
    }

    private TextField selRight(String text, double size, String color) {
        TextField t = sel(text, size, color);
        t.setAlignment(Pos.CENTER_RIGHT);
        t.setMaxWidth(Double.MAX_VALUE);
        return t;
    }

    // RESUMEN DE SEGURIDAD DNS: CUATRO PILDORAS DE PEOR CASO ENTRE RESOLVERS; INICIAN EN NEUTRAL HASTA EL PRIMER BARRIDO
    private FlowPane dnsSecurity() {
        secDoh = stripPill("DoH");
        secDot = stripPill("DoT");
        secDnssec = stripPill("DNSSEC");
        secLeaks = stripPill("Fugas");
        return new FlowPane(6, 6, secDoh.node, secDot.node, secDnssec.node, secLeaks.node);
    }

    private Fluent.StatePill stripPill(String text) {
        Label g = Fluent.glyph(stateGlyph(State.NEUTRAL), 16);
        Label t = new Label(text);
        HBox pill = new HBox(4, g, t);
        pill.setAlignment(Pos.CENTER_LEFT);
        pill.getStyleClass().add("nx-sec-pill");
        Fluent.StatePill p = new Fluent.StatePill(pill, g, g, t);
        p.set(State.NEUTRAL, text + " · sin sondear");
        return p;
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

    // ANCHO: PING|BANDA|TRACE ARRIBA + DNS A LO ANCHO. MEDIO: 2 COLUMNAS. ESTRECHO: APILADO.
    // CACHEA EL BUCKET Y SALE SIN RECONSTRUIR CUANDO EL ANCHO NO CRUZA UN BREAKPOINT
    private void reflowMosaic(double width) {
        if (mosaicGrid == null) return;
        int cols = width >= 1024 ? 6 : (width >= 680 ? 2 : 1);
        if (cols == mosaicBucket) return;
        mosaicBucket = cols;
        applyGridColumns(mosaicGrid, cols);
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
        bwAttribution = styled("", "nx-micro");
        bwAttribution.setWrapText(true);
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

        return card(8, head(I_SPEED, "Ancho de banda", bwSub, bwRefresh), gaugeBox, legend, bwAttribution);
    }

    // ATRIBUCION DEL SERVIDOR DE TERCEROS; SIEMPRE VISIBLE MIENTRAS LA PRUEBA NO SE HAYA CONSENTIDO O ESTE EN ESPERA
    void setBandwidthNote(String note) {
        bwAttribution.setText(note);
        bwAttribution.setManaged(!note.isEmpty());
        bwAttribution.setVisible(!note.isEmpty());
    }

    private VBox bwReadout() {
        bwCenterNum = styled("0", "nx-bw-value");
        bwCenterUnit = colored("Mbps", Fluent.SCALE_VALUE, N500);
        HBox val = new HBox(5, bwCenterNum, bwCenterUnit);
        val.setAlignment(Pos.BOTTOM_CENTER);
        bwCenterLabel = colored("LISTO", Fluent.SCALE_MICRO, N500);
        bwPingLine = colored("", Fluent.SCALE_MICRO, N500);
        VBox box = new VBox(2, bwCenterLabel, val, bwPingLine);
        box.setAlignment(Pos.CENTER);
        // EN LA CUÑA ABIERTA DE ABAJO, NO SOBRE LA AGUJA (EL EJE ESTA AL ~63% DE LA ALTURA)
        StackPane.setAlignment(box, Pos.CENTER);
        box.translateYProperty().bind(gaugeBox.heightProperty().multiply(0.34));
        return box;
    }

    private VBox dnsCard() {
        HBox header = headerRow(DNS_COLS);
        setResolvers(Settings.get().resolvers);

        VBox table = new VBox(header, dnsRows);
        return card(12, head(I_GLOBE, "DNS Checker", styled("Resolución y validación de seguridad por servidor", "nx-sub"), null), table);
    }

    // RECONSTRUYE LA TABLA DNS DESDE LOS RESOLVERS CONFIGURADOS; LATENCIA, ESTADO Y PILDORAS SE RELLENAN AL SONDEAR
    void setResolvers(List<Settings.Resolver> list) {
        dnsMs.clear();
        dnsDnssecMs.clear();
        dnsState.clear();
        dnsRowPills.clear();
        List<Node> rows = new ArrayList<>();
        for (Settings.Resolver r: list) rows.add(dnsRow(r.name(), r.ip()));
        dnsRows.getChildren().setAll(rows);
        resetDnsSummary();
    }

    private HBox dnsRow(String name, String ip) {
        HBox nameCell = new HBox(8, icon(I_GLOBE, 15, ACCENT_300), colored(name, Fluent.SCALE_VALUE, TEXT));
        nameCell.setAlignment(Pos.CENTER_LEFT);

        Label ms = styled("…", "nx-dns-ms");
        Label dnssecMs = styled("…", "nx-dns-ms");
        Label state = tag("…", "nx-tag-neutral");
        dnsMs.put(ip, ms);
        dnsDnssecMs.put(ip, dnssecMs);
        dnsState.put(ip, state);

        Fluent.StatePill doh = gridPill(), dot = gridPill(), sec = gridPill(), leak = gridPill();
        dnsRowPills.put(ip, new RowPills(doh, dot, sec, leak));

        return columnRow(true, DNS_COLS, nameCell, copyCell(ip, Fluent.SCALE_VALUE, N300), ms, dnssecMs,
                doh.node, dot.node, sec.node, leak.node, state);
    }

    // PILDORA DE CELDA DNS: UN GLIFO FLUENT CONMUTABLE, INICIA EN NEUTRAL (SIN SONDEAR)
    private Fluent.StatePill gridPill() {
        Label g = Fluent.glyph(stateGlyph(State.NEUTRAL), 16);
        Fluent.StatePill p = new Fluent.StatePill(g, g, g);
        p.set(State.NEUTRAL, "Sin sondear");
        return p;
    }

    // TRAS EDITAR RESOLVERS: EL RESUMEN VUELVE A NEUTRAL HASTA QUE EL PROXIMO BARRIDO LO REALIMENTA
    private void resetDnsSummary() {
        if (secDoh == null) return;
        secDoh.set(State.NEUTRAL, "DoH · sin sondear");
        secDot.set(State.NEUTRAL, "DoT · sin sondear");
        secDnssec.set(State.NEUTRAL, "DNSSEC · sin sondear");
        secLeaks.set(State.NEUTRAL, "Fugas · sin sondear");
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

        HBox header = headerRow(DEVICE_COLS);

        // ESTADO INICIAL VACIO: EL DESCUBRIMIENTO DE TOPOLOGIA LO REEMPLAZA AL COMPLETAR CADA SUBRED
        setSubnets(List.of(new Subnet(PLACEHOLDER_CIDR, "Explorando la red local", I_NETWORK, new ArrayList<>())));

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

    // INSERTA O ACTUALIZA UNA SUBRED POR SU CIDR: EN RESCAN HACE DIFF DE FILAS SIN DUPLICAR (SOLO HILO FX)
    void upsertSubnet(String cidr, String label, String glyph, List<DeviceRow> rows) {
        // QUITA EL PLACEHOLDER INICIAL EN EL PRIMER UPSERT REAL
        if (subnets.size() == 1 && PLACEHOLDER_CIDR.equals(subnets.get(0).cidr())) subnets = new ArrayList<>();
        int idx = indexOfCidr(cidr);
        if (idx < 0) {
            subnets.add(new Subnet(cidr, label, glyph, new ArrayList<>(rows)));
        } else {
            Subnet old = subnets.get(idx);
            subnets.set(idx, new Subnet(cidr, label, glyph, mergeRows(cidr, old.devices(), rows)));
        }
        if (selectedSubnet >= subnets.size()) selectedSubnet = 0;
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
        return merged;
    }

    // EL RESCAN PUEDE TRAER MAC (ARP) E IPv6 (NDP) QUE EL PRIMER BARRIDO NO VIO: SE ADOPTAN SI LA FILA NO LAS TENIA
    private DeviceRow adoptFacts(DeviceRow r, DeviceRow in) {
        String mac = "—".equals(r.mac()) && !"—".equals(in.mac()) ? in.mac() : r.mac();
        String pub = "—".equals(r.ipv6Public()) && !"—".equals(in.ipv6Public()) ? in.ipv6Public() : r.ipv6Public();
        String loc = "—".equals(r.ipv6Local()) && !"—".equals(in.ipv6Local()) ? in.ipv6Local() : r.ipv6Local();
        if (mac.equals(r.mac()) && pub.equals(r.ipv6Public()) && loc.equals(r.ipv6Local())) return r;
        return new DeviceRow(r.glyph(), r.glyphColor(), r.name(), r.kindLabel(), r.vendor(),
                r.ipv4(), pub, loc, mac, r.status(), r.statusColor(), r.hostname());
    }

    private DeviceRow online(DeviceRow r) {
        return "En línea".equals(r.status()) ? r
                : new DeviceRow(r.glyph(), r.glyphColor(), r.name(), r.kindLabel(), r.vendor(),
                        r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "En línea", GREEN, r.hostname());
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
        HBox status = new HBox(6, new Circle(3.5, Color.web(d.statusColor())), colored(d.status(), Fluent.SCALE_LABEL, d.statusColor()));
        status.setAlignment(Pos.CENTER_RIGHT);
        // NOMBRE ANUNCIADO EN LA LAN (NBNS/mDNS): COPIABLE PARA ALCANZAR EL EQUIPO SIN LA IP; "—" SI CALLA
        Node hostCell = d.hostname() == null || d.hostname().isEmpty()
                ? colored("—", Fluent.SCALE_LABEL, N500)
                : copyCell(d.hostname(), Fluent.SCALE_LABEL, N300);

        return columnRow(true, DEVICE_COLS, ico, name, hostCell,
                colored(d.vendor(), Fluent.SCALE_VALUE, N300), copyCell(d.ipv4(), Fluent.SCALE_VALUE, TEXT), ipv6, copyCell(d.mac(), Fluent.SCALE_LABEL, N400), status);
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

    // PUERTA DE ENLACE v4 CON LA v6 APILADA DEBAJO; DNS DEL ADAPTADOR ACTIVO APILADOS EN VERTICAL (v4 LUEGO v6)
    void updateFacts(String gatewayV4, String gatewayV6, List<String> dns, String localV4, String localV6, String delegatedPrefixV6) {
        gatewayBox.getChildren().setAll(ipStackNodes(gatewayV4, gatewayV6, TEXT, false));
        if (dns != null && !dns.isEmpty()) dnsBox.getChildren().setAll(dnsServerNodes(dns));
        localIpBox.getChildren().setAll(ipStackNodes(localV4, localV6, N400, false));
        delegatedPrefix.setText(delegatedPrefixV6 == null || delegatedPrefixV6.isEmpty() ? "—" : delegatedPrefixV6);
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
            setV(tunnelV, State.NEUTRAL, "no se pudo correlacionar", "No se pudo mapear la ruta por defecto a un adaptador");
            return;
        }
        if (tunnel) {
            setV(tunnelV, State.AMBER, "Túnel/adaptador virtual: " + friendly,
                    "Adaptador de la ruta por defecto: " + friendly + " (categoría virtual/túnel o bus ROOT)");
        } else {
            setV(tunnelV, State.GOOD, "Sin túnel en la ruta por defecto",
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

    // BUFFERBLOAT: null = SIN MEDIR (NEUTRAL); "N/A" = SIN ICMP/OFFLINE (NEUTRAL, DISTINTO DE APROBADO); RESTO = MEDIDO
    void updateBufferbloat(BufferbloatResult r) {
        if (r == null) {
            bwReposo.setText("—");
            bwP95.setText("—");
            setGrade("—", State.NEUTRAL);
            return;
        }
        String grade = r.grade();
        if ("N/A".equals(grade)) {
            bwReposo.setText("—");
            bwP95.setText("—");
            setGrade("N/A", State.NEUTRAL);
            return;
        }
        // REPOSO, p95 Y VEREDICTO BUFFERBLOAT VIVEN EN LA FILA DE STATS DEL ANCHO DE BANDA, NO EN UN BLOQUE APARTE
        bwReposo.setText(r.baselineMs() + " ms");
        bwP95.setText("↓" + r.p95Down() + (r.upPresent() ? " ↑" + r.p95Up() : "") + " ms");
        setGrade(grade + " " + gradeWord(grade), PathVerdict.gradeState(grade));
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
        pingLast.setText(Integer.toString(last));
        pingMin.setText(Integer.toString(min));
        pingAvg.setText(Integer.toString(avg));
        pingMax.setText(Integer.toString(max));
        pingJitter.setText(Integer.toString(jitter));
        pingLoss.setText(lossPct + "% pérdida");
        pingLoss.pseudoClassStateChanged(WARN, lossPct != 0);
        pingChart.setSamples(samples);
    }

    // EMPAREJADO POR IP DE RESOLVER: UN BARRIDO TARDIO TRAS EDITAR LA LISTA NO ESCRIBE EN LA FILA EQUIVOCADA
    void updateResolver(String ip, String avgMs, String dnssecMs, DnsStatus status) {
        Label ms = dnsMs.get(ip);
        if (ms == null) return;   // RESOLVER EDITADO FUERA: SU IP YA NO TIENE FILA
        ms.setText(avgMs);
        ms.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
        ms.getStyleClass().add(status.styleClass);
        Label dnssec = dnsDnssecMs.get(ip);
        if (dnssec != null) dnssec.setText(dnssecMs);
        Label state = dnsState.get(ip);
        if (state != null) {
            state.setText(status.label);
            state.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
            state.getStyleClass().add(status.styleClass);
        }
    }

    // REALIMENTA LAS PILDORAS DE SEGURIDAD DNS DESDE EL LOTE DE DnsHealth DE UN BARRIDO: RESUMEN (PEOR CASO) Y DETALLE POR IP
    void updateDnsHealth(List<DnsHealth> batch) {
        String when = batch.isEmpty() ? "" : " · Última comprobación: " + Text.hms(DnsVerdict.latestStamp(batch));
        secDoh.set(DnsVerdict.aggregate(batch, DnsVerdict::doh), "DoH (peor caso)" + when);
        secDot.set(DnsVerdict.aggregate(batch, DnsVerdict::dot), "DoT (peor caso)" + when);
        secDnssec.set(DnsVerdict.aggregate(batch, DnsVerdict::dnssec), "DNSSEC (peor caso)" + when);
        secLeaks.set(DnsVerdict.aggregate(batch, DnsVerdict::leaks), "Fugas (peor caso)" + when);
        for (DnsHealth h: batch) {
            RowPills p = dnsRowPills.get(h.ip());
            if (p == null) continue;   // EMPAREJADO POR IP: UN RESOLVER EDITADO FUERA YA NO TIENE FILA
            String t = " · Última comprobación: " + Text.hms(h.stamp());
            p.doh().set(DnsVerdict.doh(h), "DoH: " + probeText(h.doh()) + t);
            p.dot().set(DnsVerdict.dot(h), "DoT: " + probeText(h.dot()) + t);
            p.dnssec().set(DnsVerdict.dnssec(h), "DNSSEC: " + dnssecText(h) + t);
            p.leaks().set(DnsVerdict.leaks(h), "Fugas: " + leaksText(h) + t);
        }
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
            case AMBER -> h.dnssecValidates() ? "valida, no exige" : "exige, no valida";
            case BAD -> "sin protección DNSSEC";
            case NEUTRAL -> "sin sondear";
        };
    }

    private static String leaksText(DnsHealth h) {
        List<String> f = new ArrayList<>();
        if (h.hijack()) f.add("Redirección NXDOMAIN del ISP");
        if (h.divergent()) f.add("Respuesta divergente (posible manipulación)");
        if (h.hostsShadowed()) f.add("Sombreado por hosts");
        return f.isEmpty() ? "sin fugas" : String.join(" · ", f);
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
