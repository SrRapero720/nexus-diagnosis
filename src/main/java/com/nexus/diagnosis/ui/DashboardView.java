package com.nexus.diagnosis.ui;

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
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.DnsGuard;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.Wfp;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.Interference;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.NetTool;
import com.nexus.diagnosis.net.NicHardware;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.net.Wifi;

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
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.badge;
import static com.nexus.diagnosis.ui.Fluent.copyCell;
import static com.nexus.diagnosis.ui.Fluent.I_CERT;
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
import static com.nexus.diagnosis.ui.Fluent.I_UNLOCK;
import static com.nexus.diagnosis.ui.Fluent.I_STREAM;
import static com.nexus.diagnosis.ui.Fluent.I_WIFI;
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
    private static final PseudoClass ACTIVE = PseudoClass.getPseudoClass("active");
    private static final PseudoClass UPLOAD = PseudoClass.getPseudoClass("upload");
    private static final PseudoClass WARN = PseudoClass.getPseudoClass("warn");

    // ESQUEMA DE COLUMNAS POR TABLA: UN SOLO ARRAY ALIMENTA EL ENCABEZADO Y CADA FILA, SIN DERIVA DE ANCHOS
    private static final Col[] DEVICE_COLS = {
            new Col("", 40, Pos.CENTER, false),
            new Col("Dispositivo", 200, Pos.CENTER_LEFT, false),
            new Col("Fabricante", 120, Pos.CENTER_LEFT, false),
            new Col("IPv4", 120, Pos.CENTER_LEFT, false),
            new Col("IPv6 (pública / local)", 190, Pos.CENTER_LEFT, false),
            new Col("MAC", 150, Pos.CENTER_LEFT, false),
            new Col("Estado", 100, Pos.CENTER_RIGHT, true)
    };
    private static final Col[] DNS_COLS = {
            new Col("Servidor", 0, Pos.CENTER_LEFT, true),
            new Col("IP", 150, Pos.CENTER_LEFT, false),
            new Col("Latencia", 70, Pos.CENTER_RIGHT, false),
            new Col("Latencia (DNSSEC)", 90, Pos.CENTER_RIGHT, false),
            new Col("DoH", 46, Pos.CENTER, false),
            new Col("DoT", 46, Pos.CENTER, false),
            new Col("DNSSEC", 64, Pos.CENTER, false),
            new Col("Fugas", 52, Pos.CENTER, false),
            new Col("Estado", 76, Pos.CENTER_RIGHT, false)
    };
    // TABLA DE CONEXION POR FAMILIA DE HAPPY EYEBALLS: UN ANCLA POR FILA CON SUS PIERNAS v4/v6
    private static final Col[] EYE_COLS = {
            new Col("Ancla", 0, Pos.CENTER_LEFT, true),
            new Col("IPv4", 140, Pos.CENTER_LEFT, false),
            new Col("IPv6", 170, Pos.CENTER_LEFT, false)
    };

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
    private Label ispName, asnName;
    private VBox gatewayBox;
    private VBox dnsBox;
    private VBox pubIpBox, localIpBox;
    // SALTOS DE TRACEROUTE YA PINTADOS: PERMITE AÑADIR INCREMENTALMENTE EN VEZ DE RECONSTRUIR TODA LA LISTA
    private int traceRendered;
    // ULTIMA IP PUBLICA CONOCIDA + BANDERA CGNAT: PARA REPINTAR EL BADGE SIN VOLVER A SONDEAR
    private String pubV4 = "", pubV6 = "";
    private boolean cgnat;
    private Label pingSub, pingLast, pingMin, pingAvg, pingMax, pingJitter, pingLoss;
    private Label traceSub, bwSub, bwAttribution;
    private Label bwCenterLabel, bwCenterNum, bwCenterUnit, bwPingLine, bwDl, bwUl, bwJitter;
    private Label deviceCount;
    // LATENCIA Y ESTADO DNS EMPAREJADOS POR IP DE RESOLVER: UN BARRIDO TARDIO NUNCA ESCRIBE EN LA FILA EQUIVOCADA
    private final Map<String, Label> dnsMs = new LinkedHashMap<>();
    private final Map<String, Label> dnsDnssecMs = new LinkedHashMap<>();
    private final Map<String, Label> dnsState = new LinkedHashMap<>();
    // PILDORAS DE SEGURIDAD DNS: RESUMEN DE LA FRANJA (PEOR CASO) Y DETALLE POR FILA, EMPAREJADO POR IP DE RESOLVER
    private StatePill secDoh, secDot, secDnssec, secLeaks;
    private final Map<String, RowPills> dnsRowPills = new LinkedHashMap<>();

    // ===================== RUTA Y ENLACE (SECCION X+1b) =====================
    private GridPane pathGrid;
    private int pathBucket = -1;
    private VBox cardBloat, cardDual, cardPmtu, cardNic, cardWifi, cardRoute;
    // LINEAS DE VEREDICTO CONMUTABLES (GLIFO + VALOR CON COLOR DE ESTADO) DE CADA TARJETA
    private VLine bloatV, dualV, eyeV, pmtuV, nicMediaV, nicDriverV, nicCountersV, wifiV, tunnelV;
    private Label bloatSub, bloatLoad, bloatWhen, dualSignals, dualWhen, pmtuSub, pmtuHint, pmtuWhen;
    private Label nicName, nicBusMfg, nicLink, nicProblem, nicWhen, wifiSub, wifiCongest, wifiWhen, routeConflict, routeWhen;
    private VBox eyeTable, nicInventory, routeAdapters, wifiHistogram;
    // DETALLE DE IDENTIDAD ASN PLEGADO EN LA FRANJA: ORIGEN, CHIP MMDB Y ASN DE SALIDA DEL PRIMER SALTO PUBLICO
    private Label asnSource, egressAsn;
    private Label mmdbChip;
    // CRITERIOS CGNAT ACUMULADOS (RFC 6598) PARA EL TOOLTIP DEL BADGE; SOLO SE TOCA EN EL HILO FX
    private final EnumSet<Topology.CgnatCriterion> cgnatReasons = EnumSet.noneOf(Topology.CgnatCriterion.class);

    // ===================== INTERFERENCIA (SECCION X+1c) =====================
    private GridPane itfGrid;
    private int itfBucket = -1;
    private VBox cardTls, cardRoots, cardProxy, cardServices, cardDeep;
    // TITULAR AGREGADO: PEOR-DE(TLS, MANIPULACION DNS); SE ACTUALIZA EN LA CADENCIA DNS
    private VLine headlineV;
    // TLS: VEREDICTO GLOBAL + TABLA POR ANCLA
    private VLine tlsV;
    private VBox tlsChains;
    private Label tlsWhen;
    // RAICES: CONTEOS Y DESGLOSE
    private VLine rootsV;
    private Label rootsOutside, rootsExpired, rootsUser, rootsSuspicious;
    private Label rootsWhen;
    // PROXY: WinINET + WinHTTP + WPAD
    private VLine proxyV, wpadV;
    private VBox proxyConfigs;
    private Label proxyPac, proxyWhen;
    // SERVICIOS: STRIP + VEREDICTO
    private VLine servicesV;
    private VBox serviceChips;
    private Label servicesWhen;
    // DIAGNOSTICO PROFUNDO: BOTON + MOTOR WFP + FILTROS ALE + MUESTRA ETW + EVENTOS ETW + CAPACIDAD ETW
    private VLine deepV, filtersV, etwSampleV, etwEventsV, etwV;
    private Label deepWhen;
    // TABLA DE CADENAS TLS
    private static final Col[] TLS_COLS = {
            new Col("Ancla", 0, Pos.CENTER_LEFT, true),
            new Col("Estado", 130, Pos.CENTER_LEFT, false),
            new Col("Emisor hoja", 150, Pos.CENTER_LEFT, false),
            new Col("Protocolo", 90, Pos.CENTER_LEFT, false)
    };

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

    /** Una fila de dispositivo ya formateada para la tabla de la red local. */
    record DeviceRow(String glyph, String glyphColor, String name, String kindLabel, String vendor,
                     String ipv4, String ipv6Public, String ipv6Local, String mac, String status, String statusColor) {}

    // COLUMNA DE TABLA: TITULO DE ENCABEZADO, ANCHO BASE, ALINEACION Y SI ABSORBE EL SOBRANTE
    record Col(String title, double width, Pos align, boolean grow) {}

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
    private record RowPills(StatePill doh, StatePill dot, StatePill dnssec, StatePill leaks) {}

    // PILDORA DE ESTADO CONMUTABLE: GLIFO + COLOR (POR CLASE CSS) SEGUN DnsPills.State, CON TOOLTIP DE SELLO DE TIEMPO
    private static final class StatePill {
        final Region node;
        private final Label glyph;
        private final Label[] tinted;
        private final Tooltip tip = new Tooltip();

        private StatePill(Region node, Label glyph, Label... tinted) {
            this.node = node;
            this.glyph = glyph;
            this.tinted = tinted;
            Tooltip.install(node, tip);
        }

        private void set(DnsPills.State st, String tipText) {
            glyph.setText(stateGlyph(st));
            String cls = stateClass(st);
            for (Label l: tinted) {
                l.getStyleClass().removeAll("nx-good", "nx-bad", "nx-warn", "nx-neutral");
                l.getStyleClass().add(cls);
            }
            tip.setText(tipText);
        }
    }

    private static String stateGlyph(DnsPills.State s) {
        return switch (s) {
            case GOOD -> I_CHECK_C;
            case BAD -> I_X_C;
            case AMBER -> I_WARN;
            case NEUTRAL -> I_MORE;
        };
    }

    private static String stateClass(DnsPills.State s) {
        return switch (s) {
            case GOOD -> "nx-good";
            case BAD -> "nx-bad";
            case AMBER -> "nx-warn";
            case NEUTRAL -> "nx-neutral";
        };
    }

    // LINEA DE VEREDICTO: GLIFO DE FORMA DISTINTA + VALOR CON COLOR DE ESTADO Y TOOLTIP; NUNCA COLOR SOLO
    private record VLine(StatePill pill, Label value) {}

    private VLine vline() {
        Label g = Fluent.mdl2(stateGlyph(DnsPills.State.NEUTRAL), Fluent.SCALE_VALUE);
        Label v = styled("—", "nx-verdict-val");
        HBox box = new HBox(6, g, v);
        box.setAlignment(Pos.CENTER_LEFT);
        StatePill p = new StatePill(box, g, g, v);
        p.set(DnsPills.State.NEUTRAL, "Sin medir");
        return new VLine(p, v);
    }

    // FIJA TEXTO + ESTADO (COLOR/GLIFO) + TOOLTIP DE UNA LINEA DE VEREDICTO EN UNA SOLA LLAMADA
    private void setV(VLine ln, DnsPills.State st, String text, String tip) {
        ln.value().setText(text);
        ln.pill().set(st, tip);
    }

    DashboardView() {
        VBox content = new VBox(16, infoStrip(), mosaic(), pathSection(), interferenceSection(), devicesCard());
        content.setPadding(new Insets(20));

        scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("nx-edge-scroll");
        // REFLOW SEGUN EL ANCHO DEL VIEWPORT (NO EL DEL CONTENIDO, QUE QUEDA FIJO AL MINIMO DE LAS TARJETAS)
        scroll.widthProperty().addListener((o, ov, nv) -> {
            double w = nv.doubleValue();
            reflowInfo(w);
            reflowMosaic(w);
            reflowPath(w);
            reflowInterference(w);
        });
    }

    Node node() { return scroll; }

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
        // ASN DE SALIDA DEL PRIMER SALTO PUBLICO, ORIGEN DE LA IDENTIDAD Y PRESENCIA DE LA BASE ASN LOCAL (MMDB)
        egressAsn = styled("", "nx-sub");
        egressAsn.setAlignment(Pos.CENTER_RIGHT);
        asnSource = colored("—", Fluent.SCALE_TAG, N500);
        mmdbChip = tag("Base ASN local: —", "nx-tag-neutral");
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

        VBox ispVal = new VBox(1, ispName, asnName, egressAsn);
        ispVal.setAlignment(Pos.CENTER_RIGHT);
        HBox originVal = new HBox(6, asnSource, mmdbChip);
        originVal.setAlignment(Pos.CENTER_RIGHT);
        HBox tunnelVal = new HBox(tunnelV.pill().node);
        tunnelVal.setAlignment(Pos.CENTER_RIGHT);

        infoCols[0] = infoCol(I_CITY, "Proveedor", infoRow("ISP", ispVal),
                infoRow("Origen", originVal), infoRow("Túnel / VPN", tunnelVal));
        infoCols[1] = infoCol(I_GLOBE, "IP (IPv4 / IPv6)", infoRow("Puerta de enlace", gatewayBox),
                infoRow("Pública", pubIpBox), infoRow("Local", localIpBox));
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

    private StatePill stripPill(String text) {
        Label g = Fluent.mdl2(stateGlyph(DnsPills.State.NEUTRAL), Fluent.SCALE_LABEL);
        Label t = new Label(text);
        HBox pill = new HBox(4, g, t);
        pill.setAlignment(Pos.CENTER_LEFT);
        pill.getStyleClass().add("nx-sec-pill");
        StatePill p = new StatePill(pill, g, g, t);
        p.set(DnsPills.State.NEUTRAL, text + " · sin sondear");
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
        HBox legend = new HBox(18,
                statBit(I_DOWN, ACCENT_300, "Descarga", bwDl),
                statBit(I_UP, PURPLE, "Subida", bwUl),
                statBit(null, null, "Jitter", bwJitter));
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

        StatePill doh = gridPill(), dot = gridPill(), sec = gridPill(), leak = gridPill();
        dnsRowPills.put(ip, new RowPills(doh, dot, sec, leak));

        return columnRow(true, DNS_COLS, nameCell, copyCell(ip, Fluent.SCALE_VALUE, N300), ms, dnssecMs,
                doh.node, dot.node, sec.node, leak.node, state);
    }

    // PILDORA DE CELDA DNS: UN GLIFO MDL2 CONMUTABLE, INICIA EN NEUTRAL (SIN SONDEAR)
    private StatePill gridPill() {
        Label g = Fluent.mdl2(stateGlyph(DnsPills.State.NEUTRAL), 16);
        StatePill p = new StatePill(g, g, g);
        p.set(DnsPills.State.NEUTRAL, "Sin sondear");
        return p;
    }

    // TRAS EDITAR RESOLVERS: EL RESUMEN VUELVE A NEUTRAL HASTA QUE EL PROXIMO BARRIDO LO REALIMENTA
    private void resetDnsSummary() {
        if (secDoh == null) return;
        secDoh.set(DnsPills.State.NEUTRAL, "DoH · sin sondear");
        secDot.set(DnsPills.State.NEUTRAL, "DoT · sin sondear");
        secDnssec.set(DnsPills.State.NEUTRAL, "DNSSEC · sin sondear");
        secLeaks.set(DnsPills.State.NEUTRAL, "Fugas · sin sondear");
    }

    // ===================== RUTA Y ENLACE (SECCION X+1b) =====================

    // SECCION TITULADA BAJO EL MOSAICO: PAREJAS bufferbloat+doble pila, PMTU+ruta, NIC+WiFi EN UN GRID RESPONSIVE
    private VBox pathSection() {
        cardBloat = bloatCard();
        cardDual = dualCard();
        cardPmtu = pmtuCard();
        cardRoute = routeCard();
        cardNic = nicCard();
        cardWifi = wifiCard();
        for (VBox c: new VBox[]{cardBloat, cardDual, cardPmtu, cardRoute, cardNic, cardWifi}) {
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        pathGrid = new GridPane();
        pathGrid.setHgap(14);
        pathGrid.setVgap(14);
        reflowPath(1300);

        HBox title = new HBox(9, icon(I_ROUTE, 17, ACCENT_300), styled("Ruta y enlace", "nx-section-title"));
        title.setAlignment(Pos.CENTER_LEFT);
        return new VBox(12, title, pathGrid);
    }

    // 2 COLUMNAS EN ANCHO (PAREJAS LADO A LADO), 1 APILADA EN ESTRECHO; CACHEA EL BUCKET COMO reflowMosaic
    private void reflowPath(double width) {
        if (pathGrid == null) return;
        int cols = width >= 760 ? 2 : 1;
        if (cols == pathBucket) return;
        pathBucket = cols;
        pathGrid.getChildren().clear();
        pathGrid.getColumnConstraints().clear();
        for (int i = 0; i < cols; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / cols);
            cc.setHgrow(Priority.ALWAYS);
            pathGrid.getColumnConstraints().add(cc);
        }
        VBox[] cards = {cardBloat, cardDual, cardPmtu, cardRoute, cardNic, cardWifi};
        for (int i = 0; i < cards.length; i++) pathGrid.add(cards[i], i % cols, i / cols);
    }

    // ---- TARJETAS ----

    private VBox bloatCard() {
        bloatV = vline();
        bloatSub = styled("latencia bajo carga — sin medir", "nx-sub");
        bloatLoad = styled("", "nx-sub");
        bloatWhen = styled("", "nx-micro");
        Label note = styled("Se remide solo con la prueba de ancho de banda", "nx-sub");
        VBox body = new VBox(6, bloatV.pill().node, bloatSub, bloatLoad, bloatWhen, note);
        return card(12, head(I_SPEED, "Bufferbloat", styled("Latencia bajo carga · nota Waveform A+…F", "nx-sub"), null), body);
    }

    private VBox dualCard() {
        dualV = vline();
        eyeV = vline();
        dualSignals = styled("señales v6: —", "nx-sub");
        dualWhen = styled("", "nx-micro");
        eyeTable = new VBox();
        eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
        VBox body = new VBox(6, metric("Doble pila", dualV.pill().node), dualSignals,
                metric("IPv6 fino", eyeV.pill().node), new VBox(headerRow(EYE_COLS), eyeTable), dualWhen);
        return card(12, head(I_GLOBE, "Doble pila / IPv6", styled("Veredicto y conexión por familia", "nx-sub"), null), body);
    }

    private VBox pmtuCard() {
        pmtuV = vline();
        pmtuSub = styled("MTU y veredicto — sin medir", "nx-sub");
        pmtuHint = styled("", "nx-sub");
        pmtuWhen = styled("", "nx-micro");
        VBox body = new VBox(6, pmtuV.pill().node, pmtuSub, pmtuHint, pmtuWhen);
        return card(12, head(I_ROUTE, "Path MTU", styled("Descubrimiento con Don't-Fragment", "nx-sub"), null), body);
    }

    private VBox nicCard() {
        nicName = styled("—", "nx-verdict-val");
        nicBusMfg = styled("bus — · —", "nx-sub");
        nicLink = styled("enlace —", "nx-sub");
        nicMediaV = vline();
        nicDriverV = vline();
        nicCountersV = vline();
        nicProblem = styled("", "nx-banner");
        nicProblem.setVisible(false);
        nicProblem.setManaged(false);
        nicInventory = new VBox(3);
        nicWhen = styled("", "nx-micro");
        VBox body = new VBox(6, nicName, nicBusMfg, nicLink,
                metric("Medio", nicMediaV.pill().node), metric("Driver", nicDriverV.pill().node),
                metric("Contadores", nicCountersV.pill().node), nicProblem,
                styled("Drivers de red instalados", "nx-sub"), nicInventory, nicWhen);
        return card(12, head(I_NETWORK, "NIC — hardware y driver", styled("Adaptador activo (§9)", "nx-sub"), null), body);
    }

    private VBox wifiCard() {
        wifiV = vline();
        wifiSub = styled("radio — sin datos", "nx-sub");
        wifiCongest = styled("", "nx-sub");
        wifiHistogram = new VBox(3);
        wifiWhen = styled("", "nx-micro");
        VBox body = new VBox(6, wifiV.pill().node, wifiSub,
                styled("Ocupación por canal (2.4/5 GHz)", "nx-sub"), wifiHistogram, wifiCongest, wifiWhen);
        return card(12, head(I_WIFI, "WiFi — radio y congestión", styled("Enlace y APs visibles (§12)", "nx-sub"), null), body);
    }

    private VBox routeCard() {
        routeConflict = styled("", "nx-banner");
        routeConflict.setVisible(false);
        routeConflict.setManaged(false);
        routeAdapters = new VBox(4);
        routeAdapters.getChildren().setAll(hint("Sin inventario de adaptadores"));
        routeWhen = styled("", "nx-micro");
        VBox body = new VBox(6, routeConflict, routeAdapters, routeWhen);
        return card(12, head(I_STREAM, "Adaptador y rutas", styled("Inventario y rutas por defecto (§X1)", "nx-sub"), null), body);
    }

    // FILA CLAVE-VALOR COMPACTA DENTRO DE UNA TARJETA (LA CLAVE NO SE ENCOGE)
    private HBox metric(String key, Node val) {
        Label k = styled(key, "nx-sub");
        k.setMinWidth(92);
        HBox h = new HBox(8, k, val);
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
    }

    // ---- ACTUALIZACIONES DE LA SECCION (UN SOLO DISPARO TRAS EL ANCHO DE BANDA) ----

    // BUFFERBLOAT: null = SIN MEDIR (NEUTRAL); "N/A" = SIN ICMP/OFFLINE (NEUTRAL, DISTINTO DE APROBADO); RESTO = MEDIDO
    void updateBufferbloat(Bufferbloat.Result r, String downLoad, String upLoad, long stamp) {
        if (r == null) {
            setV(bloatV, DnsPills.State.NEUTRAL, "— sin medir", "Bufferbloat sin medir");
            bloatSub.setText("latencia bajo carga — sin medir");
            bloatLoad.setText("");
            bloatWhen.setText("");
            return;
        }
        String grade = r.grade();
        if ("N/A".equals(grade)) {
            setV(bloatV, DnsPills.State.NEUTRAL, "N/A · no disponible", "Sin ICMP nativo u offline: no se pudo medir la latencia bajo carga");
            bloatSub.setText("no disponible (sin ICMP / offline)");
            bloatLoad.setText("");
            bloatWhen.setText(PathPills.measuredAt(stamp));
            return;
        }
        setV(bloatV, PathPills.gradeState(grade), grade + " · " + gradeWord(grade),
                "baseline " + r.baselineMs() + " ms · hinchazón ↓" + r.downBloatMs() + " ↑" + r.upBloatMs() + " ms");
        bloatSub.setText("ping en reposo " + r.baselineMs() + " ms → p95 ↓" + r.p95Down()
                + (r.upPresent() ? " / ↑" + r.p95Up() : "") + " ms bajo carga");
        bloatLoad.setText("carga medida: ↓ " + downLoad + " · ↑ " + upLoad + " — la subida la limita el servidor de prueba, no juzga tu enlace");
        bloatWhen.setText(PathPills.measuredAt(stamp));
    }

    // DOBLE PILA (VEREDICTO GRUESO) + Eyeballs (VEREDICTO FINO ACCIONABLE) + TABLA POR ANCLA
    void updateDualStack(DualStack.Assessment ds, Eyeballs.Report eye, long stamp) {
        if (ds == null) {
            setV(dualV, DnsPills.State.NEUTRAL, "sin medir", "Doble pila sin medir");
            setV(eyeV, DnsPills.State.NEUTRAL, "sin medir", "Happy Eyeballs sin medir");
            dualSignals.setText("señales v6: —");
            eyeTable.getChildren().setAll(hint("Sin datos de Happy Eyeballs"));
            dualWhen.setText("");
            return;
        }
        setV(dualV, PathPills.dualStackState(ds.verdict()), PathPills.dualStackText(ds.verdict()),
                "globalV6=" + ds.hasGlobalV6() + " · v6Gw=" + ds.hasV6Gateway() + " · v6Dns=" + ds.hasV6Dns() + " · v6Egress=" + ds.v6Egress());
        dualSignals.setText("señales v6 · global " + si(ds.hasGlobalV6()) + " · gw " + si(ds.hasV6Gateway())
                + " · dns " + si(ds.hasV6Dns()) + " · egreso " + si(ds.v6Egress()));
        Eyeballs.Verdict ev = ds.eye();
        setV(eyeV, PathPills.eyeState(ev), PathPills.eyeText(ev),
                eye != null ? "v4 " + ms(eye.v4AvgMs()) + " · v6 " + ms(eye.v6AvgMs()) + " (v4Ok " + eye.v4Ok()
                        + " · v6Ok " + eye.v6Ok() + "/" + eye.v6Resolved() + ")" : "Sin reporte de Eyeballs");
        List<Node> rows = new ArrayList<>();
        if (eye != null && !eye.races().isEmpty()) for (Eyeballs.Race race: eye.races()) rows.add(eyeRow(race));
        if (rows.isEmpty()) rows.add(hint("Sin carreras registradas"));
        eyeTable.getChildren().setAll(rows);
        dualWhen.setText(PathPills.measuredAt(stamp));
    }

    private HBox eyeRow(Eyeballs.Race race) {
        return columnRow(true, EYE_COLS, colored(race.host(), Fluent.SCALE_LABEL, TEXT), legCell(race.v4()), legCell(race.v6()));
    }

    // CELDA DE PIERNA (RECONSTRUIDA, NO CONMUTADA): GLIFO DE FORMA + TEXTO, AMBOS CON COLOR DE ESTADO
    private HBox legCell(Eyeballs.Leg l) {
        DnsPills.State st = PathPills.legState(l);
        Label g = Fluent.mdl2(stateGlyph(st), Fluent.SCALE_LABEL);
        g.getStyleClass().add(stateClass(st));
        Label t = styled(PathPills.legText(l), "nx-cell");
        t.getStyleClass().add(stateClass(st));
        HBox h = new HBox(5, g, t);
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
    }

    // PMTU: null = SIN MEDIR; UNKNOWN = NO DISPONIBLE (OFFLINE/SIN ICMP); RESTO = MEDIDO CON NARRATIVA PPPoE SI APLICA
    void updatePmtu(Pmtu.PathMtu pm, int mtuV4, int mtuV6, long stamp) {
        if (pm == null) {
            setV(pmtuV, DnsPills.State.NEUTRAL, "sin medir", "Path MTU sin medir");
            pmtuSub.setText("MTU y veredicto — sin medir");
            pmtuHint.setText("");
            pmtuWhen.setText("");
            return;
        }
        boolean measured = !Pmtu.UNKNOWN.equals(pm.verdict());
        String val = measured ? "MTU " + pm.mtu() + " · " + PathPills.pmtuText(pm.verdict()) : "no disponible (offline / sin ICMP)";
        setV(pmtuV, PathPills.pmtuState(pm.verdict()), val, "Hacia " + pm.target() + " · " + PathPills.pmtuText(pm.verdict()));
        pmtuSub.setText(measured ? "hacia " + pm.target() + " · MTU del adaptador v4 " + mtu(mtuV4) + " / v6 " + mtu(mtuV6)
                : "no se pudo medir (offline / sin ICMP)");
        String pppoe = PathPills.pppoeHint(mtuV4, mtuV6, pm);
        pmtuHint.setText(pppoe == null ? "" : pppoe);
        pmtuHint.getStyleClass().remove("nx-warn");
        if (pppoe != null) pmtuHint.getStyleClass().add("nx-warn");
        pmtuWhen.setText(measured ? PathPills.measuredAt(stamp) : "");
    }

    // NIC ACTIVO (§9): BUS/FABRICANTE, MEDIO, DRIVER (CON BANDERA DE DESACTUALIZADO), CONTADORES Y PROBLEMA CM_PROB_*,
    // MAS UN INVENTARIO DE TODOS LOS DRIVERS FISICOS (DELATA UN NIC INACTIVO CON DRIVER VIEJO, p.ej. REALTEK GbE 2019)
    void updateNic(SystemInfo.NicHealth h, List<NicHardware.NicDevice> devices, int currentYear, long stamp) {
        if (h == null || h.nic() == null) {
            nicName.setText("Sin datos del NIC activo");
            nicBusMfg.setText("");
            nicLink.setText("");
            setV(nicMediaV, DnsPills.State.NEUTRAL, "sin datos", "Estado del medio sin datos");
            setV(nicDriverV, DnsPills.State.NEUTRAL, "sin datos", "Driver sin datos");
            setV(nicCountersV, DnsPills.State.NEUTRAL, "sin datos", "Contadores sin datos");
            nicProblem.setVisible(false);
            nicProblem.setManaged(false);
            nicInventory.getChildren().setAll(hint("Sin metadatos de hardware"));
            nicWhen.setText("");
            return;
        }
        AdapterFacts.Nic nic = h.nic();
        NicHardware.NicDevice d = h.device();
        Iphlp.IfStats s = h.stats();
        nicName.setText(nic.friendly());
        String bus = d != null && !d.busType().isBlank() ? d.busType() : "—";
        String mfg = d != null && !d.manufacturer().isBlank() ? d.manufacturer() : "—";
        nicBusMfg.setText("bus " + bus + " · " + mfg);
        long link = s != null && s.txSpeed() > 0 ? s.txSpeed() : nic.txSpeed();
        nicLink.setText("enlace " + (link > 0 ? NetTool.rateLine(link / 1e6) : "—"));
        int mcs = s != null ? s.mediaConnectState() : 0;
        setV(nicMediaV, PathPills.mediaState(mcs), mediaText(mcs), "mediaConnectState=" + mcs);
        if (d != null) {
            boolean outdated = PathPills.driverOutdated(d.driverDate(), currentYear, PathPills.MAX_DRIVER_AGE);
            setV(nicDriverV, PathPills.driverState(d.driverDate(), currentYear),
                    d.driverProvider() + " " + d.driverVersion() + " · " + d.driverDate() + (outdated ? " · desactualizado" : " · vigente"),
                    "Proveedor " + d.driverProvider() + " · versión " + d.driverVersion() + " · fecha " + d.driverDate());
            boolean problem = !d.healthy();
            nicProblem.setText(problem ? "Problema del dispositivo: " + d.problemText() + " (código " + d.problemCode() + ")" : "");
            nicProblem.setVisible(problem);
            nicProblem.setManaged(problem);
        } else {
            setV(nicDriverV, DnsPills.State.NEUTRAL, "sin metadatos de driver", "Sin metadatos de driver");
            nicProblem.setVisible(false);
            nicProblem.setManaged(false);
        }
        long ie = s != null ? s.inErrors() : 0, oe = s != null ? s.outErrors() : 0;
        long idc = s != null ? s.inDiscards() : 0, odc = s != null ? s.outDiscards() : 0;
        boolean live = h.inErrorsPerSec() + h.outErrorsPerSec() + h.inDiscardsPerSec() + h.outDiscardsPerSec() > 0;
        setV(nicCountersV, PathPills.counterState(h.inErrorsPerSec(), h.outErrorsPerSec(), h.inDiscardsPerSec(), h.outDiscardsPerSec(), ie, oe, idc, odc),
                "errores " + ie + "/" + oe + " · descartes " + idc + "/" + odc + (live ? " (en curso)" : ""),
                "tasa/s err in=" + h.inErrorsPerSec() + " out=" + h.outErrorsPerSec() + " · disc in=" + h.inDiscardsPerSec() + " out=" + h.outDiscardsPerSec());
        List<Node> inv = new ArrayList<>();
        if (devices != null) for (NicHardware.NicDevice dev: devices) {
            if (PathPills.physicalBus(dev.busType())) inv.add(driverRow(dev, currentYear));
        }
        if (inv.isEmpty()) inv.add(hint("Sin drivers físicos enumerados"));
        nicInventory.getChildren().setAll(inv);
        nicWhen.setText(PathPills.measuredAt(stamp));
    }

    private HBox driverRow(NicHardware.NicDevice dev, int currentYear) {
        Label name = colored(dev.friendly(), Fluent.SCALE_TAG, N400);
        Label ver = colored(dev.driverVersion() + " · " + dev.driverDate(), Fluent.SCALE_TAG, N500);
        HBox row = new HBox(8, name, hgrow(), ver);
        if (PathPills.driverOutdated(dev.driverDate(), currentYear, PathPills.MAX_DRIVER_AGE)) row.getChildren().add(badge("DESACTUALIZADO"));
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    // WIFI (§12): CONEXION ACTUAL O ESTADO VACIO HONESTO (RADIO PRESENTE PERO NO ASOCIADO), MAS HISTOGRAMA POR CANAL
    void updateWifi(Wifi.WifiState w, long stamp) {
        if (w == null || !w.present()) {
            setV(wifiV, DnsPills.State.NEUTRAL, w == null ? "sin datos" : "sin radio WiFi", "No hay interfaz WLAN presente");
            wifiSub.setText(w == null ? "radio — sin datos" : "sin adaptador WiFi en el equipo");
            wifiCongest.setText("");
            wifiHistogram.getChildren().setAll(hint("Sin escaneo"));
            wifiWhen.setText("");
            return;
        }
        int cur = -1;
        if (w.connected() && w.link() != null) {
            Wifi.WifiLink l = w.link();
            cur = l.channel();
            setV(wifiV, DnsPills.State.GOOD, l.ssid() + " · " + l.phy() + " · " + l.signalPct() + "%",
                    "BSSID " + l.bssid() + " · " + l.auth() + "/" + l.cipher() + " · canal " + l.channel() + " " + l.band());
            wifiSub.setText("rx " + l.rxKbps() + " / tx " + l.txKbps() + " kbps · " + l.auth() + " " + l.cipher());
        } else {
            setV(wifiV, DnsPills.State.NEUTRAL, "radio encendido, sin asociar",
                    "Interfaz WLAN presente pero no conectada · " + w.scan().size() + " APs visibles");
            wifiSub.setText("no asociado · " + w.scan().size() + " APs visibles");
        }
        List<Node> bars = new ArrayList<>();
        int maxN = 1;
        for (int n: w.channelLoad().values()) maxN = Math.max(maxN, n);
        for (Map.Entry<Integer, Integer> e: w.channelLoad().entrySet()) bars.add(channelBar(e.getKey(), e.getValue(), maxN, e.getKey() == cur));
        if (bars.isEmpty()) bars.add(hint("Sin APs visibles"));
        wifiHistogram.getChildren().setAll(bars);
        int overlap = w.overlap24();
        wifiCongest.setText(overlap > 0 ? overlap + " AP(s) en 2.4 GHz fuera de 1/6/11 (solape)" : "2.4 GHz sin solape (1/6/11)");
        wifiCongest.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad");
        wifiCongest.getStyleClass().add(stateClass(PathPills.congestionState(overlap)));
        wifiWhen.setText(PathPills.measuredAt(stamp));
    }

    private HBox channelBar(int channel, int count, int maxN, boolean current) {
        Label ch = colored("ch " + channel, Fluent.SCALE_TAG, current ? ACCENT_300 : N400);
        ch.setMinWidth(52);
        Region bar = new Region();
        bar.getStyleClass().add(current ? "nx-wifi-bar-hot" : "nx-wifi-bar");
        double w = 8 + 90.0 * count / maxN;
        bar.setMinWidth(w);
        bar.setPrefWidth(w);
        bar.setMinHeight(10);
        HBox h = new HBox(8, ch, bar, colored(Integer.toString(count), Fluent.SCALE_TAG, N500));
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
    }

    // ADAPTADORES ACTIVOS + RUTAS POR DEFECTO + AVISO DE CONFLICTO MULTI-GATEWAY (§X1)
    void updateRoutes(AdapterFacts.Snapshot snap, long stamp) {
        if (snap == null) {
            routeConflict.setVisible(false);
            routeConflict.setManaged(false);
            routeAdapters.getChildren().setAll(hint("Sin inventario de adaptadores"));
            routeWhen.setText("");
            return;
        }
        boolean conflict = snap.defaultRouteConflictV4();
        routeConflict.setText(conflict ? "Conflicto: varias rutas por defecto IPv4 con distinto salto (multi-gateway)" : "");
        routeConflict.setVisible(conflict);
        routeConflict.setManaged(conflict);
        List<Node> rows = new ArrayList<>();
        for (AdapterFacts.Nic n: snap.nics()) {
            if (n.up() && n.category() != AdapterFacts.Category.LOOPBACK) rows.add(adapterRow(n));
        }
        for (Iphlp.Route r: snap.defaultRoutes()) rows.add(routeRow(r));
        if (rows.isEmpty()) rows.add(hint("Sin adaptadores activos"));
        routeAdapters.getChildren().setAll(rows);
        routeWhen.setText(PathPills.measuredAt(stamp));
    }

    private HBox adapterRow(AdapterFacts.Nic n) {
        boolean mtuDiff = n.mtuV4() > 0 && n.mtuV6() > 0 && n.mtuV4() != n.mtuV6();
        String mtu = "MTU " + mtu(n.mtuV4()) + "/" + mtu(n.mtuV6());
        String link = n.txSpeed() > 0 ? " · " + NetTool.rateLine(n.txSpeed() / 1e6) : "";
        VBox v = new VBox(colored(n.friendly(), Fluent.SCALE_LABEL, TEXT),
                colored(categoryText(n.category()) + " · " + mtu + link, Fluent.SCALE_TAG, mtuDiff ? AMBER : N500));
        HBox row = new HBox(8, icon(categoryGlyph(n.category()), 14, ACCENT_300), v);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    private HBox routeRow(Iphlp.Route r) {
        String dst = r.destPrefix().indexOf(':') < 0 ? "0.0.0.0/0" : "::/0";
        String next = r.nextHop() == null || r.nextHop().isBlank() ? "on-link" : r.nextHop();
        HBox row = new HBox(8, icon(I_ROUTE, 12, N500),
                colored(dst + " → " + next + " · métrica " + r.metric() + " · if " + r.ifIndex(), Fluent.SCALE_TAG, N400));
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    // TUNEL / VPN (T4): VEREDICTO HONESTO DE LA CORRELACION RUTA POR DEFECTO → CATEGORIA + BUS DEL ADAPTADOR
    void updateTunnel(boolean resolved, boolean tunnel, String friendly) {
        if (!resolved) {
            setV(tunnelV, DnsPills.State.NEUTRAL, "no se pudo correlacionar", "No se pudo mapear la ruta por defecto a un adaptador");
            return;
        }
        if (tunnel) {
            setV(tunnelV, DnsPills.State.AMBER, "Túnel/adaptador virtual: " + friendly,
                    "Adaptador de la ruta por defecto: " + friendly + " (categoría virtual/túnel o bus ROOT)");
        } else {
            setV(tunnelV, DnsPills.State.GOOD, "Sin túnel en la ruta por defecto",
                    "Adaptador de la ruta por defecto: " + friendly + " (NIC físico PCI/USB)");
        }
    }

    // DETALLE ASN PLEGADO EN LA FRANJA: ORIGEN DE LA IDENTIDAD Y PRESENCIA DE LA BASE ASN LOCAL (MMDB)
    void updateAsnDetail(String source, boolean offlineAsn) {
        asnSource.setText(source == null || source.isBlank() ? "—" : "vía " + source);
        mmdbChip.setText(offlineAsn ? "Base ASN local: cargada" : "Base ASN local: ausente");
        mmdbChip.getStyleClass().removeAll("nx-tag-neutral", "nx-tag-outline");
        mmdbChip.getStyleClass().add(offlineAsn ? "nx-tag-outline" : "nx-tag-neutral");
    }

    void updateEgressAsn(String label) {
        egressAsn.setText(label == null || label.isBlank() ? "" : "salida " + label);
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

    private static String mediaText(int mediaConnectState) {
        return switch (mediaConnectState) {
            case 1 -> "conectado";
            case 2 -> "desconectado";
            default -> "desconocido";
        };
    }

    private static String categoryText(AdapterFacts.Category c) {
        return switch (c) {
            case ETHERNET -> "Ethernet";
            case WIFI -> "WiFi";
            case TUNNEL -> "Túnel";
            case LOOPBACK -> "Loopback";
            case OTHER -> "Virtual/otro";
        };
    }

    private static String categoryGlyph(AdapterFacts.Category c) {
        return switch (c) {
            case WIFI -> I_WIFI;
            case ETHERNET -> I_NETWORK;
            default -> I_STREAM;
        };
    }

    private static String si(boolean b) { return b ? "sí" : "no"; }

    private static String ms(int v) { return v < 0 ? "—" : v + " ms"; }

    private static String mtu(int v) { return v > 0 ? Integer.toString(v) : "—"; }

    // ===================== INTERFERENCIA (SECCION X+1c) =====================

    // SECCION TITULADA BAJO RUTA Y ENLACE: TLS+RAICES, PROXY+SERVICIOS, DIAGNOSTICO PROFUNDO
    private VBox interferenceSection() {
        cardTls = tlsCard();
        cardRoots = rootsCard();
        cardProxy = proxyCard();
        cardServices = servicesCard();
        cardDeep = deepCard();
        for (VBox c: new VBox[]{cardTls, cardRoots, cardProxy, cardServices, cardDeep}) {
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        itfGrid = new GridPane();
        itfGrid.setHgap(14);
        itfGrid.setVgap(14);
        reflowInterference(1300);

        headlineV = vline();
        headlineV.value().setText("Sin datos de interferencia");
        HBox headlineRow = new HBox(9, headlineV.pill().node);
        headlineRow.setAlignment(Pos.CENTER_LEFT);

        HBox title = new HBox(9, icon(I_SHIELD, 17, ACCENT_300), styled("Interferencia", "nx-section-title"), headlineRow);
        title.setAlignment(Pos.CENTER_LEFT);
        return new VBox(12, title, itfGrid);
    }

    // 2 COLUMNAS EN ANCHO, 1 APILADA EN ESTRECHO; DIAGNOSTICO PROFUNDO ABARCA LAS DOS
    private void reflowInterference(double width) {
        if (itfGrid == null) return;
        int cols = width >= 760 ? 2 : 1;
        if (cols == itfBucket) return;
        itfBucket = cols;
        itfGrid.getChildren().clear();
        itfGrid.getColumnConstraints().clear();
        for (int i = 0; i < cols; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / cols);
            cc.setHgrow(Priority.ALWAYS);
            itfGrid.getColumnConstraints().add(cc);
        }
        if (cols == 2) {
            itfGrid.add(cardTls, 0, 0);
            itfGrid.add(cardRoots, 1, 0);
            itfGrid.add(cardProxy, 0, 1);
            itfGrid.add(cardServices, 1, 1);
            itfGrid.add(cardDeep, 0, 2, 2, 1);
        } else {
            VBox[] cards = {cardTls, cardRoots, cardProxy, cardServices, cardDeep};
            for (int i = 0; i < cards.length; i++) itfGrid.add(cards[i], 0, i);
        }
    }

    // ---- TARJETAS DE INTERFERENCIA ----

    private VBox tlsCard() {
        tlsV = vline();
        tlsChains = new VBox();
        tlsChains.getChildren().setAll(hint("Sin datos de inspección TLS"));
        tlsWhen = styled("", "nx-micro");
        VBox body = new VBox(6, tlsV.pill().node, new VBox(headerRow(TLS_COLS), tlsChains), tlsWhen);
        return card(12, head(I_SHIELD, "Interceptación TLS", styled("Verificación de cadena contra cacerts y Windows", "nx-sub"), null), body);
    }

    private VBox rootsCard() {
        rootsV = vline();
        rootsOutside = styled("Fuera del baseline: —", "nx-sub");
        rootsExpired = styled("Caducadas: —", "nx-sub");
        rootsUser = styled("Instaladas por usuario: —", "nx-sub");
        rootsSuspicious = styled("Sospechosas: —", "nx-sub");
        rootsWhen = styled("", "nx-micro");
        VBox body = new VBox(6, rootsV.pill().node, rootsOutside, rootsExpired, rootsUser, rootsSuspicious, rootsWhen);
        return card(12, head(I_CERT, "Almacén de raíces", styled("Auditoría ROOT de LocalMachine y CurrentUser", "nx-sub"), null), body);
    }

    private VBox proxyCard() {
        proxyV = vline();
        wpadV = vline();
        proxyConfigs = new VBox(3);
        proxyConfigs.getChildren().setAll(hint("Sin datos de proxy"));
        proxyPac = styled("", "nx-sub");
        proxyWhen = styled("", "nx-micro");
        VBox body = new VBox(6, proxyV.pill().node, proxyConfigs,
                metric("WPAD", wpadV.pill().node), proxyPac, proxyWhen);
        return card(12, head(I_GLOBE, "Proxy / PAC / WPAD", styled("WinINET, WinHTTP y autodetección WPAD", "nx-sub"), null), body);
    }

    private VBox servicesCard() {
        servicesV = vline();
        serviceChips = new VBox(3);
        serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
        servicesWhen = styled("", "nx-micro");
        VBox body = new VBox(6, servicesV.pill().node, serviceChips, servicesWhen);
        return card(12, head(I_HEART, "Servicios de red", styled("Estado de los servicios de red de Windows", "nx-sub"), null), body);
    }

    private VBox deepCard() {
        deepV = vline();
        filtersV = vline();
        etwSampleV = vline();
        etwEventsV = vline();
        etwV = vline();
        deepWhen = styled("", "nx-micro");
        // BOTON Y LINEA DE RESULTADO YA CREADOS EN MainController; SE INYECTAN POR setDeepControls
        VBox body = new VBox(6, deepV.pill().node, metric("Filtros WFP", filtersV.pill().node),
                metric("Muestra ETW", etwSampleV.pill().node), metric("Eventos ETW", etwEventsV.pill().node),
                metric("Capacidad ETW", etwV.pill().node), deepWhen);
        return card(12, head(I_UNLOCK, "Diagnóstico profundo", styled("Sonda elevada: motor WFP, filtros ALE y muestra ETW (§13)", "nx-sub"), null), body);
    }

    // INYECTA EL BOTON Y LA LINEA DE RESULTADO DEL DIAGNOSTICO PROFUNDO (CREADOS EN MainController)
    void setDeepControls(Button btn, Label result) {
        if (cardDeep == null) return;
        VBox body = (VBox) cardDeep.getChildren().get(1);
        body.getChildren().add(0, new HBox(12, btn, result));
    }

    // ---- ACTUALIZACIONES DE INTERFERENCIA ----

    // TITULAR AGREGADO: SE ACTUALIZA EN LA CADENCIA DNS; dnsManipulation NULO MIENTRAS NO HAYA UN BARRIDO
    void updateInterferenceHeadline(TlsInspect.State tlsOverall, Boolean dnsManipulation) {
        DnsPills.State st = InterferencePills.headlineState(tlsOverall, dnsManipulation);
        String text = InterferencePills.headlineText(tlsOverall, dnsManipulation);
        setV(headlineV, st, text, text);
    }

    // FOTO COMPLETA DE INTERFERENCIA: TLS, RAICES, PROXY, SERVICIOS, ETW. UN SOLO runLater PARA TODO
    void updateInterference(Interference it, boolean wifiPresent, long stamp) {
        if (it == null) return;
        updateTls(it.tls(), stamp);
        updateRoots(it.roots(), stamp);
        updateProxy(it.proxy(), stamp);
        updateServices(it.services(), wifiPresent, stamp);
        updateEtw(it.etw());
    }

    private void updateTls(TlsInspect.Verdict v, long stamp) {
        if (v == null) {
            setV(tlsV, DnsPills.State.NEUTRAL, "sin datos", "Inspección TLS sin datos");
            tlsChains.getChildren().setAll(hint("Sin datos de inspección TLS"));
            tlsWhen.setText("");
            return;
        }
        setV(tlsV, InterferencePills.tlsState(v.overall()), InterferencePills.tlsText(v.overall()),
                "Veredicto global: " + InterferencePills.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " — hosts: " + String.join(", ", v.flaggedHosts()) : ""));
        List<Node> rows = new ArrayList<>();
        for (TlsInspect.Chain c: v.chains()) rows.add(tlsChainRow(c));
        if (rows.isEmpty()) rows.add(hint("Sin cadenas registradas"));
        tlsChains.getChildren().setAll(rows);
        tlsWhen.setText(InterferencePills.measuredAt(stamp));
    }

    private HBox tlsChainRow(TlsInspect.Chain c) {
        DnsPills.State st = InterferencePills.chainState(c);
        Label anchor = copyCell(c.host(), Fluent.SCALE_LABEL, TEXT);
        Label stateLabel = styled(InterferencePills.chainStateText(c), "nx-cell");
        stateLabel.getStyleClass().add(stateClass(st));
        Tooltip.install(stateLabel, new Tooltip(c.detail()));
        String issuer = c.leafIssuerOrg() != null && !c.leafIssuerOrg().isBlank() ? c.leafIssuerOrg() : c.leafIssuer();
        Label issuerLabel = copyCell(issuer, Fluent.SCALE_LABEL, N400);
        Label proto = styled(c.protocol(), "nx-cell");
        proto.getStyleClass().add("nx-neutral");
        return columnRow(true, TLS_COLS, anchor, stateLabel, issuerLabel, proto);
    }

    private void updateRoots(RootStore.Audit a, long stamp) {
        if (a == null) {
            setV(rootsV, DnsPills.State.NEUTRAL, "sin datos", "Auditoría de raíces sin datos");
            rootsOutside.setText("Fuera del baseline: —");
            rootsExpired.setText("Caducadas: —");
            rootsUser.setText("Instaladas por usuario: —");
            rootsSuspicious.setText("Sospechosas: —");
            rootsWhen.setText("");
            return;
        }
        setV(rootsV, InterferencePills.rootsOverall(a), InterferencePills.rootsText(a),
                "LM=" + a.lmTotal() + " CU=" + a.cuTotal() + " · fuera=" + a.outsideBaseline().size()
                        + " · sospechosas=" + a.suspicious().size() + " · usuario=" + a.userInstalled().size()
                        + " · caducadas=" + a.expired());
        // BUCKET NEUTRAL: LAS RAICES FUERA DEL BASELINE SON LEGACY DE WINDOWS, NO UN HALLAZGO
        rootsOutside.setText("Fuera del baseline (JDK cacerts): " + a.outsideBaseline().size() + " — informacional, raíces legacy de Windows");
        rootsOutside.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsOutside.getStyleClass().add("nx-neutral");
        // CADUCADAS: NEUTRAL A MENOS QUE ALGUNA SEA SOSPECHOSA
        DnsPills.State expSt = InterferencePills.expiredState(a.suspicious());
        rootsExpired.setText("Caducadas (aún en la tienda): " + a.expired());
        rootsExpired.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsExpired.getStyleClass().add(stateClass(expSt));
        // USER-INSTALLED: SENAL FUERTE DE INTERCEPTACION LOCAL
        DnsPills.State uiSt = InterferencePills.userInstalledState(a.userInstalled().size());
        rootsUser.setText("Instaladas por usuario (CU exclusivas): " + a.userInstalled().size());
        rootsUser.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsUser.getStyleClass().add(stateClass(uiSt));
        // SOSPECHOSAS: SUBCONJUNTO CON SENAL DE APOYO (FABRICANTE, USUARIO, SPAN/RECIENTE)
        DnsPills.State susSt = InterferencePills.suspiciousState(a.suspicious().size());
        rootsSuspicious.setText("Sospechosas: " + a.suspicious().size());
        rootsSuspicious.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsSuspicious.getStyleClass().add(stateClass(susSt));
        rootsWhen.setText(InterferencePills.measuredAt(stamp));
    }

    private void updateProxy(ProxyConfig.ProxyState ps, long stamp) {
        if (ps == null) {
            setV(proxyV, DnsPills.State.NEUTRAL, "sin datos", "Proxy sin datos");
            setV(wpadV, DnsPills.State.NEUTRAL, "sin datos", "WPAD sin datos");
            proxyConfigs.getChildren().setAll(hint("Sin datos de proxy"));
            proxyPac.setText("");
            proxyWhen.setText("");
            return;
        }
        setV(proxyV, InterferencePills.proxyState(ps), InterferencePills.proxyText(ps), InterferencePills.proxyText(ps));
        setV(wpadV, InterferencePills.wpadState(ps), InterferencePills.wpadText(ps), InterferencePills.wpadText(ps));
        List<Node> rows = new ArrayList<>();
        for (ProxyConfig.Proxy p: ps.configs()) rows.add(proxyRow(p));
        if (rows.isEmpty()) rows.add(hint("Sin configuraciones de proxy"));
        proxyConfigs.getChildren().setAll(rows);
        // PAC: SOLO SI HAY UNA URL; EL PAC NUNCA SE EJECUTA (SE DESCARGA PARA VER ALCANCE Y TAMAÑO)
        if (ps.pacProbe() != null && !ps.pacProbe().isBlank()) {
            proxyPac.setText("PAC: " + ps.pacProbe() + " (contenido no ejecutado)");
        } else {
            proxyPac.setText("");
        }
        proxyWhen.setText(InterferencePills.measuredAt(stamp));
    }

    private HBox proxyRow(ProxyConfig.Proxy p) {
        String text = p.source() + ": " + (p.enabled() ? "activo → " + p.server() : "directo (sin proxy)");
        if (p.pacUrl() != null && !p.pacUrl().isBlank()) text += " · PAC " + p.pacUrl();
        Label l = styled(text, "nx-sub");
        return new HBox(6, l);
    }

    private void updateServices(List<NetServices.Service> services, boolean wifiPresent, long stamp) {
        if (services == null || services.isEmpty()) {
            setV(servicesV, DnsPills.State.NEUTRAL, "sin datos", "Servicios de red sin datos");
            serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
            servicesWhen.setText("");
            return;
        }
        setV(servicesV, InterferencePills.serviceOverallState(services, wifiPresent),
                InterferencePills.serviceOverallText(services, wifiPresent),
                InterferencePills.serviceOverallText(services, wifiPresent));
        List<Node> chips = new ArrayList<>();
        // BFE PRIMERO Y PROMINENTE
        for (NetServices.Service s: services) if ("BFE".equals(s.name())) chips.add(serviceChip(s));
        for (NetServices.Service s: services) if (!"BFE".equals(s.name())) chips.add(serviceChip(s));
        serviceChips.getChildren().setAll(chips);
        servicesWhen.setText(InterferencePills.measuredAt(stamp));
    }

    private HBox serviceChip(NetServices.Service s) {
        DnsPills.State st = InterferencePills.serviceState(s);
        Label g = Fluent.mdl2(stateGlyph(st), Fluent.SCALE_TAG);
        g.getStyleClass().add(stateClass(st));
        String text = s.name() + " (" + s.display() + ") — " + InterferencePills.serviceStateText(s);
        Label l = styled(text, "nx-cell");
        l.getStyleClass().add(stateClass(st));
        // PASO SIGUIENTE SI BFE ESTA DETENIDO
        String tip = s.stateText() + " · " + s.startTypeText();
        if ("BFE".equals(s.name()) && s.stopped()) tip += " — la plataforma de filtrado WFP está caída: la red se rompe de formas confusas";
        Tooltip.install(l, new Tooltip(tip));
        HBox row = new HBox(6, g, l);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    // ULTIMA CAPACIDAD DEL PROCESO Y ULTIMA MUESTRA DEL HELPER: LA PILDORA DE CAPACIDAD SE PINTA CON AMBAS FUENTES
    private Etw.EtwCapability etwCap;
    private Etw.Sample etwProven;

    private void updateEtw(Etw.EtwCapability cap) {
        etwCap = cap;
        String t = InterferencePills.etwText(etwCap, etwProven);
        setV(etwV, InterferencePills.etwState(etwCap, etwProven), t, t);
    }

    // DIAGNOSTICO PROFUNDO: RESULTADO DE LA SONDA ELEVADA (MOTOR + FILTROS + ETW) O ESTADO HONESTO
    void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        setV(deepV, InterferencePills.deepState(r), InterferencePills.deepText(r), InterferencePills.deepText(r));
        Wfp.FilterSummary f = r != null ? r.filters() : null;
        setV(filtersV, InterferencePills.filtersState(f), InterferencePills.filtersText(f), InterferencePills.filtersText(f));
        Etw.Sample s = r != null ? r.etw() : null;
        setV(etwSampleV, InterferencePills.etwSampleState(s), InterferencePills.etwSampleText(s), InterferencePills.etwSampleText(s));
        // RESUMEN DEL CONSUMIDOR POR EVENTO (FASE 2): RETRANSMISIONES/RST/FALLOS DE CONEXION DE LA VENTANA MUESTREADA
        Etw.Events ev = r != null ? r.etwEvents() : null;
        setV(etwEventsV, InterferencePills.etwEventsState(ev), InterferencePills.etwEventsText(ev), InterferencePills.etwEventsText(ev));
        // LA MUESTRA INICIADA DEMUESTRA LA CAPACIDAD AUNQUE ESTE PROCESO SIGA SIN ELEVAR: REPINTA LA PILDORA
        etwProven = s;
        String ct = InterferencePills.etwText(etwCap, etwProven);
        setV(etwV, InterferencePills.etwState(etwCap, etwProven), ct, ct);
        deepWhen.setText(r != null ? InterferencePills.measuredAt(System.currentTimeMillis()) : "");
    }

    // ===================== DISPOSITIVOS DE LA RED LOCAL =====================

    private VBox devicesCard() {
        deviceCount = tag("0 conectados", "nx-tag-neutral");
        HBox title = new HBox(10, icon(I_DEVICES, 19, ACCENT_300),
                styled("Dispositivos en la red local", "nx-card-title-lg"), deviceCount);
        title.setAlignment(Pos.CENTER_LEFT);

        subnetTabsBox = new HBox(8);
        subnetTabsBox.setAlignment(Pos.CENTER_LEFT);
        // TIRA HORIZONTAL DE LA JERARQUIA: SE DESPLAZA SI NO CABE, SIN BARRA VERTICAL
        ScrollPane tabScroll = new ScrollPane(subnetTabsBox);
        tabScroll.setFitToHeight(true);
        tabScroll.getStyleClass().add("nx-edge-scroll");
        tabScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        tabScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);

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

    /** Enriquecimiento resuelto de un dispositivo: solo identidad, nunca estado de conexion. */
    record DeviceFacts(String ip, String glyph, String glyphColor, String name, String kindLabel, String vendor) {}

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
            DeviceRow merged = new DeviceRow(f.glyph(), offline ? cur.glyphColor() : f.glyphColor(), f.name(),
                    f.kindLabel(), f.vendor(), cur.ipv4(), cur.ipv6Public(), cur.ipv6Local(), cur.mac(),
                    cur.status(), cur.statusColor());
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
                r.ipv4(), pub, loc, mac, r.status(), r.statusColor());
    }

    private DeviceRow online(DeviceRow r) {
        return "En línea".equals(r.status()) ? r
                : new DeviceRow(r.glyph(), r.glyphColor(), r.name(), r.kindLabel(), r.vendor(),
                        r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "En línea", GREEN);
    }

    private DeviceRow offline(DeviceRow r) {
        return new DeviceRow(r.glyph(), N600, r.name(), r.kindLabel(), r.vendor(),
                r.ipv4(), r.ipv6Public(), r.ipv6Local(), r.mac(), "Desconectado", N600);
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

        return columnRow(true, DEVICE_COLS, ico, name,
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
    void updateFacts(String gatewayV4, String gatewayV6, List<String> dns, String localV4, String localV6) {
        gatewayBox.getChildren().setAll(ipStackNodes(gatewayV4, gatewayV6, TEXT, false));
        if (dns != null && !dns.isEmpty()) dnsBox.getChildren().setAll(dnsServerNodes(dns));
        localIpBox.getChildren().setAll(ipStackNodes(localV4, localV6, N400, false));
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
    void setCgnat(Topology.CgnatCriterion reason) {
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
        for (Topology.CgnatCriterion c: cgnatReasons) parts.add(PathPills.cgnatCriterionText(c));
        return "NAT del operador (RFC 6598): " + String.join(" · ", parts);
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

    // REALIMENTA LAS PILDORAS DE SEGURIDAD DNS DESDE EL LOTE DE Health DE UN BARRIDO: RESUMEN (PEOR CASO) Y DETALLE POR IP
    void updateDnsHealth(List<DnsGuard.Health> batch) {
        String when = batch.isEmpty() ? "" : " · Última comprobación: " + DnsPills.stampTime(DnsPills.latestStamp(batch));
        secDoh.set(DnsPills.aggregate(batch, DnsPills::doh), "DoH (peor caso)" + when);
        secDot.set(DnsPills.aggregate(batch, DnsPills::dot), "DoT (peor caso)" + when);
        secDnssec.set(DnsPills.aggregate(batch, DnsPills::dnssec), "DNSSEC (peor caso)" + when);
        secLeaks.set(DnsPills.aggregate(batch, DnsPills::leaks), "Fugas (peor caso)" + when);
        for (DnsGuard.Health h: batch) {
            RowPills p = dnsRowPills.get(h.ip());
            if (p == null) continue;   // EMPAREJADO POR IP: UN RESOLVER EDITADO FUERA YA NO TIENE FILA
            String t = " · Última comprobación: " + DnsPills.stampTime(h.stamp());
            p.doh().set(DnsPills.doh(h), "DoH: " + probeText(h.doh()) + t);
            p.dot().set(DnsPills.dot(h), "DoT: " + probeText(h.dot()) + t);
            p.dnssec().set(DnsPills.dnssec(h), "DNSSEC: " + dnssecText(h) + t);
            p.leaks().set(DnsPills.leaks(h), "Fugas: " + leaksText(h) + t);
        }
    }

    private static String probeText(DnsGuard.Probe p) {
        return switch (p) {
            case SUPPORTED -> "compatible";
            case REFUSED -> "rechazado";
            case UNSUPPORTED -> "no compatible";
            case TIMEOUT -> "sin respuesta";
            case UNKNOWN -> "sin sondear";
        };
    }

    private static String dnssecText(DnsGuard.Health h) {
        return switch (DnsPills.dnssec(h)) {
            case GOOD -> "valida y exige";
            case AMBER -> h.dnssecValidates() ? "valida, no exige" : "exige, no valida";
            case BAD -> "sin protección DNSSEC";
            case NEUTRAL -> "sin sondear";
        };
    }

    private static String leaksText(DnsGuard.Health h) {
        List<String> f = new ArrayList<>();
        if (h.hijack()) f.add("Redirección NXDOMAIN del ISP");
        if (h.divergent()) f.add("Respuesta divergente (posible manipulación §4.4)");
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

    // FILA DE TABLA CON COLUMNAS: CADA CELDA SE DIMENSIONA POR SU Col (ANCHO FIJO O ELASTICO CON MINIMO BASE)
    private HBox columnRow(boolean rule, Col[] cols, Node... cells) {
        HBox row = new HBox(8);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(rule ? 7 : 4, 4, rule ? 7 : 4, 4));
        if (rule) row.getStyleClass().add("nx-row-rule");
        for (int i = 0; i < cols.length; i++) {
            Col c = cols[i];
            HBox cell = new HBox(cells[i]);
            cell.setAlignment(c.align());
            if (c.grow()) {
                HBox.setHgrow(cell, Priority.ALWAYS);
                if (c.width() > 0) cell.setMinWidth(c.width());
            } else {
                cell.setMinWidth(c.width());
                cell.setPrefWidth(c.width());
                cell.setMaxWidth(c.width());
            }
            row.getChildren().add(cell);
        }
        return row;
    }

    private HBox headerRow(Col[] cols) {
        Node[] cells = new Node[cols.length];
        for (int i = 0; i < cols.length; i++) cells[i] = styled(cols[i].title(), "nx-table-head");
        return columnRow(false, cols, cells);
    }

    // ENCABEZADO DE TARJETA CON SUBTITULO MUTABLE Y ACCESORIO OPCIONAL
    private HBox head(String glyph, String title, Label sub, Node trailing) {
        VBox texts = new VBox(styled(title, "nx-card-title"));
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

    private Label colored(String text, double size, String color) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        return l;
    }

    // LINEA TENUE DE MARCADOR MIENTRAS AUN NO HAY DATOS REALES
    private Label hint(String text) {
        Label l = colored(text, Fluent.SCALE_LABEL, N500);
        l.setPadding(new Insets(10, 0, 10, 2));
        return l;
    }

}
