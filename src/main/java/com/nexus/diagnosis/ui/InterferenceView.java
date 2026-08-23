package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.InterferenceVerdict;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.Etw;
import com.nexus.diagnosis.win.NetServices;
import com.nexus.diagnosis.win.RootStore;
import com.nexus.diagnosis.win.Wfp;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.List;

import static com.nexus.diagnosis.ui.Fluent.*;

/**
 * Seccion "Interferencia" del dashboard: interceptacion TLS, almacen de raices, proxy/WPAD,
 * servicios de red y diagnostico profundo (WFP + ETW). Construye el arbol una vez,
 * guarda los nodos mutables y expone metodos de actualizacion para el controlador.
 */
final class InterferenceView {

    // TABLA DE CADENAS TLS
    private static final Col[] TLS_COLS = {
            new Col("Host", 0, Pos.CENTER_LEFT, true),
            new Col("Estado", 130, Pos.CENTER_LEFT, false),
            new Col("Emisor hoja", 150, Pos.CENTER_LEFT, false),
            new Col("Protocolo", 90, Pos.CENTER_LEFT, false)
    };

    private final VBox root;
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
    // ULTIMA CAPACIDAD DEL PROCESO Y ULTIMA MUESTRA DEL HELPER: LA PILDORA DE CAPACIDAD SE PINTA CON AMBAS FUENTES
    private Etw.EtwCapability etwCap;
    private Etw.Sample etwProven;

    InterferenceView() {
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
        reflow(1300);

        headlineV = vline();
        headlineV.value().setText("Sin datos de interferencia");
        HBox headlineRow = new HBox(9, headlineV.pill().node);
        headlineRow.setAlignment(Pos.CENTER_LEFT);

        HBox title = new HBox(9, icon(I_SHIELD, 17, ACCENT_300), styled("Interferencia", "nx-section-title"), headlineRow);
        title.setAlignment(Pos.CENTER_LEFT);
        root = new VBox(12, title, itfGrid);
    }

    Node node() { return root; }

    // 2 COLUMNAS EN ANCHO, 1 APILADA EN ESTRECHO; DIAGNOSTICO PROFUNDO ABARCA LAS DOS
    void reflow(double width) {
        if (itfGrid == null) return;
        int cols = width >= 760 ? 2 : 1;
        if (cols == itfBucket) return;
        itfBucket = cols;
        applyGridColumns(itfGrid, cols);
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

    // ---- TARJETAS ----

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
        return card(12, head(I_UNLOCK, "Diagnóstico profundo", styled("Sonda elevada: motor WFP, filtros ALE y muestra ETW", "nx-sub"), null), body);
    }

    // INYECTA EL BOTON Y LA LINEA DE RESULTADO DEL DIAGNOSTICO PROFUNDO (CREADOS EN MainController)
    void setDeepControls(Button btn, Label result) {
        if (cardDeep == null) return;
        VBox body = (VBox) cardDeep.getChildren().get(1);
        body.getChildren().add(0, new HBox(12, btn, result));
    }

    // ---- ACTUALIZACIONES ----

    // TITULAR AGREGADO: SE ACTUALIZA EN LA CADENCIA DNS; dnsManipulation NULO MIENTRAS NO HAYA UN BARRIDO
    void updateInterferenceHeadline(TlsInspect.State tlsOverall, Boolean dnsManipulation) {
        State st = InterferenceVerdict.headlineState(tlsOverall, dnsManipulation);
        String text = InterferenceVerdict.headlineText(tlsOverall, dnsManipulation);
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
            setV(tlsV, State.NEUTRAL, "sin datos", "Inspección TLS sin datos");
            tlsChains.getChildren().setAll(hint("Sin datos de inspección TLS"));
            tlsWhen.setText("");
            return;
        }
        setV(tlsV, InterferenceVerdict.tlsState(v.overall()), InterferenceVerdict.tlsText(v.overall()),
                "Veredicto global: " + InterferenceVerdict.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " — hosts: " + String.join(", ", v.flaggedHosts()) : ""));
        List<Node> rows = new ArrayList<>();
        for (TlsChain c: v.chains()) rows.add(tlsChainRow(c));
        if (rows.isEmpty()) rows.add(hint("Sin cadenas registradas"));
        tlsChains.getChildren().setAll(rows);
        tlsWhen.setText(Text.measuredAt(stamp));
    }

    private HBox tlsChainRow(TlsChain c) {
        State st = InterferenceVerdict.chainState(c);
        Label anchor = copyCell(c.host(), SCALE_LABEL, TEXT);
        Label stateLabel = styled(InterferenceVerdict.chainStateText(c), "nx-cell");
        stateLabel.getStyleClass().add(stateClass(st));
        Tooltip.install(stateLabel, new Tooltip(c.detail()));
        String issuer = c.leafIssuerOrg() != null && !c.leafIssuerOrg().isBlank() ? c.leafIssuerOrg() : c.leafIssuer();
        Label issuerLabel = copyCell(issuer, SCALE_LABEL, N400);
        Label proto = styled(c.protocol(), "nx-cell");
        proto.getStyleClass().add("nx-neutral");
        return columnRow(true, TLS_COLS, anchor, stateLabel, issuerLabel, proto);
    }

    private void updateRoots(RootStore.Audit a, long stamp) {
        if (a == null) {
            setV(rootsV, State.NEUTRAL, "sin datos", "Auditoría de raíces sin datos");
            rootsOutside.setText("Fuera del baseline: —");
            rootsExpired.setText("Caducadas: —");
            rootsUser.setText("Instaladas por usuario: —");
            rootsSuspicious.setText("Sospechosas: —");
            rootsWhen.setText("");
            return;
        }
        setV(rootsV, InterferenceVerdict.rootsOverall(a), InterferenceVerdict.rootsText(a),
                "LM=" + a.lmTotal() + " CU=" + a.cuTotal() + " · fuera=" + a.outsideBaseline().size()
                        + " · sospechosas=" + a.suspicious().size() + " · usuario=" + a.userInstalled().size()
                        + " · caducadas=" + a.expired());
        // BUCKET NEUTRAL: LAS RAICES FUERA DEL BASELINE SON LEGACY DE WINDOWS, NO UN HALLAZGO
        rootsOutside.setText("Fuera del baseline (JDK cacerts): " + a.outsideBaseline().size() + " — informacional, raíces legacy de Windows");
        rootsOutside.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsOutside.getStyleClass().add("nx-neutral");
        // CADUCADAS: NEUTRAL A MENOS QUE ALGUNA SEA SOSPECHOSA
        State expSt = InterferenceVerdict.expiredState(a.suspicious());
        rootsExpired.setText("Caducadas (aún en la tienda): " + a.expired());
        rootsExpired.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsExpired.getStyleClass().add(stateClass(expSt));
        // USER-INSTALLED: SENAL FUERTE DE INTERCEPTACION LOCAL
        State uiSt = InterferenceVerdict.userInstalledState(a.userInstalled().size());
        rootsUser.setText("Instaladas por usuario (CU exclusivas): " + a.userInstalled().size());
        rootsUser.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsUser.getStyleClass().add(stateClass(uiSt));
        // SOSPECHOSAS: SUBCONJUNTO CON SENAL DE APOYO (FABRICANTE, USUARIO, SPAN/RECIENTE)
        State susSt = InterferenceVerdict.suspiciousState(a.suspicious().size());
        rootsSuspicious.setText("Sospechosas: " + a.suspicious().size());
        rootsSuspicious.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
        rootsSuspicious.getStyleClass().add(stateClass(susSt));
        rootsWhen.setText(Text.measuredAt(stamp));
    }

    private void updateProxy(ProxyConfig.ProxyState ps, long stamp) {
        if (ps == null) {
            setV(proxyV, State.NEUTRAL, "sin datos", "Proxy sin datos");
            setV(wpadV, State.NEUTRAL, "sin datos", "WPAD sin datos");
            proxyConfigs.getChildren().setAll(hint("Sin datos de proxy"));
            proxyPac.setText("");
            proxyWhen.setText("");
            return;
        }
        setV(proxyV, InterferenceVerdict.proxyState(ps), InterferenceVerdict.proxyText(ps), InterferenceVerdict.proxyText(ps));
        setV(wpadV, InterferenceVerdict.wpadState(ps), InterferenceVerdict.wpadText(ps), InterferenceVerdict.wpadText(ps));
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
        proxyWhen.setText(Text.measuredAt(stamp));
    }

    private HBox proxyRow(ProxyConfig.Proxy p) {
        String text = p.source() + ": " + (p.enabled() ? "activo → " + p.server() : "directo (sin proxy)");
        if (p.pacUrl() != null && !p.pacUrl().isBlank()) text += " · PAC " + p.pacUrl();
        Label l = styled(text, "nx-sub");
        return new HBox(6, l);
    }

    private void updateServices(List<NetServices.Service> services, boolean wifiPresent, long stamp) {
        if (services == null || services.isEmpty()) {
            setV(servicesV, State.NEUTRAL, "sin datos", "Servicios de red sin datos");
            serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
            servicesWhen.setText("");
            return;
        }
        setV(servicesV, InterferenceVerdict.serviceOverallState(services, wifiPresent),
                InterferenceVerdict.serviceOverallText(services, wifiPresent),
                InterferenceVerdict.serviceOverallText(services, wifiPresent));
        List<Node> chips = new ArrayList<>();
        // BFE PRIMERO Y PROMINENTE
        for (NetServices.Service s: services) if ("BFE".equals(s.name())) chips.add(serviceChip(s));
        for (NetServices.Service s: services) if (!"BFE".equals(s.name())) chips.add(serviceChip(s));
        serviceChips.getChildren().setAll(chips);
        servicesWhen.setText(Text.measuredAt(stamp));
    }

    private HBox serviceChip(NetServices.Service s) {
        State st = InterferenceVerdict.serviceState(s);
        Label g = glyph(stateGlyph(st), 15);
        g.getStyleClass().add(stateClass(st));
        String text = s.name() + " (" + s.display() + ") — " + InterferenceVerdict.serviceStateText(s);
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

    private void updateEtw(Etw.EtwCapability cap) {
        etwCap = cap;
        String t = InterferenceVerdict.etwText(etwCap, etwProven);
        setV(etwV, InterferenceVerdict.etwState(etwCap, etwProven), t, t);
    }

    // DIAGNOSTICO PROFUNDO: RESULTADO DE LA SONDA ELEVADA (MOTOR + FILTROS + ETW) O ESTADO HONESTO
    void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        setV(deepV, InterferenceVerdict.deepState(r), InterferenceVerdict.deepText(r), InterferenceVerdict.deepText(r));
        Wfp.FilterSummary f = r != null ? r.filters() : null;
        setV(filtersV, InterferenceVerdict.filtersState(f), InterferenceVerdict.filtersText(f), InterferenceVerdict.filtersText(f));
        Etw.Sample s = r != null ? r.etw() : null;
        setV(etwSampleV, InterferenceVerdict.etwSampleState(s), InterferenceVerdict.etwSampleText(s), InterferenceVerdict.etwSampleText(s));
        // RESUMEN POR EVENTO: RETRANSMISIONES, RST Y FALLOS DE CONEXION DE LA VENTANA MUESTREADA
        Etw.Events ev = r != null ? r.etwEvents() : null;
        setV(etwEventsV, InterferenceVerdict.etwEventsState(ev), InterferenceVerdict.etwEventsText(ev), InterferenceVerdict.etwEventsText(ev));
        // LA MUESTRA INICIADA DEMUESTRA LA CAPACIDAD AUNQUE ESTE PROCESO SIGA SIN ELEVAR: REPINTA LA PILDORA
        etwProven = s;
        String ct = InterferenceVerdict.etwText(etwCap, etwProven);
        setV(etwV, InterferenceVerdict.etwState(etwCap, etwProven), ct, ct);
        deepWhen.setText(r != null ? Text.measuredAt(System.currentTimeMillis()) : "");
    }
}
