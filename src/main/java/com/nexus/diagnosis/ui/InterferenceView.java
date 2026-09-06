package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.Interference;
import com.nexus.diagnosis.data.TlsChain;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.TlsInspect;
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
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.*;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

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
            new Col("Estado", 44, Pos.CENTER, false),
            new Col("Emisor hoja", 120, Pos.CENTER_LEFT, false),
            new Col("Protocolo", 65, Pos.CENTER_LEFT, false)
    };

    private final VBox root;
    private final DashboardView.NoticeSink notices;
    private final GridPane itfGrid;
    private int itfBucket = -1;
    private final VBox cardTls;
    private final VBox cardRoots;
    private final VBox cardProxy;
    private final VBox cardServices;
    private final VBox cardDeep;
    // TLS: VEREDICTO GLOBAL + TABLA POR ANCLA
    private VLine tlsV;
    private VBox tlsChains;
    // RAICES: CONTEOS Y DESGLOSE
    private VLine rootsV;
    private Label rootsOutside, rootsExpired, rootsUser, rootsSuspicious;
    private Button rootsDetails;
    private RootStore.Audit rootsAudit;
    // PROXY: WinINET + WinHTTP + WPAD
    private VLine wpadV;
    private VBox proxyConfigs;
    private Label proxyPac;
    // SERVICIOS: STRIP + VEREDICTO
    private VLine servicesV;
    private FlowPane serviceChips;
    // DIAGNOSTICO PROFUNDO: BOTON + MOTOR WFP + FILTROS ALE + MUESTRA ETW + EVENTOS ETW + CAPACIDAD ETW
    private VLine deepV, filtersV, etwSampleV, etwEventsV, etwV;
    // ULTIMA CAPACIDAD DEL PROCESO Y ULTIMA MUESTRA DEL HELPER: LA PILDORA DE CAPACIDAD SE PINTA CON AMBAS FUENTES
    private Etw.EtwCapability etwCap;
    private Etw.Sample etwProven;

    InterferenceView(DashboardView.NoticeSink notices) {
        this.notices = notices;
        cardTls = tlsCard();
        cardRoots = rootsCard();
        cardProxy = proxyCard();
        cardServices = servicesCard();
        cardDeep = deepCard();
        for (VBox c: new VBox[]{cardTls, cardRoots, cardProxy, cardServices, cardDeep}) {
            boxState(c, State.NEUTRAL);
            c.setMaxWidth(Double.MAX_VALUE);
            c.setMaxHeight(Double.MAX_VALUE);
        }
        itfGrid = new GridPane();
        itfGrid.setHgap(14);
        itfGrid.setVgap(14);
        reflow(1300);

        root = new VBox(18, sectionDivider(), itfGrid);
    }

    Node node() {
        return root;
    }

    // TRES COLUMNAS EN ANCHO; DIAGNOSTICO PROFUNDO COMPARTE FILA Y SOLO SE APILA EN ESTRECHO
    void reflow(double width) {
        if (itfGrid == null) return;
        int cols = width >= 1120 ? 3 : (width >= 760 ? 2 : 1);
        if (cols == itfBucket) return;
        itfBucket = cols;
        applyGridColumns(itfGrid, cols);
        if (cols == 3) {
            itfGrid.add(cardTls, 0, 0);
            itfGrid.add(cardRoots, 1, 0);
            itfGrid.add(cardProxy, 2, 0);
            itfGrid.add(cardServices, 0, 1);
            itfGrid.add(cardDeep, 1, 1, 2, 1);
        } else if (cols == 2) {
            itfGrid.add(cardTls, 0, 0);
            itfGrid.add(cardRoots, 1, 0);
            itfGrid.add(cardProxy, 0, 1, 2, 1);
            itfGrid.add(cardServices, 0, 2);
            itfGrid.add(cardDeep, 1, 2);
        } else {
            VBox[] cards = {cardTls, cardRoots, cardProxy, cardServices, cardDeep};
            for (int i = 0; i < cards.length; i++) itfGrid.add(cards[i], 0, i);
        }
    }

    // ---- TARJETAS ----

    private VBox tlsCard() {
        tlsV = vline();
        // EL TITULO YA NOMBRA TLS: EL ESTADO PRIMARIO ES SOLO ICONO Y SU MENSAJE COMPLETO VIVE EN EL TOOLTIP
        tlsV.value().setVisible(false);
        tlsV.value().setManaged(false);
        tlsV.pill().node.getStyleClass().add("nx-icon-only");
        tlsV.pill().node.setMaxWidth(32);
        tlsChains = new VBox();
        tlsChains.getChildren().setAll(hint("Sin datos de inspección TLS"));
        VBox body = new VBox(6, tlsV.pill().node, new VBox(headerRow(TLS_COLS), tlsChains));
        return card(12, head(I_SHIELD, "Interceptación TLS", styled("Verificación de cadena contra cacerts y Windows", "nx-sub"), null), body);
    }

    private VBox rootsCard() {
        rootsV = vline();
        rootsOutside = styled("Fuera de referencia: —", "nx-sub");
        rootsExpired = styled("Caducadas: —", "nx-sub");
        rootsUser = styled("Instaladas por usuario: —", "nx-sub");
        rootsSuspicious = styled("Sospechosas: —", "nx-sub");
        rootsDetails = iconButton(I_EYE, "Ver certificados sospechosos", () -> {
        });
        rootsDetails.setId("root-certificates-button");
        VBox body = new VBox(6, rootsV.pill().node, rootsOutside, rootsExpired, rootsUser, rootsSuspicious);
        return card(12, head(I_CERT, "Almacén de raíces", styled("Auditoría ROOT de LocalMachine y CurrentUser", "nx-sub"), rootsDetails), body);
    }

    void setRootsAction(Consumer<RootStore.Audit> action) {
        rootsDetails.setOnAction(event -> action.accept(rootsAudit));
    }

    static void showRoots(StackPane owner, RootStore.Audit audit) {
        Button close = button("Cerrar", null, false);
        close.setId("root-certificates-close");
        VBox certificates = new VBox(12);
        certificates.setMinWidth(0);
        if (audit == null || audit.suspicious().isEmpty()) {
            certificates.getChildren().add(hint(audit == null ? "Auditoría de raíces pendiente"
                    : "No se detectaron certificados sospechosos."));
        } else {
            DateTimeFormatter date = DateTimeFormatter.ofPattern("dd/MM/yyyy").withZone(ZoneId.systemDefault());
            for (RootStore.RootCert certificate: audit.suspicious()) {
                Label title = styled(certificate.subjectCn(), "nx-card-title");
                title.setWrapText(true);
                title.setMinHeight(Region.USE_PREF_SIZE);
                VBox details = card(8, title, styled("ROOT · " + certificate.store(), "nx-sub"),
                        styled("Validez: " + date.format(certificate.notBefore()) + " — " + date.format(certificate.notAfter())
                                + (certificate.expired() ? " · Caducado" : ""), "nx-sub"));
                String[][] fields = {{"Sujeto", certificate.subject()}, {"Emisor", certificate.issuer()},
                        {"Huella SHA-1", certificate.thumbprint()}, {"Clave pública SHA-256 (SPKI)", certificate.spki()}};
                for (String[] field: fields) {
                    Label value = copyCell(field[1], SCALE_TAG, TEXT);
                    value.setWrapText(true);
                    value.setMinSize(0, Region.USE_PREF_SIZE);
                    value.setMaxWidth(Double.MAX_VALUE);
                    details.getChildren().add(new VBox(3, styled(field[0], "nx-field-label"), value));
                }
                details.setMinWidth(0);
                certificates.getChildren().add(details);
            }
        }
        ScrollPane scroll = new ScrollPane(certificates);
        scroll.setFitToWidth(true);
        scroll.setMinSize(0, 0);
        scroll.getStyleClass().add("nx-edge-scroll");
        VBox.setVgrow(scroll, Priority.ALWAYS);
        String count = audit == null ? "Sin datos de auditoría" : audit.suspicious().size()
                                                                  + (audit.suspicious().size() == 1 ? " certificado sospechoso" : " certificados sospechosos");
        VBox panel = dialogPanel("Certificados sospechosos", count, scroll, close);
        panel.setId("root-certificates-popup");
        Runnable dismiss = popup(owner, panel, 760, 650, () -> {
        });
        close.setOnAction(event -> dismiss.run());
        close.requestFocus();
    }

    private VBox proxyCard() {
        wpadV = vline();
        proxyConfigs = new VBox(3);
        proxyConfigs.getChildren().setAll(hint("Sin datos de proxy"));
        proxyPac = styled("", "nx-sub");
        VBox body = new VBox(6, proxyConfigs, metric("WPAD", wpadV.pill().node), proxyPac);
        return card(12, head(I_GLOBE, "Proxy / PAC / WPAD", styled("WinINET, WinHTTP y autodetección WPAD", "nx-sub"), null), body);
    }

    private VBox servicesCard() {
        servicesV = vline();
        serviceChips = new FlowPane(8, 8);
        serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
        VBox body = new VBox(6, servicesV.pill().node, serviceChips);
        return card(12, head(I_HEART, "Servicios de red", styled("Estado de los servicios de red de Windows", "nx-sub"), null), body);
    }

    private VBox deepCard() {
        deepV = vline();
        setV(deepV, State.NEUTRAL, "Sin ejecutar", "Ejecuta Diagnóstico profundo para medir WFP y ETW");
        filtersV = vline();
        etwSampleV = vline();
        etwEventsV = vline();
        etwV = vline();
        // LA LINEA DE PROGRESO SE ACTUALIZA DESDE EL CONTROLADOR.
        VBox body = new VBox(6, deepV.pill().node, metric("Filtros WFP", filtersV.pill().node),
                metric("Muestra ETW", etwSampleV.pill().node), metric("Eventos ETW", etwEventsV.pill().node),
                metric("Capacidad ETW", etwV.pill().node));
        return card(12, head(I_UNLOCK, "Diagnóstico profundo", styled("Sonda elevada: motor WFP, filtros ALE y muestra ETW", "nx-sub"), null), body);
    }

    void setDeepResult(Label result) {
        VBox body = (VBox) cardDeep.getChildren().get(1);
        result.setWrapText(true);
        result.managedProperty().bind(result.textProperty().isNotEmpty());
        body.getChildren().add(0, result);
    }

    // ---- ACTUALIZACIONES ----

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
            boxState(cardTls, State.NEUTRAL);
            notices.update("tls", "Interceptación TLS", State.NEUTRAL, false, cardTls, null);
            return;
        }
        State state = InterferenceVerdict.tlsState(v.overall());
        setV(tlsV, state, InterferenceVerdict.tlsText(v.overall()),
                "Veredicto global: " + InterferenceVerdict.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " — hosts: " + String.join(", ", v.flaggedHosts()) : ""));
        List<Node> rows = new ArrayList<>();
        for (TlsChain c: v.chains()) rows.add(tlsChainRow(c));
        if (rows.isEmpty()) rows.add(hint("Sin cadenas registradas"));
        tlsChains.getChildren().setAll(rows);
        boxState(cardTls, state);
        notices.update("tls", "Interceptación TLS", state, true, cardTls, null);
    }

    private HBox tlsChainRow(TlsChain c) {
        State st = InterferenceVerdict.chainState(c);
        Label anchor = copyCell(c.host(), SCALE_LABEL, TEXT);
        Label stateLabel = statusIcon(st, InterferenceVerdict.chainStateText(c) + " · " + c.detail());
        String issuer = c.leafIssuerOrg() != null && !c.leafIssuerOrg().isBlank() ? c.leafIssuerOrg() : c.leafIssuer();
        Label issuerLabel = copyCell(issuer, SCALE_LABEL, N400);
        Label proto = styled(c.protocol(), "nx-cell");
        proto.getStyleClass().add("nx-neutral");
        return columnRow(true, TLS_COLS, anchor, stateLabel, issuerLabel, proto);
    }

    private void updateRoots(RootStore.Audit a, long stamp) {
        rootsAudit = a;
        if (a == null) {
            setV(rootsV, State.NEUTRAL, "sin datos", "Auditoría de raíces sin datos");
            rootsOutside.setText("Fuera de referencia: —");
            rootsExpired.setText("Caducadas: —");
            rootsUser.setText("Instaladas por usuario: —");
            rootsSuspicious.setText("Sospechosas: —");
            boxState(cardRoots, State.NEUTRAL);
            notices.update("roots", "Almacén de raíces", State.NEUTRAL, false, cardRoots, null);
            return;
        }
        State rootsState = InterferenceVerdict.rootsOverall(a);
        setV(rootsV, rootsState, InterferenceVerdict.rootsText(a),
                "LM=" + a.lmTotal() + " CU=" + a.cuTotal() + " · fuera=" + a.outsideBaseline().size()
                        + " · sospechosas=" + a.suspicious().size() + " · usuario=" + a.userInstalled().size()
                        + " · caducadas=" + a.expired());
        // BUCKET NEUTRAL: LAS RAICES FUERA DEL BASELINE SON LEGACY DE WINDOWS, NO UN HALLAZGO
        rootsOutside.setText("Heredadas: " + a.outsideBaseline().size());
        badgeState(rootsOutside, State.NEUTRAL);
        Tooltip.install(rootsOutside, new Tooltip("Fuera de la referencia de cacerts del JDK; raíces heredadas de Windows"));
        // CADUCADAS: NEUTRAL A MENOS QUE ALGUNA SEA SOSPECHOSA
        State expSt = InterferenceVerdict.expiredState(a.suspicious());
        rootsExpired.setText("Caducadas: " + a.expired());
        badgeState(rootsExpired, expSt);
        // USER-INSTALLED: SENAL FUERTE DE INTERCEPTACION LOCAL
        State uiSt = InterferenceVerdict.userInstalledState(a.userInstalled().size());
        rootsUser.setText("Usuario: " + a.userInstalled().size());
        badgeState(rootsUser, uiSt);
        Tooltip.install(rootsUser, new Tooltip("Raíces exclusivas de CurrentUser"));
        // SOSPECHOSAS: SUBCONJUNTO CON SENAL DE APOYO (FABRICANTE, USUARIO, SPAN/RECIENTE)
        State susSt = InterferenceVerdict.suspiciousState(a.suspicious().size());
        rootsSuspicious.setText("Sospechosas: " + a.suspicious().size());
        badgeState(rootsSuspicious, susSt);
        boxState(cardRoots, rootsState);
        notices.update("roots", "Almacén de raíces", rootsState, true, cardRoots, null);
    }

    private void updateProxy(ProxyConfig.ProxyState ps, long stamp) {
        if (ps == null) {
            setV(wpadV, State.NEUTRAL, "sin datos", "WPAD sin datos");
            proxyConfigs.getChildren().setAll(hint("Sin datos de proxy"));
            proxyPac.setText("");
            boxState(cardProxy, State.NEUTRAL);
            notices.update("wpad", "WPAD activo", State.NEUTRAL, false, cardProxy, null);
            return;
        }
        boolean activeProxy = false;
        for (ProxyConfig.Proxy proxy: ps.configs())
            if (proxy.enabled()) {
                activeProxy = true;
                break;
            }
        State proxyState = activeProxy ? State.NEUTRAL : State.GOOD;
        State wpadState = InterferenceVerdict.wpadState(ps);
        String wpadText = ps.wpadResolves() ? "Activo" : "No detectado";
        setV(wpadV, wpadState, wpadText, InterferenceVerdict.wpadText(ps));
        notices.update("wpad", "WPAD activo", wpadState, true, cardProxy, null);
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
        boxState(cardProxy, ps.wpadResolves() ? State.AMBER : proxyState);
    }

    private HBox proxyRow(ProxyConfig.Proxy p) {
        State state = p.enabled() ? State.NEUTRAL : State.GOOD;
        String detail = p.source() + ": " + (p.enabled() ? "activo → " + p.server() : "directo (sin proxy)");
        if (p.pacUrl() != null && !p.pacUrl().isBlank()) detail += " · PAC " + p.pacUrl();
        Label text = styled(p.source() + ": " + (p.enabled() ? "Proxy" : "Directo"), "nx-cell");
        HBox row = new HBox(6, statusIcon(state, detail), text);
        row.setAlignment(Pos.CENTER_LEFT);
        badgeState(row, state);
        Tooltip.install(row, new Tooltip(detail));
        return row;
    }

    private void updateServices(List<NetServices.Service> services, boolean wifiPresent, long stamp) {
        if (services == null || services.isEmpty()) {
            setV(servicesV, State.NEUTRAL, "sin datos", "Servicios de red sin datos");
            serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
            boxState(cardServices, State.NEUTRAL);
            notices.update("services", "Servicios de red", State.NEUTRAL, false, cardServices, null);
            return;
        }
        State serviceState = InterferenceVerdict.serviceOverallState(services, wifiPresent);
        setV(servicesV, serviceState,
                InterferenceVerdict.serviceOverallText(services, wifiPresent),
                InterferenceVerdict.serviceOverallText(services, wifiPresent));
        List<Node> chips = new ArrayList<>();
        // BFE PRIMERO Y PROMINENTE
        for (NetServices.Service s: services) if ("BFE".equals(s.name())) chips.add(serviceChip(s));
        for (NetServices.Service s: services) if (!"BFE".equals(s.name())) chips.add(serviceChip(s));
        serviceChips.getChildren().setAll(chips);
        boxState(cardServices, serviceState);
        notices.update("services", "Servicios de red", serviceState, true, cardServices, null);
    }

    private HBox serviceChip(NetServices.Service s) {
        State st = InterferenceVerdict.serviceState(s);
        Label l = styled(s.name(), "nx-cell");
        // PASO SIGUIENTE SI BFE ESTA DETENIDO
        String tip = s.stateText() + " · " + s.startTypeText();
        if ("BFE".equals(s.name()) && s.stopped())
            tip += " — la plataforma de filtrado WFP está caída: la red se rompe de formas confusas";
        HBox row = new HBox(6, statusIcon(st, InterferenceVerdict.serviceStateText(s)), l);
        row.setAlignment(Pos.CENTER_LEFT);
        badgeState(row, st);
        Tooltip.install(row, new Tooltip(s.display() + " · " + tip));
        return row;
    }

    private void updateEtw(Etw.EtwCapability cap) {
        etwCap = cap;
        String t = InterferenceVerdict.etwText(etwCap, etwProven);
        State state = InterferenceVerdict.etwState(etwCap, etwProven);
        setV(etwV, state, t, t);
        boxState(cardDeep, state);
    }

    // DIAGNOSTICO PROFUNDO: RESULTADO DE LA SONDA ELEVADA (MOTOR + FILTROS + ETW) O ESTADO HONESTO
    void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        State deepState = InterferenceVerdict.deepState(r);
        setV(deepV, deepState, InterferenceVerdict.deepText(r), InterferenceVerdict.deepText(r));
        Wfp.FilterSummary f = r != null ? r.filters() : null;
        State filtersState = InterferenceVerdict.filtersState(f);
        setV(filtersV, filtersState, InterferenceVerdict.filtersText(f), InterferenceVerdict.filtersText(f));
        Etw.Sample s = r != null ? r.etw() : null;
        State sampleState = InterferenceVerdict.etwSampleState(s);
        setV(etwSampleV, sampleState, InterferenceVerdict.etwSampleText(s), InterferenceVerdict.etwSampleText(s));
        // RESUMEN POR EVENTO: RETRANSMISIONES, RST Y FALLOS DE CONEXION DE LA VENTANA MUESTREADA
        Etw.Events ev = r != null ? r.etwEvents() : null;
        State eventsState = InterferenceVerdict.etwEventsState(ev);
        setV(etwEventsV, eventsState, InterferenceVerdict.etwEventsText(ev), InterferenceVerdict.etwEventsText(ev));
        // LA MUESTRA INICIADA DEMUESTRA LA CAPACIDAD AUNQUE ESTE PROCESO SIGA SIN ELEVAR: REPINTA LA PILDORA
        etwProven = s;
        String ct = InterferenceVerdict.etwText(etwCap, etwProven);
        State capabilityState = InterferenceVerdict.etwState(etwCap, etwProven);
        setV(etwV, capabilityState, ct, ct);
        State overall = worst(deepState, filtersState, sampleState, eventsState, capabilityState);
        boxState(cardDeep, overall);
        notices.update("deep", "Diagnóstico profundo", overall, r != null, cardDeep, null);
    }

    private static State worst(State... states) {
        State result = State.NEUTRAL;
        for (State state: states) {
            if (state == State.BAD) return State.BAD;
            if (state == State.AMBER) result = State.AMBER;
            else if (state == State.GOOD && result == State.NEUTRAL) result = State.GOOD;
        }
        return result;
    }
}
