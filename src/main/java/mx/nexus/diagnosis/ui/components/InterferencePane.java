package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.backend.result.Interference;
import mx.nexus.diagnosis.backend.result.TlsChain;
import mx.nexus.diagnosis.backend.DeepDiagnosis;
import mx.nexus.diagnosis.backend.ProxyConfig;
import mx.nexus.diagnosis.backend.TlsInspect;
import mx.nexus.diagnosis.report.InterferenceVerdict;
import mx.nexus.diagnosis.report.State;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wfp;
import java.time.format.DateTimeFormatter;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.function.Consumer;
import java.util.List;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.*;
import javafx.scene.Node;

import static mx.nexus.diagnosis.ui.components.Components.*;

// VISTA DE INTERFERENCIA: TLS, RAÍCES, PROXY/WPAD, SERVICIOS Y DIAGNÓSTICO PROFUNDO WFP/ETW.
// CONSTRUYE EL ÁRBOL UNA VEZ Y EXPONE NODOS MUTABLES QUE ACTUALIZA EL CONTROLADOR.
public final class InterferencePane {

    // TABLA DE CADENAS TLS
    private static final TableColumnSpec[] TLS_COLS = {
            new TableColumnSpec("Host", 0, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Estado", 44, Pos.CENTER, false),
            new TableColumnSpec("Emisor hoja", 120, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Protocolo", 65, Pos.CENTER_LEFT, false)
    };

    private final VBox root;
    private final Components.NoticeSink notices;
    private final GridPane itfGrid;
    private int itfBucket = -1;
    private final VBox cardTls;
    private final VBox cardRoots;
    private final VBox cardProxy;
    private final VBox cardServices;
    private final VBox cardDeep;
    // TLS: VEREDICTO GLOBAL + TABLA POR ANCLA
    private VerdictRow tlsV;
    private VBox tlsChains;
    private List<TlsChain> displayedChains;
    private List<ProxyConfig.Proxy> displayedProxies;
    private List<NetServices.Service> displayedServices;
    // RAICES: CONTEOS Y DESGLOSE
    private VerdictRow rootsV;
    private Label rootsOutside, rootsExpired, rootsUser, rootsSuspicious;
    private Button rootsDetails;
    private RootStore.Audit rootsAudit;
    // PROXY: WinINET + WinHTTP + WPAD
    private VerdictRow wpadV;
    private VBox proxyConfigs;
    private Label proxyPac;
    // SERVICIOS: STRIP + VEREDICTO
    private VerdictRow servicesV;
    private FlowPane serviceChips;
    // DIAGNOSTICO PROFUNDO: MOTOR WFP, PUENTE/REENVIO, FILTROS ALE, MUESTRA ETW Y EVENTOS ETW.
    private VerdictRow deepV, bridgeV, filtersV, etwSampleV, etwEventsV;

    public InterferencePane(Components.NoticeSink notices) {
        this.notices = notices;
        FxmlView view = new FxmlView("/ui/components/interference.fxml");
        root = view.root();
        itfGrid = view.node("cards");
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
        reflow(1300);

    }

    public Node node() {
        return root;
    }

    // TRES COLUMNAS EN ANCHO; DIAGNOSTICO PROFUNDO COMPARTE FILA Y SOLO SE APILA EN ESTRECHO
    public void reflow(double width) {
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

    // CUERPO: TARJETAS DE TLS, RAICES, PROXY, SERVICIOS Y DIAGNOSTICO PROFUNDO.

    private VBox tlsCard() {
        FxmlView view = new FxmlView("/ui/components/interference-tls.fxml");
        tlsV = verdictRow();
        // EL TITULO YA NOMBRA TLS: EL ESTADO PRIMARIO ES SOLO ICONO Y SU MENSAJE COMPLETO VIVE EN EL TOOLTIP
        tlsV.value().setVisible(false);
        tlsV.value().setManaged(false);
        tlsV.pill().node.getStyleClass().add("nx-icon-only");
        tlsV.pill().node.setMaxWidth(32);
        tlsChains = view.node("chains");
        tlsChains.getChildren().setAll(hint("Sin datos de inspección TLS"));
        view.<VBox>node("body").getChildren().addFirst(tlsV.pill().node);
        view.<VBox>node("table").getChildren().addFirst(headerRow(TLS_COLS));
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_SHIELD, "Interceptación TLS", "Verificación de cadena contra cacerts y Windows"));
        return card;
    }

    private VBox rootsCard() {
        FxmlView view = new FxmlView("/ui/components/interference-roots.fxml");
        rootsV = verdictRow();
        rootsOutside = view.node("outside");
        rootsExpired = view.node("expired");
        rootsUser = view.node("user");
        rootsSuspicious = view.node("suspicious");
        rootsDetails = iconButton(I_EYE, "Ver certificados sospechosos", () -> {});
        rootsDetails.setId("root-certificates-button");
        view.<VBox>node("body").getChildren().addFirst(rootsV.pill().node);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_CERT, "Almacén de raíces",
                styled("Auditoría ROOT de LocalMachine y CurrentUser", "nx-sub"), rootsDetails));
        return card;
    }

    public void setRootsAction(Consumer<RootStore.Audit> action) {
        rootsDetails.setOnAction(event -> action.accept(rootsAudit));
    }

    public static void showRoots(StackPane owner, RootStore.Audit audit) {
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
        VBox panel = dialogPanel(I_CERT, "Certificados sospechosos", count, scroll, close);
        panel.setId("root-certificates-popup");
        Runnable dismiss = popup(owner, panel, 760, 650, () -> {});
        close.setOnAction(event -> dismiss.run());
        close.requestFocus();
    }

    private VBox proxyCard() {
        FxmlView view = new FxmlView("/ui/components/interference-proxy.fxml");
        wpadV = verdictRow();
        proxyConfigs = view.node("configs");
        proxyConfigs.getChildren().add(hint("Sin datos de proxy"));
        proxyPac = view.node("pac");
        view.<HBox>node("wpad").getChildren().add(wpadV.pill().node);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_GLOBE, "Proxy / PAC / WPAD", "WinINET, WinHTTP y autodetección WPAD"));
        return card;
    }

    private VBox servicesCard() {
        FxmlView view = new FxmlView("/ui/components/interference-services.fxml");
        servicesV = verdictRow();
        serviceChips = view.node("services");
        serviceChips.getChildren().add(hint("Sin datos de servicios"));
        view.<VBox>node("body").getChildren().addFirst(servicesV.pill().node);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_HEART, "Servicios de red", "Estado de los servicios de red de Windows"));
        return card;
    }

    private VBox deepCard() {
        FxmlView view = new FxmlView("/ui/components/interference-deep.fxml");
        deepV = verdictRow();
        updateVerdict(deepV, State.NEUTRAL, "Sin ejecutar", "El diagnóstico profundo automático requiere permisos de administrador");
        filtersV = verdictRow();
        bridgeV = verdictRow();
        etwSampleV = verdictRow();
        etwEventsV = verdictRow();
        view.<VBox>node("body").getChildren().addFirst(deepV.pill().node);
        view.<HBox>node("filters").getChildren().add(filtersV.pill().node);
        view.<HBox>node("bridge").getChildren().add(bridgeV.pill().node);
        view.<HBox>node("sample").getChildren().add(etwSampleV.pill().node);
        view.<HBox>node("events").getChildren().add(etwEventsV.pill().node);
        VBox card = view.root();
        card.getChildren().addFirst(cardHeader(I_UNLOCK, "Diagnóstico profundo", "Sonda elevada: puente/ICS, motor WFP, filtros ALE y ETW"));
        return card;
    }

    public void setDeepResult(Label result) {
        VBox body = (VBox) cardDeep.getChildren().get(1);
        result.setWrapText(true);
        result.managedProperty().bind(result.textProperty().isNotEmpty());
        body.getChildren().add(0, result);
    }

    // BLOQUE DE CONTENIDO: VEREDICTOS Y FILAS VIVAS, SIN RECREAR LOS DATOS QUE NO CAMBIARON.

    // FOTO COMPLETA DE INTERFERENCIA: TLS, RAICES, PROXY, SERVICIOS, ETW. UN SOLO runLater PARA TODO
    public void updateInterference(Interference it, boolean wifiPresent, long stamp) {
        if (it == null) return;
        updateTls(it.tls(), stamp);
        updateRoots(it.roots(), stamp);
        updateProxy(it.proxy(), stamp);
        updateServices(it.services(), wifiPresent, stamp);
    }

    private void updateTls(TlsInspect.Verdict v, long stamp) {
        if (v == null) {
            updateVerdict(tlsV, State.NEUTRAL, "sin datos", "Inspección TLS sin datos");
            displayedChains = null;
            tlsChains.getChildren().setAll(hint("Sin datos de inspección TLS"));
            boxState(cardTls, State.NEUTRAL);
            notices.update("tls", "Interceptación TLS", State.NEUTRAL, false, cardTls, null);
            return;
        }
        State state = InterferenceVerdict.tlsState(v.overall());
        updateVerdict(tlsV, state, InterferenceVerdict.tlsText(v.overall()),
                "Veredicto global: " + InterferenceVerdict.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " — hosts: " + String.join(", ", v.flaggedHosts()) : ""));
        if (!v.chains().equals(displayedChains)) {
            List<Node> rows = new ArrayList<>();
            for (TlsChain chain: v.chains()) rows.add(tlsChainRow(chain));
            if (rows.isEmpty()) rows.add(hint("Sin cadenas registradas"));
            tlsChains.getChildren().setAll(rows);
            displayedChains = List.copyOf(v.chains());
        }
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
            updateVerdict(rootsV, State.NEUTRAL, "sin datos", "Auditoría de raíces sin datos");
            rootsOutside.setText("Fuera de referencia: —");
            rootsExpired.setText("Caducadas: —");
            rootsUser.setText("Instaladas por usuario: —");
            rootsSuspicious.setText("Sospechosas: —");
            boxState(cardRoots, State.NEUTRAL);
            notices.update("roots", "Almacén de raíces", State.NEUTRAL, false, cardRoots, null);
            return;
        }
        State rootsState = InterferenceVerdict.rootsOverall(a);
        updateVerdict(rootsV, rootsState, InterferenceVerdict.rootsText(a),
                "LM=" + a.lmTotal() + " CU=" + a.cuTotal() + " · fuera=" + a.outsideBaseline().size()
                        + " · sospechosas=" + a.suspicious().size() + " · usuario=" + a.userInstalled().size()
                        + " · caducadas=" + a.expired());
        // BUCKET NEUTRAL: LAS RAICES FUERA DEL BASELINE SON LEGACY DE WINDOWS, NO UN HALLAZGO
        rootsOutside.setText("Heredadas: " + a.outsideBaseline().size());
        badgeState(rootsOutside, State.NEUTRAL);
        Tooltip.install(rootsOutside, Components.tooltip("Fuera de la referencia de cacerts del JDK; raíces heredadas de Windows"));
        // CADUCADAS: NEUTRAL A MENOS QUE ALGUNA SEA SOSPECHOSA
        State expSt = InterferenceVerdict.expiredState(a.suspicious());
        rootsExpired.setText("Caducadas: " + a.expired());
        badgeState(rootsExpired, expSt);
        // USER-INSTALLED: SENAL FUERTE DE INTERCEPTACION LOCAL
        State uiSt = InterferenceVerdict.userInstalledState(a.userInstalled().size());
        rootsUser.setText("Usuario: " + a.userInstalled().size());
        badgeState(rootsUser, uiSt);
        Tooltip.install(rootsUser, Components.tooltip("Raíces exclusivas de CurrentUser"));
        // SOSPECHOSAS: SUBCONJUNTO CON SENAL DE APOYO (FABRICANTE, USUARIO, SPAN/RECIENTE)
        State susSt = InterferenceVerdict.suspiciousState(a.suspicious().size());
        rootsSuspicious.setText("Sospechosas: " + a.suspicious().size());
        badgeState(rootsSuspicious, susSt);
        boxState(cardRoots, rootsState);
        notices.update("roots", "Almacén de raíces", rootsState, true, cardRoots, null);
    }

    private void updateProxy(ProxyConfig.ProxyState ps, long stamp) {
        if (ps == null) {
            updateVerdict(wpadV, State.NEUTRAL, "sin datos", "WPAD sin datos");
            displayedProxies = null;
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
        updateVerdict(wpadV, wpadState, wpadText, InterferenceVerdict.wpadText(ps));
        notices.update("wpad", "WPAD activo", wpadState, true, cardProxy, null);
        if (!ps.configs().equals(displayedProxies)) {
            List<Node> rows = new ArrayList<>();
            for (ProxyConfig.Proxy proxy: ps.configs()) rows.add(proxyRow(proxy));
            if (rows.isEmpty()) rows.add(hint("Sin configuraciones de proxy"));
            proxyConfigs.getChildren().setAll(rows);
            displayedProxies = List.copyOf(ps.configs());
        }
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
        Tooltip.install(row, Components.tooltip(detail));
        return row;
    }

    private void updateServices(List<NetServices.Service> services, boolean wifiPresent, long stamp) {
        if (services == null || services.isEmpty()) {
            updateVerdict(servicesV, State.NEUTRAL, "sin datos", "Servicios de red sin datos");
            displayedServices = null;
            serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
            boxState(cardServices, State.NEUTRAL);
            notices.update("services", "Servicios de red", State.NEUTRAL, false, cardServices, null);
            return;
        }
        State serviceState = InterferenceVerdict.serviceOverallState(services, wifiPresent);
        updateVerdict(servicesV, serviceState,
                InterferenceVerdict.serviceOverallText(services, wifiPresent),
                InterferenceVerdict.serviceOverallText(services, wifiPresent));
        if (!services.equals(displayedServices)) {
            List<Node> chips = new ArrayList<>();
            // BFE PRIMERO Y PROMINENTE.
            for (NetServices.Service service: services) if ("BFE".equals(service.name())) chips.add(serviceChip(service));
            for (NetServices.Service service: services) if (!"BFE".equals(service.name())) chips.add(serviceChip(service));
            serviceChips.getChildren().setAll(chips);
            displayedServices = List.copyOf(services);
        }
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
        Tooltip.install(row, Components.tooltip(s.display() + " · " + tip));
        return row;
    }

    // DIAGNOSTICO PROFUNDO: RESULTADO DE LA SONDA ELEVADA (MOTOR + FILTROS + ETW) O ESTADO HONESTO
    public void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        State deepState = InterferenceVerdict.deepState(r);
        updateVerdict(deepV, deepState, InterferenceVerdict.deepText(r), InterferenceVerdict.deepText(r));
        Wfp.FilterSummary f = r != null ? r.filters() : null;
        State filtersState = InterferenceVerdict.filtersState(f);
        updateVerdict(filtersV, filtersState, InterferenceVerdict.filtersText(f), InterferenceVerdict.filtersText(f));
        var bridge = r != null ? r.bridgeAudit() : null;
        State bridgeState = InterferenceVerdict.bridgeState(bridge);
        updateVerdict(bridgeV, bridgeState, InterferenceVerdict.bridgeText(bridge),
                InterferenceVerdict.bridgeDetail(bridge));
        Etw.Sample s = r != null ? r.etw() : null;
        State sampleState = InterferenceVerdict.etwSampleState(s);
        updateVerdict(etwSampleV, sampleState, InterferenceVerdict.etwSampleText(s), InterferenceVerdict.etwSampleText(s));
        // RESUMEN POR EVENTO: RETRANSMISIONES, RST Y FALLOS DE CONEXION DE LA VENTANA MUESTREADA
        Etw.Events ev = r != null ? r.etwEvents() : null;
        State eventsState = InterferenceVerdict.etwEventsState(ev);
        updateVerdict(etwEventsV, eventsState, InterferenceVerdict.etwEventsText(ev), InterferenceVerdict.etwEventsText(ev));
        State overall = worst(deepState, bridgeState, filtersState, sampleState, eventsState);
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
