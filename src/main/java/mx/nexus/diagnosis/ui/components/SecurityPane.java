package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wfp;
import mx.nexus.diagnosis.report.DnsVerdict;
import mx.nexus.diagnosis.report.InterferenceVerdict;
import java.time.format.DateTimeFormatter;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.*;
import javafx.scene.Node;

import static mx.nexus.diagnosis.ui.components.Components.*;

// VISTA DE SEGURIDAD: DIAGNÓSTICO PROFUNDO, TLS, SEGURIDAD DNS, RAÍCES, PROXY/WPAD Y SERVICIOS.
// CONSTRUYE EL ÁRBOL UNA VEZ Y EXPONE NODOS MUTABLES QUE ACTUALIZA EL CONTROLADOR.
public final class SecurityPane {

    private static final TableColumnSpec[] TLS_COLS = {
            new TableColumnSpec("Host", 140, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Estado", 44, Pos.CENTER, false),
            new TableColumnSpec("Emisor hoja", 120, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Protocolo", 65, Pos.CENTER_LEFT, false)
    };
    // UNA FILA POR IP DE RESOLVER: CIFRADO DoH/DoT, VALIDACION DNSSEC Y CANAL DNS/53 SIN ALTERAR
    // NOMBRE E IP VAN APILADOS PARA QUE LAS CUATRO SEÑALES QUEPAN A 560 px SIN DESPLAZAMIENTO HORIZONTAL
    private static final TableColumnSpec[] DNS_COLS = {
            new TableColumnSpec("Servidor", 160, Pos.CENTER_LEFT, true),
            new TableColumnSpec("DoH", 46, Pos.CENTER, false),
            new TableColumnSpec("DoT", 46, Pos.CENTER, false),
            new TableColumnSpec("DNSSEC", 64, Pos.CENTER, false),
            new TableColumnSpec("Canal", 52, Pos.CENTER, false)
    };

    private final NoticeSink notices;
    private final ResponsiveGrid grid;
    private final VBox cardDeep, cardTls, cardDns, cardRoots, cardProxy, cardServices;
    // TLS: VEREDICTO GLOBAL EN LA CABECERA + TABLA POR ANCLA
    private VerdictRow tlsV;
    private Table tlsTable;
    private List<TlsInspect.Chain> displayedChains;
    // SEGURIDAD DNS: VEREDICTO GLOBAL Y PILDORAS POR IP, EMPAREJADAS POR RESOLVER
    private VerdictRow dnsV;
    private Table dnsTable;
    private final Map<Ip, RowPills> dnsRows = new LinkedHashMap<>();
    private List<Dns> resolvers = List.of();
    // RAICES: CONTEOS Y DESGLOSE
    private VerdictRow rootsV;
    private Label rootsOutside, rootsExpired, rootsUser, rootsSuspicious;
    private Button rootsDetails;
    private RootStore.Audit rootsAudit;
    // PROXY: WinINET + WinHTTP + WPAD
    private VerdictRow wpadV;
    private FlowPane proxyConfigs;
    private Label proxyPac;
    private List<ProxyConfig.Proxy> displayedProxies;
    // SERVICIOS: VEREDICTO + PILDORAS
    private VerdictRow servicesV;
    private final FlowPane serviceChips = new FlowPane(8, 8);
    private List<NetServices.Service> displayedServices;
    // DIAGNOSTICO PROFUNDO: PROGRESO, MOTOR WFP, PUENTE/REENVIO, FILTROS ALE, MUESTRA ETW Y EVENTOS ETW
    private Label deepProgress;
    private VerdictRow deepV, bridgeV, filtersV, etwSampleV, etwEventsV;

    public SecurityPane(NoticeSink notices) {
        this.notices = notices;
        cardDeep = deepCard();
        cardTls = tlsCard();
        cardDns = dnsCard();
        cardRoots = rootsCard();
        cardProxy = proxyCard();
        cardServices = servicesCard();
        // ANCHO: PROFUNDO JUNTO A TLS, SEGURIDAD DNS JUNTO A RAICES Y PROXY JUNTO A SERVICIOS; LAS TABLAS OCUPAN DOS COLUMNAS
        // CADA CUARTETO ES COLUMNA, FILA, ANCHO Y ALTO DE UNA TARJETA EN EL ORDEN DECLARADO
        grid = ResponsiveGrid.cards(cardDeep, cardTls, cardDns, cardRoots, cardProxy, cardServices)
                .layout(1120, 3, 0, 0, 1, 1, 1, 0, 2, 1, 0, 1, 2, 1, 2, 1, 1, 1, 0, 2, 1, 1, 1, 2, 2, 1)
                .layout(760, 2, 0, 0, 1, 1, 0, 1, 2, 1, 0, 2, 2, 1, 1, 0, 1, 1, 0, 3, 1, 1, 1, 3, 1, 1)
                .layout(0, 1);
        grid.reflow(1300);
    }

    public Node node() {
        return grid.node();
    }

    public void reflow(double width) {
        grid.reflow(width);
    }

    /** Etiqueta de progreso de la sonda elevada dentro de su tarjeta; vacía se oculta. */
    public Label deepProgress() {
        return deepProgress;
    }

    // ===================== CUERPO =====================

    private VBox deepCard() {
        FxmlView view = new FxmlView("/ui/components/security-deep.fxml");
        deepProgress = collapseEmpty(view.node("progress"));
        deepV = verdictRow();
        updateVerdict(deepV, State.NEUTRAL, "Sin ejecutar", "El diagnóstico profundo automático requiere permisos de administrador");
        filtersV = verdictRow();
        bridgeV = verdictRow();
        etwSampleV = verdictRow();
        etwEventsV = verdictRow();
        view.<VBox>node("body").getChildren().add(1, deepV.pill().node);
        view.<HBox>node("filters").getChildren().add(filtersV.pill().node);
        view.<HBox>node("bridge").getChildren().add(bridgeV.pill().node);
        view.<HBox>node("sample").getChildren().add(etwSampleV.pill().node);
        view.<HBox>node("events").getChildren().add(etwEventsV.pill().node);
        return card(view.root(), I_UNLOCK, "Diagnóstico profundo",
                styled("Sonda elevada: puente/ICS, motor WFP, filtros ALE y ETW", "nx-sub"), null);
    }

    private VBox tlsCard() {
        tlsV = verdictRow();
        // EL TITULO YA NOMBRA TLS: EL ESTADO PRIMARIO ES SOLO ICONO Y SU MENSAJE COMPLETO VIVE EN EL TOOLTIP
        show(tlsV.value(), false);
        tlsV.pill().node.getStyleClass().add("nx-icon-only");
        tlsTable = table(TLS_COLS);
        tlsTable.rows().getChildren().setAll(hint("Sin datos de inspección TLS"));
        return card(card(12, tlsTable.node()), I_SHIELD, "Interceptación TLS",
                styled("Verificación de cadena contra cacerts y Windows", "nx-sub"), tlsV.pill().node);
    }

    private VBox dnsCard() {
        dnsV = verdictRow();
        dnsTable = table(DNS_COLS);
        VBox card = card(card(12, dnsV.pill().node, dnsTable.node()), I_LOCK, "Seguridad DNS",
                styled("Cifrado DoH/DoT, validación DNSSEC y canal DNS por servidor", "nx-sub"), null);
        card.setId("dns-security-card");
        return card;
    }

    private VBox rootsCard() {
        FxmlView view = new FxmlView("/ui/components/security-roots.fxml");
        rootsV = verdictRow();
        rootsOutside = view.node("outside");
        rootsExpired = view.node("expired");
        rootsUser = view.node("user");
        rootsSuspicious = view.node("suspicious");
        for (Label count: List.of(rootsOutside, rootsExpired, rootsUser, rootsSuspicious)) badgeState(count, State.NEUTRAL);
        tip(rootsOutside, "Fuera de la referencia de cacerts del JDK; raíces heredadas de Windows");
        tip(rootsUser, "Raíces exclusivas de CurrentUser");
        rootsDetails = iconButton(I_EYE, "Ver certificados sospechosos", () -> {});
        rootsDetails.setId("root-certificates-button");
        VBox card = view.root();
        card.getChildren().addFirst(rootsV.pill().node);
        return card(card, I_CERT, "Almacén de raíces", styled("Auditoría ROOT de LocalMachine y CurrentUser", "nx-sub"),
                rootsDetails);
    }

    public void rootsAction(Consumer<RootStore.Audit> action) {
        rootsDetails.setOnAction(event -> action.accept(rootsAudit));
    }

    public static void showRoots(StackPane owner, RootStore.Audit audit) {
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
                    Label value = copyCell(field[1], SCALE_TAG, Tone.TEXT);
                    value.setWrapText(true);
                    value.setMinSize(0, Region.USE_PREF_SIZE);
                    value.setMaxWidth(Double.MAX_VALUE);
                    details.getChildren().add(new VBox(3, styled(field[0], "nx-field-label"), value));
                }
                certificates.getChildren().add(details);
            }
        }
        ScrollPane scroll = new ScrollPane(certificates);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("nx-edge-scroll");
        String count = audit == null ? "Sin datos de auditoría" : audit.suspicious().size()
                + (audit.suspicious().size() == 1 ? " certificado sospechoso" : " certificados sospechosos");
        Button close = button("Cerrar", null, false);
        close.setId("root-certificates-close");
        dialog(owner, I_CERT, "Certificados sospechosos", count, scroll, 760, 650, () -> {}, close)
                .panel().setId("root-certificates-popup");
        close.requestFocus();
    }

    private VBox proxyCard() {
        FxmlView view = new FxmlView("/ui/components/security-proxy.fxml");
        wpadV = verdictRow();
        proxyConfigs = view.node("configs");
        proxyConfigs.getChildren().add(hint("Sin datos de proxy"));
        proxyPac = collapseEmpty(view.node("pac"));
        view.<HBox>node("wpad").getChildren().add(wpadV.pill().node);
        return card(view.root(), I_GLOBE, "Proxy / PAC / WPAD", styled("WinINET, WinHTTP y autodetección WPAD", "nx-sub"), null);
    }

    private VBox servicesCard() {
        servicesV = verdictRow();
        serviceChips.getChildren().add(hint("Sin datos de servicios"));
        return card(card(12, servicesV.pill().node, serviceChips), I_HEART, "Servicios de red",
                styled("Estado de los servicios de red de Windows", "nx-sub"), null);
    }

    // ===================== ACTUALIZACIONES =====================

    // FOTO COMPLETA DE INTERFERENCIA: TLS, RAICES, PROXY Y SERVICIOS EN UN SOLO PASO DEL HILO FX
    public void updateInterference(Interference it, boolean wifiPresent) {
        if (it == null) return;
        updateTls(it.tls());
        updateRoots(it.roots());
        updateProxy(it.proxy());
        updateServices(it.services(), wifiPresent);
    }

    private void updateTls(TlsInspect.Verdict v) {
        if (v == null) {
            updateVerdict(tlsV, State.NEUTRAL, "Sin datos", "Inspección TLS sin datos");
            displayedChains = null;
            tlsTable.rows().getChildren().setAll(hint("Sin datos de inspección TLS"));
            boxState(cardTls, State.NEUTRAL);
            notices.update("tls", "Interceptación TLS", State.NEUTRAL, false, cardTls);
            return;
        }
        State state = InterferenceVerdict.tlsState(v.overall());
        updateVerdict(tlsV, state, InterferenceVerdict.tlsText(v.overall()),
                "Veredicto global: " + InterferenceVerdict.tlsText(v.overall())
                        + (!v.flaggedHosts().isEmpty() ? " — hosts: " + String.join(", ", v.flaggedHosts()) : ""));
        if (!v.chains().equals(displayedChains)) {
            List<Node> rows = new ArrayList<>();
            for (TlsInspect.Chain chain: v.chains()) {
                String issuer = chain.leafIssuerOrg() != null && !chain.leafIssuerOrg().isBlank() ? chain.leafIssuerOrg() : chain.leafIssuer();
                Label protocol = styled(chain.protocol(), "nx-cell");
                tint(protocol, State.NEUTRAL);
                rows.add(columnRow(true, TLS_COLS, copyCell(chain.host(), SCALE_LABEL, Tone.TEXT),
                        statusIcon(InterferenceVerdict.chainState(chain), InterferenceVerdict.chainStateText(chain) + " · " + chain.detail()),
                        copyCell(issuer, SCALE_LABEL, Tone.MUTED), protocol));
            }
            if (rows.isEmpty()) rows.add(hint("Sin cadenas registradas"));
            tlsTable.rows().getChildren().setAll(rows);
            displayedChains = List.copyOf(v.chains());
        }
        boxState(cardTls, state);
        notices.update("tls", "Interceptación TLS", state, true, cardTls);
    }

    private void updateRoots(RootStore.Audit a) {
        rootsAudit = a;
        if (a == null) {
            updateVerdict(rootsV, State.NEUTRAL, "Sin datos", "Auditoría de raíces sin datos");
            rootsOutside.setText("Heredadas: —");
            rootsExpired.setText("Caducadas: —");
            rootsUser.setText("Usuario: —");
            rootsSuspicious.setText("Sospechosas: —");
            for (Label count: List.of(rootsExpired, rootsUser, rootsSuspicious)) badgeState(count, State.NEUTRAL);
            boxState(cardRoots, State.NEUTRAL);
            notices.update("roots", "Almacén de raíces", State.NEUTRAL, false, cardRoots);
            return;
        }
        State rootsState = InterferenceVerdict.rootsOverall(a);
        updateVerdict(rootsV, rootsState, InterferenceVerdict.rootsText(a),
                "LM=" + a.lmTotal() + " CU=" + a.cuTotal() + " · fuera=" + a.outsideBaseline().size()
                        + " · sospechosas=" + a.suspicious().size() + " · usuario=" + a.userInstalled().size()
                        + " · caducadas=" + a.expired());
        // HEREDADAS SIEMPRE NEUTRAL: LAS RAICES FUERA DEL BASELINE SON LEGACY DE WINDOWS, NO UN HALLAZGO
        rootsOutside.setText("Heredadas: " + a.outsideBaseline().size());
        // CADUCADAS: NEUTRAL A MENOS QUE ALGUNA SEA SOSPECHOSA; USUARIO: SEÑAL FUERTE DE INTERCEPTACION LOCAL
        rootsExpired.setText("Caducadas: " + a.expired());
        badgeState(rootsExpired, InterferenceVerdict.expiredState(a.suspicious()));
        rootsUser.setText("Usuario: " + a.userInstalled().size());
        badgeState(rootsUser, InterferenceVerdict.userInstalledState(a.userInstalled().size()));
        // SOSPECHOSAS: SUBCONJUNTO CON SEÑAL DE APOYO (FABRICANTE, USUARIO, SPAN/RECIENTE)
        rootsSuspicious.setText("Sospechosas: " + a.suspicious().size());
        badgeState(rootsSuspicious, InterferenceVerdict.suspiciousState(a.suspicious().size()));
        boxState(cardRoots, rootsState);
        notices.update("roots", "Almacén de raíces", rootsState, true, cardRoots);
    }

    private void updateProxy(ProxyConfig.ProxyState ps) {
        if (ps == null) {
            updateVerdict(wpadV, State.NEUTRAL, "Sin datos", "WPAD sin datos");
            displayedProxies = null;
            proxyConfigs.getChildren().setAll(hint("Sin datos de proxy"));
            proxyPac.setText("");
            boxState(cardProxy, State.NEUTRAL);
            notices.update("wpad", "WPAD activo", State.NEUTRAL, false, cardProxy);
            return;
        }
        State wpadState = InterferenceVerdict.wpadState(ps);
        updateVerdict(wpadV, wpadState, ps.wpadResolves() ? "Activo" : "No detectado", InterferenceVerdict.wpadText(ps));
        notices.update("wpad", "WPAD activo", wpadState, true, cardProxy);
        if (!ps.configs().equals(displayedProxies)) {
            List<Node> rows = new ArrayList<>();
            for (ProxyConfig.Proxy p: ps.configs()) {
                // UN PROXY ACTIVO ES UNA ELECCION DEL EQUIPO, NO UN FALLO: SE MUESTRA NEUTRAL
                String detail = p.source() + ": " + (p.enabled() ? "activo → " + p.server() : "directo (sin proxy)")
                        + (p.pacUrl() != null && !p.pacUrl().isBlank() ? " · PAC " + p.pacUrl() : "");
                rows.add(pill(p.enabled() ? State.NEUTRAL : State.GOOD, p.source() + ": " + (p.enabled() ? "Proxy" : "Directo"), detail));
            }
            if (rows.isEmpty()) rows.add(hint("Sin configuraciones de proxy"));
            proxyConfigs.getChildren().setAll(rows);
            displayedProxies = List.copyOf(ps.configs());
        }
        // PAC: SOLO SI HAY UNA URL; EL PAC NUNCA SE EJECUTA (SE DESCARGA PARA VER ALCANCE Y TAMAÑO)
        proxyPac.setText(ps.pacProbe() != null && !ps.pacProbe().isBlank() ? "PAC: " + ps.pacProbe() + " (contenido no ejecutado)" : "");
        boxState(cardProxy, InterferenceVerdict.proxyState(ps));
    }

    private void updateServices(List<NetServices.Service> services, boolean wifiPresent) {
        if (services == null || services.isEmpty()) {
            updateVerdict(servicesV, State.NEUTRAL, "Sin datos", "Servicios de red sin datos");
            displayedServices = null;
            serviceChips.getChildren().setAll(hint("Sin datos de servicios"));
            boxState(cardServices, State.NEUTRAL);
            notices.update("services", "Servicios de red", State.NEUTRAL, false, cardServices);
            return;
        }
        State serviceState = InterferenceVerdict.serviceOverallState(services, wifiPresent);
        String summary = InterferenceVerdict.serviceOverallText(services, wifiPresent);
        updateVerdict(servicesV, serviceState, summary, summary);
        if (!services.equals(displayedServices)) {
            List<Node> chips = new ArrayList<>();
            // BFE PRIMERO: SIN EL MOTOR DE FILTRADO WFP LA RED FALLA DE FORMAS CONFUSAS
            for (boolean bfe: new boolean[]{true, false}) for (NetServices.Service s: services) {
                if ("BFE".equals(s.name()) != bfe) continue;
                String tip = s.display() + " · " + s.stateText() + " · " + s.startTypeText()
                        + (bfe && s.stopped() ? " — la plataforma de filtrado WFP está caída: la red se rompe de formas confusas" : "");
                chips.add(pill(InterferenceVerdict.serviceState(s), s.name(), tip));
            }
            serviceChips.getChildren().setAll(chips);
            displayedServices = List.copyOf(services);
        }
        boxState(cardServices, serviceState);
        notices.update("services", "Servicios de red", serviceState, true, cardServices);
    }

    // RECONSTRUYE LA TABLA CON LOS RESOLVERS CONFIGURADOS; LAS PILDORAS QUEDAN SIN SONDEAR HASTA EL SIGUIENTE BARRIDO
    public void resolvers(List<Dns> list) {
        if (resolvers.equals(list)) return;
        resolvers = List.copyOf(list);
        dnsRows.clear();
        List<Node> rows = new ArrayList<>();
        for (Dns resolver: list) for (Ip server: resolver.servers()) {
            RowPills pills = new RowPills(gridPill(), gridPill(), gridPill(), gridPill());
            dnsRows.put(server, pills);
            rows.add(columnRow(true, DNS_COLS, iconCell(I_GLOBE, colored(resolver.name(), SCALE_VALUE, Tone.TEXT),
                            copyCell(server.text(), SCALE_TAG, Tone.SOFT)),
                    pills.doh().node, pills.dot().node, pills.dnssec().node, pills.leaks().node));
        }
        dnsTable.rows().getChildren().setAll(rows);
        updateVerdict(dnsV, State.NEUTRAL, "Sin sondear", "Seguridad DNS sin sondear");
        boxState(cardDns, State.NEUTRAL);
        notices.update("dns-security", "Seguridad DNS", State.NEUTRAL, false, cardDns);
    }

    // RESUMEN (PEOR CASO) Y DETALLE POR IP DE UN BARRIDO DnsHealth; UN RESOLVER EDITADO FUERA YA NO TIENE FILA
    public void updateDnsHealth(List<DnsHealth> batch) {
        State doh = DnsVerdict.aggregate(batch, DnsVerdict::doh);
        State dot = DnsVerdict.aggregate(batch, DnsVerdict::dot);
        State dnssec = DnsVerdict.aggregate(batch, DnsVerdict::dnssec);
        State leaks = DnsVerdict.aggregate(batch, DnsVerdict::leaks);
        State overall = State.worst(true, doh, dot, dnssec, leaks);
        boolean complete = !batch.isEmpty() && doh != State.NEUTRAL && dot != State.NEUTRAL
                && dnssec != State.NEUTRAL && leaks != State.NEUTRAL;
        // LA FALTA DE CIFRADO O VALIDACION NO CORTA LA CONEXION: COMO MUCHO ES UNA ADVERTENCIA
        State state = overall == State.BAD ? State.AMBER : overall;
        boolean measured = complete || state == State.AMBER;
        for (DnsHealth h: batch) {
            RowPills p = dnsRows.get(h.ip());
            if (p == null) continue;
            p.doh().set(DnsVerdict.doh(h), "DoH: " + probeText(h.doh()));
            p.dot().set(DnsVerdict.dot(h), "DoT: " + probeText(h.dot()));
            p.dnssec().set(DnsVerdict.dnssec(h), "DNSSEC: " + dnssecText(h));
            p.leaks().set(DnsVerdict.leaks(h), "Canal DNS: " + channelText(h));
        }
        updateVerdict(dnsV, measured ? state : State.NEUTRAL, !measured ? "Sondeando…" : switch (state) {
            case GOOD -> "Cifrado y validación correctos";
            case AMBER, BAD -> "Con observaciones";
            case NEUTRAL -> "Inconcluso";
        }, "DoH " + word(doh) + " · DoT " + word(dot) + " · DNSSEC " + word(dnssec) + " · Canal " + word(leaks));
        boxState(cardDns, measured ? state : State.NEUTRAL);
        notices.update("dns-security", "Seguridad DNS", state, measured, cardDns);
    }

    // DIAGNOSTICO PROFUNDO: RESULTADO DE LA SONDA ELEVADA (MOTOR + FILTROS + ETW) O ESTADO HONESTO
    public void updateDeepDiagnosis(DeepDiagnosis.DeepResult r) {
        State deepState = InterferenceVerdict.deepState(r);
        updateVerdict(deepV, deepState, InterferenceVerdict.deepText(r), InterferenceVerdict.deepText(r));
        Wfp.FilterSummary f = r != null ? r.filters() : null;
        State filtersState = InterferenceVerdict.filtersState(f);
        updateVerdict(filtersV, filtersState, InterferenceVerdict.filtersText(f), InterferenceVerdict.filtersText(f));
        BridgeAudit.Audit bridge = r != null ? r.bridgeAudit() : null;
        State bridgeState = InterferenceVerdict.bridgeState(bridge);
        updateVerdict(bridgeV, bridgeState, InterferenceVerdict.bridgeText(bridge), InterferenceVerdict.bridgeDetail(bridge));
        Etw.Sample s = r != null ? r.etw() : null;
        State sampleState = InterferenceVerdict.etwSampleState(s);
        updateVerdict(etwSampleV, sampleState, InterferenceVerdict.etwSampleText(s), InterferenceVerdict.etwSampleText(s));
        // RESUMEN POR EVENTO: RETRANSMISIONES, RST Y FALLOS DE CONEXION DE LA VENTANA MUESTREADA
        Etw.Events ev = r != null ? r.etwEvents() : null;
        State eventsState = InterferenceVerdict.etwEventsState(ev);
        updateVerdict(etwEventsV, eventsState, InterferenceVerdict.etwEventsText(ev), InterferenceVerdict.etwEventsText(ev));
        State overall = State.worst(false, deepState, bridgeState, filtersState, sampleState, eventsState);
        boxState(cardDeep, overall);
        notices.update("deep", "Diagnóstico profundo", overall, r != null, cardDeep);
    }

    // ===================== AUXILIARES =====================

    // PILDORA DE CELDA DNS: UN GLIFO CONMUTABLE QUE INICIA NEUTRAL (SIN SONDEAR)
    private static StatePill gridPill() {
        Label g = glyph(stateGlyph(State.NEUTRAL), 18);
        StatePill p = new StatePill(g, g, g);
        p.set(State.NEUTRAL, "Sin sondear");
        return p;
    }

    private static String word(State state) {
        return switch (state) {
            case GOOD -> "correcto";
            case AMBER -> "con observaciones";
            case BAD -> "con fallas";
            case NEUTRAL -> "sin sondear";
        };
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
            case AMBER -> h.dnssecValidates() ? "valida, no exige"
                    : h.dnssecEnforces() ? "exige, no valida" : "sin protección DNSSEC";
            case BAD -> "sin protección DNSSEC";
            case NEUTRAL -> h.dns53Untrusted() ? "inconcluso: canal DNS/53 alterado" : "sin sondear";
        };
    }

    private static String channelText(DnsHealth h) {
        List<String> f = new ArrayList<>();
        if (h.hijack()) f.add("Redirección NXDOMAIN del ISP");
        if (h.divergent()) f.add("Respuesta divergente");
        if (h.dns53Intercepted()) f.add("DNS/53 redirigido por la red o el ISP");
        if (h.dns53Untrusted() && !h.dns53Intercepted()) f.add("Canal DNS/53 no atribuible");
        if (h.hostsShadowed()) f.add("Sombreado por hosts");
        return f.isEmpty() ? "directo" : String.join(" · ", f);
    }

    // CUATRO PILDORAS DE UNA FILA DNS (DoH, DoT, DNSSEC, CANAL), REPINTADAS POR IP AL LLEGAR CADA BARRIDO
    private record RowPills(StatePill doh, StatePill dot, StatePill dnssec, StatePill leaks) {}
}
