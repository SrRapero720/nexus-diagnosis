package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.report.InterferenceVerdict;
import java.time.format.DateTimeFormatter;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.*;
import javafx.scene.Node;

import static mx.nexus.diagnosis.ui.components.Components.*;

// VISTA DE SEGURIDAD: INTERCEPTACIÓN TLS, ALMACÉN DE RAÍCES Y SERVICIOS DE RED.
// CONSTRUYE EL ÁRBOL UNA VEZ Y EXPONE NODOS MUTABLES QUE ACTUALIZA EL CONTROLADOR.
public final class SecurityPane {

    private static final TableColumnSpec[] TLS_COLS = {
            new TableColumnSpec("Host", 140, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Estado", 44, Pos.CENTER, false),
            new TableColumnSpec("Emisor hoja", 120, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Protocolo", 65, Pos.CENTER_LEFT, false)
    };

    private final NoticeSink notices;
    private final ResponsiveGrid grid;
    private final VBox cardTls, cardRoots, cardServices;
    // TLS: VEREDICTO GLOBAL EN LA CABECERA + TABLA POR ANCLA
    private VerdictRow tlsV;
    private Table tlsTable;
    private List<TlsInspect.Chain> displayedChains;
    // RAICES: CONTEOS Y DESGLOSE
    private VerdictRow rootsV;
    private Label rootsOutside, rootsExpired, rootsUser, rootsSuspicious;
    private Button rootsDetails;
    private RootStore.Audit rootsAudit;
    // SERVICIOS: VEREDICTO + PILDORAS
    private VerdictRow servicesV;
    private final FlowPane serviceChips = new FlowPane(8, 8);
    private List<NetServices.Service> displayedServices;

    public SecurityPane(NoticeSink notices) {
        this.notices = notices;
        cardTls = tlsCard();
        cardRoots = rootsCard();
        cardServices = servicesCard();
        // ANCHO: TLS OCUPA DOS COLUMNAS Y DOS FILAS CON RAICES Y SERVICIOS APILADOS A SU DERECHA; MEDIO: TLS ARRIBA Y
        // RAICES JUNTO A SERVICIOS. CADA CUARTETO ES COLUMNA, FILA, ANCHO Y ALTO DE UNA TARJETA EN EL ORDEN DECLARADO
        grid = ResponsiveGrid.cards(cardTls, cardRoots, cardServices)
                .layout(1120, 3, 0, 0, 2, 2, 2, 0, 1, 1, 2, 1, 1, 1)
                .layout(760, 2, 0, 0, 2, 1, 0, 1, 1, 1, 1, 1, 1, 1)
                .layout(0, 1);
        grid.reflow(1300);
    }

    public Node node() {
        return grid.node();
    }

    public void reflow(double width) {
        grid.reflow(width);
    }

    // ===================== CUERPO =====================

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

    private VBox servicesCard() {
        servicesV = verdictRow();
        serviceChips.getChildren().add(hint("Sin datos de servicios"));
        return card(card(12, servicesV.pill().node, serviceChips), I_HEART, "Servicios de red",
                styled("Estado de los servicios de red de Windows", "nx-sub"), null);
    }

    // ===================== ACTUALIZACIONES =====================

    // FOTO COMPLETA DE INTERFERENCIA: TLS, RAICES Y SERVICIOS EN UN SOLO PASO DEL HILO FX; EL PROXY LO PINTA LA
    // PILDORA VPN / PROXY DE LA TARJETA DE ADAPTADORES
    public void updateInterference(Interference it, boolean wifiPresent) {
        if (it == null) return;
        updateTls(it.tls());
        updateRoots(it.roots());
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
}
