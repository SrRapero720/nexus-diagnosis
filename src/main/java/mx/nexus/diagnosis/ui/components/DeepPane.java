package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wfp;
import mx.nexus.diagnosis.report.InterferenceVerdict;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Panel de diagnóstico profundo que conserva las píldoras entre muestras y arma sus detalles con la última evidencia. */
public final class DeepPane {
    private static final String SUMMARY = "Puente de red, firewall WFP, tráfico TCP (ETW), servicios de red y certificados raíz de este equipo. "
            + "La sonda necesita permisos de administrador.";
    private final NoticeSink notices;
    private final VBox node;
    private final Label progress;
    private final VerdictRow engineRow = verdictRow(), bridgeRow = verdictRow(), filtersRow = verdictRow();
    private final VerdictRow sampleRow = verdictRow(), eventsRow = verdictRow(), servicesRow = verdictRow(), rootsRow = verdictRow();
    private Consumer<Detail> detailAction = detail -> {};
    private DeepDiagnosis.DeepResult result;
    private RootStore.Audit roots;
    private List<NetServices.Service> services = List.of();
    private boolean wifiPresent;
    private State engineState = State.NEUTRAL, bridgeState = State.NEUTRAL, filtersState = State.NEUTRAL;
    private State sampleState = State.NEUTRAL, eventsState = State.NEUTRAL, rootsState = State.NEUTRAL, serviceState = State.NEUTRAL;

    /** Crea el panel y reporta avisos al destino indicado. */
    public DeepPane(NoticeSink notices) {
        this.notices = notices;
        FxmlView view = new FxmlView("/ui/screens/dashboard-deep.fxml");
        progress = collapseEmpty(view.node("progress"));
        view.<FlowPane>node("probe").getChildren().addAll(
                clickable(engineRow.pill().node, "deep-engine", () -> detailAction.accept(
                        new Detail(I_UNLOCK, "Motor WFP", null, engineDetail(), 620, 480))),
                clickable(bridgeRow.pill().node, "deep-bridge", () -> detailAction.accept(
                        new Detail(I_UNLOCK, "Puente / reenvío", null, bridgeDetail(), 620, 480))),
                clickable(filtersRow.pill().node, "deep-filters", () -> detailAction.accept(
                        new Detail(I_UNLOCK, "Filtros WFP", null, filtersDetail(), 620, 480))),
                clickable(sampleRow.pill().node, "deep-etw-sample", () -> detailAction.accept(
                        new Detail(I_UNLOCK, "Muestra ETW", null, sampleDetail(), 620, 480))),
                clickable(eventsRow.pill().node, "deep-etw-events", () -> detailAction.accept(
                        new Detail(I_UNLOCK, "Eventos ETW", null, eventsDetail(), 620, 480))));
        view.<FlowPane>node("system").getChildren().addAll(
                clickable(servicesRow.pill().node, "deep-services", () -> detailAction.accept(new Detail(I_HEART,
                        "Servicios de red", null, servicesDetail(), 620, 520))),
                clickable(rootsRow.pill().node, "deep-roots", () -> detailAction.accept(new Detail(I_CERT,
                        "Almacén de raíces", null, rootsDetail(), 760, 650))));
        node = info(card(view.root(), I_UNLOCK, "Diagnóstico profundo", null, null), SUMMARY);
        updateDeep(null);
        updateSystem();
    }

    /** Devuelve el nodo raíz del panel. */
    public VBox node() {
        return node;
    }

    /** Devuelve la etiqueta de progreso. */
    public Label progress() {
        return progress;
    }

    /** Registra la acción que recibe el detalle que abre cada píldora. */
    public void detailAction(Consumer<Detail> action) {
        detailAction = action == null ? detail -> {} : action;
    }

    /** Actualiza el panel con el resultado del diagnóstico profundo. */
    public void updateDeep(DeepDiagnosis.DeepResult result) {
        this.result = result;
        engineState = InterferenceVerdict.deepState(result);
        String engine = result == null ? "Sin ejecutar" : switch (result.state()) {
            case OK -> "Abierto";
            case REQUIRES_ELEVATION -> "Sin permisos";
            case FAILED -> "Falló";
        };
        updateVerdict(engineRow, engineState, "Motor WFP: " + engine, InterferenceVerdict.deepText(result) + DETAIL_HINT);
        BridgeAudit.Audit audit = result == null ? null : result.bridgeAudit();
        bridgeState = InterferenceVerdict.bridgeState(audit);
        String bridge = audit == null ? "Sin verificar" : switch (audit.verdict()) {
            case CLEAN -> "No";
            case DUAL_NO_RELAY -> "Doble enlace";
            case BRIDGE_PRESENT -> "Puente activo";
            case BRIDGE_RISK -> "Puente Ethernet + Wi-Fi";
            case ROUTING_ACTIVE -> "Reenvío / ICS";
            case UNKNOWN -> "Incompleto";
        };
        updateVerdict(bridgeRow, bridgeState, "Puente / reenvío: " + bridge,
                InterferenceVerdict.bridgeText(audit) + "\n" + InterferenceVerdict.bridgeDetail(audit) + DETAIL_HINT);
        Wfp.FilterSummary filters = result == null ? null : result.filters();
        filtersState = InterferenceVerdict.filtersState(filters);
        String filter = filters == null ? "Sin datos" : !filters.opened() ? "Sin permisos"
                : filters.total() == 0 ? filters.code() != 0 ? "Sin lectura" : "Ninguno"
                : filters.blocking() + " de " + filters.total() + " bloquean";
        updateVerdict(filtersRow, filtersState, "Filtros WFP: " + filter, InterferenceVerdict.filtersText(filters) + DETAIL_HINT);
        Etw.Sample sample = result == null ? null : result.etw();
        sampleState = InterferenceVerdict.etwSampleState(sample);
        String sampling = sample == null ? "Sin datos" : !sample.started() ? "Sin permisos"
                : sample.elapsedMs() + " ms · " + sample.eventsLost() + " perdidos";
        updateVerdict(sampleRow, sampleState, "Muestra ETW: " + sampling, InterferenceVerdict.etwSampleText(sample) + DETAIL_HINT);
        Etw.Events events = result == null ? null : result.etwEvents();
        eventsState = InterferenceVerdict.etwEventsState(events);
        String counters = events == null ? "Sin datos" : !events.started() ? "Sin permisos" : !events.mapped() ? "Sin mapeo"
                : events.retrans() + " retr · " + events.rstIn() + "/" + events.rstOut() + " RST · " + events.connFail() + " fallos";
        updateVerdict(eventsRow, eventsState, "Eventos ETW: " + counters, InterferenceVerdict.etwEventsText(events) + DETAIL_HINT);
        boxState(node, State.worst(false, engineState, bridgeState, filtersState, sampleState, eventsState, rootsState, serviceState));
        notices.update("deep", "Diagnóstico profundo", State.worst(false, engineState, bridgeState, filtersState, sampleState, eventsState),
                result != null, node());
    }

    /** Actualiza el panel con la interferencia medida y la presencia de Wi-Fi. */
    public void updateInterference(Interference it, boolean wifiPresent) {
        if (it == null) return;
        roots = it.roots();
        services = it.services() == null ? List.of() : List.copyOf(it.services());
        this.wifiPresent = wifiPresent;
        updateSystem();
    }

    private void updateSystem() {
        rootsState = InterferenceVerdict.rootsOverall(roots);
        String root = roots == null ? "Sin auditoría" : !roots.userInstalled().isEmpty() ? roots.userInstalled().size() + " del usuario"
                : !roots.suspicious().isEmpty() ? roots.suspicious().size() + (roots.suspicious().size() == 1 ? " sospechosa" : " sospechosas")
                : "Limpio";
        String counts = roots == null ? "" : "\nLM=" + roots.lmTotal() + " CU=" + roots.cuTotal() + " · fuera=" + roots.outsideBaseline().size()
                + " · sospechosas=" + roots.suspicious().size() + " · usuario=" + roots.userInstalled().size() + " · caducadas=" + roots.expired();
        updateVerdict(rootsRow, rootsState, "Almacén de raíces: " + root, InterferenceVerdict.rootsText(roots) + counts + DETAIL_HINT);
        serviceState = InterferenceVerdict.serviceOverallState(services, wifiPresent);
        String healthy = services.isEmpty() ? "-" : services.size() - NetServices.stoppedButShouldRun(services, wifiPresent).size()
                + "/" + services.size();
        updateVerdict(servicesRow, serviceState, "Servicios de red: " + healthy,
                InterferenceVerdict.serviceOverallText(services, wifiPresent) + DETAIL_HINT);
        boxState(node, State.worst(false, engineState, bridgeState, filtersState, sampleState, eventsState, rootsState, serviceState));
        notices.update("roots", "Almacén de raíces", rootsState, roots != null, rootsRow.pill().node);
        notices.update("services", "Servicios de red", serviceState, !services.isEmpty(), servicesRow.pill().node);
    }

    private Region engineDetail() {
        List<Node> body = new ArrayList<>();
        if (result == null) body.add(detailText("El diagnóstico profundo aún no se ha ejecutado."));
        else {
            String state = switch (result.state()) {
                case OK -> "Correcto";
                case REQUIRES_ELEVATION -> "Requiere permisos de administrador";
                case FAILED -> "Falló";
            };
            body.addAll(List.of(detailRow("Estado", state, false),
                    detailRow("Motor WFP", result.wfpEngineOpened() ? "Abierto" : "No abierto", false),
                    detailRow("Código Win32", Integer.toString(result.wfpCode()), false)));
        }
        body.add(detailText("Abre el motor WFP para leer los filtros ALE e iniciar la muestra ETW. Sin permisos solo registra el intento."));
        return detailBody(body);
    }

    private Region bridgeDetail() {
        BridgeAudit.Audit audit = result == null ? null : result.bridgeAudit();
        if (audit == null) return detailBody(List.of(detailText("El puente y el reenvío de red aún no se han verificado.")));
        List<Node> body = new ArrayList<>(List.of(
                detailRow("Veredicto", InterferenceVerdict.bridgeText(audit), false),
                detailRow("Ethernet activo", String.join(", ", audit.ethernet()), false),
                detailRow("Wi-Fi activo", String.join(", ", audit.wifi()), false),
                detailRow("Misma subred", audit.sameSubnet() ? "Sí" : "No", false),
                detailRow("Puente", !audit.bridgeMeasured() ? "Sin verificar" : (audit.bridgePresent() ? "Presente" : "No detectado")
                        + (audit.bridges().isEmpty() ? "" : " · " + String.join(", ", audit.bridges())), false),
                detailRow("Conexión compartida (ICS)", !audit.sharingMeasured() ? "Sin verificar" : (audit.sharingEnabled() ? "Activa" : "Inactiva")
                        + (audit.sharedConnections().isEmpty() ? "" : " · " + String.join(", ", audit.sharedConnections())), false),
                detailRow("Reenvío IP", !audit.forwardingMeasured() ? "Sin verificar" : (audit.forwardingEnabled() ? "Activo" : "Inactivo")
                        + (audit.forwardingInterfaces().isEmpty() ? "" : " · " + String.join(", ", audit.forwardingInterfaces())), false),
                styled("Evidencia", "nx-table-head")));
        for (String evidence: audit.reason().split(" · ")) if (!evidence.isBlank()) body.add(detailText(evidence));
        return detailBody(body);
    }

    private Region filtersDetail() {
        Wfp.FilterSummary filters = result == null ? null : result.filters();
        if (filters == null) return detailBody(List.of(detailText("La lectura de filtros WFP aún no tiene datos.")));
        List<Node> body = new ArrayList<>(List.of(
                detailRow("Motor", filters.opened() ? "Abierto" : "No abierto", false),
                detailRow("Código", Integer.toString(filters.code()), false),
                detailRow("Filtros ALE", Integer.toString(filters.total()), false),
                detailRow("Bloqueos", Integer.toString(filters.blocking()), false),
                detailRow("Tope alcanzado", filters.capped() ? "Sí" : "No", false),
                styled("Proveedores", "nx-table-head")));
        for (Wfp.ProviderBlock provider: filters.providers())
            body.add(detailRow(provider.name(), provider.blocking() + " bloqueos", false));
        if (filters.providerTotal() > filters.providers().size())
            body.add(detailText("… y " + (filters.providerTotal() - filters.providers().size()) + " más"));
        return detailBody(body);
    }

    private Region sampleDetail() {
        Etw.Sample sample = result == null ? null : result.etw();
        if (sample == null) return detailBody(List.of(detailText("La muestra ETW aún no tiene datos.")));
        return detailBody(List.of(
                detailRow("Sesión", sample.started() ? "Iniciada" : "No iniciada", false),
                detailRow("Proveedor TCPIP", sample.providerEnabled() ? "Enlazado" : "No enlazado", false),
                detailRow("Código", Integer.toString(sample.code()), false),
                detailRow("Duración", sample.elapsedMs() + " ms", false),
                detailRow("Búferes", sample.buffersWritten() + " escritos de " + sample.numberOfBuffers(), false),
                detailRow("Eventos perdidos", Long.toString(sample.eventsLost()), false),
                detailRow("Perdidos en tiempo real", Long.toString(sample.realtimeLost()), false)));
    }

    private Region eventsDetail() {
        Etw.Events events = result == null ? null : result.etwEvents();
        if (events == null) return detailBody(List.of(detailText("El recuento de eventos ETW aún no tiene datos.")));
        List<Node> body = new ArrayList<>(List.of(
                detailRow("Consumidor", events.started() ? "Iniciado" : "No iniciado", false),
                detailRow("Código", Integer.toString(events.code()), false),
                detailRow("Ventana", events.elapsedMs() + " ms", false),
                detailRow("Eventos vistos", Long.toString(events.eventsSeen()), false),
                detailRow("Mapeo", events.mapped() ? "Sí" : "No", false),
                detailRow("Retransmisiones", Long.toString(events.retrans()), false),
                detailRow("RST entrantes", Long.toString(events.rstIn()), false),
                detailRow("RST salientes", Long.toString(events.rstOut()), false),
                detailRow("Fallos de conexión", Long.toString(events.connFail()), false),
                styled("Histograma", "nx-table-head")));
        for (Etw.IdCount count: events.histogram()) body.add(detailRow("ID " + count.id(), Long.toString(count.count()), false));
        body.add(detailText("Umbrales en unos 3 s: retransmisiones 10 (precaución) y 40 (alerta), RST entrantes 5 y 20, "
                + "RST salientes 10, fallos de conexión 2 y 8."));
        return detailBody(body);
    }

    private Region servicesDetail() {
        List<Node> body = new ArrayList<>(List.of(detailText(InterferenceVerdict.serviceOverallText(services, wifiPresent))));
        // BFE PRIMERO: SIN EL MOTOR DE FILTRADO WFP LA RED FALLA DE FORMAS CONFUSAS.
        for (boolean bfe: new boolean[]{true, false}) for (NetServices.Service service: services) {
            if ("BFE".equals(service.name()) != bfe) continue;
            String description = service.display() + " · " + service.stateText() + " · " + service.startTypeText();
            String warning = "la plataforma de filtrado WFP está caída: la red se rompe de formas confusas";
            String tip = description + (bfe && service.stopped() ? " · " + warning : "");
            Label name = colored(service.name(), SCALE_LABEL, Tone.TEXT);
            name.getStyleClass().add("nx-bold");
            name.setMinWidth(Region.USE_PREF_SIZE);
            Label detail = detailText(description);
            HBox.setHgrow(detail, Priority.ALWAYS);
            HBox row = new HBox(8, statusIcon(InterferenceVerdict.serviceState(service), tip), name, detail);
            row.setAlignment(Pos.TOP_LEFT);
            body.add(row);
            if (bfe && service.stopped()) body.add(detailText(warning));
            if (!wifiPresent && "WlanSvc".equals(service.name()) && service.stopped())
                body.add(detailText("WlanSvc está detenido sin Wi-Fi presente y no cuenta como falla."));
        }
        return detailBody(body);
    }

    private Region rootsDetail() {
        if (roots == null) return detailBody(List.of(detailText("Auditoría de raíces pendiente")));
        List<Node> body = new ArrayList<>(List.of(styled("Conteos", "nx-table-head"),
                detailRow("LocalMachine", Integer.toString(roots.lmTotal()), false),
                detailRow("CurrentUser", Integer.toString(roots.cuTotal()), false),
                detailRow("Heredadas", roots.outsideBaseline().size() + " · fuera de cacerts del JDK", false),
                detailRow("Caducadas", Integer.toString(roots.expired()), false),
                detailRow("Instaladas por el usuario", roots.userInstalled().size() + " · solo en CurrentUser", false),
                detailRow("Sospechosas", Integer.toString(roots.suspicious().size()), false)));
        DateTimeFormatter date = DateTimeFormatter.ofPattern("dd/MM/yyyy").withZone(ZoneId.systemDefault());
        for (boolean user: new boolean[]{true, false}) {
            body.add(styled(user ? "Instaladas por el usuario" : "Certificados sospechosos", "nx-table-head"));
            List<RootStore.RootCert> certificates = user ? roots.userInstalled() : roots.suspicious();
            if (certificates.isEmpty()) body.add(detailText(user ? "Ninguna" : "No se detectaron certificados sospechosos."));
            for (RootStore.RootCert certificate: certificates) {
                Label title = styled(certificate.subjectCn(), "nx-card-title");
                title.setWrapText(true);
                title.setMinHeight(Region.USE_PREF_SIZE);
                VBox details = card(8, title, styled("ROOT · " + certificate.store(), "nx-sub"),
                        styled("Validez: " + date.format(certificate.notBefore()) + " a " + date.format(certificate.notAfter())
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
                body.add(details);
            }
        }
        return detailBody(body);
    }
}
