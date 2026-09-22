package com.nexus.diagnosis.ui.screens;

import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.nexus.*;
import com.nexus.diagnosis.nexus.NexusTransport.*;
import com.nexus.diagnosis.ui.components.Components;
import com.nexus.diagnosis.ui.components.FxmlView;
import com.nexus.diagnosis.win.Privilege;
import java.io.IOException;
import java.util.List;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.*;
import javafx.scene.Node;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.ui.components.Components.*;

// CLIENTE NEXUS AUTOMÁTICO CON ESTADO DE CONEXIÓN Y ASIGNACIÓN PREPARADA SIEMPRE VISIBLES.
public final class NexusClientScreen implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(NexusClientScreen.class.getSimpleName());

    private final Runnable onExit;
    private final VBox root;
    private final GridPane header;
    private final GridPane bodyGrid;
    private final ScrollPane bodyScroll;
    private final HBox headerTitle;
    private final HBox headerService;
    private final HBox headerActions;
    private final StackPane serviceIcon;
    private final Label serviceName;
    private final Label connection;
    private final Label connectionDetail = styled("Descubrimiento UDP automático · sin PIN", "nx-sub");
    private final Label localHost;
    private final Label localIp;
    private final Label orchestratorHost;
    private final Label orchestratorIp;
    private final Label sid;
    private final Label port;
    private final Label phase;
    private final Label assignedName;
    private final Label ipv4;
    private final Label gateway;
    private final Label linkLocal;
    private final Label gua;
    private final Label dnsV4;
    private final Label dnsV6;
    private final Button restore = button("Restaurar configuración anterior", I_REFRESH, false);
    private final NexusApply nexusApply = new NexusApply(this::liveIdentity);

    private volatile Client client;
    private volatile Identity observedLocal;
    private volatile boolean closed;
    private int bodyColumns;

    // CONSTRUYE LA VISTA E INICIA INMEDIATAMENTE LA BUSQUEDA DEL ORQUESTADOR.
    public NexusClientScreen(Runnable onExit) {
        this.onExit = onExit == null ? () -> {} : onExit;
        FxmlView view = new FxmlView("/ui/screens/nexus-client.fxml");
        root = view.root();
        header = view.node("header");
        bodyGrid = view.node("bodyGrid");
        bodyScroll = view.node("bodyScroll");
        headerTitle = view.node("headerTitle");
        headerService = view.node("headerService");
        headerActions = view.node("headerActions");
        serviceIcon = view.node("serviceIcon");
        serviceName = view.node("serviceName");
        connection = view.node("connection");
        localHost = view.node("localHost");
        localIp = view.node("localIp");
        orchestratorHost = view.node("orchestratorHost");
        orchestratorIp = view.node("orchestratorIp");
        sid = view.node("sid");
        port = view.node("port");
        phase = view.node("phase");
        assignedName = view.node("assignedName");
        ipv4 = view.node("ipv4");
        gateway = view.node("gateway");
        linkLocal = view.node("linkLocal");
        gua = view.node("gua");
        dnsV4 = view.node("dnsV4");
        dnsV6 = view.node("dnsV6");
        build(view);
        start();
    }

    // DEVUELVE LA RAIZ JAVAFX DE LA VISTA.
    public Node node() {
        return root;
    }

    private void build(FxmlView view) {
        // CABECERA Y ACCIONES
        root.setFocusTraversable(true);
        header(view);
        restore.setOnAction(event -> restoreLatest());
        view.<HBox>node("assignmentActions").getChildren().add(restore);
        view.<StackPane>node("endpointsIcon").getChildren().add(icon(I_DEVICES, 24, ACCENT_300));
        view.<StackPane>node("assignmentIcon").getChildren().add(icon(I_GLOBE, 24, ACCENT_300));

        // CUERPO: EXTREMOS Y ASIGNACIÓN
        VBox endpoints = view.node("endpoints");
        VBox assignment = view.node("assignment");
        reflowBody(bodyGrid, endpoints, assignment, 0);
        bodyScroll.viewportBoundsProperty().addListener((property, oldBounds, bounds) ->
                reflowBody(bodyGrid, endpoints, assignment, bounds.getWidth()));
    }

    private void reflowBody(GridPane body, Node endpoints, Node assignment, double width) {
        int columns = width >= 840 ? 2 : 1;
        if (bodyColumns == columns) return;
        bodyColumns = columns;
        body.getChildren().clear();
        body.getColumnConstraints().clear();
        for (int index = 0; index < columns; index++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(100.0 / columns);
            column.setHgrow(Priority.ALWAYS);
            body.getColumnConstraints().add(column);
        }
        body.add(endpoints, 0, 0);
        body.add(assignment, columns == 2 ? 1 : 0, columns == 2 ? 0 : 1);
        for (Node section: List.of(endpoints, assignment)) {
            GridPane.setHgrow(section, Priority.ALWAYS);
            section.setManaged(true);
        }
    }

    private void header(FxmlView view) {
        Button leave = iconButton(I_BACK, "Volver al diagnóstico", () -> {
            close();
            onExit.run();
        });
        Label titleText = view.node("titleText");
        HBox title = headerTitle;
        title.getChildren().addFirst(nexusLogo());
        HBox service = headerService;
        serviceIcon.getChildren().setAll(icon(I_NETWORK, 24, ACCENT_300));
        Tooltip detail = Components.tooltip();
        detail.textProperty().bind(connectionDetail.textProperty());
        Tooltip.install(service, detail);
        HBox actions = headerActions;
        actions.getChildren().setAll(leave);

        GridPane bar = header;
        GridPane.setHgrow(title, Priority.ALWAYS);
        GridPane.setHgrow(service, Priority.ALWAYS);
        GridPane.setHgrow(actions, Priority.ALWAYS);
        responsiveHeader(bar, titleText, serviceName);
    }

    private void start() {
        ThreadTool.daemon("nexus-client-start").newThread(() -> {
            Identity local;
            try {
                local = localIdentity();
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Could not read local Nexus client identity", e);
                Platform.runLater(() -> {
                    connection.setText("No se pudo iniciar el cliente Nexus");
                    connectionDetail.setText("No se pudo leer la interfaz local");
                });
                return;
            }
            observedLocal = local;
            Platform.runLater(() -> updateLocal(local));

            Client started;
            try {
                started = NexusTransport.client(this::liveIdentity, new NexusTransport.ClientListener() {
                    @Override
                    public void connectionChanged(Connection state, Identity identity, String address) {
                        Platform.runLater(() -> updateConnection(state, identity, address));
                    }

                    @Override
                    public void assignmentChanged(Assignment assignment, Phase state, String detail) {
                        Platform.runLater(() -> updateAssignment(assignment, state, detail));
                    }
                }, nexusApply);
            } catch (IOException e) {
                LOGGER.warn(IT, "Nexus UDP client could not start", e);
                Platform.runLater(() -> {
                    connection.setText("No se pudo iniciar el cliente Nexus");
                    connectionDetail.setText("No hay un puerto UDP local disponible");
                });
                return;
            }
            if (closed) {
                started.close();
                return;
            }
            client = started;
            Platform.runLater(() -> {
                if (closed) return;
                sid.setText(Long.toUnsignedString(started.sid()));
                port.setText(Integer.toString(started.localPort()));
            });
        }).start();
    }

    private Identity liveIdentity() {
        Identity current = localIdentity();
        Identity previous = observedLocal;
        if (!current.equals(previous)) {
            observedLocal = current;
            Platform.runLater(() -> updateLocal(current));
        }
        return current;
    }

    private void updateLocal(Identity identity) {
        if (closed || identity == null) return;
        localHost.setText(Text.dash(identity.host()));
        localIp.setText(Text.dash(identity.ipv4()));
    }

    private void updateConnection(Connection state, Identity identity, String address) {
        if (closed) return;
        switch (state) {
            case SEARCHING -> {
                connection.setText("Buscando orquestador");
                connectionDetail.setText("Descubrimiento UDP automático · sin PIN");
            }
            case CONNECTED -> {
                String host = identity == null ? "" : identity.host();
                connection.setText("Conectado · " + (!host.isBlank() ? host : Text.dash(address)));
                connectionDetail.setText("Canal UDP persistente · cambios en tiempo real");
            }
            case RECONNECTING -> {
                connection.setText("Reconectando…");
                connectionDetail.setText("Conservando SID, puerto local y configuración recibida");
            }
            case STOPPED -> {
                connection.setText("Cliente detenido");
                connectionDetail.setText("");
            }
        }
        if (identity != null) {
            orchestratorHost.setText(Text.dash(identity.host()));
            orchestratorIp.setText(Text.dash(address == null || address.isBlank() ? identity.ipv4() : address));
        }
    }

    private void updateAssignment(Assignment assignment, Phase state, String detail) {
        if (closed || assignment == null) return;
        assignedName.setText(Text.dash(assignment.hostName()));
        ipv4.setText(Text.dash(assignment.ipv4()) + '/' + assignment.prefixLength());
        gateway.setText(Text.dash(assignment.gatewayV4()));
        linkLocal.setText(Text.dash(assignment.ipv6LinkLocal()));
        gua.setText(globalAddress(assignment));
        dnsV4.setText(assignment.dnsV4().isEmpty() ? "—" : String.join(" / ", assignment.dnsV4()));
        dnsV6.setText(assignment.dnsV6().isEmpty() ? "—" : String.join(" / ", assignment.dnsV6()));
        Client current = client;
        switch (state) {
            case STAGED -> {
                phase.setText("Asignación recibida · esperando orden");
                phaseState("nx-state-neutral");
                if (current != null) current.state("staged");
            }
            case APPLYING -> {
                phase.setText("Aplicando configuración · confirma la elevación de Windows");
                phaseState("nx-state-warn");
                if (current != null) current.state("applying");
            }
            case APPLIED -> {
                phase.setText("Configuración aplicada" + suffix(detail));
                phaseState("nx-state-good");
                if (current != null) current.state("applied");
            }
            case REVERTING -> {
                phase.setText("Restaurando configuración anterior");
                phaseState("nx-state-warn");
                if (current != null) current.state("reverting");
            }
            case REVERTED -> {
                phase.setText("Configuración anterior restaurada" + suffix(detail));
                phaseState("nx-state-good");
                if (current != null) current.state("reverted");
            }
            case FAILED -> {
                phase.setText("No se pudo aplicar la configuración" + suffix(detail));
                phaseState("nx-state-bad");
                if (current != null) current.state("failed");
            }
        }
    }

    private void phaseState(String value) {
        phase.getStyleClass().removeAll("nx-state-neutral", "nx-state-good", "nx-state-warn", "nx-state-bad");
        phase.getStyleClass().add(value);
    }

    private static String suffix(String detail) {
        return detail == null || detail.isBlank() ? "" : " · " + detail;
    }

    static String globalAddress(Assignment assignment) {
        String global = Text.dash(assignment.ipv6Global());
        if (!assignment.ipv6Global().isBlank() && assignment.ipv6PrefixLength() > 0)
            global += "/" + assignment.ipv6PrefixLength();
        return assignment.temporaryIpv6() ? global + " · temporal" : global;
    }

    private void restoreLatest() {
        root.requestFocus();
        restore.setDisable(true);
        phase.setText("Restaurando la última configuración firmada…");
        phaseState("nx-state-warn");
        ThreadTool.daemon("nexus-client-local-restore").newThread(() -> {
            ConfigResult result = nexusApply.restoreLatest();
            Platform.runLater(() -> {
                if (closed) return;
                restore.setDisable(false);
                phase.setText(result.ok() ? "Configuración anterior restaurada" + suffix(result.detail())
                        : "No se pudo restaurar" + suffix(result.detail()));
                phaseState(result.ok() ? "nx-state-good" : "nx-state-bad");
            });
        }).start();
    }

    private static Identity localIdentity() {
        SystemInfo.Facts facts = SystemInfo.facts();
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        AdapterFacts.Nic selected = null;
        for (AdapterFacts.Nic nic: adapters.nics()) {
            for (var address: nic.unicastV4()) {
                if (address.ip().equals(facts.localV4())) {
                    selected = nic;
                    break;
                }
            }
            if (selected != null) break;
        }
        if (selected == null) selected = adapters.primary();
        String ipv4 = "", mac = "";
        if (selected != null) {
            mac = selected.mac();
            if (!selected.unicastV4().isEmpty()) ipv4 = selected.unicastV4().getFirst().ip();
            for (var address: selected.unicastV4()) if (address.ip().equals(facts.localV4())) ipv4 = address.ip();
        }
        boolean helper = Privilege.elevated() || HelperPipe.available();
        return new Identity(facts.hostName(), ipv4, mac, helper);
    }

    // DETIENE EL CLIENTE Y LIBERA EL SOCKET UDP; ES SEGURO LLAMARLO MAS DE UNA VEZ.
    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        Client current = client;
        client = null;
        if (current != null) current.close();
    }

}
