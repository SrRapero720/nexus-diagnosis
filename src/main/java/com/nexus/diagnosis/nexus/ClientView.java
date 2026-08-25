package com.nexus.diagnosis.nexus;

import java.io.IOException;
import java.util.List;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.HelperPipe;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.Text;
import com.nexus.diagnosis.net.ThreadTool;
import com.nexus.diagnosis.nexus.NexusTransport.Client;
import com.nexus.diagnosis.nexus.NexusTransport.Connection;
import com.nexus.diagnosis.nexus.NexusTransport.ConfigResult;
import com.nexus.diagnosis.nexus.NexusTransport.Identity;
import com.nexus.diagnosis.nexus.NexusTransport.Phase;
import com.nexus.diagnosis.ui.Fluent;
import com.nexus.diagnosis.win.Privilege;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.ui.Fluent.I_BACK;
import static com.nexus.diagnosis.ui.Fluent.I_DEVICES;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_REFRESH;
import static com.nexus.diagnosis.ui.Fluent.N400;
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.card;
import static com.nexus.diagnosis.ui.Fluent.hgrow;
import static com.nexus.diagnosis.ui.Fluent.icon;
import static com.nexus.diagnosis.ui.Fluent.iconChip;
import static com.nexus.diagnosis.ui.Fluent.mono;
import static com.nexus.diagnosis.ui.Fluent.styled;

/** Cliente Nexus automatico con estado de conexion y asignacion staged siempre visibles. */
public final class ClientView implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(ClientView.class.getSimpleName());

    private final Runnable onExit;
    private final VBox root = new VBox();
    private final Label connection = styled("Buscando un orquestador en la red", "nx-card-title-lg");
    private final Label connectionDetail = styled("Descubrimiento UDP automático · sin PIN", "nx-sub");
    private final Label localHost = styled("—", "nx-bold");
    private final Label localIp = mono("—", Fluent.SCALE_VALUE, TEXT);
    private final Label orchestratorHost = styled("—", "nx-bold");
    private final Label orchestratorIp = mono("—", Fluent.SCALE_VALUE, TEXT);
    private final Label sid = mono("—", Fluent.SCALE_TAG, N400);
    private final Label port = mono("—", Fluent.SCALE_TAG, N400);
    private final Label phase = styled("Sin asignación recibida", "nx-nexus-phase");
    private final Label assignedName = styled("—", "nx-bold");
    private final Label ipv4 = mono("—", Fluent.SCALE_VALUE, TEXT);
    private final Label gateway = mono("—", Fluent.SCALE_VALUE, TEXT);
    private final Label linkLocal = mono("—", Fluent.SCALE_TAG, N400);
    private final Label gua = mono("—", Fluent.SCALE_TAG, N400);
    private final Label dnsV4 = mono("—", Fluent.SCALE_TAG, N400);
    private final Label dnsV6 = mono("—", Fluent.SCALE_TAG, N400);
    private final Button restore = new Button("Restaurar configuración anterior");
    private final NexusApply nexusApply = new NexusApply(this::liveIdentity);

    private volatile Client client;
    private volatile Identity observedLocal;
    private volatile boolean closed;

    /** Construye la vista e inicia inmediatamente la busqueda del orquestador. */
    public ClientView(Runnable onExit) {
        this.onExit = onExit == null ? () -> {} : onExit;
        build();
        start();
    }

    /** Devuelve la raiz JavaFX de la vista. */
    public Node node() {
        return root;
    }

    private void build() {
        root.getStyleClass().add("nx-nexus-view");
        root.setFocusTraversable(true);
        HBox header = header();
        VBox state = card(8, sectionHead(I_NETWORK, "Estado de conexión"), connection, connectionDetail);
        state.getStyleClass().add("nx-nexus-hero");
        VBox endpoints = card(12, sectionHead(I_DEVICES, "Extremos Nexus"), endpointGrid());
        endpoints.getStyleClass().add("nx-nexus-section");
        restore.setGraphic(icon(I_REFRESH, 13, TEXT));
        restore.getStyleClass().add("nx-btn");
        restore.setOnAction(e -> restoreLatest());
        VBox assignment = card(12, sectionHead(I_GLOBE, "Configuración asignada"), phase, assignmentGrid(), restore);
        assignment.getStyleClass().add("nx-nexus-section");
        phase.getStyleClass().add("nx-state-neutral");

        GridPane body = new GridPane();
        body.setHgap(16);
        body.setVgap(16);
        body.setPadding(new Insets(20));
        reflowBody(body, state, endpoints, assignment, 0);
        ScrollPane scroll = new ScrollPane(body);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("nx-edge-scroll");
        scroll.viewportBoundsProperty().addListener((property, oldBounds, bounds) ->
                reflowBody(body, state, endpoints, assignment, bounds.getWidth()));
        VBox.setVgrow(scroll, Priority.ALWAYS);
        root.getChildren().addAll(header, scroll);
    }

    private static void reflowBody(GridPane body, Node state, Node endpoints, Node assignment, double width) {
        body.getChildren().clear();
        body.getColumnConstraints().clear();
        int columns = width >= 840 ? 2 : 1;
        for (int index = 0; index < columns; index++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(100.0 / columns);
            column.setHgrow(Priority.ALWAYS);
            body.getColumnConstraints().add(column);
        }
        body.add(state, 0, 0, columns, 1);
        body.add(endpoints, 0, 1);
        body.add(assignment, columns == 2 ? 1 : 0, columns == 2 ? 1 : 2);
        for (Node section: List.of(state, endpoints, assignment)) {
            GridPane.setHgrow(section, Priority.ALWAYS);
            section.setManaged(true);
        }
    }

    private HBox header() {
        Button leave = new Button("Salir");
        leave.setGraphic(icon(I_BACK, 13, TEXT));
        leave.getStyleClass().add("nx-btn");
        leave.setOnAction(e -> {
            close();
            onExit.run();
        });
        VBox title = new VBox(3, styled("Modo Nexus · Cliente", "nx-card-title-lg"),
                styled("Recibe una asignación preparada por el orquestador de la LAN", "nx-sub"));
        HBox h = new HBox(14, iconChip(I_GLOBE), title, hgrow(), leave);
        h.setAlignment(Pos.CENTER_LEFT);
        h.setPadding(new Insets(14, 20, 14, 20));
        h.getStyleClass().addAll("nx-nexus-header", "nx-config-header");
        return h;
    }

    private GridPane endpointGrid() {
        GridPane grid = grid();
        grid.add(metric("Hostname local", localHost), 0, 0);
        grid.add(metric("IPv4 local", localIp), 1, 0);
        grid.add(metric("Orquestador", orchestratorHost), 0, 1);
        grid.add(metric("IP orquestador", orchestratorIp), 1, 1);
        grid.add(metric("SID local", sid), 0, 2);
        grid.add(metric("Puerto UDP local", port), 1, 2);
        return grid;
    }

    private GridPane assignmentGrid() {
        GridPane grid = grid();
        grid.add(metric("Nombre", assignedName), 0, 0);
        grid.add(metric("IPv4 / prefijo", ipv4), 1, 0);
        grid.add(metric("Puerta de enlace", gateway), 0, 1);
        grid.add(metric("IPv6 link-local", linkLocal), 1, 1);
        grid.add(metric("IPv6 GUA", gua), 0, 2);
        grid.add(metric("DNS IPv4", dnsV4), 1, 2);
        grid.add(metric("DNS IPv6", dnsV6), 0, 3, 2, 1);
        return grid;
    }

    private void start() {
        ThreadTool.daemon("nexus-client-start").newThread(() -> {
            Local local;
            try {
                local = local();
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Could not read local Nexus client identity", e);
                Platform.runLater(() -> {
                    connection.setText("No se pudo iniciar el cliente Nexus");
                    connectionDetail.setText("No se pudo leer la interfaz local");
                });
                return;
            }
            observedLocal = local.identity();
            Platform.runLater(() -> updateLocal(local.identity()));

            Client started;
            try {
                started = NexusTransport.client(this::liveIdentity, new NexusTransport.ClientListener() {
                    @Override public void connectionChanged(Connection state, Identity identity, String address) {
                        Platform.runLater(() -> updateConnection(state, identity, address));
                    }

                    @Override public void assignmentChanged(Assignment assignment, Phase state, String detail) {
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
        Identity current = local().identity();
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
                connection.setText("Buscando un orquestador en la red");
                connectionDetail.setText("Descubrimiento UDP automático · sin PIN");
            }
            case CONNECTED -> {
                String host = identity == null ? "" : identity.host();
                connection.setText("Conectado a " + (!host.isBlank() ? host : Text.dash(address)));
                connectionDetail.setText("Canal UDP persistente · cambios en tiempo real");
            }
            case RECONNECTING -> {
                connection.setText("Reconectando…");
                connectionDetail.setText("Conservando SID, puerto local y configuración recibida");
            }
            case STOPPED -> {
                connection.setText("Cliente Nexus detenido");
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
        gua.setText(Text.dash(assignment.ipv6Global()));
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

    private HBox sectionHead(String glyph, String title) {
        HBox head = new HBox(10, iconChip(glyph), styled(title, "nx-card-title"));
        head.setAlignment(Pos.CENTER_LEFT);
        return head;
    }

    private VBox metric(String key, Node value) {
        Label label = styled(key, "nx-kicker");
        VBox box = new VBox(4, label, value);
        box.getStyleClass().add("nx-nexus-metric");
        box.setMinWidth(0);
        box.setMaxWidth(Double.MAX_VALUE);
        if (value instanceof Label text) {
            text.setWrapText(true);
            text.setMaxWidth(Double.MAX_VALUE);
        }
        return box;
    }

    private static GridPane grid() {
        GridPane grid = new GridPane();
        grid.setHgap(18);
        grid.setVgap(12);
        for (int i = 0; i < 2; i++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(50);
            column.setHgrow(Priority.ALWAYS);
            grid.getColumnConstraints().add(column);
        }
        return grid;
    }

    private static Local local() {
        SystemInfo.Facts facts = SystemInfo.facts();
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        AdapterFacts.Nic selected = null;
        for (AdapterFacts.Nic nic: adapters.nics()) {
            for (var address: nic.unicastV4()) {
                if (address.ip().equals(facts.localV4())) { selected = nic; break; }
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
        return new Local(new Identity(facts.hostName(), ipv4, mac, helper));
    }

    /** Detiene el cliente y libera el socket UDP; es seguro llamarlo mas de una vez. */
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        Client current = client;
        client = null;
        if (current != null) current.close();
    }

    private record Local(Identity identity) {}
}
