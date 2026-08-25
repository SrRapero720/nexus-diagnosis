package com.nexus.diagnosis.nexus;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.beans.value.ChangeListener;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Cursor;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.Dragboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.boot.CrashReporter;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.HelperPipe;
import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.ThreadTool;
import com.nexus.diagnosis.nexus.Dispatch.Status;
import com.nexus.diagnosis.nexus.NexusProtocol.Type;
import com.nexus.diagnosis.nexus.NexusTransport.Delivery;
import com.nexus.diagnosis.nexus.NexusTransport.Identity;
import com.nexus.diagnosis.nexus.NexusTransport.Orchestrator;
import com.nexus.diagnosis.nexus.NexusTransport.Remote;
import com.nexus.diagnosis.nexus.Slot.Occupancy;
import com.nexus.diagnosis.ui.Fluent;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.Privilege;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.ui.Fluent.ACCENT_300;
import static com.nexus.diagnosis.ui.Fluent.I_ADD;
import static com.nexus.diagnosis.ui.Fluent.I_BACK;
import static com.nexus.diagnosis.ui.Fluent.I_DELETE;
import static com.nexus.diagnosis.ui.Fluent.I_DEVICES;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_REFRESH;
import static com.nexus.diagnosis.ui.Fluent.I_SAVE;
import static com.nexus.diagnosis.ui.Fluent.N400;
import static com.nexus.diagnosis.ui.Fluent.N500;
import static com.nexus.diagnosis.ui.Fluent.RED;
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.card;
import static com.nexus.diagnosis.ui.Fluent.hgrow;
import static com.nexus.diagnosis.ui.Fluent.icon;
import static com.nexus.diagnosis.ui.Fluent.iconChip;
import static com.nexus.diagnosis.ui.Fluent.mono;
import static com.nexus.diagnosis.ui.Fluent.styled;

/** Editor autoritario de asignaciones Nexus con modelos persistentes y transporte UDP automatico. */
public final class OrchestratorView implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(OrchestratorView.class.getSimpleName());
    private static final PseudoClass OFFLINE = PseudoClass.getPseudoClass("offline");
    private static final PseudoClass EXTERNAL = PseudoClass.getPseudoClass("external");
    private static final long OFFLINE_GRACE_MS = 12_000, OCCUPANCY_SCAN_S = 30;
    private static final String DRAG_PREFIX = "nexus-device:";

    private final Runnable onExit;
    private final VBox root = new VBox();
    private final VBox groupsBox = new VBox(12);
    private final VBox unassignedBox = new VBox(7);
    private final Label localAddress = mono("Detectando red local…", Fluent.SCALE_TAG, TEXT);
    private final Label delegated = styled("Prefijo IPv6: verificando…", "nx-sub");
    private final Label serviceStatus = styled("Iniciando orquestador UDP…", "nx-sub");
    private final Label dispatchStatus = styled("Sin asignaciones pendientes", "nx-sub");
    private final TextField[] dnsV4 = {dnsField("DNS IPv4 primario"), dnsField("DNS IPv4 alternativo")};
    private final TextField[] dnsV6 = {dnsField("DNS IPv6 primario"), dnsField("DNS IPv6 alternativo")};
    private final TextField groupRange = new TextField();
    private final Button saveButton = action("Guardar asignaciones", I_SAVE, true);
    private final Button applyButton = action("Aplicar en clientes", I_NETWORK, true);
    private final List<Group> groups = new ArrayList<>();
    private final Map<Long, Device> devices = new LinkedHashMap<>();
    private final Map<Long, DeviceTile> looseTiles = new HashMap<>();
    private final Map<Long, ChangeListener<Slot>> slotListeners = new HashMap<>();
    private final Map<Long, Long> missingSince = new HashMap<>();
    private final Map<Group, VBox> groupNodes = new HashMap<>();
    private final Map<Slot, SlotPane> slotPanes = new HashMap<>();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(
            ThreadTool.daemon("nexus-orchestrator-view"));

    private volatile Orchestrator orchestrator;
    private Dispatch dispatch;
    private String localHost = "", localV4 = "", gatewayV4 = "", delegatedPrefix = "";
    private int lanIfIndex;
    private volatile List<String> occupancyTargets = List.of();
    private volatile boolean closed;

    /** Construye la vista e inicia inmediatamente el orquestador en la LAN. */
    public OrchestratorView(Runnable onExit) {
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

        VBox unassignedCard = card(9, sectionHead(I_DEVICES, "Sin asignar",
                "Arrastra un cliente a cualquier slot IPv4"), unassignedBox);
        unassignedCard.getStyleClass().add("nx-nexus-section");
        acceptRelease(unassignedCard);

        VBox dnsCard = dnsSection();
        VBox groupForm = groupForm();
        VBox serviceCard = serviceSection();
        HBox actions = new HBox(10, dispatchStatus, hgrow(), saveButton, applyButton);
        actions.setAlignment(Pos.CENTER_RIGHT);
        actions.getStyleClass().add("nx-nexus-actions");
        applyButton.setDisable(true);
        saveButton.setDisable(true);
        saveButton.setOnAction(e -> saveAssignments());
        applyButton.setOnAction(e -> {
            Dispatch current = dispatch;
            if (current != null) current.apply();
        });

        groupsBox.getStyleClass().add("nx-nexus-groups");
        GridPane body = new GridPane();
        body.setHgap(16);
        body.setVgap(16);
        body.setPadding(new Insets(20));
        reflowBody(body, serviceCard, dnsCard, groupForm, unassignedCard, groupsBox, actions, 0);
        ScrollPane scroll = new ScrollPane(body);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("nx-edge-scroll");
        scroll.viewportBoundsProperty().addListener((property, oldBounds, bounds) ->
                reflowBody(body, serviceCard, dnsCard, groupForm, unassignedCard, groupsBox, actions, bounds.getWidth()));
        VBox.setVgrow(scroll, Priority.ALWAYS);
        root.getChildren().addAll(header, scroll);
    }

    private static void reflowBody(GridPane body, Node service, Node dns, Node groupForm, Node unassigned,
            Node groups, Node actions, double width) {
        body.getChildren().clear();
        body.getColumnConstraints().clear();
        int columns = width >= 980 ? 2 : 1;
        for (int index = 0; index < columns; index++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(100.0 / columns);
            column.setHgrow(Priority.ALWAYS);
            body.getColumnConstraints().add(column);
        }
        body.add(service, 0, 0, columns, 1);
        body.add(dns, 0, 1);
        body.add(groupForm, columns == 2 ? 1 : 0, columns == 2 ? 1 : 2);
        int detailsRow = columns == 2 ? 2 : 3;
        body.add(unassigned, 0, detailsRow, columns, 1);
        body.add(groups, 0, detailsRow + 1, columns, 1);
        body.add(actions, 0, detailsRow + 2, columns, 1);
        for (Node section: List.of(service, dns, groupForm, unassigned, groups, actions)) {
            GridPane.setHgrow(section, Priority.ALWAYS);
            section.setManaged(true);
        }
    }

    private HBox header() {
        Button leave = action("Salir", I_BACK, false);
        leave.setOnAction(e -> {
            close();
            onExit.run();
        });
        VBox title = new VBox(3, styled("Modo Nexus · Orquestador", "nx-card-title-lg"),
                styled("Prepara y despacha la configuración de los clientes de la LAN", "nx-sub"));
        HBox h = new HBox(14, iconChip(I_GLOBE), title, hgrow(), leave);
        h.setAlignment(Pos.CENTER_LEFT);
        h.setPadding(new Insets(14, 20, 14, 20));
        h.getStyleClass().addAll("nx-nexus-header", "nx-config-header");
        return h;
    }

    private VBox serviceSection() {
        VBox endpoint = new VBox(3, styled("Este orquestador", "nx-kicker"), localAddress);
        VBox transport = new VBox(3, styled("Servicio UDP", "nx-kicker"), serviceStatus);
        VBox trust = new VBox(3, styled("Ámbito", "nx-kicker"),
                styled("LAN de confianza · sin autenticación", "nx-nexus-warning"));
        endpoint.getStyleClass().add("nx-nexus-summary-item");
        transport.getStyleClass().add("nx-nexus-summary-item");
        trust.getStyleClass().addAll("nx-nexus-summary-item", "nx-nexus-summary-last");
        FlowPane summary = new FlowPane(22, 8, endpoint, transport, trust);
        summary.setAlignment(Pos.CENTER_LEFT);
        return card(10, sectionHead(I_NETWORK, "Servicio Nexus", "Descubrimiento y control de equipos"), summary);
    }

    private VBox dnsSection() {
        VBox v4 = new VBox(6, styled("DNS IPv4", "nx-kicker"), dnsV4[0], dnsV4[1]);
        VBox v6 = new VBox(6, styled("DNS IPv6", "nx-kicker"), dnsV6[0], dnsV6[1]);
        HBox.setHgrow(v4, Priority.ALWAYS);
        HBox.setHgrow(v6, Priority.ALWAYS);
        Button cloudflare = preset("Cloudflare", "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111",
                "2606:4700:4700::1001");
        Button google = preset("Google", "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888",
                "2001:4860:4860::8844");
        Button adguard = preset("AdGuard", "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff",
                "2a10:50c0::ad2:ff");
        HBox presets = new HBox(8, styled("Presets", "nx-sub"), cloudflare, google, adguard);
        presets.setAlignment(Pos.CENTER_LEFT);
        HBox columns = new HBox(18, v4, v6);
        columns.getStyleClass().add("nx-nexus-fields");
        VBox card = card(10, sectionHead(I_GLOBE, "DNS global", "Dos resolvers por stack"), delegated, presets, columns);
        card.getStyleClass().add("nx-nexus-section");
        return card;
    }

    private VBox groupForm() {
        TextField name = new TextField();
        name.setPromptText("Nombre del grupo");
        groupRange.setPromptText("192.168.0.20-30");
        groupRange.getStyleClass().add("nx-mono");
        HBox.setHgrow(name, Priority.ALWAYS);
        HBox.setHgrow(groupRange, Priority.ALWAYS);
        Label error = styled("", "nx-sub");
        error.setStyle("-fx-text-fill: " + RED + ';');
        Button add = action("Crear grupo", I_ADD, false);
        add.setOnAction(e -> {
            try {
                Group group = parseGroup(name.getText(), groupRange.getText());
                for (Group existing: groups) {
                    if (existing.base().equals(group.base()) && existing.lo() <= group.hi() && group.lo() <= existing.hi())
                        throw new IllegalArgumentException("El rango se solapa con " + existing.name());
                }
                addGroup(group);
                name.clear();
                groupRange.clear();
                error.setText("");
            } catch (IllegalArgumentException ex) {
                error.setText(ex.getMessage());
            }
        });
        HBox row = new HBox(8, name, groupRange, add);
        row.setAlignment(Pos.CENTER_LEFT);
        VBox card = card(9, sectionHead(I_ADD, "Grupos IPv4", "Rango A.B.C.lo-hi; IPv6 se deriva automáticamente"), row, error);
        card.getStyleClass().add("nx-nexus-section");
        return card;
    }

    private void addGroup(Group group) {
        groups.add(group);
        TextField name = new TextField();
        name.textProperty().bindBidirectional(group.nameProperty());
        name.getStyleClass().add("nx-nexus-group-name");
        Label range = mono(group.base() + '.' + group.lo() + '-' + group.hi(), Fluent.SCALE_TAG, ACCENT_300);
        Button remove = action("", I_DELETE, false);
        remove.getStyleClass().add("nx-btn-sm");
        VBox rows = new VBox(6);
        for (Slot slot: group.slots()) {
            SlotPane pane = new SlotPane(slot);
            slotPanes.put(slot, pane);
            rows.getChildren().add(pane.node);
        }
        remove.setOnAction(e -> {
            for (Slot slot: group.slots()) {
                if (slot.occupant() != null) {
                    dispatchStatus.setText("Libera los dispositivos antes de borrar el grupo");
                    return;
                }
            }
            groups.remove(group);
            VBox node = groupNodes.remove(group);
            groupsBox.getChildren().remove(node);
            for (Slot slot: group.slots()) {
                SlotPane pane = slotPanes.remove(slot);
                if (pane != null) pane.dispose();
            }
            name.textProperty().unbindBidirectional(group.nameProperty());
            refreshOccupancyTargets();
        });
        HBox head = new HBox(10, iconChip(I_DEVICES), name, range, hgrow(), remove);
        head.setAlignment(Pos.CENTER_LEFT);
        VBox node = card(10, head, rows);
        node.getStyleClass().add("nx-nexus-group");
        groupNodes.put(group, node);
        groupsBox.getChildren().add(node);
        refreshOccupancyTargets();
    }

    private void start() {
        ThreadTool.daemon("nexus-orchestrator-start").newThread(() -> {
            Local local;
            try {
                local = local();
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Could not read local Nexus identity", e);
                Platform.runLater(() -> serviceStatus.setText("No se pudo leer la interfaz local"));
                return;
            }
            Orchestrator started;
            try {
                started = NexusTransport.orchestrator(local.identity(), new NexusTransport.OrchestratorListener() {
                    @Override public void registryChanged(List<Remote> remotes) {
                        Platform.runLater(() -> updateRegistry(remotes));
                    }

                    @Override public void delivered(Delivery delivery) {
                        Platform.runLater(() -> acceptDelivery(delivery));
                    }
                });
            } catch (IOException e) {
                LOGGER.warn(IT, "Nexus UDP orchestrator could not start", e);
                Platform.runLater(() -> serviceStatus.setText("Puerto Nexus no disponible"));
                return;
            }
            if (closed) {
                started.close();
                return;
            }
            orchestrator = started;
            Platform.runLater(() -> ready(local, started));
        }).start();
    }

    private void ready(Local local, Orchestrator started) {
        if (closed) {
            started.close();
            return;
        }
        localHost = local.identity().host();
        localV4 = local.identity().ipv4();
        gatewayV4 = local.facts().gatewayV4();
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        for (AdapterFacts.Nic nic: adapters.nics()) for (var address: nic.unicastV4()) {
            if (localV4.equals(address.ip())) lanIfIndex = nic.ifIndex();
        }
        delegatedPrefix = local.facts().delegatedPrefixV6() == null ? "" : local.facts().delegatedPrefixV6();
        localAddress.setText((localHost.isBlank() ? "Host local" : localHost) + " · "
                + (localV4.isBlank() ? "sin IPv4" : localV4));
        int gatewayDot = gatewayV4.lastIndexOf('.');
        if (gatewayDot > 0) groupRange.setPromptText(gatewayV4.substring(0, gatewayDot) + ".20-30");
        delegated.setText(delegatedPrefix.isBlank() ? "Sin prefijo delegado · GUA no disponible"
                : "Prefijo delegado actual: " + delegatedPrefix);
        for (SlotPane pane: slotPanes.values()) pane.refreshAddresses();
        int connected = started.devices().size();
        serviceStatus.setText("UDP activo · " + connected + (connected == 1 ? " cliente" : " clientes"));
        initialDns(local.facts().dnsServers());
        dispatch = new Dispatch(started, this::dispatchChanged);
        saveButton.setDisable(false);
        scheduler.scheduleAtFixedRate(() -> {
            if (closed) return;
            OccupancyScan arp = scanOccupancy();
            Platform.runLater(() -> updateOccupancy(arp));
        }, 0, OCCUPANCY_SCAN_S, TimeUnit.SECONDS);
    }

    private void updateRegistry(List<Remote> remotes) {
        if (closed) return;
        Set<Long> seen = new HashSet<>();
        for (Remote remote: remotes) {
            seen.add(remote.sid());
            Device device = devices.get(remote.sid());
            if (device == null) {
                device = new Device(remote.sid());
                devices.put(remote.sid(), device);
                attach(device);
            }
            missingSince.remove(remote.sid());
            device.update(remote.host(), remote.host(), remote.ipv4(), remote.mac(), true, true, remote.hasHelper(),
                    localHost, device.stagedSummary(), device.appliedSummary(), remote.lastSeen());
        }
        long now = System.currentTimeMillis();
        for (Device device: List.copyOf(devices.values())) {
            if (seen.contains(device.sid())) continue;
            if (device.online()) device.update(device.host(), device.assignedName(), device.ipv4(), device.mac(), false,
                    true, device.hasHelper(), localHost, device.stagedSummary(), device.appliedSummary(), device.lastSeen());
            if (missingSince.putIfAbsent(device.sid(), now) == null) {
                long sid = device.sid();
                scheduler.schedule(() -> Platform.runLater(() -> removeExpired(sid, now)), OFFLINE_GRACE_MS,
                        TimeUnit.MILLISECONDS);
            }
        }
        serviceStatus.setText("UDP activo · " + remotes.size() + (remotes.size() == 1 ? " cliente" : " clientes"));
    }

    private void attach(Device device) {
        DeviceTile tile = new DeviceTile(device);
        looseTiles.put(device.sid(), tile);
        ChangeListener<Slot> listener = (property, oldSlot, newSlot) -> ensureLoose(device);
        slotListeners.put(device.sid(), listener);
        device.slotProperty().addListener(listener);
        ensureLoose(device);
    }

    private void ensureLoose(Device device) {
        DeviceTile tile = looseTiles.get(device.sid());
        if (tile == null) return;
        if (device.slot() == null) {
            Long missing = missingSince.get(device.sid());
            if (missing != null && System.currentTimeMillis() - missing >= OFFLINE_GRACE_MS) {
                removeDevice(device.sid());
            } else if (!unassignedBox.getChildren().contains(tile.node)) {
                unassignedBox.getChildren().add(tile.node);
            }
        } else {
            unassignedBox.getChildren().remove(tile.node);
        }
    }

    private void removeExpired(long sid, long token) {
        if (closed || !Long.valueOf(token).equals(missingSince.get(sid))) return;
        Device device = devices.get(sid);
        if (device != null && !device.online()) removeDevice(sid);
    }

    private void removeDevice(long sid) {
        Device device = devices.get(sid);
        if (device == null) return;
        Slot slot = device.slot();
        if (slot != null) slot.group().release(device);
        devices.remove(sid);
        missingSince.remove(sid);
        ChangeListener<Slot> listener = slotListeners.remove(sid);
        if (listener != null) device.slotProperty().removeListener(listener);
        DeviceTile tile = looseTiles.remove(sid);
        if (tile != null) {
            unassignedBox.getChildren().remove(tile.node);
            tile.dispose();
        }
    }

    private void updateOccupancy(OccupancyScan scan) {
        if (closed) return;
        Map<String, Set<String>> current = scan == null ? Map.of() : scan.macs();
        for (Group group: groups) for (Slot slot: group.slots()) {
            Device occupant = slot.occupant();
            Set<String> observed = current.getOrDefault(slot.ipv4(), Set.of());
            String observedMac = observed.size() == 1 ? observed.iterator().next() : "";
            slot.observedMac(observedMac);
            Occupancy state;
            if (scan == null || !scan.known()) state = Occupancy.UNKNOWN;
            else if (slot.ipv4().equals(localV4)) state = Occupancy.OWN;
            else if (observed.isEmpty()) state = Occupancy.FREE_NO_EVIDENCE;
            else if (occupant != null && observed.size() == 1 && observedMac.equalsIgnoreCase(occupant.mac()))
                state = Occupancy.OWN;
            else state = Occupancy.OCCUPIED;
            slot.occupancy(state);
        }
    }

    private OccupancyScan scanOccupancy() {
        if (lanIfIndex <= 0 || !Iphlp.available()) return new OccupancyScan(false, Map.of());
        byte[] probe = {0};
        try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(localV4, 0))) {
            for (String address: occupancyTargets) {
                if (closed || Thread.currentThread().isInterrupted()) break;
                socket.send(new DatagramPacket(probe, probe.length,
                        new InetSocketAddress(address, Settings.NEXUS_PORT)));
                Thread.sleep(15);
            }
            Map<String, Set<String>> observed = new LinkedHashMap<>();
            for (int sample = 0; sample < 3; sample++) {
                Thread.sleep(sample == 0 ? 250 : 300);
                Iphlp.NeighborSnapshot neighbors = Iphlp.neighborSnapshot();
                if (!neighbors.ok()) return new OccupancyScan(false, Map.of());
                for (Iphlp.Neighbor neighbor: neighbors.neighbors()) {
                    if (neighbor.ifIndex() != lanIfIndex || neighbor.ip().indexOf(':') >= 0) continue;
                    observed.computeIfAbsent(neighbor.ip(), ignored -> new HashSet<>()).add(neighbor.mac());
                }
            }
            return new OccupancyScan(true, observed);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "Nexus occupancy probe could not complete", e);
        }
        return new OccupancyScan(false, Map.of());
    }

    private record OccupancyScan(boolean known, Map<String, Set<String>> macs) {}

    private void refreshOccupancyTargets() {
        List<String> targets = new ArrayList<>();
        for (Group group: groups) for (Slot slot: group.slots()) targets.add(slot.ipv4());
        occupancyTargets = List.copyOf(targets);
    }

    private void saveAssignments() {
        Dispatch current = dispatch;
        if (current == null) return;
        try {
            current.assign(List.copyOf(devices.values()), dns(dnsV4), dns(dnsV6), gatewayV4, delegatedPrefix);
        } catch (IllegalArgumentException e) {
            dispatchStatus.setText(e.getMessage());
        }
    }

    private void acceptDelivery(Delivery delivery) {
        if (closed || dispatch == null) return;
        dispatch.delivered(delivery);
        if (!delivery.ok()) return;
        Device device = devices.get(delivery.sid());
        Assignment assignment = dispatch.assignments().get(delivery.sid());
        if (device == null || assignment == null) return;
        String staged = delivery.request() == Type.ASSIGN ? assignment.summary() : device.stagedSummary();
        String applied = switch (delivery.request()) {
            case APPLY -> "Aplicada" + (delivery.detail().isBlank() ? "" : " · " + delivery.detail());
            case REVERT -> "";
            default -> device.appliedSummary();
        };
        device.update(device.host(), device.assignedName(), device.ipv4(), device.mac(), device.online(), true,
                device.hasHelper(), localHost, staged, applied, device.lastSeen());
    }

    private void dispatchChanged(Status status) {
        if (!Platform.isFxApplicationThread()) {
            Platform.runLater(() -> dispatchChanged(status));
            return;
        }
        dispatchStatus.setText(status.detail());
        boolean busy = status.state() == Dispatch.State.ASSIGNING || status.state() == Dispatch.State.APPLYING
                || status.state() == Dispatch.State.REVERTING;
        if (busy && (saveButton.isFocused() || applyButton.isFocused())) root.requestFocus();
        saveButton.setDisable(busy || dispatch == null);
        applyButton.setDisable(!status.canApply());
    }

    private void acceptRelease(Region target) {
        target.setOnDragOver(e -> {
            Device device = dragged(e.getDragboard());
            if (device != null && device.slot() != null) e.acceptTransferModes(TransferMode.MOVE);
            e.consume();
        });
        target.setOnDragEntered(e -> {
            if (dragged(e.getDragboard()) != null) target.getStyleClass().add("nx-drag-over");
        });
        target.setOnDragExited(e -> target.getStyleClass().remove("nx-drag-over"));
        target.setOnDragDropped(e -> {
            Device device = dragged(e.getDragboard());
            boolean done = device != null && device.slot() != null && device.slot().group().release(device);
            if (device != null) CrashReporter.breadcrumb("Nexus drag release sid=" + device.sid() + " done=" + done);
            e.setDropCompleted(done);
            target.getStyleClass().remove("nx-drag-over");
            e.consume();
        });
    }

    private Device dragged(Dragboard dragboard) {
        if (dragboard == null || !dragboard.hasString() || !dragboard.getString().startsWith(DRAG_PREFIX)) return null;
        try {
            return devices.get(Long.parseLong(dragboard.getString().substring(DRAG_PREFIX.length())));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void beginDrag(Node node, Device device) {
        node.setCursor(Cursor.MOVE);
        node.setOnDragDetected(e -> {
            CrashReporter.breadcrumb("Nexus drag detected sid=" + device.sid());
            Dragboard board = node.startDragAndDrop(TransferMode.MOVE);
            ClipboardContent content = new ClipboardContent();
            content.putString(DRAG_PREFIX + device.sid());
            board.setContent(content);
            CrashReporter.breadcrumb("Nexus drag content ready sid=" + device.sid());
            e.consume();
        });
        node.setOnDragDone(e -> CrashReporter.breadcrumb("Nexus drag completed sid=" + device.sid()
                + " mode=" + e.getTransferMode()));
    }

    private Group parseGroup(String name, String text) {
        String value = text == null ? "" : text.trim();
        int dot = value.lastIndexOf('.'), dash = value.lastIndexOf('-');
        if (dot <= 0 || dash <= dot + 1 || dash == value.length() - 1)
            throw new IllegalArgumentException("Rango IPv4 inválido; usa A.B.C.lo-hi");
        try {
            int lo = Integer.parseInt(value.substring(dot + 1, dash));
            int hi = Integer.parseInt(value.substring(dash + 1));
            String title = name == null || name.isBlank() ? "Grupo " + (groups.size() + 1) : name.trim();
            return new Group(title, value.substring(0, dot), lo, hi);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Rango IPv4 inválido; usa A.B.C.lo-hi");
        }
    }

    private void initialDns(List<String> servers) {
        List<String> v4 = new ArrayList<>(2), v6 = new ArrayList<>(2);
        if (servers != null) for (String server: servers) {
            InetAddress address = IpTools.parseIp(server);
            if (address instanceof Inet4Address && v4.size() < 2) v4.add(server);
            else if (address instanceof Inet6Address && v6.size() < 2) v6.add(server);
        }
        if (!v4.isEmpty() && dnsV4[0].getText().isBlank() && dnsV4[1].getText().isBlank()) fill(dnsV4, v4);
        if (!v6.isEmpty() && dnsV6[0].getText().isBlank() && dnsV6[1].getText().isBlank()) fill(dnsV6, v6);
    }

    private Button preset(String name, String v41, String v42, String v61, String v62) {
        Button button = action(name, I_GLOBE, false);
        button.getStyleClass().add("nx-btn-sm");
        button.setOnAction(e -> {
            dnsV4[0].setText(v41);
            dnsV4[1].setText(v42);
            dnsV6[0].setText(v61);
            dnsV6[1].setText(v62);
        });
        return button;
    }

    private HBox sectionHead(String glyph, String title, String subtitle) {
        VBox labels = new VBox(2, styled(title, "nx-card-title"), styled(subtitle, "nx-sub"));
        HBox head = new HBox(10, iconChip(glyph), labels);
        head.setAlignment(Pos.CENTER_LEFT);
        return head;
    }

    private static TextField dnsField(String prompt) {
        TextField field = new TextField();
        field.setPromptText(prompt);
        field.getStyleClass().add("nx-mono");
        return field;
    }

    private static Button action(String text, String glyph, boolean accent) {
        Button button = new Button(text);
        button.setGraphic(icon(glyph, 13, accent ? Fluent.INK : TEXT));
        button.getStyleClass().add("nx-btn");
        if (accent) button.getStyleClass().add("nx-btn-accent");
        return button;
    }

    private static List<String> dns(TextField[] fields) {
        List<String> out = new ArrayList<>(2);
        for (TextField field: fields) if (!field.getText().isBlank()) out.add(field.getText().trim());
        return out;
    }

    private static void fill(TextField[] fields, List<String> values) {
        for (int i = 0; i < fields.length; i++) fields[i].setText(i < values.size() ? values.get(i) : "");
    }

    private static Local local() {
        SystemInfo.Facts facts = SystemInfo.facts();
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        String mac = primary == null ? "" : primary.mac();
        boolean helper = Privilege.elevated() || HelperPipe.available();
        return new Local(facts, new Identity(facts.hostName(), facts.localV4(), mac, helper));
    }

    /** Detiene el barrido y libera el socket UDP; es seguro llamarlo mas de una vez. */
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        scheduler.shutdownNow();
        Orchestrator current = orchestrator;
        orchestrator = null;
        if (current != null) current.close();
    }

    private record Local(SystemInfo.Facts facts, Identity identity) {}

    private final class DeviceTile {
        private final Device device;
        private final VBox node;
        private final TextField name = new TextField();
        private final Label host = styled("", "nx-sub");
        private final Label ipv4 = mono("", Fluent.SCALE_TAG, N400);
        private final Label online = styled("", "nx-micro");
        private final Label helper = styled("", "nx-micro");
        private final Label applied = styled("", "nx-micro");
        private final Button revert = action("Revertir", I_REFRESH, false);
        private final ChangeListener<Boolean> onlineListener;

        private DeviceTile(Device device) {
            this.device = device;
            name.textProperty().bindBidirectional(device.assignedNameProperty());
            name.setPromptText("Nombre asignado");
            name.getStyleClass().add("nx-nexus-name");
            host.textProperty().bind(device.hostProperty());
            ipv4.textProperty().bind(device.ipv4Property());
            online.textProperty().bind(Bindings.when(device.onlineProperty()).then("En línea").otherwise("Sin conexión"));
            helper.textProperty().bind(Bindings.when(device.hasHelperProperty()).then("Helper disponible")
                    .otherwise("Sin helper"));
            host.getStyleClass().add("nx-nexus-device-host");
            ipv4.getStyleClass().add("nx-nexus-device-ip");
            online.getStyleClass().add("nx-nexus-device-state");
            helper.getStyleClass().add("nx-nexus-device-helper");
            FlowPane facts = new FlowPane(8, 4, host, ipv4, online, helper);
            facts.setAlignment(Pos.CENTER_LEFT);
            facts.getStyleClass().add("nx-nexus-device-facts");
            applied.textProperty().bind(device.appliedSummaryProperty());
            revert.disableProperty().bind(device.appliedSummaryProperty().isEmpty().or(device.onlineProperty().not()));
            revert.setOnAction(e -> {
                Dispatch current = dispatch;
                if (current != null) current.revert(device.sid());
            });
            HBox appliedRow = new HBox(8, applied, hgrow(), revert);
            appliedRow.setAlignment(Pos.CENTER_LEFT);
            node = new VBox(4, name, facts, appliedRow);
            node.getStyleClass().add("nx-nexus-device");
            node.pseudoClassStateChanged(OFFLINE, !device.online());
            onlineListener = (property, oldValue, value) -> node.pseudoClassStateChanged(OFFLINE, !value);
            device.onlineProperty().addListener(onlineListener);
            beginDrag(node, device);
        }

        private void dispose() {
            name.textProperty().unbindBidirectional(device.assignedNameProperty());
            host.textProperty().unbind();
            ipv4.textProperty().unbind();
            online.textProperty().unbind();
            helper.textProperty().unbind();
            applied.textProperty().unbind();
            revert.disableProperty().unbind();
            device.onlineProperty().removeListener(onlineListener);
        }
    }

    private final class SlotPane {
        private final Slot slot;
        private final VBox node = new VBox(6);
        private final VBox occupant = new VBox();
        private final Label ipv6 = mono("", Fluent.SCALE_TAG, N500);
        private final Label empty = styled("", "nx-sub");
        private final Label occupied = styled("", "nx-nexus-occupied");
        private final ChangeListener<Device> occupantListener;
        private final ChangeListener<Occupancy> occupiedListener;
        private DeviceTile tile;

        private SlotPane(Slot slot) {
            this.slot = slot;
            Label v4 = mono(slot.ipv4(), Fluent.SCALE_VALUE, TEXT);
            refreshAddresses();
            ipv6.setWrapText(true);
            ipv6.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(ipv6, Priority.ALWAYS);
            HBox addresses = new HBox(10, v4, ipv6, occupied);
            addresses.setAlignment(Pos.CENTER_LEFT);
            addresses.getStyleClass().add("nx-nexus-slot-addresses");
            node.getStyleClass().add("nx-nexus-slot");
            node.getChildren().addAll(addresses, occupant);
            occupantListener = (property, oldValue, value) -> render(value);
            occupiedListener = (property, oldValue, value) -> external(value);
            slot.occupantProperty().addListener(occupantListener);
            slot.occupancyProperty().addListener(occupiedListener);
            render(slot.occupant());
            external(slot.occupancy());
            accept();
        }

        private void render(Device device) {
            occupant.getChildren().clear();
            if (device == null) {
                empty.setText(occupancyText(slot.occupancy()));
                occupant.getChildren().add(empty);
                tile = null;
            } else {
                tile = looseTiles.get(device.sid());
                if (tile == null) return;
                unassignedBox.getChildren().remove(tile.node);
                occupant.getChildren().add(tile.node);
            }
        }

        private void external(Occupancy value) {
            node.pseudoClassStateChanged(EXTERNAL, value == Occupancy.OCCUPIED);
            occupied.setText(switch (value) {
                case OCCUPIED -> "OCUPADO";
                case OWN -> "PROPIO";
                case UNKNOWN -> "SIN VERIFICAR";
                case FREE_NO_EVIDENCE -> "";
            });
            if (slot.occupant() == null) empty.setText(occupancyText(value));
        }

        private String occupancyText(Occupancy value) {
            return switch (value) {
                case OCCUPIED -> "Dirección ocupada fuera de Nexus";
                case OWN -> slot.ipv4().equals(localV4) ? "Dirección local del orquestador" : "Cliente Nexus observado";
                case UNKNOWN -> "Sin verificar · puedes preparar el slot, no despacharlo";
                case FREE_NO_EVIDENCE -> "Sin respuesta observada · suelta aquí un dispositivo";
            };
        }

        private void refreshAddresses() {
            String text = "LL " + slot.linkLocal();
            if (!delegatedPrefix.isBlank()) text += " · GUA " + slot.gua(delegatedPrefix);
            else text += " · GUA no disponible";
            ipv6.setText(text);
        }

        private void accept() {
            node.setOnDragOver(e -> {
                Device device = dragged(e.getDragboard());
                boolean own = device != null && slot.occupancy() == Occupancy.OWN
                        && slot.observedMac().equalsIgnoreCase(device.mac());
                boolean placeable = slot.occupancy() == Occupancy.UNKNOWN
                        || slot.occupancy() == Occupancy.FREE_NO_EVIDENCE || slot.occupant() == device || own;
                if (device != null && placeable)
                    e.acceptTransferModes(TransferMode.MOVE);
                e.consume();
            });
            node.setOnDragEntered(e -> {
                if (dragged(e.getDragboard()) != null) node.getStyleClass().add("nx-drag-over");
            });
            node.setOnDragExited(e -> node.getStyleClass().remove("nx-drag-over"));
            node.setOnDragDropped(e -> {
                Device device = dragged(e.getDragboard());
                boolean done = device != null && slot.group().assign(device, slot);
                if (device != null) CrashReporter.breadcrumb("Nexus drag drop sid=" + device.sid() + " slot="
                        + slot.ipv4() + " occupancy=" + slot.occupancy() + " done=" + done);
                if (!done && device != null) dispatchStatus.setText("El slot está ocupado por otro equipo");
                e.setDropCompleted(done);
                node.getStyleClass().remove("nx-drag-over");
                e.consume();
            });
        }

        private void dispose() {
            slot.occupantProperty().removeListener(occupantListener);
            slot.occupancyProperty().removeListener(occupiedListener);
        }
    }
}
