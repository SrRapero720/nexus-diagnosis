package com.nexus.diagnosis.ui.screens;

import com.nexus.diagnosis.boot.CrashReporter;
import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.nexus.*;
import com.nexus.diagnosis.nexus.Dispatch.Status;
import com.nexus.diagnosis.nexus.NexusProtocol.Type;
import com.nexus.diagnosis.nexus.NexusTransport.Delivery;
import com.nexus.diagnosis.nexus.NexusTransport.Identity;
import com.nexus.diagnosis.nexus.NexusTransport.Orchestrator;
import com.nexus.diagnosis.nexus.NexusTransport.Remote;
import com.nexus.diagnosis.nexus.Slot.Occupancy;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.ui.components.Components;
import com.nexus.diagnosis.ui.components.DnsEditor;
import com.nexus.diagnosis.ui.components.FxmlView;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.Privilege;
import java.io.IOException;
import java.util.*;
import java.util.concurrent.*;
import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.beans.value.ChangeListener;
import javafx.css.PseudoClass;
import javafx.scene.control.*;
import javafx.scene.Cursor;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.Dragboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.*;
import javafx.scene.Node;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.ui.components.Components.*;

// EDITOR AUTORITARIO DE ASIGNACIONES NEXUS CON MODELOS PERSISTENTES Y TRANSPORTE UDP AUTOMATICO.
public final class NexusOrchestratorScreen implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(NexusOrchestratorScreen.class.getSimpleName());
    private static final PseudoClass OFFLINE = PseudoClass.getPseudoClass("offline");
    private static final PseudoClass EXTERNAL = PseudoClass.getPseudoClass("external");
    private static final long OFFLINE_GRACE_MS = 12_000, OCCUPANCY_SCAN_S = 30;
    private static final String DRAG_PREFIX = "nexus-device:";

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
    private final Label serviceStatus;
    private final VBox groupsBox;
    private final VBox unassignedBox;
    private final Label delegated;
    private final Label dispatchStatus;
    private final Label groupBase;
    private final Tooltip serviceTooltip = Components.tooltip("Preparando el servicio Nexus");
    private final CheckBox temporaryIpv6All;
    private final DnsEditor dnsEditor = new DnsEditor(List.of(), List.of());
    private final TextField groupRange;
    private final Button saveButton = iconButton(I_SAVE, "Guardar asignaciones", () -> {});
    private final Button applyButton = iconButton(I_NETWORK, "Aplicar en clientes", () -> {});
    private final Button addGroupButton = button("Crear grupo", I_ADD, false);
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
    private String localHost = "", localV4 = "", gatewayV4 = "", delegatedPrefix = "", subnetBase = "";
    private int lanIfIndex;
    private volatile List<String> occupancyTargets = List.of();
    private volatile Set<String> reservedV4 = Set.of();
    private boolean networkRefreshRunning, occupancyRescanRequested;
    private int connectedClients, pendingOccupancyScans;
    private long networkGeneration, assignedNetworkGeneration = -1;
    private NetworkKey assignedNetwork;
    private volatile boolean closed;
    private int bodyColumns;
    private boolean dnsEdited;

    // CONSTRUYE LA VISTA E INICIA INMEDIATAMENTE EL ORQUESTADOR EN LA LAN.
    public NexusOrchestratorScreen(Runnable onExit) {
        this.onExit = onExit == null ? () -> {} : onExit;
        FxmlView view = new FxmlView("/ui/screens/nexus-orchestrator.fxml");
        root = view.root();
        header = view.node("header");
        bodyGrid = view.node("bodyGrid");
        bodyScroll = view.node("bodyScroll");
        headerTitle = view.node("headerTitle");
        headerService = view.node("headerService");
        headerActions = view.node("headerActions");
        serviceIcon = view.node("serviceIcon");
        serviceName = view.node("serviceName");
        serviceStatus = view.node("serviceStatus");
        groupsBox = view.node("groupsBox");
        unassignedBox = view.node("unassignedBox");
        delegated = view.node("delegated");
        dispatchStatus = view.node("dispatchStatus");
        groupBase = view.node("groupBase");
        temporaryIpv6All = view.node("temporaryIpv6All");
        groupRange = view.node("groupRange");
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
        // CUERPO: DNS, FORMULARIO Y GRUPOS
        VBox unassignedCard = view.node("unassignedCard");
        acceptRelease(unassignedCard);
        VBox dnsCard = view.node("dnsCard");
        VBox groupForm = view.node("groupForm");
        view.<StackPane>node("dnsCardIcon").getChildren().add(icon(I_GLOBE, 24, ACCENT_300));
        view.<StackPane>node("groupFormIcon").getChildren().add(icon(I_ADD, 24, ACCENT_300));
        view.<StackPane>node("unassignedCardIcon").getChildren().add(icon(I_DEVICES, 24, ACCENT_300));
        dnsSection(view);
        groupForm(view);
        applyButton.setDisable(true);
        saveButton.setDisable(true);
        saveButton.setOnAction(e -> saveAssignments());
        applyButton.setOnAction(e -> applyAssignments());

        reflowBody(bodyGrid, dnsCard, groupForm, unassignedCard, groupsBox, 0);
        bodyScroll.viewportBoundsProperty().addListener((property, oldBounds, bounds) ->
                reflowBody(bodyGrid, dnsCard, groupForm, unassignedCard, groupsBox, bounds.getWidth()));
    }

    private void reflowBody(GridPane body, Node dns, Node groupForm, Node unassigned, Node groups,
                                   double width) {
        int columns = width >= 980 ? 2 : 1;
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
        body.add(dns, 0, 0);
        body.add(groupForm, columns == 2 ? 1 : 0, columns == 2 ? 0 : 1);
        int detailsRow = columns == 2 ? 1 : 2;
        body.add(unassigned, 0, detailsRow, columns, 1);
        body.add(groups, 0, detailsRow + 1, columns, 1);
        for (Node section: List.of(dns, groupForm, unassigned, groups)) {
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
        Tooltip.install(service, serviceTooltip);
        HBox actions = headerActions;
        actions.getChildren().setAll(saveButton, applyButton, leave);

        GridPane bar = header;
        GridPane.setHgrow(title, Priority.ALWAYS);
        GridPane.setHgrow(actions, Priority.ALWAYS);
        responsiveHeader(bar, titleText, serviceName);
    }

    private void dnsSection(FxmlView view) {
        temporaryIpv6All.setTooltip(Components.tooltip("Activa IPv6 temporal en todos los dispositivos y bloquea sus controles individuales."));
        temporaryIpv6All.selectedProperty().addListener((property, oldValue, value) -> {
            for (DeviceTile tile: looseTiles.values()) tile.refreshTemporaryIpv6();
            for (SlotPane pane: slotPanes.values()) pane.refreshAddresses();
            invalidatePreparedAssignments();
        });
        view.<VBox>node("dnsControls").getChildren().setAll(dnsEditor.node());
        dnsEditor.onChange(() -> {
            dnsEdited = true;
            invalidatePreparedAssignments();
        });
    }

    private void groupForm(FxmlView view) {
        TextField name = view.node("groupName");
        groupRange.setTextFormatter(new TextFormatter<>(change -> change.getControlNewText()
                .matches("\\d{0,3}(?:-\\d{0,3})?") ? change : null));
        Label error = view.node("groupError");
        view.<HBox>node("groupActions").getChildren().add(addGroupButton);
        addGroupButton.setId("nexus-add-group");
        addGroupButton.setDisable(true);
        addGroupButton.setOnAction(e -> {
            networkRefreshRunning = true;
            updateActionButtons();
            try {
                scheduler.execute(() -> {
                    AdapterFacts.Snapshot captured;
                    try {
                        captured = stableNetwork();
                    } catch (RuntimeException ex) {
                        LOGGER.warn(IT, "Could not refresh the local network before creating a Nexus group", ex);
                        Platform.runLater(() -> {
                            if (closed) return;
                            networkRefreshRunning = false;
                            error.setText("No se pudo actualizar la red local");
                            updateActionButtons();
                        });
                        return;
                    }
                    if (captured == null) {
                        Platform.runLater(() -> {
                            if (closed) return;
                            networkRefreshRunning = false;
                            error.setText("La red local está cambiando; inténtalo otra vez");
                            updateActionButtons();
                        });
                        return;
                    }
                    Platform.runLater(() -> {
                        if (closed) return;
                        try {
                            refreshNetworkContext(captured);
                            Group group = parseGroup(name.getText(), groupRange.getText());
                            for (Group existing: groups) {
                                if (existing.base().equals(group.base()) && existing.lo() <= group.hi()
                                        && group.lo() <= existing.hi())
                                    throw new IllegalArgumentException("El rango se solapa con " + existing.name());
                            }
                            addGroup(group);
                            name.clear();
                            groupRange.clear();
                            error.setText("");
                        } catch (IllegalArgumentException ex) {
                            error.setText(ex.getMessage());
                        } finally {
                            networkRefreshRunning = false;
                            updateActionButtons();
                        }
                    });
                });
            } catch (RejectedExecutionException ex) {
                networkRefreshRunning = false;
                error.setText("No se pudo actualizar la red local");
                updateActionButtons();
            }
        });
    }

    private void addGroup(Group group) {
        groups.add(group);
        FxmlView view = new FxmlView("/ui/components/nexus-group.fxml");
        TextField name = view.node("name");
        name.textProperty().bindBidirectional(group.nameProperty());
        view.<Label>node("range").setText(group.base() + '.' + group.lo() + '-' + group.hi());
        view.<StackPane>node("icon").getChildren().add(icon(I_DEVICES, 24, ACCENT_300));
        Button remove = iconButton(I_DELETE, "Eliminar grupo", () -> {});
        view.<HBox>node("actions").getChildren().add(remove);
        VBox rows = view.node("rows");
        for (Slot slot: group.slots()) {
            if (reservedV4.contains(slot.ipv4())) slot.occupancy(Occupancy.OCCUPIED);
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
        VBox node = view.root();
        groupNodes.put(group, node);
        groupsBox.getChildren().add(node);
        refreshOccupancyTargets();
        requestOccupancyScan();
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
                    @Override
                    public void registryChanged(List<Remote> remotes) {
                        Platform.runLater(() -> updateRegistry(remotes));
                    }

                    @Override
                    public void delivered(Delivery delivery) {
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
        refreshNetworkContext(local.adapters());
        connectedClients = started.devices().size();
        updateServiceStatus();
        AdapterFacts.Nic active = local.adapters().primary();
        if (!dnsEdited && active != null) dnsEditor.setValues(active.dnsV4(), active.dnsV6());
        dispatch = new Dispatch(started, this::dispatchChanged);
        updateActionButtons();
        try {
            scheduler.scheduleAtFixedRate(() -> {
                if (closed) return;
                AdapterFacts.Snapshot captured;
                try {
                    captured = AdapterFacts.capture();
                } catch (RuntimeException exception) {
                    LOGGER.warn(IT, "Could not refresh the Nexus network", exception);
                    Platform.runLater(() -> { if (!closed) dnsEditor.stopMeasurement(); });
                    return;
                }
                Platform.runLater(() -> {
                    if (closed) return;
                    boolean unchanged = refreshNetworkContext(captured);
                    if (!unchanged) {
                        invalidatePreparedAssignments();
                        invalidateOccupancy();
                    }
                    else if (networkReady()) requestOccupancyScan();
                    updateActionButtons();
                });
            }, 0, OCCUPANCY_SCAN_S, TimeUnit.SECONDS);
        } catch (RejectedExecutionException ex) {
            if (!closed) LOGGER.warn(IT, "Could not schedule Nexus occupancy scans", ex);
        }
    }

    private boolean refreshNetworkContext(AdapterFacts.Snapshot adapters) {
        AdapterFacts.Nic active = adapters == null ? null : adapters.primary();
        if (active == null || !active.up() || active.unicastV4().isEmpty() || active.gatewayV4() == null
                || active.gatewayV4().isBlank()) {
            dnsEditor.stopMeasurement();
            boolean unchanged = lanIfIndex <= 0 && localV4.isBlank() && gatewayV4.isBlank()
                    && delegatedPrefix.isBlank() && subnetBase.isBlank() && reservedV4.isEmpty();
            if (!unchanged) networkGeneration++;
            lanIfIndex = 0;
            localV4 = "";
            gatewayV4 = "";
            delegatedPrefix = "";
            subnetBase = "";
            reservedV4 = Set.of();
            groupBase.setText("Sin red");
            groupRange.setDisable(true);
            temporaryIpv6All.setSelected(false);
            temporaryIpv6All.setDisable(true);
            delegated.setText("Sin prefijo delegado · GUA no disponible");
            serviceTooltip.setText("Red local no disponible");
            for (DeviceTile tile: looseTiles.values()) tile.refreshTemporaryIpv6();
            for (SlotPane pane: slotPanes.values()) pane.refreshAddresses();
            updateServiceStatus();
            return unchanged;
        }

        dnsEditor.measure(active, Settings.get().pingTimeoutMs);
        String address = active.unicastV4().getFirst().ip();
        for (var candidate: active.unicastV4())
            if (candidate.ip().equals(localV4)) {
                address = candidate.ip();
                break;
            }
        String gateway = active.gatewayV4();
        String prefix = active.guaPrefix();
        Set<String> reserved = new HashSet<>();
        for (var localAddress: active.unicastV4()) reserved.add(localAddress.ip());
        reserved.add(gateway);
        String base = IpTools.block24(gateway);
        if (IpTools.v4Int(gateway) < 0 || base.split("\\.", -1).length != 3) base = "";

        boolean unchanged = lanIfIndex == active.ifIndex() && localV4.equals(address)
                && gatewayV4.equals(gateway) && delegatedPrefix.equals(prefix) && reservedV4.equals(reserved);
        if (!unchanged) networkGeneration++;
        lanIfIndex = active.ifIndex();
        localV4 = address;
        gatewayV4 = gateway;
        delegatedPrefix = prefix;
        subnetBase = base;
        reservedV4 = Set.copyOf(reserved);
        groupBase.setText(base.isBlank() ? "Sin red" : base + '.');
        groupRange.setDisable(base.isBlank());
        temporaryIpv6All.setDisable(prefix.isBlank());
        if (prefix.isBlank()) temporaryIpv6All.setSelected(false);
        delegated.setText(prefix.isBlank() ? "Sin prefijo delegado · GUA no disponible"
                : "Prefijo delegado actual: " + prefix);
        serviceTooltip.setText((localHost.isBlank() ? "Host local" : localHost) + " · " + address
                + "\nLAN de confianza · sin autenticación");
        for (DeviceTile tile: looseTiles.values()) tile.refreshTemporaryIpv6();
        for (SlotPane pane: slotPanes.values()) pane.refreshAddresses();
        updateServiceStatus();
        return unchanged;
    }

    private static AdapterFacts.Snapshot stableNetwork() {
        AdapterFacts.Snapshot first = AdapterFacts.capture();
        AdapterFacts.Snapshot second = AdapterFacts.capture();
        return networkKey(first).equals(networkKey(second)) ? second : null;
    }

    private static NetworkKey networkKey(AdapterFacts.Snapshot adapters) {
        AdapterFacts.Nic active = adapters == null ? null : adapters.primary();
        if (active == null) return new NetworkKey("", 0, Set.of(), "", "");
        Set<String> addresses = new HashSet<>();
        for (var address: active.unicastV4()) addresses.add(address.ip());
        return new NetworkKey(active.guid() == null ? "" : active.guid(), active.ifIndex(), addresses,
                active.gatewayV4() == null ? "" : active.gatewayV4(), active.guaPrefix());
    }

    private boolean networkReady() {
        return lanIfIndex > 0 && !localV4.isBlank() && !gatewayV4.isBlank() && !subnetBase.isBlank();
    }

    private void updateServiceStatus() {
        if (!networkReady()) {
            serviceStatus.setText("Red local no disponible");
            return;
        }
        serviceStatus.setText("Activo · " + connectedClients + (connectedClients == 1 ? " cliente" : " clientes"));
    }

    private void updateActionButtons() {
        boolean waiting = networkRefreshRunning || pendingOccupancyScans > 0;
        addGroupButton.setDisable(waiting || !networkReady());
        groupRange.setDisable(waiting || !networkReady());
        saveButton.setDisable(waiting || !networkReady() || dispatch == null || !dispatch.canAssign());
        applyButton.setDisable(waiting || !networkReady() || dispatch == null || !dispatch.status().canApply()
                || assignedNetwork == null || assignedNetworkGeneration != networkGeneration);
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
                try {
                    scheduler.schedule(() -> Platform.runLater(() -> removeExpired(sid, now)), OFFLINE_GRACE_MS,
                            TimeUnit.MILLISECONDS);
                } catch (RejectedExecutionException ex) {
                    if (!closed) LOGGER.warn(IT, "Could not schedule Nexus device expiration", ex);
                }
            }
        }
        connectedClients = remotes.size();
        updateServiceStatus();
    }

    private void attach(Device device) {
        DeviceTile tile = new DeviceTile(device);
        looseTiles.put(device.sid(), tile);
        ChangeListener<Slot> listener = (property, oldSlot, newSlot) -> {
            ensureLoose(device);
            invalidatePreparedAssignments();
        };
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
        if (closed || scan == null || scan.generation() != networkGeneration) return;
        for (Group group: groups)
            for (Slot slot: group.slots()) {
                Iphlp.NeighborResolution resolution = scan.resolutions().get(slot.ipv4());
                if (resolution == null) continue;
                Device occupant = slot.occupant();
                String observedMac = resolution.mac();
                slot.observedMac(observedMac);
                Occupancy state;
                if (!slot.group().base().equals(subnetBase) || reservedV4.contains(slot.ipv4()))
                    state = Occupancy.OCCUPIED;
                else if (!resolution.checked()) state = Occupancy.UNKNOWN;
                else if (observedMac.isBlank()) state = Occupancy.FREE_NO_EVIDENCE;
                else if (occupant != null && observedMac.equalsIgnoreCase(occupant.mac()))
                    state = Occupancy.OWN;
                else state = Occupancy.OCCUPIED;
                slot.occupancy(state);
            }
    }

    private OccupancyScan scanOccupancy(long generation, int interfaceIndex, List<String> targets) {
        Map<String, Iphlp.NeighborResolution> resolutions = new LinkedHashMap<>();
        if (interfaceIndex <= 0 || !Iphlp.available()) {
            for (String target: targets) resolutions.put(target, new Iphlp.NeighborResolution(false, "", -1));
            return new OccupancyScan(generation, resolutions);
        }
        List<Callable<Map.Entry<String, Iphlp.NeighborResolution>>> probes = new ArrayList<>(targets.size());
        for (String target: targets)
            probes.add(() -> Map.entry(target, Iphlp.resolveNeighbor(interfaceIndex, target)));
        try {
            List<Future<Map.Entry<String, Iphlp.NeighborResolution>>> results = ThreadTool.sweep().invokeAll(probes);
            for (Future<Map.Entry<String, Iphlp.NeighborResolution>> result: results) {
                try {
                    Map.Entry<String, Iphlp.NeighborResolution> entry = result.get();
                    resolutions.put(entry.getKey(), entry.getValue());
                } catch (ExecutionException e) {
                    LOGGER.debug(IT, "Nexus occupancy probe failed", e.getCause());
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        for (String target: targets) resolutions.putIfAbsent(target, new Iphlp.NeighborResolution(false, "", -1));
        return new OccupancyScan(generation, resolutions);
    }

    private static OccupancyScan unknownScan(long generation, List<String> targets) {
        Map<String, Iphlp.NeighborResolution> resolutions = new LinkedHashMap<>();
        for (String target: targets) resolutions.put(target, new Iphlp.NeighborResolution(false, "", -1));
        return new OccupancyScan(generation, resolutions);
    }

    private void refreshOccupancyTargets() {
        List<String> targets = new ArrayList<>();
        for (Group group: groups) for (Slot slot : group.slots()) targets.add(slot.ipv4());
        occupancyTargets = List.copyOf(targets);
    }

    private void requestOccupancyScan() {
        if (closed || orchestrator == null) return;
        if (pendingOccupancyScans > 0) {
            occupancyRescanRequested = true;
            return;
        }
        long generation = networkGeneration;
        int interfaceIndex = lanIfIndex;
        List<String> targets = occupancyTargets;
        pendingOccupancyScans++;
        updateActionButtons();
        try {
            scheduler.execute(() -> {
                OccupancyScan scan;
                try {
                    scan = scanOccupancy(generation, interfaceIndex, targets);
                } catch (RuntimeException ex) {
                    LOGGER.warn(IT, "Nexus occupancy scan failed", ex);
                    scan = unknownScan(generation, targets);
                }
                OccupancyScan completed = scan;
                Platform.runLater(() -> {
                    pendingOccupancyScans = Math.max(0, pendingOccupancyScans - 1);
                    if (!closed && completed.generation() == networkGeneration) updateOccupancy(completed);
                    if (closed) return;
                    boolean rescan = occupancyRescanRequested;
                    occupancyRescanRequested = false;
                    if (rescan) requestOccupancyScan();
                    else updateActionButtons();
                });
            });
        } catch (RejectedExecutionException ex) {
            pendingOccupancyScans = Math.max(0, pendingOccupancyScans - 1);
            occupancyRescanRequested = false;
            updateActionButtons();
        }
    }

    private void saveAssignments() {
        Dispatch current = dispatch;
        if (current == null) return;
        networkRefreshRunning = true;
        dispatchStatus.setText("Actualizando la red local…");
        updateActionButtons();
        try {
            scheduler.execute(() -> {
                AdapterFacts.Snapshot captured;
                try {
                    captured = stableNetwork();
                } catch (RuntimeException ex) {
                    LOGGER.warn(IT, "Could not refresh the local network before saving Nexus assignments", ex);
                    Platform.runLater(() -> {
                        if (closed) return;
                        networkRefreshRunning = false;
                        dispatchStatus.setText("No se pudo actualizar la red local");
                        updateActionButtons();
                    });
                    return;
                }
                if (captured == null) {
                    Platform.runLater(() -> {
                        if (closed) return;
                        networkRefreshRunning = false;
                        dispatchStatus.setText("La red local está cambiando; inténtalo otra vez");
                        updateActionButtons();
                    });
                    return;
                }
                Platform.runLater(() -> finishSave(current, captured));
            });
        } catch (RejectedExecutionException ex) {
            networkRefreshRunning = false;
            dispatchStatus.setText("No se pudo actualizar la red local");
            updateActionButtons();
        }
    }

    private void applyAssignments() {
        Dispatch current = dispatch;
        if (current == null || !current.status().canApply() || assignedNetwork == null
                || assignedNetworkGeneration != networkGeneration) return;
        NetworkKey expected = assignedNetwork;
        networkRefreshRunning = true;
        dispatchStatus.setText("Verificando la red local…");
        updateActionButtons();
        try {
            scheduler.execute(() -> {
                AdapterFacts.Snapshot captured;
                try {
                    captured = stableNetwork();
                } catch (RuntimeException ex) {
                    LOGGER.warn(IT, "Could not refresh the local network before applying Nexus assignments", ex);
                    Platform.runLater(() -> {
                        if (closed) return;
                        networkRefreshRunning = false;
                        dispatchStatus.setText("No se pudo verificar la red local");
                        updateActionButtons();
                    });
                    return;
                }
                if (captured == null) {
                    Platform.runLater(() -> {
                        if (closed) return;
                        networkRefreshRunning = false;
                        dispatchStatus.setText("La red local está cambiando; inténtalo otra vez");
                        updateActionButtons();
                    });
                    return;
                }
                if (!expected.equals(networkKey(captured))) {
                    Platform.runLater(() -> {
                        if (closed) return;
                        refreshNetworkContext(captured);
                        networkRefreshRunning = false;
                        dispatchStatus.setText("La red local cambió; guarda las asignaciones otra vez");
                        invalidateOccupancy();
                        updateActionButtons();
                    });
                    return;
                }
                if (closed) return;
                boolean applied = current.apply();
                Platform.runLater(() -> {
                    if (closed) return;
                    networkRefreshRunning = false;
                    if (!applied) dispatchStatus.setText(current.status().detail());
                    updateActionButtons();
                });
            });
        } catch (RejectedExecutionException ex) {
            networkRefreshRunning = false;
            dispatchStatus.setText("No se pudo verificar la red local");
            updateActionButtons();
        }
    }

    private void finishSave(Dispatch current, AdapterFacts.Snapshot captured) {
        if (closed) return;
        boolean unchanged = refreshNetworkContext(captured);
        networkRefreshRunning = false;
        if (!unchanged || lanIfIndex <= 0 || gatewayV4.isBlank() || subnetBase.isBlank()) {
            dispatchStatus.setText(lanIfIndex <= 0 || gatewayV4.isBlank() || subnetBase.isBlank()
                    ? "La red local no está disponible"
                    : "La red local cambió; verificando otra vez");
            invalidateOccupancy();
            updateActionButtons();
            return;
        }
        for (Device device: devices.values()) {
            Slot slot = device.slot();
            if (slot != null && !slot.group().base().equals(subnetBase)) {
                dispatchStatus.setText("La subred cambió; elimina el grupo anterior y crea uno nuevo");
                updateActionButtons();
                return;
            }
        }
        assignedNetworkGeneration = -1;
        assignedNetwork = null;
        String problem = dnsEditor.problem();
        if (!problem.isBlank()) {
            dispatchStatus.setText(problem);
            updateActionButtons();
            return;
        }
        boolean automaticDns = dnsEditor.automatic().isSelected();
        try {
            boolean sent = current.assign(List.copyOf(devices.values()), automaticDns ? List.of() : dnsEditor.ipv4(),
                    automaticDns ? List.of() : dnsEditor.ipv6(), gatewayV4,
                    delegatedPrefix, temporaryIpv6All.isSelected());
            if (sent) {
                assignedNetworkGeneration = networkGeneration;
                assignedNetwork = networkKey(captured);
            }
        } catch (IllegalArgumentException e) {
            dispatchStatus.setText(e.getMessage());
        }
        updateActionButtons();
    }

    private void invalidateOccupancy() {
        for (Group group: groups)
            for (Slot slot: group.slots()) {
                slot.observedMac("");
                slot.occupancy(subnetBase.isBlank() || slot.group().base().equals(subnetBase)
                        ? Occupancy.UNKNOWN : Occupancy.OCCUPIED);
            }
        if (networkReady()) requestOccupancyScan();
    }

    private void invalidatePreparedAssignments() {
        boolean prepared = assignedNetwork != null;
        assignedNetwork = null;
        assignedNetworkGeneration = -1;
        if (prepared && dispatch != null && dispatch.status().canApply())
            dispatchStatus.setText("La configuración cambió; guarda las asignaciones otra vez");
        updateActionButtons();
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
        boolean busy = status.state() == Dispatch.State.ASSIGNING || status.state() == Dispatch.State.APPLYING
                || status.state() == Dispatch.State.REVERTING;
        String detail = status.detail();
        if (!busy && dispatch != null && !dispatch.canAssign())
            detail += " · Revierte los clientes aplicados antes de guardar otro lote";
        dispatchStatus.setText(detail);
        if (busy && (saveButton.isFocused() || applyButton.isFocused())) root.requestFocus();
        updateActionButtons();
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
        int dash = value.indexOf('-');
        if (subnetBase.isBlank()) throw new IllegalArgumentException("La subred local aún no está disponible");
        if (dash <= 0 || dash == value.length() - 1 || value.indexOf('-', dash + 1) >= 0)
            throw new IllegalArgumentException("Rango IPv4 inválido; usa el formato 20-30");
        try {
            int lo = Integer.parseInt(value.substring(0, dash));
            int hi = Integer.parseInt(value.substring(dash + 1));
            String title = name == null || name.isBlank() ? "Grupo " + (groups.size() + 1) : name.trim();
            return new Group(title, subnetBase, lo, hi);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Rango IPv4 inválido; usa el formato 20-30");
        }
    }

    private static Local local() {
        SystemInfo.Facts facts = SystemInfo.facts();
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        AdapterFacts.Nic primary = adapters.primary();
        String mac = primary == null ? "" : primary.mac();
        boolean helper = Privilege.elevated() || HelperPipe.available();
        return new Local(new Identity(facts.hostName(), facts.localV4(), mac, helper), adapters);
    }

    // DETIENE EL BARRIDO Y LIBERA EL SOCKET UDP; ES SEGURO LLAMARLO MAS DE UNA VEZ.
    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        scheduler.shutdownNow();
        Orchestrator current = orchestrator;
        orchestrator = null;
        if (current != null) current.close();
        dnsEditor.close();
    }

    private record NetworkKey(String guid, int interfaceIndex, Set<String> ipv4, String gateway, String guaPrefix) {
        private NetworkKey {
            ipv4 = ipv4 == null ? Set.of() : Set.copyOf(ipv4);
            gateway = gateway == null ? "" : gateway;
            guaPrefix = guaPrefix == null ? "" : guaPrefix;
        }
    }

    private record OccupancyScan(long generation, Map<String, Iphlp.NeighborResolution> resolutions) {
        private OccupancyScan {
            resolutions = resolutions == null ? Map.of() : Map.copyOf(resolutions);
        }
    }

    private record Local(Identity identity, AdapterFacts.Snapshot adapters) {}

    private final class DeviceTile {
        private final Device device;
        private final VBox node;
        private final TextField name;
        private final Label host;
        private final Label ipv4;
        private final Label online;
        private final Label helper;
        private final Label applied;
        private final Button revert = button("Revertir", I_REFRESH, false);
        private final CheckBox temporaryIpv6;
        private final Tooltip temporaryIpv6Tooltip = Components.tooltip();
        private final ChangeListener<Boolean> onlineListener;
        private final ChangeListener<String> nameListener;

        private DeviceTile(Device device) {
            this.device = device;
            FxmlView view = new FxmlView("/ui/components/nexus-device.fxml");
            node = view.root();
            name = view.node("name");
            host = view.node("host");
            ipv4 = view.node("ipv4");
            online = view.node("online");
            helper = view.node("helper");
            applied = view.node("applied");
            temporaryIpv6 = view.node("temporaryIpv6");
            name.setTextFormatter(new TextFormatter<>(change ->
                    IpTools.validHostNameEdit(change.getControlNewText()) ? change : null));
            name.textProperty().bindBidirectional(device.assignedNameProperty());
            nameListener = (property, before, after) -> invalidatePreparedAssignments();
            name.textProperty().addListener(nameListener);
            temporaryIpv6.setTooltip(temporaryIpv6Tooltip);
            temporaryIpv6.setOnAction(event -> {
                device.temporaryIpv6(temporaryIpv6.isSelected());
                SlotPane pane = slotPanes.get(device.slot());
                if (pane != null) pane.refreshAddresses();
                invalidatePreparedAssignments();
            });
            refreshTemporaryIpv6();
            host.textProperty().bind(device.hostProperty());
            ipv4.textProperty().bind(device.ipv4Property());
            online.textProperty().bind(Bindings.when(device.onlineProperty()).then("En línea").otherwise("Sin conexión"));
            helper.textProperty().bind(Bindings.when(device.hasHelperProperty()).then("Asistente disponible")
                    .otherwise("Sin asistente"));
            badgeState(online, device.online() ? State.GOOD : State.AMBER);
            badgeState(helper, State.NEUTRAL);
            applied.textProperty().bind(device.appliedSummaryProperty());
            revert.disableProperty().bind(device.appliedSummaryProperty().isEmpty().or(device.onlineProperty().not()));
            revert.setOnAction(e -> {
                Dispatch current = dispatch;
                if (current != null) current.revert(device.sid());
            });
            view.<HBox>node("actions").getChildren().add(revert);
            node.pseudoClassStateChanged(OFFLINE, !device.online());
            onlineListener = (property, oldValue, value) -> {
                node.pseudoClassStateChanged(OFFLINE, !value);
                badgeState(online, value ? State.GOOD : State.AMBER);
            };
            device.onlineProperty().addListener(onlineListener);
            beginDrag(node, device);
        }

        private void refreshTemporaryIpv6() {
            boolean available = !delegatedPrefix.isBlank();
            boolean global = available && temporaryIpv6All.isSelected();
            temporaryIpv6.setSelected(available && (global || device.temporaryIpv6()));
            temporaryIpv6.setDisable(!available || global);
            temporaryIpv6Tooltip.setText(!available ? "No hay un prefijo IPv6 público delegado"
                    : global ? "Activada y bloqueada por el ajuste global"
                      : "Genera una GUA aleatoria para este dispositivo hasta reiniciar");
        }

        private void dispose() {
            name.textProperty().removeListener(nameListener);
            name.textProperty().unbindBidirectional(device.assignedNameProperty());
            host.textProperty().unbind();
            ipv4.textProperty().unbind();
            online.textProperty().unbind();
            helper.textProperty().unbind();
            applied.textProperty().unbind();
            revert.disableProperty().unbind();
            temporaryIpv6.setOnAction(null);
            device.onlineProperty().removeListener(onlineListener);
        }
    }

    private final class SlotPane {
        private final Slot slot;
        private final VBox node;
        private final VBox occupant;
        private final Label ipv6;
        private final Label occupied;
        private final Tooltip occupancyTooltip = Components.tooltip();
        private final ChangeListener<Device> occupantListener;
        private final ChangeListener<Occupancy> occupiedListener;
        private DeviceTile tile;

        private SlotPane(Slot slot) {
            this.slot = slot;
            FxmlView view = new FxmlView("/ui/components/nexus-slot.fxml");
            node = view.root();
            occupant = view.node("occupant");
            ipv6 = view.node("ipv6");
            occupied = view.node("occupied");
            view.<Label>node("ipv4").setText(slot.ipv4());
            occupied.setTooltip(occupancyTooltip);
            refreshAddresses();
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
                tile = null;
            } else {
                tile = looseTiles.get(device.sid());
                if (tile == null) return;
                unassignedBox.getChildren().remove(tile.node);
                occupant.getChildren().add(tile.node);
            }
            refreshAddresses();
            external(slot.occupancy());
        }

        private void external(Occupancy value) {
            Device device = slot.occupant();
            boolean nexusOwn = device != null && !slot.observedMac().isBlank()
                    && slot.observedMac().equalsIgnoreCase(device.mac());
            boolean blocked = value == Occupancy.OCCUPIED && !nexusOwn || value == Occupancy.OWN && !nexusOwn;
            node.pseudoClassStateChanged(EXTERNAL, blocked);
            occupied.setText(switch (value) {
                case UNKNOWN -> "SIN VERIFICAR";
                case FREE_NO_EVIDENCE -> "LIBRE";
                case OWN, OCCUPIED -> nexusOwn ? "LIBRE" : "BLOQUEADO";
            });
            badgeState(occupied, switch (value) {
                case UNKNOWN -> State.NEUTRAL;
                case FREE_NO_EVIDENCE -> State.GOOD;
                case OWN, OCCUPIED -> nexusOwn ? State.GOOD : State.AMBER;
            });
            String tip = switch (value) {
                case UNKNOWN -> "Verificación de disponibilidad en curso";
                case FREE_NO_EVIDENCE -> "Dirección disponible";
                case OWN, OCCUPIED -> nexusOwn ? "Dirección utilizada por este cliente Nexus"
                        : slot.ipv4().equals(gatewayV4) ? "Puerta de enlace de la red"
                          : reservedV4.contains(slot.ipv4()) ? "Dirección local del orquestador"
                            : !slot.group().base().equals(subnetBase) ? "El grupo pertenece a una subred anterior"
                              : "Bloqueado por un dispositivo que no está en modo Nexus";
            };
            occupancyTooltip.setText(tip);
        }

        private void refreshAddresses() {
            String text = "LL " + slot.linkLocal();
            Device device = slot.occupant();
            boolean temporary = temporaryIpv6All.isSelected() || device != null && device.temporaryIpv6();
            if (!delegatedPrefix.isBlank()) text += temporary
                    ? " · GUA temporal aleatoria" : " · GUA " + slot.gua(delegatedPrefix);
            else text += " · GUA no disponible";
            ipv6.setText(text);
        }

        private void accept() {
            node.setOnDragOver(e -> {
                Device device = dragged(e.getDragboard());
                if (placeable(device)) e.acceptTransferModes(TransferMode.MOVE);
                e.consume();
            });
            node.setOnDragEntered(e -> {
                if (placeable(dragged(e.getDragboard()))) node.getStyleClass().add("nx-drag-over");
            });
            node.setOnDragExited(e -> node.getStyleClass().remove("nx-drag-over"));
            node.setOnDragDropped(e -> {
                Device device = dragged(e.getDragboard());
                boolean done = device != null && slot.group().assign(device, slot);
                if (device != null) CrashReporter.breadcrumb("Nexus drag drop sid=" + device.sid() + " slot="
                        + slot.ipv4() + " occupancy=" + slot.occupancy() + " done=" + done);
                if (!done && device != null) dispatchStatus.setText("El slot aún no está libre");
                e.setDropCompleted(done);
                node.getStyleClass().remove("nx-drag-over");
                e.consume();
            });
        }

        private boolean placeable(Device device) {
            return device != null && (slot.occupancy() == Occupancy.FREE_NO_EVIDENCE
                    || slot.occupant() == device || !slot.observedMac().isBlank()
                    && slot.observedMac().equalsIgnoreCase(device.mac()));
        }

        private void dispose() {
            slot.occupantProperty().removeListener(occupantListener);
            slot.occupancyProperty().removeListener(occupiedListener);
        }
    }
}
