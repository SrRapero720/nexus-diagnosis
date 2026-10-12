package mx.nexus.diagnosis.ui.screens;

import mx.nexus.diagnosis.component.LocalLoad;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import mx.nexus.diagnosis.orchestrator.Orchestrator;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import mx.nexus.diagnosis.ui.components.FxmlView;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Slider;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.util.StringConverter;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.BooleanSupplier;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.ui.components.Components.*;
import static mx.nexus.diagnosis.NexusDiagnosis.SMOKE;

public final class LoadTestScreen implements AutoCloseable {
    private final FxmlView view = new FxmlView("/ui/screens/load-test.fxml");
    private final VBox root = view.root(), events = view.node("events");
    private final Table devices = DeviceTable.table(true).vertical(340);
    private final Button saturate = view.node("saturate");
    private final Label status = view.node("status"), coverage = view.node("coverage"), intensity = view.node("intensity");
    private final ComboBox<LocalLoad.Plan> adapters = new ComboBox<>();
    private final Slider level = new Slider(0, 3, 0);
    private final LocalLoad load = new LocalLoad();
    private final NetworkDiagnosis diagnosis;
    private final Orchestrator orchestrator;
    private final DeviceTable.Actions actions;
    private final Consumer<Computer> listener = this::observed;
    // TAREA PESADA ESENCIAL: SIGUE CORRIENDO MIENTRAS LA HERRAMIENTA SUSPENDE EL RESTO DEL DIAGNOSTICO
    private final Orchestrator.Task monitor;
    private final ExecutorService probes = Threads.fanout(8);
    private final Map<Ip, PingProbe.Result> measurements = new ConcurrentHashMap<>();
    private volatile List<Device> known = List.of();
    private volatile LocalLoad.Plan selected;
    private volatile long generation;
    private volatile boolean closed;
    private Future<?> discovery;
    private long discoveredAt, renderedRevision;
    private int pingOffset;
    private volatile LocalLoad.Progress lastProgress;

    public LoadTestScreen(NetworkDiagnosis diagnosis, Orchestrator orchestrator, DeviceTable.Actions actions, Runnable onExit) {
        this(diagnosis, orchestrator, actions, onExit, !SMOKE);
    }

    LoadTestScreen(NetworkDiagnosis diagnosis, Orchestrator orchestrator, DeviceTable.Actions actions, Runnable onExit, boolean start) {
        this.diagnosis = diagnosis;
        this.orchestrator = orchestrator;
        monitor = orchestrator.task("load monitor", Orchestrator.Impact.HEAVY, 0, () -> 2000, run -> refresh());
        this.actions = new DeviceTable.Actions() {
            public void portal(String connection, Device device, String url) { if (actions != null) actions.portal(connection, device, url); }
            public void wake(String connection, Device device) { if (actions != null) actions.wake(connection, device); }
            public void scan(String connection, Device device) { if (actions != null) actions.scan(connection, device); }
            public void ping(String connection, Device device, Ip address) {
                LocalLoad.Plan plan = selected;
                long epoch = generation;
                if (plan == null || closed) return;
                known.stream().filter(item -> item.ip().same(device.ip())).findFirst().ifPresent(item ->
                        probes.submit(() -> { measure(item, plan, epoch, address); Platform.runLater(() -> { if (!closed && epoch == generation) render(known); }); }));
            }
        };
        root.getChildren().addFirst(toolbar(styled("Herramientas NeXus · Saturador de red", "nx-toolbar-title"),
                iconButton(I_BACK, "Volver al diagnóstico", () -> { close(); onExit.run(); })));
        card(view.node("loadCard"), I_SPEED, "Saturador de red", null, null);
        view.<VBox>node("devicesCard").getChildren().add(devices.node());
        card(view.node("devicesCard"), I_DEVICES, "Dispositivos de la red local", coverage, null);
        card(view.node("eventsCard"), I_STREAM, "Sucesos de la prueba · últimos 100", null, null);
        level.setMajorTickUnit(1);
        level.setMinorTickCount(0);
        level.setSnapToTicks(true);
        level.setShowTickLabels(true);
        level.setShowTickMarks(true);
        level.setMaxWidth(480);
        level.setId("load-level");
        level.getStyleClass().add("nx-load-level");
        level.setLabelFormatter(new StringConverter<>() {
            public String toString(Double value) { return level((int) Math.round(value)).label(); }
            public Double fromString(String value) { return 0d; }
        });
        level.valueProperty().addListener((observable, previous, current) -> {
            LocalLoad.Level chosen = level((int) Math.round(current.doubleValue()));
            if (chosen != load.level()) event("Intensidad: " + chosen);
            load.level(chosen);
            intensity.setText(chosen.toString());
        });
        intensity.setText(load.level().toString());
        view.<StackPane>node("levelHost").getChildren().add(level);
        adapters.setMaxWidth(Double.MAX_VALUE);
        adapters.setPromptText("Adaptador y subred local");
        adapters.setId("load-adapter");
        adapters.setOnAction(event -> select(adapters.getValue()));
        view.<StackPane>node("adapterHost").getChildren().add(adapters);
        saturate.setDisable(true);
        saturate.setOnAction(event -> toggle());
        diagnosis.listen(listener);
        render(List.of());
        if (start) monitor.restart();
    }

    public Node node() { return root; }

    public Map<String, Object> state() {
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("running", load.running()); state.put("level", load.level().name());
        state.put("bytesPerSecond", load.level().bytesPerSecond());
        state.put("plan", selected); state.put("progress", lastProgress);
        return state;
    }

    public void control(String action, String guid, LocalLoad.Level intensity) {
        if (closed) throw new IllegalStateException("Load view is closed");
        switch (action) {
            case "start" -> {
                if (load.running()) throw new IllegalStateException("Local load is already running");
                LocalLoad.Plan plan = LocalLoad.plans(LocalLoad.capture()).stream()
                        .filter(candidate -> candidate.guid().equalsIgnoreCase(guid)).findFirst()
                        .orElseThrow(() -> new IllegalArgumentException("No eligible physical on-link adapter with this GUID"));
                select(plan);
                level.setValue(intensity.ordinal());
                toggle();
                if (!load.running()) throw new IllegalStateException("Local load could not start");
            }
            case "level" -> level.setValue(intensity.ordinal());
            case "stop" -> { if (load.running()) toggle(); }
            default -> throw new IllegalArgumentException("Unknown load action");
        }
    }

    private void select(LocalLoad.Plan plan) {
        if (plan == null || plan.equals(selected)) return;
        load.stop();
        selected = plan;
        generation++;
        measurements.clear();
        discoveredAt = 0;
        if (discovery != null) discovery.cancel(true);
        accept(diagnosis.snapshot());
        status.setText("Lista para enviar al broadcast " + plan.broadcast() + " de " + plan.adapter());
        event("Enlace seleccionado: " + plan);
        saturate.setDisable(false);
    }

    private void observed(Computer snapshot) {
        Platform.runLater(() -> { if (!closed && snapshot.revision() >= renderedRevision) accept(snapshot); });
    }

    private void accept(Computer snapshot) {
        LocalLoad.Plan plan = selected;
        renderedRevision = snapshot.revision();
        known = plan == null ? List.of() : snapshot.adapters().stream().filter(adapter -> adapter.adapter().ifIndex() == plan.interfaceIndex())
                .flatMap(adapter -> adapter.networks().stream()).filter(network -> network.kind().local())
                .flatMap(network -> network.devices().stream()).filter(device -> plan.prefix().contains(device.ip())).distinct().toList();
        render(known);
    }

    private void toggle() {
        if (load.running()) {
            load.stop();
            saturate.setDisable(true);
            status.setText("Deteniendo…");
            return;
        }
        LocalLoad.Plan plan = selected;
        if (plan == null) return;
        long epoch = generation;
        adapters.setDisable(true);
        saturate.setText("Detener");
        event("Inicio de carga continua · " + load.level());
        try {
            load.start(plan, level((int) Math.round(level.getValue())), progress -> {
                lastProgress = progress;
                Platform.runLater(() -> {
                if (!closed && generation == epoch) status.setText(progress.detail() + " · " + progress.packets() + " paquetes · "
                        + String.format(Locale.ROOT, "%.0f s · %.1f KiB/s efectivos", progress.seconds(),
                        progress.seconds() > 0 ? progress.bytes() / 1024d / progress.seconds() : 0));
                });
            }).whenComplete((result, failure) -> Platform.runLater(() -> {
                if (result != null) lastProgress = result;
                if (closed || generation != epoch) return;
                saturate.setText("Saturar");
                saturate.setDisable(false);
                adapters.setDisable(false);
                String detail = failure == null ? result.detail() + " · " + result.packets() + " paquetes · " + result.bytes() / 1024 + " KiB"
                        : "No se pudo completar la prueba local";
                status.setText(detail);
                event(detail);
            }));
        } catch (RuntimeException changed) {
            saturate.setText("Saturar");
            adapters.setDisable(false);
            status.setText("El enlace cambió; vuelve a seleccionar el adaptador.");
            event(status.getText());
        }
    }

    private static LocalLoad.Level level(int value) { return LocalLoad.Level.values()[Math.max(0, Math.min(3, value))]; }

    private void refresh() {
        if (closed) return;
        try {
            List<LocalLoad.Plan> available = LocalLoad.plans(LocalLoad.capture());
            LocalLoad.Plan plan = selected;
            boolean removed = plan != null && !available.contains(plan);
            if (removed) load.stop();
            Platform.runLater(() -> {
                if (closed) return;
                if (removed && selected == plan) {
                    selected = null;
                    generation++;
                    if (discovery != null) discovery.cancel(true);
                    known = List.of();
                    measurements.clear();
                    render(known);
                    saturate.setText("Saturar");
                    saturate.setDisable(true);
                    adapters.setDisable(false);
                    event("Enlace perdido o configuración modificada; carga detenida.");
                }
                if (!adapters.getItems().equals(available) && !load.running()) {
                    adapters.getItems().setAll(available);
                    adapters.setValue(available.contains(plan) ? plan : available.isEmpty() ? null : available.getFirst());
                }
                if (available.isEmpty()) {
                    saturate.setDisable(true);
                    status.setText("No hay una subred IPv4 privada activa en Ethernet o Wi-Fi.");
                }
            });
            if (plan == null || !available.contains(plan)) return;
            long epoch = generation;
            if ((discovery == null || discovery.isDone()) && System.nanoTime() - discoveredAt > TimeUnit.SECONDS.toNanos(15)) {
                discoveredAt = System.nanoTime();
                discovery = orchestrator.run("load discovery", () -> {
                    BooleanSupplier current = () -> !closed && epoch == generation && !Thread.currentThread().isInterrupted();
                    try {
                        diagnosis.refreshLocal(plan.interfaceIndex(), current);
                        var facts = LocalLoad.capture();
                        for (var subnet: diagnosis.frame().nodes()) if (subnet.interfaceIndex() == plan.interfaceIndex() && subnet.kind().local())
                            diagnosis.enrich(subnet, facts, probes, Threads.light(), LAN.enrichBudgetSec * 1000L, current, ignored -> {});
                    } catch (RuntimeException failure) {
                        Platform.runLater(() -> { if (!closed && epoch == generation) event("Inventario parcial; se conservan las observaciones previas."); });
                    }
                });
            }
            List<Device> batch = known;
            List<Future<?>> tasks = new ArrayList<>();
            for (int i = 0; i < Math.min(64, batch.size()); i++) {
                Device device = batch.get((pingOffset + i) % batch.size());
                tasks.add(probes.submit(() -> measure(device, plan, epoch, device.ip())));
            }
            pingOffset = batch.isEmpty() ? 0 : (pingOffset + Math.min(64, batch.size())) % batch.size();
            try {
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                for (Future<?> task: tasks) task.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            } finally { for (Future<?> task: tasks) if (!task.isDone()) task.cancel(true); }
            Platform.runLater(() -> { if (!closed && generation == epoch) render(known); });
        } catch (Exception failure) {
            if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
        }
    }

    private void measure(Device device, LocalLoad.Plan plan, long epoch, Ip address) {
        if (closed || generation != epoch || address == null || !plan.prefix().contains(device.ip())) return;
        PingProbe.Result result;
        if (address.v6()) result = PingProbe.measure(address.text(), plan.interfaceIndex(), 400);
        else {
            // EL ECO IPV4 SALE DEL MISMO ORIGEN E INTERFAZ QUE LA CARGA, NO DE LA RUTA PREFERIDA DE WINDOWS
            IcmpEcho.Reply reply = Diagnostics.echo(plan.interfaceIndex(), plan.source().inet(), address.inet(), 128, 400);
            result = new PingProbe.Result(address, reply.reached() ? reply.ms() : -1, reply.sent(), IcmpEcho.available());
        }
        if (closed || generation != epoch) return;
        PingProbe.Result previous = measurements.put(device.ip(), result);
        if (previous != null && (previous.rtt() < 0) != (result.rtt() < 0))
            Platform.runLater(() -> { if (!closed && generation == epoch) event(device.ip() + (result.rtt() < 0 ? " dejó de responder al ping" : " vuelve a responder al ping")); });
    }

    void render(List<Device> rows) {
        List<Node> content = new ArrayList<>();
        for (Device device: rows) {
            PingProbe.Result ping = measurements.get(device.ip());
            String latency = ping == null ? "Pendiente" : ping.rtt() < 0 ? "Sin eco" : String.format(Locale.ROOT, "%.1f ms", ping.rtt());
            String connection = selected == null ? "" : "lan:" + selected.interfaceIndex() + ':' + selected.prefix();
            content.add(DeviceTable.compact(device, connection, latency, actions));
        }
        if (rows.isEmpty()) content.add(hint("Buscando dispositivos en el enlace seleccionado…"));
        devices.rows().getChildren().setAll(content);
        coverage.setText(rows.size() + (rows.size() == 1 ? " dispositivo" : " dispositivos")
                + " · inventario compartido con Inicio · ping rotativo de hasta 64 dispositivos por ronda");
    }

    private void event(String detail) {
        Label row = styled(LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")) + " · " + detail, "nx-sub");
        row.setWrapText(true);
        events.getChildren().addFirst(row);
        if (events.getChildren().size() > 100) events.getChildren().removeLast();
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        generation++;
        diagnosis.unlisten(listener);
        load.close();
        if (discovery != null) discovery.cancel(true);
        monitor.close();
        probes.shutdownNow();
    }
}
