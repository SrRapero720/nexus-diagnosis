package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.config.DnsPreset;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.backend.NetConfig;
import mx.nexus.diagnosis.backend.PingProbe;
import mx.nexus.diagnosis.backend.Diagnostics;
import mx.nexus.diagnosis.backend.ThreadTool;
import mx.nexus.diagnosis.report.State;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.function.Function;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.Node;

import static mx.nexus.diagnosis.ui.components.Components.*;

// EDITOR COMPARTIDO DE DNS: CONSERVA PRIORIDAD POR FAMILIA Y MIDE ICMP SOLO COMO REFERENCIA.
public final class DnsEditor implements AutoCloseable {
    private final FxmlView view = new FxmlView("/ui/components/dns-editor.fxml");
    private final VBox node = view.root();
    private final GridPane presets = view.node("presets");
    private final VBox rows = view.node("rows");
    private final Node rowHeader = view.node("rowHeader");
    private final CheckBox automatic = view.node("automatic");
    private final Button add = iconButton(I_ADD, "Añadir una fila de DNS IPv4 e IPv6", () -> {});
    private final List<DnsRow> fields = new ArrayList<>();
    private final List<Label> latencies = new ArrayList<>();
    private final List<Future<?>> measurements = new ArrayList<>();
    private final ExecutorService probes = Executors.newFixedThreadPool(3, ThreadTool.daemon("nexus-dns-presets"));
    private volatile boolean closed;
    private volatile long measurementGeneration;
    private ProbeSource measuredSource;
    private Runnable onChange = () -> {};

    public DnsEditor(List<String> ipv4, List<String> ipv6) {
        // CUERPO: UN BORRADOR POR FAMILIA; LOS PRESETS NUNCA APLICAN LA CONFIGURACIÓN.
        rows.disableProperty().bind(automatic.selectedProperty());
        add.setId("ip-config-dns-add");
        view.<HBox>node("actions").getChildren().add(add);
        add.setOnAction(event -> {
            if (fields.size() >= NetConfig.MAX_DNS) return;
            addRow("", "");
            renderRows();
        });
        automatic.selectedProperty().addListener((observable, before, after) -> {
            add.setDisable(after || fields.size() >= NetConfig.MAX_DNS);
            onChange.run();
        });
        // CABECERA: LOS SEIS PROVEEDORES COMPARTEN DISEÑO Y MEDICIÓN.
        rebuildPresetColumns(3);
        presets.widthProperty().addListener((observable, before, after) -> {
            int columns = Math.max(1, Math.min(3, (int) ((after.doubleValue() + 8) / 208)));
            if (presets.getColumnConstraints().size() != columns) rebuildPresetColumns(columns);
        });
        for (DnsPreset preset: DnsPreset.values()) addPreset(preset);
        setValues(ipv4, ipv6);
    }

    public VBox node() { return node; }
    public GridPane presets() { return presets; }
    public VBox rows() { return rows; }
    public CheckBox automatic() { return automatic; }
    public Button addButton() { return add; }

    public void onChange(Runnable action) {
        onChange = Objects.requireNonNull(action);
    }

    public List<String> servers() {
        List<String> values = new ArrayList<>();
        for (DnsRow row: fields) if (!row.ipv4().getText().isBlank()) values.add(row.ipv4().getText().trim());
        for (DnsRow row: fields) if (!row.ipv6().getText().isBlank()) values.add(row.ipv6().getText().trim());
        return List.copyOf(values);
    }

    public List<String> ipv4() {
        List<String> values = new ArrayList<>();
        for (DnsRow row: fields) if (!row.ipv4().getText().isBlank()) values.add(row.ipv4().getText().trim());
        return List.copyOf(values);
    }

    public List<String> ipv6() {
        List<String> values = new ArrayList<>();
        for (DnsRow row: fields) if (!row.ipv6().getText().isBlank()) values.add(row.ipv6().getText().trim());
        return List.copyOf(values);
    }

    public void setValues(List<String> ipv4, List<String> ipv6) {
        fields.clear();
        int count = Math.max(1, Math.max(ipv4 == null ? 0 : ipv4.size(), ipv6 == null ? 0 : ipv6.size()));
        for (int row = 0; row < count; row++) addRow(value(ipv4, row), value(ipv6, row));
        automatic.setSelected((ipv4 == null || ipv4.isEmpty()) && (ipv6 == null || ipv6.isEmpty()));
        renderRows();
    }

    public String problem() {
        if (automatic.isSelected()) return "";
        if (servers().isEmpty()) return "Agrega al menos un servidor DNS o selecciona DNS automático.";
        if (servers().size() > NetConfig.MAX_DNS)
            return "Puedes configurar hasta " + NetConfig.MAX_DNS + " servidores DNS en total.";
        Set<InetAddress> seen = new HashSet<>();
        for (DnsRow row: fields) for (TextField field : List.of(row.ipv4(), row.ipv6())) {
            String value = field.getText().trim();
            if (value.isEmpty()) continue;
            boolean v6 = field == row.ipv6();
            InetAddress ip = v6 || IpTools.isV4Literal(value) ? IpTools.parseIp(value) : null;
            if (ip == null || ip instanceof Inet6Address != v6)
                return "DNS IPv" + (v6 ? "6" : "4") + " inválido: " + value;
            if (ip.isAnyLocalAddress() || ip.isMulticastAddress() || "255.255.255.255".equals(value))
                return "El servidor DNS debe ser una dirección unicast: " + value;
            if (!seen.add(ip)) return "El servidor DNS está repetido: " + value;
        }
        return "";
    }

    // MIDE CONTRA EL PRIMER SERVIDOR DE CADA FAMILIA SEGÚN LA FUENTE SELECCIONADA POR EL LLAMADOR.
    public void measure(AdapterFacts.Nic nic, int timeout) {
        if (nic == null) {
            stopMeasurement();
            return;
        }
        ProbeSource source = new ProbeSource(nic.guid(), nic.up(), timeout, nic.gatewayV4(), nic.gatewayV6(),
                nic.unicastV4().stream().filter(address -> !address.duplicate()).map(IphlpUnicast::ip).toList(),
                nic.unicastV6().stream().filter(address -> !address.duplicate() && IpTools.isGlobalV6(address.ip()))
                        .map(IphlpUnicast::ip).toList());
        if (source.equals(measuredSource)) return;
        measure(preset -> measurePreset(preset, nic, timeout));
        measuredSource = source;
    }

    public synchronized void measure(Function<DnsPreset, PingProbe.Result> probe) {
        if (closed) return;
        stopMeasurement();
        long generation = measurementGeneration;
        for (Label latency: latencies) latency.setText("Midiendo…");
        for (DnsPreset preset: DnsPreset.values()) measurements.add(probes.submit(() -> {
            if (closed || generation != measurementGeneration) return;
            PingProbe.Result measured;
            try {
                measured = probe.apply(preset);
            } catch (RuntimeException | LinkageError error) {
                measured = new PingProbe.Result("", -1, false, false);
            }
            PingProbe.Result result = measured;
            if (closed || generation != measurementGeneration || Thread.currentThread().isInterrupted()) return;
            Platform.runLater(() -> {
                if (closed || generation != measurementGeneration) return;
                Label latency = latencies.get(preset.ordinal());
                boolean available = result != null && result.icmp() && result.sent();
                double millis = available && Double.isFinite(result.rtt()) ? result.rtt() : -1;
                State state = millis < 0 ? State.NEUTRAL : millis <= 50 ? State.GOOD : millis <= 150 ? State.AMBER : State.BAD;
                latency.setText(!available ? "No disponible" : millis < 0 ? "Sin respuesta" : Math.round(millis) + " ms");
                badgeState(latency, state);
                latency.getTooltip().setText((available ? "Ping ICMP a " + result.address() : "Ping ICMP no disponible en este adaptador")
                        + ". No mide la resolución DNS; algunos servidores no responden al eco.");
            });
        }));
    }

    public void select(DnsPreset preset) {
        setValues(preset.ipv4(), preset.ipv6());
    }

    public synchronized void stopMeasurement() {
        measuredSource = null;
        measurementGeneration++;
        for (Future<?> measurement: measurements) measurement.cancel(true);
        measurements.clear();
        for (Label latency: latencies) {
            latency.setText("Sin medir");
            badgeState(latency, State.NEUTRAL);
            latency.getTooltip().setText("Ping ICMP sin medir; no mide la resolución DNS.");
        }
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        measurementGeneration++;
        for (Future<?> measurement: measurements) measurement.cancel(true);
        measurements.clear();
        probes.shutdownNow();
    }

    private void addPreset(DnsPreset preset) {
        String id = "ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT);
        Label latency = styled("Sin medir", "nx-state-badge");
        latency.setId(id + "-ping");
        latency.setTooltip(tooltip("Ping ICMP sin medir; no mide la resolución DNS."));
        badgeState(latency, State.NEUTRAL);
        latencies.add(latency);
        Button choice = button(preset.label(), null, latency, false);
        HBox line = (HBox) choice.getGraphic();
        Label name = (Label) line.getChildren().getFirst();
        name.getStyleClass().add("nx-dns-preset-name");
        name.setMinWidth(Region.USE_PREF_SIZE);
        name.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(name, Priority.ALWAYS);
        line.setAlignment(Pos.CENTER_LEFT);
        line.setMinWidth(0);
        choice.getStyleClass().add("nx-dns-preset");
        choice.setId(id);
        choice.setAccessibleText(preset.label());
        choice.setMinWidth(0);
        choice.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
        line.prefWidthProperty().bind(Bindings.createDoubleBinding(() -> Math.max(0,
                choice.getWidth() - choice.getInsets().getLeft() - choice.getInsets().getRight()),
                choice.widthProperty(), choice.insetsProperty()));
        choice.setTooltip(Components.tooltip(preset.description() + "\nIPv4: " + String.join(", ", preset.ipv4())
                + "\nIPv6: " + String.join(", ", preset.ipv6()) + "\nUsa este preajuste para rellenar las filas DNS."));
        choice.setOnAction(event -> select(preset));
        presets.add(choice, preset.ordinal() % 3, preset.ordinal() / 3);
    }

    private void addRow(String ipv4, String ipv6) {
        FxmlView rowView = new FxmlView("/ui/components/dns-row.fxml");
        TextField v4 = rowView.node("ipv4"), v6 = rowView.node("ipv6");
        v4.setText(ipv4);
        v6.setText(ipv6);
        v4.textProperty().addListener((observable, before, after) -> onChange.run());
        v6.textProperty().addListener((observable, before, after) -> onChange.run());
        Button remove = iconButton(I_DELETE, "Eliminar esta fila DNS", () -> {});
        remove.setMinSize(32, 32);
        remove.setPrefSize(32, 32);
        remove.setMaxSize(32, 32);
        rowView.<StackPane>node("remove").getChildren().add(remove);
        DnsRow row = new DnsRow(rowView.root(), v4, v6);
        remove.setOnAction(event -> {
            if (fields.size() == 1) {
                v4.clear();
                v6.clear();
            } else fields.remove(row);
            renderRows();
        });
        fields.add(row);
    }

    private void renderRows() {
        List<Node> content = new ArrayList<>();
        content.add(rowHeader);
        for (int index = 0; index < fields.size(); index++) {
            DnsRow row = fields.get(index);
            row.ipv4().setId("ip-config-dns-v4-" + index);
            row.ipv6().setId("ip-config-dns-v6-" + index);
            row.ipv4().setAccessibleText("DNS IPv4 " + (index + 1));
            row.ipv6().setAccessibleText("DNS IPv6 " + (index + 1));
            content.add(row.node());
        }
        rows.getChildren().setAll(content);
        add.setDisable(automatic.isSelected() || fields.size() >= NetConfig.MAX_DNS);
        onChange.run();
    }

    private void rebuildPresetColumns(int columns) {
        presets.getColumnConstraints().clear();
        for (int column = 0; column < columns; column++) {
            ColumnConstraints size = new ColumnConstraints();
            size.setPercentWidth(100.0 / columns);
            size.setFillWidth(true);
            presets.getColumnConstraints().add(size);
        }
        for (int index = 0; index < presets.getChildren().size(); index++) {
            GridPane.setColumnIndex(presets.getChildren().get(index), index % columns);
            GridPane.setRowIndex(presets.getChildren().get(index), index / columns);
        }
    }

    private static String value(List<String> values, int index) {
        return values != null && index < values.size() ? values.get(index) : "";
    }

    private static PingProbe.Result measurePreset(DnsPreset preset, AdapterFacts.Nic nic, int timeout) {
        if (!nic.up() || !IcmpEcho.available()) return new PingProbe.Result("", -1, false, false);
        InetAddress source = null;
        String destination = "";
        for (IphlpUnicast address: nic.unicastV4()) {
            if (address.duplicate()) continue;
            source = IpTools.parseIp(address.ip());
            if (source instanceof Inet4Address) {
                destination = preset.ipv4().getFirst();
                break;
            }
        }
        if (destination.isEmpty()) for (IphlpUnicast address: nic.unicastV6()) {
            if (address.duplicate() || !IpTools.isGlobalV6(address.ip())) continue;
            source = IpTools.parseIp(address.ip());
            destination = preset.ipv6().getFirst();
            break;
        }
        if (destination.isEmpty()) return new PingProbe.Result("", -1, false, false);
        IcmpEcho.Reply reply = Diagnostics.echo(nic.ifIndex(), source, IpTools.parseIp(destination), 128, timeout);
        return new PingProbe.Result(destination, reply.reached() ? reply.ms() : -1, true, true);
    }

    // TIPOS DE FILAS Y FUENTE DE MEDICIÓN
    private record DnsRow(HBox node, TextField ipv4, TextField ipv6) {}
    private record ProbeSource(String guid, boolean up, int timeout, String gatewayV4, String gatewayV6,
                               List<String> ipv4, List<String> ipv6) {}
}
