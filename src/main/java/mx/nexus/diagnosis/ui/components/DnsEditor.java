package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.data.Adapter;
import java.util.ArrayList;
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

/** Editor compartido de DNS que conserva la prioridad por familia y mide ICMP solo como referencia. */
public final class DnsEditor implements AutoCloseable {
    private final FxmlView view = new FxmlView("/ui/components/dns-editor.fxml");
    private final VBox node = view.root();
    private final GridPane presets = view.node("presets");
    private final VBox rows = view.node("rows");
    private final Node rowHeader = view.node("rowHeader");
    private final ToggleSwitch automatic = view.node("automatic");
    private final Button add = iconButton(I_ADD, "Añadir fila", () -> {});
    private final List<DnsRow> fields = new ArrayList<>();
    private final List<Label> latencies = new ArrayList<>();
    private final List<Future<?>> measurements = new ArrayList<>();
    // CUPO DE TRES ECOS SOBRE EL ABANICO COMPARTIDO. CERRAR EL EDITOR CANCELA LOS PENDIENTES
    private final ExecutorService probes = Threads.fanout(3);
    private volatile boolean closed;
    private volatile long measurementGeneration;
    private ProbeSource measuredSource;
    private Runnable onChange = () -> {};

    /** Crea el editor con los servidores IPv4 e IPv6 iniciales. */
    public DnsEditor(List<Ip> ipv4, List<Ip> ipv6) {
        // CUERPO: UN BORRADOR POR FAMILIA. LOS PRESETS NUNCA APLICAN LA CONFIGURACIÓN.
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
        // CABECERA: LOS SEIS PROVEEDORES COMPARTEN DISEÑO Y MEDICIÓN. CADA BOTÓN NECESITA UNOS 208 px
        for (Dns preset: Dns.PRESETS) addPreset(preset);
        ResponsiveGrid grid = new ResponsiveGrid(presets, presets.getChildren().toArray(Node[]::new))
                .layout(616, 3).layout(408, 2).layout(0, 1);
        grid.reflow(616);
        presets.widthProperty().addListener((observable, before, after) -> grid.reflow(after.doubleValue()));
        values(ipv4, ipv6);
    }

    /** Devuelve el nodo raíz del editor. */
    public VBox node() { return node; }
    /** Devuelve la rejilla de presets. */
    public GridPane presets() { return presets; }
    /** Devuelve el contenedor de filas de servidores. */
    public VBox rows() { return rows; }
    /** Devuelve el interruptor de modo automático. */
    public ToggleSwitch automatic() { return automatic; }
    /** Devuelve el botón de agregar servidor. */
    public Button addButton() { return add; }

    /** Registra la acción que se ejecuta al cambiar el contenido. */
    public void onChange(Runnable action) {
        onChange = Objects.requireNonNull(action);
    }

    /** Devuelve los servidores escritos con IPv4 antes que IPv6 y omite el texto que no es IP, que reporta problem(). */
    public List<Ip> servers() {
        List<Ip> values = new ArrayList<>();
        for (DnsRow row: fields) if (Ip.parse(row.ipv4().getText()) instanceof Ip ip) values.add(ip);
        for (DnsRow row: fields) if (Ip.parse(row.ipv6().getText()) instanceof Ip ip) values.add(ip);
        return List.copyOf(values);
    }

    /** Reemplaza los servidores por los valores indicados. */
    public void values(List<Ip> ipv4, List<Ip> ipv6) {
        fields.clear();
        int count = Math.max(1, Math.max(ipv4 == null ? 0 : ipv4.size(), ipv6 == null ? 0 : ipv6.size()));
        for (int row = 0; row < count; row++) addRow(value(ipv4, row), value(ipv6, row));
        automatic.setSelected((ipv4 == null || ipv4.isEmpty()) && (ipv6 == null || ipv6.isEmpty()));
        renderRows();
    }

    /** Devuelve el problema de validación actual o null si no hay. */
    public String problem() {
        if (automatic.isSelected()) return "";
        int written = 0;
        for (DnsRow row: fields) written += (row.ipv4().getText().isBlank() ? 0 : 1) + (row.ipv6().getText().isBlank() ? 0 : 1);
        if (written == 0) return "Agrega al menos un servidor DNS o selecciona DNS automático.";
        if (written > NetConfig.MAX_DNS)
            return "Puedes configurar hasta " + NetConfig.MAX_DNS + " servidores DNS en total.";
        Set<Ip> seen = new HashSet<>();
        for (DnsRow row: fields) for (TextField field: List.of(row.ipv4(), row.ipv6())) {
            String value = field.getText().trim();
            if (value.isEmpty()) continue;
            boolean v6 = field == row.ipv6();
            Ip ip = Ip.parse(value);
            if (ip == null || ip.v6() != v6)
                return "DNS IPv" + (v6 ? "6" : "4") + " inválido: " + value;
            if (ip.scope() == Ip.Scope.UNSPECIFIED || ip.scope() == Ip.Scope.MULTICAST || ip.equals(Ip.BROADCAST))
                return "El servidor DNS debe ser una dirección unicast: " + value;
            if (!seen.add(ip.identity())) return "El servidor DNS está repetido: " + value;
        }
        return "";
    }

    /** Mide contra el primer servidor de cada familia según la fuente seleccionada por el llamador. */
    public void measure(Adapter nic, int timeout) {
        if (nic == null) {
            stopMeasurement();
            return;
        }
        ProbeSource source = new ProbeSource(nic.guid(), nic.up(), timeout, nic.gatewayV4(), nic.gatewayV6(),
                nic.unicastV4().stream().filter(address -> !address.duplicate()).map(AssignedIp::ip).toList(),
                nic.unicastV6().stream().filter(address -> !address.duplicate() && address.ip().global())
                        .map(AssignedIp::ip).toList());
        if (source.equals(measuredSource)) return;
        measure(preset -> measurePreset(preset, nic, timeout));
        measuredSource = source;
    }

    /** Mide cada servidor con la sonda dada. */
    public synchronized void measure(Function<Dns, PingProbe.Result> probe) {
        if (closed) return;
        stopMeasurement();
        long generation = measurementGeneration;
        for (Label latency: latencies) latency.setText("Midiendo…");
        for (Dns preset: Dns.PRESETS) measurements.add(probes.submit(() -> {
            if (closed || generation != measurementGeneration) return;
            PingProbe.Result measured;
            try {
                measured = probe.apply(preset);
            } catch (RuntimeException | LinkageError error) {
                measured = new PingProbe.Result(null, -1, false, false);
            }
            PingProbe.Result result = measured;
            if (closed || generation != measurementGeneration || Thread.currentThread().isInterrupted()) return;
            Platform.runLater(() -> {
                if (closed || generation != measurementGeneration) return;
                Label latency = latencies.get(Dns.PRESETS.indexOf(preset));
                boolean available = result != null && result.icmp() && result.sent();
                double millis = available && Double.isFinite(result.rtt()) ? result.rtt() : -1;
                State state = millis < 0 ? State.NEUTRAL : millis <= 50 ? State.GOOD : millis <= 150 ? State.AMBER : State.BAD;
                latency.setText(!available ? "No disponible" : millis < 0 ? "Sin respuesta" : Math.round(millis) + " ms");
                badgeState(latency, state);
                latency.getTooltip().setText((available ? "Ping ICMP a " + result.address() : "Ping ICMP no disponible en este adaptador")
                        + ". Solo es una referencia, algunos servidores no responden al eco.");
            });
        }));
    }

    /** Selecciona el preset indicado. */
    public void select(Dns preset) {
        values(preset.v4(), preset.v6());
    }

    /** Detiene la medición en curso. */
    public synchronized void stopMeasurement() {
        measuredSource = null;
        measurementGeneration++;
        for (Future<?> measurement: measurements) measurement.cancel(true);
        measurements.clear();
        for (Label latency: latencies) {
            latency.setText("Sin medir");
            badgeState(latency, State.NEUTRAL);
            latency.getTooltip().setText("Ping ICMP sin medir");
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

    private void addPreset(Dns preset) {
        String id = "ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT);
        Label latency = styled("Sin medir", "nx-state-badge");
        latency.setId(id + "-ping");
        latency.setTooltip(tooltip("Ping ICMP sin medir"));
        badgeState(latency, State.NEUTRAL);
        latencies.add(latency);
        Button choice = button(preset.name(), null, latency, false);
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
        choice.setAccessibleText(preset.name());
        choice.setMinWidth(0);
        choice.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
        line.prefWidthProperty().bind(Bindings.createDoubleBinding(() -> Math.max(0,
                choice.getWidth() - choice.getInsets().getLeft() - choice.getInsets().getRight()),
                choice.widthProperty(), choice.insetsProperty()));
        choice.setTooltip(Components.tooltip(preset.description() + "\nIPv4: " + String.join(", ", preset.v4().stream().map(Ip::text).toList())
                + "\nIPv6: " + String.join(", ", preset.v6().stream().map(Ip::text).toList())));
        choice.setOnAction(event -> select(preset));
        presets.getChildren().add(choice);
    }

    private void addRow(String ipv4, String ipv6) {
        FxmlView rowView = new FxmlView("/ui/components/dns-row.fxml");
        TextField v4 = rowView.node("ipv4"), v6 = rowView.node("ipv6");
        v4.setText(ipv4);
        v6.setText(ipv6);
        v4.textProperty().addListener((observable, before, after) -> onChange.run());
        v6.textProperty().addListener((observable, before, after) -> onChange.run());
        Button remove = iconButton(I_DELETE, "Quitar fila", () -> {});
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

    private static String value(List<Ip> values, int index) {
        return values != null && index < values.size() ? values.get(index).text() : "";
    }

    private static PingProbe.Result measurePreset(Dns preset, Adapter nic, int timeout) {
        if (!nic.up() || !IcmpEcho.available()) return new PingProbe.Result(null, -1, false, false);
        // IPV4 PRIMERO. SIN ELLA SOLO SIRVE UNA IPV6 GLOBAL, PORQUE EL DNS PUBLICO NO ES ALCANZABLE DESDE UNA DE ENLACE
        AssignedIp source = nic.source(preset.primary(false));
        if (source == null) source = nic.source(preset.primary(true));
        if (source != null && source.ip().v6() && !source.ip().global()) source = null;
        Ip destination = source == null ? null : preset.primary(source.ip().v6());
        if (destination == null) return new PingProbe.Result(null, -1, false, false);
        IcmpEcho.Reply reply = Diagnostics.echo(nic.ifIndex(), source.ip().inet(), destination.inet(), 128, timeout);
        return new PingProbe.Result(destination, reply.reached() ? reply.ms() : -1, true, true);
    }

    // TIPOS DE FILAS Y FUENTE DE MEDICIÓN
    private record DnsRow(HBox node, TextField ipv4, TextField ipv6) {}
    private record ProbeSource(String guid, boolean up, int timeout, Ip gatewayV4, Ip gatewayV6,
                               List<Ip> ipv4, List<Ip> ipv6) {}
}
