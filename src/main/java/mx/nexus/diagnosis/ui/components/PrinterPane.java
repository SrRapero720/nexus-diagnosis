package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.component.PrinterDiagnosis;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.State;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Hyperlink;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.ProgressBar;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Tarjeta Diagnóstico de impresoras: elige una IP de la red (las impresoras primero y luego el resto por IP), pide el
 * diagnóstico al controlador y muestra identidad, protocolos, consumibles y recomendaciones con su documentación.
 */
public final class PrinterPane {
    // COLUMNAS DE PROTOCOLOS: NOMBRE, PUERTO, ESTADO Y LO OBSERVADO
    private static final TableColumnSpec[] PROBE_COLS = {
            new TableColumnSpec("Protocolo", 92, Pos.CENTER_LEFT, false), new TableColumnSpec("Puerto", 52, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Estado", 104, Pos.CENTER_LEFT, false), new TableColumnSpec("Detalle", 120, Pos.CENTER_LEFT, true)
    };
    // NIVEL DE UN CONSUMIBLE QUE YA ES BAJO O CRITICO
    private static final int SUPPLY_LOW = 25, SUPPLY_CRITICAL = 10;

    private final VBox node;
    private final ComboBox<Candidate> target;
    private final Button diagnose = button("Diagnosticar", I_PRINT, true), cancel = button("Cancelar", null, false);
    private final VBox progress, report;
    private final Label progressText;
    private Consumer<Candidate> diagnoseAction = candidate -> {};
    private Runnable cancelAction = () -> {};
    private Consumer<String> linkAction = url -> {};
    private List<Candidate> candidates = List.of();
    private boolean running;

    /** Arma la tarjeta sin candidatos hasta que llegue la primera foto de la red. */
    public PrinterPane() {
        FxmlView view = new FxmlView("/ui/components/tools-printer.fxml");
        this.target = view.node("target");
        this.progress = view.node("progress");
        this.progressText = view.node("progressText");
        this.report = view.node("report");
        this.target.setPromptText("Sin dispositivos detectados todavía");
        this.target.setCellFactory(list -> new CandidateCell());
        this.target.valueProperty().addListener((observable, before, value) -> this.enable());
        this.diagnose.setId("printer-diagnose");
        this.cancel.setId("printer-cancel");
        this.diagnose.setOnAction(event -> {
            Candidate chosen = this.target.getValue();
            if (chosen != null && !this.running) this.diagnoseAction.accept(chosen);
        });
        this.cancel.setOnAction(event -> this.cancelAction.run());
        show(this.cancel, false);
        for (final Button button: List.of(this.diagnose, this.cancel)) button.setMinWidth(Region.USE_PREF_SIZE);
        view.<HBox>node("picker").getChildren().addAll(this.diagnose, this.cancel);
        this.node = info(card(view.root(), I_PRINT, "Diagnóstico de impresoras", null, null), "Prueba sin imprimir los protocolos"
                + " de la impresora (IPP, IPPS, WINS/NetBIOS, SNMP, LPD, RAW 9100, WSD, FTP y Telnet), lee su estado y consumibles"
                + " y recomienda qué activar o desactivar con la documentación de HP, Canon, Brother y otros fabricantes.");
        this.node.setId("tools-printer");
        this.enable();
    }

    /** Nodo de la tarjeta. */
    public VBox node() {
        return this.node;
    }

    /** Fija quién diagnostica la IP elegida, quién cancela y quién abre la documentación en el navegador. */
    public void actions(Consumer<Candidate> diagnose, Runnable cancel, Consumer<String> link) {
        this.diagnoseAction = diagnose;
        this.cancelAction = cancel;
        this.linkAction = link;
    }

    /** Recalcula las IP candidatas de la foto de red y conserva la elegida mientras exista. */
    public void network(Computer snapshot) {
        // EL PRIMER TRAMO DONDE APARECE CADA IP DA SU INTERFAZ, EN EL MISMO RECORRIDO QUE PrinterDiagnosis.candidates
        Map<Ip, Device> devices = new HashMap<>();
        Map<Ip, String> segments = new HashMap<>();
        for (final Computer.Link link: snapshot.adapters()) for (final Segment segment: link.networks())
            for (final Device device: segment.devices()) if (devices.putIfAbsent(device.ip().identity(), device) == null)
                segments.put(device.ip().identity(), segment.id());
        List<Candidate> next = new ArrayList<>();
        for (final Ip ip: PrinterDiagnosis.candidates(snapshot, null)) {
            Device device = devices.get(ip.identity());
            if (device == null || Segment.interfaceIndex(segments.get(ip.identity())) <= 0) continue;
            next.add(new Candidate(ip, segments.get(ip.identity()), name(device), printer(device)));
        }
        if (next.equals(this.candidates)) return;
        this.candidates = List.copyOf(next);
        Candidate chosen = this.target.getValue();
        this.target.getItems().setAll(next);
        Candidate kept = chosen == null ? null : next.stream().filter(candidate -> candidate.ip().equals(chosen.ip())).findFirst().orElse(null);
        this.target.setValue(kept != null ? kept : next.isEmpty() ? null : next.getFirst());
        this.enable();
    }

    /** Marca el diagnóstico de una IP en curso. */
    public void running(Candidate candidate) {
        this.running = true;
        this.progressText.setText("Diagnosticando " + candidate.ip().text() + (candidate.name().isBlank() ? "" : " · " + candidate.name())
                + ". Tarda unos segundos.");
        show(this.progress, true);
        this.report.getChildren().clear();
        this.enable();
    }

    /** Muestra el informe de la impresora. */
    public void report(PrinterReport result) {
        this.idle();
        List<Node> blocks = new ArrayList<>();
        // IDENTIDAD: MODELO O NOMBRE, LO DEMAS EN UNA LINEA Y EL ESTADO QUE REPORTA LA IMPRESORA
        String title = !result.model().isBlank() ? result.model() : !result.name().isBlank() ? result.name() : result.target().text();
        List<String> facts = new ArrayList<>();
        facts.add(result.target().text());
        if (!result.name().isBlank() && !result.name().equals(title)) facts.add(result.name());
        if (!result.vendor().isBlank() && !title.contains(result.vendor())) facts.add(result.vendor());
        if (!result.firmware().isBlank()) facts.add("Firmware " + result.firmware());
        if (!result.serial().isBlank()) facts.add("Serie " + result.serial());
        Label name = styled(title, "nx-value-title");
        name.setWrapText(true);
        Label detail = styled(String.join(" · ", facts), "nx-sub");
        detail.setWrapText(true);
        VBox identity = new VBox(2, name, detail);
        identity.setMinWidth(0);
        HBox.setHgrow(identity, Priority.ALWAYS);
        String status = result.status().isBlank() ? "Sin estado" : result.status();
        HBox head = new HBox(12, identity, pill(result.state(), status, "Estado de la impresora: " + status));
        head.setAlignment(Pos.CENTER_LEFT);
        head.setId("printer-identity");
        blocks.add(head);
        if (!result.alerts().isEmpty()) blocks.add(infoBox(State.AMBER, String.join(" · ", result.alerts())));
        // PROTOCOLOS PROBADOS
        Table probes = table(PROBE_COLS);
        probes.node().setId("printer-probes");
        for (final PrinterReport.Probe probe: result.probes()) {
            Label observed = colored(probe.detail(), SCALE_TAG, Tone.SOFT);
            observed.setWrapText(true);
            observed.setMinHeight(Region.USE_PREF_SIZE);
            probes.rows().getChildren().add(columnRow(true, PROBE_COLS, colored(probe.protocol(), SCALE_LABEL, Tone.TEXT),
                    colored(probe.port() > 0 ? Integer.toString(probe.port()) : "-", SCALE_LABEL, Tone.MUTED),
                    pill(probe.state(), probeWord(probe.state()), probe.protocol() + ": " + probe.detail()), observed));
        }
        blocks.add(section("Protocolos", probes.node()));
        // CONSUMIBLES CON SU BARRA
        if (!result.supplies().isEmpty()) {
            VBox supplies = new VBox(6);
            supplies.setId("printer-supplies");
            for (final PrinterReport.Supply supply: result.supplies()) {
                Label label = colored(supply.name(), SCALE_LABEL, Tone.SOFT);
                label.setMinWidth(0);
                label.setPrefWidth(160);
                label.setTextOverrun(OverrunStyle.ELLIPSIS);
                ProgressBar bar = new ProgressBar(Math.max(0, supply.level()) / 100.0);
                bar.getStyleClass().add("nx-supply");
                bar.setMaxWidth(Double.MAX_VALUE);
                HBox.setHgrow(bar, Priority.ALWAYS);
                surface(bar, supply.level() < 0 ? State.NEUTRAL : supply.level() <= SUPPLY_CRITICAL ? State.BAD
                        : supply.level() <= SUPPLY_LOW ? State.AMBER : State.GOOD);
                Label level = colored(supply.level() >= 0 ? supply.level() + " %" : supply.level() == -3 ? "Queda" : "Sin dato",
                        SCALE_TAG, Tone.MUTED);
                level.setMinWidth(56);
                level.setAlignment(Pos.CENTER_RIGHT);
                HBox line = new HBox(10, label, bar, level);
                line.setAlignment(Pos.CENTER_LEFT);
                supplies.getChildren().add(line);
            }
            blocks.add(section("Consumibles", supplies));
        }
        // RECOMENDACIONES DE LA MAS GRAVE A LA INFORMATIVA, CADA UNA CON SU DOCUMENTACION OFICIAL
        if (!result.advice().isEmpty()) {
            VBox advice = new VBox(10);
            advice.setId("printer-advice");
            for (final PrinterReport.Advice item: result.advice()) {
                Label text = colored(item.text(), SCALE_LABEL, Tone.SOFT);
                text.setWrapText(true);
                text.setMinHeight(Region.USE_PREF_SIZE);
                VBox body = new VBox(2, text);
                body.setMinWidth(0);
                HBox.setHgrow(body, Priority.ALWAYS);
                if (!item.url().isBlank()) {
                    Hyperlink more = new Hyperlink("Más información");
                    more.getStyleClass().add("nx-link");
                    tip(more, item.url());
                    more.setOnAction(event -> this.linkAction.accept(item.url()));
                    body.getChildren().add(more);
                }
                Region badge = pill(item.severity(), adviceWord(item.severity()), adviceWord(item.severity()));
                badge.setMinWidth(Region.USE_PREF_SIZE);
                HBox line = new HBox(10, badge, body);
                line.setAlignment(Pos.TOP_LEFT);
                advice.getChildren().add(line);
            }
            blocks.add(section("Recomendaciones", advice));
        }
        this.report.getChildren().setAll(blocks);
    }

    /** Muestra por qué no se pudo diagnosticar. */
    public void failed(String message) {
        this.idle();
        this.report.getChildren().setAll(infoBox(State.BAD, message));
    }

    /** Vuelve al reposo tras cancelar. */
    public void cancelled() {
        this.idle();
        this.report.getChildren().setAll(infoBox(State.NEUTRAL, "Diagnóstico cancelado."));
    }

    private void idle() {
        this.running = false;
        show(this.progress, false);
        this.enable();
    }

    private void enable() {
        this.target.setDisable(this.running || this.candidates.isEmpty());
        this.diagnose.setDisable(this.running || this.target.getValue() == null);
        show(this.cancel, this.running);
    }

    // UTILITY

    private static VBox section(String title, Node body) {
        VBox section = new VBox(8, styled(title.toUpperCase(Locale.ROOT), "nx-kicker"), body);
        section.setMinWidth(0);
        return section;
    }

    private static String probeWord(State state) {
        return switch (state) {
            case GOOD -> "Activo";
            case AMBER -> "Revisar";
            case BAD -> "Expuesto";
            case NEUTRAL, DISABLED -> "Cerrado";
        };
    }

    private static String adviceWord(State state) {
        return switch (state) {
            case BAD -> "Urgente";
            case AMBER -> "Recomendado";
            case GOOD -> "Correcto";
            case NEUTRAL, DISABLED -> "Informativo";
        };
    }

    // MISMA REGLA QUE PrinterDiagnosis.candidates: TIPO IMPRESORA, PROTOCOLO DE IMPRESION CONFIRMADO O SEÑAL IPP/LPD/RAW
    private static boolean printer(Device device) {
        return device.kind() == DeviceKind.PRINTER || device.evidence().services().printer()
                || device.evidence().observed().contains(HostEvidence.Signal.IPP) || device.evidence().observed().contains(HostEvidence.Signal.RAW)
                || device.evidence().observed().contains(HostEvidence.Signal.LPD);
    }

    private static String name(Device device) {
        ServiceInfo services = device.evidence().services();
        for (final String name: List.of(services.name(), services.model(), device.evidence().model(), device.hostname(), device.vendor()))
            if (!name.isBlank()) return name;
        return "";
    }

    /**
     * IP que se puede diagnosticar.
     *
     * @param ip dirección del equipo
     * @param segment id de la red donde se observó (da la interfaz de salida)
     * @param name nombre visible del equipo o vacío
     * @param printer verdadero si se detectó como impresora
     */
    public record Candidate(Ip ip, String segment, String name, boolean printer) {
        // TEXTO DE LA OPCION: LA IP Y EL NOMBRE DEL EQUIPO SI SE CONOCE (LO MUESTRA EL SELECTOR CERRADO)
        @Override
        public String toString() {
            return this.name.isBlank() ? this.ip.text() : this.ip.text() + " · " + this.name;
        }
    }

    // OPCION DEL SELECTOR: GLIFO DE IMPRESORA O DE EQUIPO Y SU TEXTO
    private static final class CandidateCell extends ListCell<Candidate> {
        @Override
        protected void updateItem(Candidate item, boolean empty) {
            super.updateItem(item, empty);
            if (empty || item == null) {
                this.setText(null);
                this.setGraphic(null);
                return;
            }
            this.setText(item.toString());
            this.setGraphic(icon(item.printer() ? I_PRINT : I_DEVICES, 13, item.printer() ? Tone.ACCENT : Tone.SUBTLE));
        }
    }
}
