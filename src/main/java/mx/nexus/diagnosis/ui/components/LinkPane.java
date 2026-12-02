package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.report.DiagnosisReport;
import mx.nexus.diagnosis.report.ProbeVerdict;
import mx.nexus.diagnosis.support.Text;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Tarjeta "Equipo y enlace": insignias clicables del enlace físico, la salud TCP y los eventos de red de Windows. */
public final class LinkPane {
    private static final String SUMMARY = "Velocidad y dúplex de cada puerto físico, salud TCP de las conexiones activas y eventos "
            + "de red del registro de Windows de las últimas 24 horas.";
    // CONEXIONES TCP MEDIDAS: PROCESO, EXTREMO REMOTO, RETRANSMISION Y RTT
    private static final TableColumnSpec[] FLOW_COLS = {
            new TableColumnSpec("Proceso", 120, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Remoto", 150, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Retr.", 60, Pos.CENTER_RIGHT, false),
            new TableColumnSpec("RTT", 64, Pos.CENTER_RIGHT, false)
    };
    // CONTEOS POR CATEGORIA DEL REGISTRO DE WINDOWS
    private static final TableColumnSpec[] COUNT_COLS = {
            new TableColumnSpec("Categoría", 150, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Total", 50, Pos.CENTER_RIGHT, false),
            new TableColumnSpec("Errores", 60, Pos.CENTER_RIGHT, false),
            new TableColumnSpec("Última hora", 84, Pos.CENTER_RIGHT, false),
            new TableColumnSpec("Incidentes", 80, Pos.CENTER_RIGHT, false)
    };

    private final NoticeSink notices;
    private final VBox node;
    private final VerdictRow linkRow = verdictRow(), tcpRow = verdictRow(), eventsRow = verdictRow();
    private Consumer<Detail> detailAction = detail -> {};
    private LinkReport link;
    private TcpReport tcp;
    private EventReport events;
    private State linkState = State.NEUTRAL, tcpState = State.NEUTRAL, eventsState = State.NEUTRAL;

    /** Crea la tarjeta sin medir. Cada insignia publica su aviso por {@code notices} con el id de su prueba. */
    public LinkPane(final NoticeSink notices) {
        this.notices = notices;
        final FlowPane badges = new FlowPane(8, 8,
                clickable(this.linkRow.pill().node, "link-layer", () -> this.detailAction.accept(
                        new Detail(I_PORTS, "Enlace físico", null, linkDetail(), 720, 640))),
                clickable(this.tcpRow.pill().node, "link-tcp", () -> this.detailAction.accept(
                        new Detail(I_PORTS, "Salud TCP", null, tcpDetail(), 680, 600))),
                clickable(this.eventsRow.pill().node, "link-events", () -> this.detailAction.accept(
                        new Detail(I_PORTS, "Eventos de Windows", null, eventsDetail(), 760, 660))));
        badges.setMinWidth(0);
        this.node = info(card(new VBox(12, badges), I_PORTS, "Equipo y enlace", null, null), SUMMARY);
        this.node.setId("link-card");
        updateLink(null);
        updateTcp(null);
        updateEvents(null);
    }

    /** Devuelve la tarjeta. */
    public VBox node() {
        return this.node;
    }

    /** Fija el receptor de los detalles que abren las insignias. */
    public void detailAction(final Consumer<Detail> action) {
        this.detailAction = action == null ? detail -> {} : action;
    }

    /** Pinta el enlace físico: un puerto conectado muestra su velocidad y dúplex, varios su cantidad. */
    public void updateLink(final LinkReport report) {
        this.link = report;
        this.linkState = report == null ? State.NEUTRAL : report.state();
        final List<LinkReport.Port> connected = report == null ? List.of() : report.ports().stream().filter(LinkReport.Port::connected).toList();
        final String text;
        if (report == null) text = "Sin medir";
        else if (connected.isEmpty()) text = "Sin enlace";
        else if (connected.size() > 1) text = connected.size() + " puertos";
        else {
            final LinkReport.Port port = connected.getFirst();
            text = Text.rateLine(Math.max(0, port.txBps()) / 1e6) + (port.medium() == LinkReport.Medium.WIFI ? " Wi-Fi"
                    : port.duplex() == LinkReport.Duplex.FULL ? " full" : port.duplex() == LinkReport.Duplex.HALF ? " half" : "");
        }
        updateVerdict(this.linkRow, this.linkState, "Enlace L1/L2: " + text, (report == null ? "Aún no se revisa el enlace físico."
                : report.verdict()) + DETAIL_HINT);
        this.notices.update("link", "Enlace físico", this.linkState, report != null, this.linkRow.pill().node, text);
        tint();
    }

    /** Pinta la salud TCP: retransmisión y RTT, o el motivo por el que no se midió. */
    public void updateTcp(final TcpReport report) {
        this.tcp = report;
        this.tcpState = report == null ? State.NEUTRAL : report.state();
        final String text = report == null ? "Sin medir" : switch (report.outcome()) {
            case OK -> String.format(Locale.ROOT, "%.1f %% retr", report.retransRatio() * 100)
                    + (report.smoothedRttMs() < 0 ? "" : " · " + report.smoothedRttMs() + " ms");
            case NOT_ELEVATED -> "Requiere administrador";
            case UNAVAILABLE -> "No disponible";
            case NO_CONNECTIONS -> "Sin conexiones";
            case CANCELLED -> "Cancelada";
            case FAILED -> "Falló";
        };
        updateVerdict(this.tcpRow, this.tcpState, "TCP: " + text, (report == null ? "Aún no se mide la salud TCP."
                : report.verdict() + (report.notes().isEmpty() ? "" : "\n" + String.join("\n", report.notes()))) + DETAIL_HINT);
        this.notices.update("tcp", "Salud TCP", this.tcpState, report != null, this.tcpRow.pill().node, text);
        tint();
    }

    /** Pinta los eventos de red de Windows: incidentes, errores o ninguno en la ventana leída. */
    public void updateEvents(final EventReport report) {
        this.events = report;
        this.eventsState = report == null ? State.NEUTRAL : report.state();
        int incidents = 0, errors = 0;
        if (report != null) for (final EventReport.Count count: report.counts()) {
            incidents += count.incidents();
            errors += count.errors();
        }
        final boolean read = report != null && report.channels().stream().anyMatch(channel -> channel.status() == EventReport.Status.READ);
        final String text = report == null ? "Sin medir" : !read ? "Sin lectura" : incidents > 0 ? incidents + (incidents == 1 ? " incidente"
                : " incidentes") : errors > 0 ? errors + (errors == 1 ? " error" : " errores") : "Sin incidentes";
        updateVerdict(this.eventsRow, this.eventsState, "Eventos de Windows: " + text, (report == null
                ? "Aún no se lee el registro de Windows." : report.verdict()) + DETAIL_HINT);
        this.notices.update("events", "Eventos de Windows", this.eventsState, report != null, this.eventsRow.pill().node, text);
        tint();
    }

    // LA TARJETA PINTA EL PEOR DE SUS TRES AVISOS
    private void tint() {
        boxState(this.node, State.worst(false, this.linkState, this.tcpState, this.eventsState));
    }

    private Region linkDetail() {
        if (this.link == null) return detailBody(List.of(detailText("El enlace físico aún no se ha revisado.")));
        final List<Node> body = new ArrayList<>(List.of(detailText(this.link.verdict()),
                detailRow("Muestra", this.link.sampleMs() + " ms", false), detailRow("Medido", Text.human(this.link.at()), false)));
        if (this.link.ports().isEmpty()) body.add(detailText("No hay adaptadores físicos Ethernet ni Wi-Fi."));
        for (final LinkReport.Port port: this.link.ports()) {
            final boolean wifi = port.medium() == LinkReport.Medium.WIFI;
            final Label title = styled(port.name(), "nx-card-title");
            title.setWrapText(true);
            title.setMinHeight(Region.USE_PREF_SIZE);
            final VBox section = card(6, title, styled(port.description() + " · " + (wifi ? "Wi-Fi" : "Ethernet"), "nx-sub"));
            boxState(section, port.state());
            section.getChildren().addAll(
                    detailRow("Velocidad", !port.connected() ? "Sin enlace" : Text.rateLine(Math.max(0, port.txBps()) / 1e6) + " envío · "
                            + Text.rateLine(Math.max(0, port.rxBps()) / 1e6) + " recepción", false),
                    detailRow("Dúplex", wifi ? "No aplica en Wi-Fi" : ProbeVerdict.duplexText(port.duplex()), false),
                    detailRow("Negociación", wifi ? "" : port.forced() ? "Forzada: " + port.configured() : "Automática", false),
                    detailRow("Máximo de la tarjeta", port.maxBps() > 0 ? Text.rateLine(port.maxBps() / 1e6) : "", false),
                    detailRow("Paquetes", Long.toString(port.packets()), false),
                    detailRow("Errores", port.inErrors() + " entrada · " + port.outErrors() + " salida · "
                            + String.format(Locale.ROOT, "%.3f %%", port.errorRatio() * 100), false),
                    detailRow("Descartes", port.inDiscards() + " entrada · " + port.outDiscards() + " salida · "
                            + String.format(Locale.ROOT, "%.3f %%", port.discardRatio() * 100), false),
                    detailRow("Controlador", port.driver() + (port.problemCode() == 0 ? "" : " · problema " + port.problemCode()), false));
            if (port.signalPct() >= 0)
                section.getChildren().add(detailRow("Radio", port.signalPct() + " % · " + port.phy() + " · " + port.rxKbps() / 1000 + "/"
                        + port.txKbps() / 1000 + " Mbps", false));
            for (int i = 0; i < port.findings().size(); i++)
                section.getChildren().add(RouterPane.line(i == 0 ? port.state() : State.NEUTRAL, i == 0 ? "Veredicto" : "Nota",
                        port.findings().get(i)));
            body.add(section);
        }
        return detailBody(body);
    }

    private Region tcpDetail() {
        if (this.tcp == null) return detailBody(List.of(detailText("La salud TCP aún no se ha medido.")));
        final TcpReport report = this.tcp;
        final List<Node> body = new ArrayList<>(List.of(detailText(report.verdict()),
                detailRow("Medición", ProbeVerdict.tcpOutcomeText(report.outcome()) + " · ventana " + report.windowMs() + " ms", false),
                detailRow("Conexiones", report.sampled() + " medidas de " + report.established() + " establecidas", false),
                detailRow("Medido", Text.human(report.at()), false)));
        if (report.outcome() == TcpReport.Outcome.OK)
            body.addAll(List.of(
                    detailRow("Retransmisión", String.format(Locale.ROOT, "%.2f %%", report.retransRatio() * 100) + " · "
                            + report.retransSegs() + " de " + report.segsOut() + " segmentos", false),
                    detailRow("Expiraciones RTO", report.timeouts() + " · retransmisiones rápidas " + report.fastRetrans(), false),
                    detailRow("RTT", Text.msOrDash(report.smoothedRttMs()) + " suavizado · " + Text.msOrDash(report.minRttMs()) + " a "
                            + Text.msOrDash(report.maxRttMs()) + " · variación " + Text.msOrDash(report.rttVarMs()), false),
                    detailRow("Tiempo limitado", "receptor " + report.rwinLimitedMs() + " ms · congestión " + report.cwndLimitedMs()
                            + " ms · emisor " + report.sndLimitedMs() + " ms", false)));
        for (final String note: report.notes()) body.add(infoBox(State.AMBER, note));
        if (report.outcome() == TcpReport.Outcome.NOT_ELEVATED)
            body.add(infoBox("Windows solo entrega estas estadísticas a un proceso con permisos de administrador."));
        if (report.flows().isEmpty()) return detailBody(body);
        body.add(styled("Conexiones con más tráfico", "nx-table-head"));
        final Table table = table(FLOW_COLS);
        for (final TcpReport.Flow flow: report.flows()) {
            final String remote = (flow.remote() == null ? "?" : flow.remote().text()) + ":" + flow.remotePort();
            table.rows().getChildren().add(columnRow(true, FLOW_COLS,
                    tip(colored(flow.process().isBlank() ? "PID " + flow.pid() : flow.process(), SCALE_TAG, Tone.TEXT),
                            "PID " + flow.pid() + " · " + flow.bytes() + " bytes en la ventana"),
                    copyCell(remote, SCALE_TAG, Tone.SOFT),
                    colored(String.format(Locale.ROOT, "%.1f %%", flow.retransRatio() * 100), SCALE_TAG, Tone.SOFT),
                    colored(Text.msOrDash(flow.smoothedRttMs()), SCALE_TAG, Tone.SOFT)));
        }
        body.add(table.node());
        return detailBody(body);
    }

    private Region eventsDetail() {
        if (this.events == null) return detailBody(List.of(detailText("El registro de Windows aún no se ha leído.")));
        final EventReport report = this.events;
        final List<Node> body = new ArrayList<>(List.of(detailText(report.verdict()),
                detailRow("Ventana", EventLog.duration(report.windowMs()), false), detailRow("Leído", Text.human(report.at()), false),
                styled("Por categoría", "nx-table-head")));
        if (report.counts().isEmpty()) body.add(detailText("Sin eventos de red en la ventana."));
        else {
            final Table table = table(COUNT_COLS);
            for (final EventReport.Count count: report.counts())
                table.rows().getChildren().add(columnRow(true, COUNT_COLS, colored(count.category().label(), SCALE_TAG, Tone.TEXT),
                        colored(Integer.toString(count.total()), SCALE_TAG, Tone.SOFT),
                        colored(Integer.toString(count.errors()), SCALE_TAG, count.errors() > 0 ? Tone.BAD : Tone.SOFT),
                        colored(Integer.toString(count.lastHour()), SCALE_TAG, Tone.SOFT),
                        colored(Integer.toString(count.incidents()), SCALE_TAG, count.incidents() > 0 ? Tone.WARN : Tone.SOFT)));
            body.add(table.node());
        }
        // UN CANAL DESHABILITADO O INEXISTENTE QUEDA GRIS: NO ES UNA FALLA DEL EQUIPO
        body.add(styled("Canales", "nx-table-head"));
        for (final EventReport.Channel channel: report.channels())
            body.add(RouterPane.line(ProbeVerdict.channelState(channel.status()), ProbeVerdict.channelText(channel.status()),
                    channel.name() + " · " + channel.events() + (channel.events() == 1 ? " evento" : " eventos")
                            + (channel.truncated() ? " (tope)" : "") + (channel.code() == 0 ? "" : " · código " + channel.code())));
        body.add(styled("Recientes", "nx-table-head"));
        final List<EventReport.Event> recent = report.events().subList(0, Math.min(DiagnosisReport.WindowsLog.RECENT, report.events().size()));
        if (recent.isEmpty()) body.add(detailText("Sin eventos de red recientes."));
        for (final EventReport.Event event: recent)
            body.add(RouterPane.line(ProbeVerdict.eventState(event), Text.human(event.at()), event.explanation() + " · "
                    + event.category().label() + " · " + event.provider() + " " + event.id() + (event.message().isBlank() ? ""
                    : "\n" + event.message())));
        return detailBody(body);
    }
}
