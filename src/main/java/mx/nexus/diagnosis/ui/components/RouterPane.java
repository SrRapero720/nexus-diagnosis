package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;
import mx.nexus.diagnosis.data.EventLog;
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
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Tarjeta "Router y NAT": insignias clicables de la huella del router, UPnP IGD, TR-064, NAT y SIP ALG con su detalle. */
public final class RouterPane {
    private static final String SUMMARY = "Identidad y seguridad del router, su UPnP y TR-064, el tipo de NAT y el SIP ALG. "
            + "Se mide desde la interfaz de pruebas cada 10 minutos y al cambiar de red.";
    // REDIRECCIONES UPnP: PUERTO PUBLICO, EQUIPO INTERNO, VENCIMIENTO Y DESCRIPCION
    private static final TableColumnSpec[] MAPPING_COLS = {
            new TableColumnSpec("Puerto público", 104, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Equipo interno", 150, Pos.CENTER_LEFT, true),
            new TableColumnSpec("Vence", 96, Pos.CENTER_LEFT, false),
            new TableColumnSpec("Descripción", 170, Pos.CENTER_LEFT, true)
    };

    private final NoticeSink notices;
    private final VBox node;
    private final VerdictRow routerRow = verdictRow(), upnpRow = verdictRow(), tr064Row = verdictRow();
    private final VerdictRow natRow = verdictRow(), sipRow = verdictRow();
    private Consumer<Detail> detailAction = detail -> {};
    private FingerprintResult fingerprint;
    private UpnpResult upnp;
    private Tr064Result tr064;
    private NatResult nat;
    private SipAlgResult sip;
    private State routerState = State.NEUTRAL, upnpState = State.NEUTRAL, tr064State = State.NEUTRAL;
    private State natState = State.NEUTRAL, sipState = State.NEUTRAL;

    /** Crea la tarjeta sin medir. Cada insignia publica su aviso por {@code notices} con el id de su prueba. */
    public RouterPane(final NoticeSink notices) {
        this.notices = notices;
        final FlowPane badges = new FlowPane(8, 8,
                clickable(this.routerRow.pill().node, "router-fingerprint", () -> this.detailAction.accept(
                        new Detail(I_GLOBE, "Router", null, routerDetail(), 720, 620))),
                clickable(this.upnpRow.pill().node, "router-upnp", () -> this.detailAction.accept(
                        new Detail(I_GLOBE, "UPnP IGD", null, upnpDetail(), 760, 640))),
                clickable(this.tr064Row.pill().node, "router-tr064", () -> this.detailAction.accept(
                        new Detail(I_GLOBE, "TR-064", null, tr064Detail(), 680, 560))),
                clickable(this.natRow.pill().node, "router-nat", () -> this.detailAction.accept(
                        new Detail(I_GLOBE, "Comportamiento NAT", null, natDetail(), 640, 520))),
                clickable(this.sipRow.pill().node, "router-sip", () -> this.detailAction.accept(
                        new Detail(I_GLOBE, "SIP ALG", null, sipDetail(), 680, 560))));
        badges.setMinWidth(0);
        this.node = info(card(new VBox(12, badges), I_GLOBE, "Router y NAT", null, null), SUMMARY);
        this.node.setId("router-card");
        updateRouter(null, null, null);
        updateNat(null, null);
    }

    /** Devuelve la tarjeta. */
    public VBox node() {
        return this.node;
    }

    /** Fija el receptor de los detalles que abren las insignias. */
    public void detailAction(final Consumer<Detail> action) {
        this.detailAction = action == null ? detail -> {} : action;
    }

    /** Pinta UPnP IGD, TR-064 y la huella del router. Un null deja esa prueba sin medir. */
    public void updateRouter(final UpnpResult upnp, final Tr064Result tr064, final FingerprintResult fingerprint) {
        this.upnp = upnp;
        this.tr064 = tr064;
        this.fingerprint = fingerprint;
        this.routerState = fingerprint == null ? State.NEUTRAL : fingerprint.state();
        final String identity = fingerprint == null ? "Sin medir" : fingerprint.vendor().isBlank() ? "Sin identificar"
                : fingerprint.vendor() + " · " + fingerprint.confidence() + " %";
        paint(this.routerRow, this.routerState, false, "Router: " + identity,
                fingerprint == null ? "Aún no se identifica el router." : fingerprint.summary() + age(fingerprint.at()));
        this.upnpState = upnp == null ? State.NEUTRAL : upnp.state();
        final int mappings = upnp == null ? 0 : upnp.mappings().size();
        final String igd = upnp == null ? "Sin medir" : !upnp.present() ? "No disponible" : upnp.doubleNat() ? "Doble NAT"
                : upnp.cgnat() ? "CGNAT" : mappings == 0 ? "Activo" : mappings + (mappings == 1 ? " puerto" : " puertos");
        paint(this.upnpRow, this.upnpState, upnp != null && !upnp.present(), "UPnP: " + igd,
                upnp == null ? "Aún no se busca el IGD del router." : upnp.summary() + age(upnp.at()));
        this.tr064State = tr064 == null ? State.NEUTRAL : tr064.state();
        final boolean exposed = tr064 != null && tr064.actions().stream().anyMatch(action -> action.access() == Tr064Result.Access.OPEN);
        final String access = tr064 == null ? "Sin medir" : !tr064.present() ? "No disponible" : exposed ? "Sin contraseña"
                : this.tr064State == State.GOOD ? "Protegido" : "Presente";
        paint(this.tr064Row, this.tr064State, tr064 != null && this.tr064State == State.NEUTRAL, "TR-064: " + access,
                tr064 == null ? "Aún no se prueba TR-064." : tr064.summary() + age(tr064.at()));
        // EL VALOR DE CADA INSIGNIA VIAJA COMO RESUMEN AL ARBOL DE PRUEBAS
        this.notices.update("router", "Huella del router", this.routerState, fingerprint != null, this.routerRow.pill().node, identity);
        this.notices.update("upnp", "UPnP IGD", this.upnpState, upnp != null, this.upnpRow.pill().node, igd);
        this.notices.update("tr064", "TR-064", this.tr064State, tr064 != null, this.tr064Row.pill().node, access);
        tint();
    }

    /** Pinta el comportamiento NAT y el SIP ALG. Un null deja esa prueba sin medir. La NAT moderada solo informa. */
    public void updateNat(final NatResult nat, final SipAlgResult sip) {
        this.nat = nat;
        this.sip = sip;
        this.natState = ProbeVerdict.natNotice(nat);
        final String type = nat == null ? "Sin medir" : nat.udpBlocked() ? "UDP bloqueado"
                : nat.gaming() == NatResult.Gaming.UNKNOWN ? "Sin determinar" : nat.gaming().label();
        paint(this.natRow, this.natState, nat != null && this.natState == State.NEUTRAL, "NAT: " + type,
                nat == null ? "Aún no se mide el NAT." : (nat.gaming() == NatResult.Gaming.UNKNOWN ? "" : nat.classic().label() + " · "
                        + nat.mapping().label() + " · " + nat.filtering().label() + " · hairpinning "
                        + nat.hairpin().label().toLowerCase(Locale.ROOT) + "\n") + nat.summary() + age(nat.at()));
        this.sipState = sip == null ? State.NEUTRAL : sip.state();
        final String alg = sip == null ? "Sin medir" : switch (sip.verdict()) {
            case DETECTED -> "Detectado";
            case POSSIBLE -> "Posible";
            case CLEAN -> "No";
            case INCONCLUSIVE -> "Sin respuesta";
        };
        paint(this.sipRow, this.sipState, sip != null && sip.verdict() == SipAlgResult.Verdict.INCONCLUSIVE, "SIP ALG: " + alg,
                sip == null ? "Aún no se busca un SIP ALG." : sip.summary() + (sip.advice().isBlank() ? "" : "\n" + sip.advice()) + age(sip.at()));
        this.notices.update("nat", "Comportamiento NAT", this.natState, nat != null, this.natRow.pill().node, type);
        this.notices.update("sip-alg", "SIP ALG", this.sipState, sip != null, this.sipRow.pill().node, alg);
        tint();
    }

    // LA TARJETA PINTA EL PEOR DE SUS CINCO AVISOS: LA NAT MODERADA NO LA VUELVE AMBAR
    private void tint() {
        boxState(this.node, State.worst(false, this.routerState, this.upnpState, this.tr064State, this.natState, this.sipState));
    }

    // TEXTO, ESTADO Y TOOLTIP DE UNA INSIGNIA. UN RESULTADO MEDIDO QUE SOLO INFORMA LLEVA EL GLIFO DE INFORMACION
    private static void paint(final VerdictRow row, final State state, final boolean informative, final String text, final String tip) {
        row.value().setText(text);
        if (informative) row.pill().set(state, I_INFO, tip + DETAIL_HINT);
        else row.pill().set(state, tip + DETAIL_HINT);
    }

    private Region routerDetail() {
        if (this.fingerprint == null) return detailBody(List.of(detailText("El router aún no se ha identificado.")));
        final FingerprintResult result = this.fingerprint;
        final List<Node> body = new ArrayList<>(List.of(detailText(result.summary()),
                detailRow("Puerta de enlace", result.gateway() == null ? "" : result.gateway().text(), true),
                detailRow("Fabricante", result.vendor(), false),
                detailRow("Modelo", result.model(), false),
                detailRow("Firmware", result.firmware(), false),
                detailRow("Confianza", result.confidence() + " %", false),
                detailRow("Puertos abiertos", String.join(", ", result.openPorts().stream().map(String::valueOf).toList()), false),
                detailRow("Medido", measured(result.at()), false)));
        body.addAll(findings(result.findings()));
        body.add(styled("Señales de identidad", "nx-table-head"));
        if (result.evidence().isEmpty()) body.add(detailText("Ninguna señal nombró al fabricante."));
        for (final FingerprintResult.Evidence evidence: result.evidence())
            body.add(detailRow(evidence.source(), evidence.value() + (evidence.vendor().isBlank() ? "" : " · " + evidence.vendor())
                    + " · peso " + evidence.weight(), false));
        return detailBody(body);
    }

    private Region upnpDetail() {
        if (this.upnp == null) return detailBody(List.of(detailText("El IGD del router aún no se ha buscado.")));
        final UpnpResult result = this.upnp;
        final List<Node> body = new ArrayList<>(List.of(detailText(result.summary())));
        if (result.present()) {
            body.addAll(List.of(detailRow("Equipo", (result.friendlyName() + " · " + result.manufacturer() + " " + result.modelName()).trim(), false),
                    detailRow("Dirección", result.host() == null ? "" : result.host().text() + " · IGD:" + result.version(), false),
                    detailRow("IP WAN", result.externalIp() == null ? "" : result.externalIp().text() + (result.doubleNat() ? " · doble NAT"
                            : result.cgnat() ? " · CGNAT del operador" : ""), result.externalIp() != null),
                    detailRow("Conexión WAN", (result.connectionStatus() + " · " + result.connectionType()).strip() + " · NAT "
                            + (result.natEnabled() ? "activo" : "inactivo"), false),
                    detailRow("Tiempo conectado", result.uptimeSeconds() > 0 ? EventLog.duration(result.uptimeSeconds() * 1000) : "", false),
                    detailRow("Enlace WAN", result.downstreamBps() <= 0 && result.upstreamBps() <= 0 ? "" : result.accessType() + " · bajada "
                            + Text.rateLine(result.downstreamBps() / 1e6) + " · subida " + Text.rateLine(result.upstreamBps() / 1e6), false),
                    detailRow("Servidor SSDP", result.server(), false)));
        }
        body.add(detailRow("Medido", measured(result.at()), false));
        body.addAll(findings(result.findings()));
        if (!result.present()) return detailBody(body);
        body.add(styled("Redirecciones de puertos (" + result.mappings().size() + (result.truncated() ? "+" : "") + ")", "nx-table-head"));
        final Table table = table(MAPPING_COLS);
        for (final UpnpResult.Mapping mapping: result.mappings()) {
            final Label port = colored(mapping.protocol() + " " + mapping.externalPort(), SCALE_TAG, mapping.enabled() ? Tone.TEXT : Tone.SUBTLE);
            final Label client = copyCell((mapping.internalClient() == null ? "?" : mapping.internalClient().text()) + ":" + mapping.internalPort(),
                    SCALE_TAG, Tone.SOFT);
            final Label lease = colored(mapping.leaseSeconds() == 0 ? "Permanente" : EventLog.duration(mapping.leaseSeconds() * 1000),
                    SCALE_TAG, mapping.leaseSeconds() == 0 ? Tone.WARN : Tone.SOFT);
            final Label description = tip(colored(Text.dash(mapping.description()), SCALE_TAG, Tone.MUTED),
                    mapping.description() + (mapping.remoteHost().isBlank() ? "" : " · solo desde " + mapping.remoteHost()));
            table.rows().getChildren().add(columnRow(true, MAPPING_COLS, port, client, lease, description));
        }
        if (result.mappings().isEmpty()) body.add(detailText("El router no tiene redirecciones abiertas por UPnP."));
        else body.add(table.node());
        return detailBody(body);
    }

    private Region tr064Detail() {
        if (this.tr064 == null) return detailBody(List.of(detailText("TR-064 aún no se ha probado.")));
        final Tr064Result result = this.tr064;
        final List<Node> body = new ArrayList<>(List.of(detailText(result.summary())));
        if (result.present())
            body.addAll(List.of(detailRow("Equipo", (result.manufacturer() + " " + result.modelName() + " " + result.modelNumber()).trim(), false),
                    detailRow("Puertos", (result.port() > 0 ? "HTTP " + result.port() : "sin descripción HTTP") + " · HTTPS 49443 "
                            + (result.https() ? "abierto" : "cerrado"), false),
                    detailRow("Firmware", result.softwareVersion(), false),
                    detailRow("Hardware", result.hardwareVersion(), false),
                    detailRow("Servicios", String.valueOf(result.services().size()), false)));
        body.add(detailRow("Medido", measured(result.at()), false));
        if (!result.actions().isEmpty()) body.add(styled("Consultas sin credenciales", "nx-table-head"));
        for (final Tr064Result.Action action: result.actions()) {
            final State state = switch (action.access()) {
                case OPEN -> State.AMBER;
                case PROTECTED -> State.GOOD;
                case UNSUPPORTED -> State.DISABLED;
                case ERROR -> State.NEUTRAL;
            };
            // urn:dslforum-org:service:DeviceInfo:1 SE LEE COMO DeviceInfo:1
            final int cut = action.service().lastIndexOf(":service:");
            final String service = cut < 0 ? action.service() : action.service().substring(cut + ":service:".length());
            body.add(line(state, action.access().label(), action.action() + " · " + service
                    + (action.detail().isBlank() ? "" : " · " + action.detail())));
        }
        body.addAll(findings(result.findings()));
        return detailBody(body);
    }

    private Region natDetail() {
        if (this.nat == null) return detailBody(List.of(detailText("El NAT aún no se ha medido.")));
        final NatResult result = this.nat;
        return detailBody(List.of(detailText(result.summary()),
                detailRow("Tipo", "NAT " + result.gaming().label() + " · " + result.classic().label(), false),
                detailRow("Mapeo", result.mapping().label(), false),
                detailRow("Filtrado", result.filtering().label(), false),
                detailRow("Hairpinning", result.hairpin().label(), false),
                detailRow("IP pública", result.publicIp() == null ? "" : result.publicIp().text() + ":" + result.publicPort()
                        + (result.cgnat() ? " · CGNAT" : ""), result.publicIp() != null),
                detailRow("Socket local", result.localIp() == null ? "" : result.localIp().text() + ":" + result.localPort(), false),
                detailRow("UDP", result.udpBlocked() ? "Bloqueado: ningún servidor STUN respondió" : "Responde", false),
                detailRow("Servidor STUN", result.server(), false),
                detailRow("Medido", measured(result.at()), false),
                detailText("Abierta: cualquier equipo puede iniciar una conexión UDP. Moderada: funciona con la mayoría salvo con NAT "
                        + "estricta. Estricta: las conexiones directas fallan y necesitan un servidor intermedio.")));
    }

    private Region sipDetail() {
        if (this.sip == null) return detailBody(List.of(detailText("El SIP ALG aún no se ha buscado.")));
        final SipAlgResult result = this.sip;
        final List<Node> body = new ArrayList<>(List.of(detailText(result.summary())));
        if (!result.advice().isBlank()) body.add(infoBox(result.state(), result.advice()));
        body.addAll(List.of(detailRow("Veredicto", result.verdict().label(), false),
                detailRow("Puerto local", Integer.toString(result.localPort()), false),
                detailRow("IP vista", result.received() == null ? "" : result.received().text(), result.received() != null),
                detailRow("Medido", measured(result.at()), false)));
        if (!result.probes().isEmpty()) body.add(styled("Peticiones OPTIONS", "nx-table-head"));
        for (final SipAlgResult.Probe probe: result.probes()) {
            final State state = !probe.answered() ? State.NEUTRAL : probe.differences().isEmpty() ? State.GOOD : State.AMBER;
            body.add(line(state, probe.server(), probe.transport() + " " + probe.port() + " · " + (probe.answered() ? "SIP " + probe.status()
                    : "sin respuesta") + (probe.differences().isEmpty() ? "" : " · " + String.join(" · ", probe.differences()))));
        }
        return detailBody(body);
    }

    // SELLO DE LA MEDICION EN LA FILA "Medido" DEL DETALLE, VACIO SIN SELLO
    private static String measured(final long at) {
        return at > 0 ? Text.human(at) : "";
    }

    // EDAD DE LA MEDICION AL PIE DEL TOOLTIP DE CADA INSIGNIA
    private static String age(final long at) {
        return at > 0 ? "\n" + Text.measuredAt(at).replaceFirst("^m", "M") : "";
    }

    // OBSERVACIONES DE UNA PRUEBA: GLIFO DE GRAVEDAD, TITULO Y CONSEJO
    private static List<Node> findings(final List<Finding> findings) {
        final List<Node> nodes = new ArrayList<>();
        if (findings.isEmpty()) return nodes;
        nodes.add(styled("Observaciones", "nx-table-head"));
        for (final Finding finding: findings) nodes.add(line(finding.state(), finding.title(), finding.detail()));
        return nodes;
    }

    // FILA CON GLIFO DE ESTADO, TITULO EN NEGRITA Y TEXTO QUE SE PARTE EN LINEAS
    static HBox line(final State state, final String title, final String detail) {
        final Label name = colored(title, SCALE_LABEL, Tone.TEXT);
        name.getStyleClass().add("nx-bold");
        name.setMinWidth(Region.USE_PREF_SIZE);
        final Label text = detailText(detail);
        HBox.setHgrow(text, Priority.ALWAYS);
        final HBox row = new HBox(8, statusIcon(state, ProbeVerdict.findingText(state), 14), name, text);
        row.setAlignment(Pos.TOP_LEFT);
        return row;
    }
}
