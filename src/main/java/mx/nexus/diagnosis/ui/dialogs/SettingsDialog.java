package mx.nexus.diagnosis.ui.dialogs;

import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Entry;
import mx.nexus.diagnosis.config.NexusConfig.Family;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Holder;
import mx.nexus.diagnosis.config.NexusConfig.Ipv6;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.ui.components.FxmlView;
import mx.nexus.diagnosis.ui.components.ToggleSwitch;
import java.util.*;
import java.util.function.Consumer;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.util.StringConverter;

import static mx.nexus.diagnosis.config.NexusConfig.BACKGROUND;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;
import static mx.nexus.diagnosis.config.NexusConfig.DEEP;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.ui.components.Components.*;

/** Diálogo de configuración que edita una copia completa de los ajustes y solo la entrega si el borrador es válido. */
public final class SettingsDialog {
    private static final String[] RECORD_TYPES = {"A", "AAAA", "MX", "TXT", "NS"};
    private static final double CONFIG_GAP = 14;
    private static final double TIMING_FIELD_PX = 76;
    // ENTRADA DEL COMBO CUANDO HOST, PUERTO O PROTOCOLO NO COINCIDEN CON NINGUN SERVIDOR iPerf CONOCIDO
    private static final String CUSTOM_SERVER = "Personalizado";

    private final VBox node;
    private final Draft draft;
    // REVOCA LOS ACCESOS MCP DESDE LA TARJETA DE SEGUNDO PLANO, null SI EL MCP NO ARRANCO
    private final Runnable onRevoke;
    private final FxmlView view;
    private final VBox leftColumn;
    private final VBox rightColumn;
    private final HBox columns;
    private final VBox content;
    private final VBox[] cards;
    private final ScrollPane scroll;
    private int configBucket = -1;
    private double configWidth = 1100;
    private boolean reflowQueued;
    private boolean reflowing;

    // CONTROLES CUYO VALOR SE RECOGE AL GUARDAR. LOS ENTEROS Y LOS INTERRUPTORES GENERADOS SE LEEN DE FORMA GENÉRICA
    private TextField pingHost, traceHost, vpnNetworks, bandwidthDuration, bandwidthHost;
    private ToggleSwitch traceResolve;
    private ComboBox<String> bandwidthServer;
    private ComboBox<Integer> wifiRefresh;
    private Segmented<Protocol> bandwidthProtocol;
    private Segmented<Family> pingFamily, traceFamily, bandwidthFamily;
    private TextField dnsHostname;
    private VBox dnsRowsBox;
    private VBox ipv6RowsBox;
    private final List<Label> recordTags = new ArrayList<>();
    private final List<NumberField> numbers = new ArrayList<>();
    private final List<SwitchField> switches = new ArrayList<>();

    private record NumberField(Entry entry, Holder holder, TextField input) {}

    private record SwitchField(Entry entry, Holder holder, ToggleSwitch toggle) {}

    /** Crea el diálogo con el borrador y las acciones de guardar, abrir red y revocar, donde onRevoke puede ser null. */
    public SettingsDialog(Draft source, Consumer<Draft> onSave, Runnable onNetwork, Runnable onRevoke) {
        this.draft = source.copy();
        this.onRevoke = onRevoke;
        view = new FxmlView("/ui/dialogs/settings.fxml");
        leftColumn = view.node("leftColumn");
        rightColumn = view.node("rightColumn");
        columns = view.node("columns");
        content = view.node("content");
        scroll = view.root();

        // CABECERA Y ACCIONES DEL DIÁLOGO

        Button save = button("Guardar cambios", I_CHECK, true);
        save.setId("config-save");
        save.setOnAction(e -> {
            if (!collect()) return;
            String error = draft.error();
            if (!error.isEmpty()) {
                warn(save, error);
                return;
            }
            onSave.accept(draft);
        });

        Button cancel = button("Cancelar", null, false);
        cancel.setId("config-cancel");

        // CUERPO: SEGUNDO PLANO Y MONITORIZACIÓN ARRIBA, LUEGO LAS PRUEBAS Y AL FINAL LOS LÍMITES DE TIEMPO PLEGADOS
        List<VBox> sections = new ArrayList<>(List.of(backgroundCard(), monitorCard(), pingCard(), traceCard(), bandwidthCard(),
                dnsCard(), ipv6Card(), wifiCard(), networkCard(onNetwork)));
        for (Holder live: List.of(TIMEOUTS, LAN, BANDWIDTH_TIMING, DEEP)) sections.add(limitsCard(live));
        cards = sections.toArray(VBox[]::new);
        // UNA CAJA INFORMATIVA QUE SE ABRE O CIERRA CAMBIA LA ALTURA DE SU TARJETA Y EL REPARTO DE COLUMNAS
        for (VBox card: cards) for (Node box: card.lookupAll(".nx-card-info"))
            box.visibleProperty().addListener((observable, before, shown) -> requestConfigLayout());
        scroll.viewportBoundsProperty().addListener((o, oldBounds, bounds) -> reflowConfig(bounds.getWidth()));

        node = dialogPanel(I_SETTING, "Configuración", null, scroll, cancel, save);
        node.setId("config-dialog");
        node.getStyleClass().add("nx-config-dialog");
        reflowConfig(1100);
    }

    /** Devuelve el nodo raíz del diálogo. */
    public VBox node() {
        return node;
    }

    // DISTRIBUYE SEGUN LA ALTURA GESTIONADA ACTUAL Y SOLO MUTA EL ARBOL SI CAMBIA EL REPARTO. NO USA ResponsiveGrid:
    // EQUILIBRA DOS COLUMNAS POR ALTURA (MAMPOSTERIA) Y UNA REJILLA ALINEARIA LAS FILAS DE AMBAS
    private void reflowConfig(double width) {
        if (!Double.isFinite(width) || width <= 0 || reflowing) return;
        int cols = width >= 700 ? 2 : 1;
        configWidth = width;
        reflowing = true;
        try {
            if (cols == 1) {
                if (configBucket != 1) {
                    leftColumn.getChildren().clear();
                    rightColumn.getChildren().clear();
                    content.getChildren().clear();
                    content.getChildren().addAll(cards);
                }
                configBucket = 1;
            } else {
                double cardWidth = Math.max(0, (width - CONFIG_GAP) / 2);
                leftColumn.setPrefWidth(cardWidth);
                leftColumn.setMaxWidth(cardWidth);
                rightColumn.setPrefWidth(cardWidth);
                rightColumn.setMaxWidth(cardWidth);
                List<VBox> left = new ArrayList<>(), right = new ArrayList<>();
                double leftHeight = 0, rightHeight = 0;
                for (VBox card: cards) {
                    double height = card.prefHeight(cardWidth);
                    if (!Double.isFinite(height) || height < 0) height = 0;
                    if (leftHeight <= rightHeight) {
                        if (!left.isEmpty()) leftHeight += CONFIG_GAP;
                        left.add(card);
                        leftHeight += height;
                    } else {
                        if (!right.isEmpty()) rightHeight += CONFIG_GAP;
                        right.add(card);
                        rightHeight += height;
                    }
                }
                boolean changed = configBucket != 2 || !leftColumn.getChildren().equals(left)
                        || !rightColumn.getChildren().equals(right);
                if (changed) {
                    content.getChildren().clear();
                    leftColumn.getChildren().clear();
                    rightColumn.getChildren().clear();
                    leftColumn.getChildren().addAll(left);
                    rightColumn.getChildren().addAll(right);
                    content.getChildren().add(columns);
                }
                configBucket = 2;
            }
            content.requestLayout();
            if (scroll != null) scroll.requestLayout();
        } finally {
            reflowing = false;
        }
    }

    // AGRUPA CAMBIOS DE VISIBILIDAD EN EL SIGUIENTE PULSO PARA QUE SCROLLPANE DESCARTE LA ALTURA ANTERIOR.
    private void requestConfigLayout() {
        if (scroll == null) return;
        content.requestLayout();
        scroll.requestLayout();
        if (reflowQueued) return;
        reflowQueued = true;
        Platform.runLater(() -> {
            reflowQueued = false;
            double width = scroll.getViewportBounds().getWidth();
            reflowConfig(width > 0 ? width : configWidth);
            content.requestLayout();
            scroll.requestLayout();
        });
    }

    // TARJETAS

    // SEGUNDO PLANO: LOS INTERVALOS SOLO CUENTAN CON EL ESCANER PERSISTENTE ENCENDIDO
    private VBox backgroundCard() {
        Holder holder = draft.holder(NexusConfig.group(BACKGROUND.getClass()));
        VBox fields = groupFields(holder);
        ToggleSwitch scanner = switches.stream().filter(field -> field.holder() == holder
                && field.entry().field().getName().equals("scanner")).findFirst().orElseThrow().toggle();
        for (NumberField number: numbers) if (number.holder() == holder) number.input().disableProperty().bind(scanner.selectedProperty().not());
        // LOS AGENTES AUTORIZADOS PIERDEN SU ACCESO AL INSTANTE Y DEBEN PEDIRLO DE NUEVO EN UN DIALOGO DE NEXUS
        Button revoke = button("Revocar accesos MCP", I_SHIELD, false);
        revoke.setId("config-mcp-revoke");
        revoke.getStyleClass().add("nx-btn-sm");
        revoke.setDisable(this.onRevoke == null);
        revoke.setOnAction(event -> { if (this.onRevoke != null) this.onRevoke.run(); });
        tip(revoke, this.onRevoke == null ? "El MCP no está disponible en esta sesión" : "Cada agente tendrá que pedir acceso otra vez");
        fields.getChildren().add(revoke);
        return info(card(card(12, fields), I_POWER, "Segundo plano", null, null),
                "El escáner sigue midiendo ping, traceroute y eventos de red con la ventana cerrada. "
                        + "El MCP en segundo plano solo atiende a los agentes ya autorizados.");
    }

    private VBox monitorCard() {
        Holder holder = draft.holder(NexusConfig.group(MONITOR.getClass()));
        return info(card(card(12, groupFields(holder)), I_REFRESH, NexusConfig.group(MONITOR.getClass()).label(), null, null),
                "Los intervalos se aplican al guardar. Una prueba en curso termina su ronda y medir el ancho de banda pausa estas sondas.");
    }

    // LIMITES DE TIEMPO: PLEGADOS TRAS EL BOTON DE LA CABECERA PORQUE CASI NUNCA SE TOCAN
    private VBox limitsCard(Holder live) {
        Group group = NexusConfig.group(live.getClass());
        VBox fields = groupFields(draft.holder(group));
        show(fields, false);
        fields.visibleProperty().addListener((observable, oldVisible, visible) -> requestConfigLayout());
        Button toggle = button("Editar", null, false);
        toggle.setId("timing-toggle-" + group.name());
        toggle.getStyleClass().add("nx-btn-sm");
        toggle.setOnAction(event -> {
            show(fields, !fields.isVisible());
            toggle.setText(fields.isVisible() ? "Ocultar" : "Editar");
        });
        return card(card(12, fields), I_SETTING, group.label(), null, toggle);
    }

    // CAMPOS GENERADOS DE UN GRUPO: LOS BOOLEANOS SON INTERRUPTORES Y LOS ENTEROS CAMPOS COMPACTOS CON SU UNIDAD
    private VBox groupFields(Holder holder) {
        Group group = NexusConfig.group(holder.getClass());
        VBox fields = new VBox(10);
        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(6);
        ColumnConstraints name = new ColumnConstraints();
        name.setHgrow(Priority.ALWAYS);
        name.setMinWidth(0);
        ColumnConstraints value = new ColumnConstraints(TIMING_FIELD_PX, TIMING_FIELD_PX, TIMING_FIELD_PX);
        ColumnConstraints unit = new ColumnConstraints(24);
        grid.getColumnConstraints().setAll(name, value, unit);
        int row = 0;
        for (Entry entry: group.entries()) {
            String id = entry.id().replace('.', '-');
            if (entry.field().getType() == boolean.class) {
                ToggleSwitch toggle = new ToggleSwitch(entry.label());
                toggle.setId("setting-" + id);
                toggle.setSelected((Boolean) entry.value(holder));
                toggle.setWrapText(true);
                switches.add(new SwitchField(entry, holder, toggle));
                fields.getChildren().add(toggle);
                continue;
            }
            TextField input = input("");
            input.setId("timing-" + id);
            input.getStyleClass().add("nx-compact");
            bind(input, holder, entry.field().getName());
            Label label = styled(entry.label(), "nx-field-label");
            label.setWrapText(true);
            label.setMinWidth(0);
            grid.addRow(row++, label, input, styled(entry.unit(), "nx-micro"));
        }
        if (row > 0) fields.getChildren().add(grid);
        return fields;
    }

    private VBox pingCard() {
        pingHost = view.node("ping_host");
        pingHost.setText(draft.ping().host);
        bind(view.node("ping_count"), draft.ping(), "count");
        bind(view.node("ping_interval"), draft.ping(), "intervalMs");
        bind(view.node("ping_timeout"), draft.ping(), "timeoutMs");
        pingFamily = familySelector("ping", pingHost, draft.ping().family);
        view.<StackPane>node("pingFamily").getChildren().setAll(pingFamily.node());
        return card(view.node("pingCard"), I_HEART, "Ping", null, null);
    }

    private VBox traceCard() {
        traceHost = view.node("trace_host");
        traceHost.setText(draft.trace().host);
        bind(view.node("trace_max_hops"), draft.trace(), "maxHops");
        traceResolve = view.node("trace_resolve");
        traceResolve.setSelected(draft.trace().resolve);
        tip(traceResolve, "Nombre de cada salto por DNS inverso");
        vpnNetworks = view.node("vpn_networks");
        vpnNetworks.setText(draft.vpn().networks);
        traceFamily = familySelector("trace", traceHost, draft.trace().family);
        view.<StackPane>node("traceFamily").getChildren().setAll(traceFamily.node());
        return info(card(view.node("traceCard"), I_ROUTE, "Traceroute", null, null),
                "Las redes de la VPN se exploran por ventanas acotadas en IPv4. En IPv6 solo se usan destinos conocidos o /128, nunca un /64 completo.");
    }

    private VBox bandwidthCard() {
        // EL COMBO SOLO RELLENA HOST, PUERTO Y PROTOCOLO CON UN SERVIDOR iPerf CONOCIDO Y SE GUARDAN ESOS TRES CAMPOS
        bandwidthServer = view.node("bandwidth_server");
        for (Endpoint preset: Endpoint.IPERF) bandwidthServer.getItems().add(preset.name());
        bandwidthServer.getItems().add(CUSTOM_SERVER);
        bandwidthHost = view.node("bandwidth_host");
        bandwidthHost.setText(draft.bandwidth().host);
        TextField port = view.node("bandwidth_port");
        bind(port, draft.bandwidth(), "port");
        Runnable sync = () -> {
            boolean iperf = bandwidthProtocol.value() == Protocol.IPERF;
            port.setDisable(!iperf);
            Endpoint preset = null;
            try { if (iperf) preset = Endpoint.iperf(bandwidthHost.getText().trim(), Integer.parseInt(port.getText().trim())); }
            catch (NumberFormatException incomplete) { /* UN PUERTO A MEDIO ESCRIBIR ES UN SERVIDOR PERSONALIZADO */ }
            bandwidthServer.setValue(preset == null ? CUSTOM_SERVER : preset.name());
        };
        bandwidthProtocol = segmented(List.of(Protocol.values()), Protocol::label, null, draft.bandwidth().protocol, protocol -> sync.run());
        for (Protocol protocol: Protocol.values())
            bandwidthProtocol.button(protocol).setId("bandwidth-protocol-" + protocol.name().toLowerCase(Locale.ROOT));
        view.<StackPane>node("bandwidthProtocol").getChildren().setAll(bandwidthProtocol.node());
        bandwidthServer.valueProperty().addListener((o, before, after) -> {
            for (Endpoint preset: Endpoint.IPERF) if (preset.name().equals(after)) {
                bandwidthHost.setText(preset.host());
                port.setText(Integer.toString(preset.port()));
                bandwidthProtocol.select(Protocol.IPERF);
                sync.run();
            }
        });
        bandwidthHost.textProperty().addListener((o, before, after) -> sync.run());
        port.textProperty().addListener((o, before, after) -> sync.run());
        sync.run();

        bandwidthDuration = view.node("bandwidth_duration");
        bind(bandwidthDuration, draft.bandwidth(), "durationSec");
        bind(view.node("bandwidth_retries"), draft.bandwidth(), "retries");
        bandwidthFamily = familySelector("bandwidth", null, draft.bandwidth().family);
        view.<StackPane>node("bandwidthFamily").getChildren().setAll(bandwidthFamily.node());
        return info(card(view.node("bandwidthCard"), I_SPEED, "Ancho de banda", null, null),
                "Solo se mide al pulsar Reanalizar. iPerf reparte la duración entre descarga y subida, por eso la redondea a segundos pares. "
                        + "Los reintentos se suman al primer intento y 0 los desactiva.");
    }

    // SELECTOR IPv4/IPv6: UN LITERAL IPv6 EN EL HOST FUERZA IPv6 Y DESHABILITA IPv4
    private static Segmented<Family> familySelector(String id, TextField hostField, Family selected) {
        Segmented<Family> family = segmented(List.of(Family.IPv4, Family.IPv6), Family::name, null, selected, chosen -> {});
        family.button(Family.IPv4).setId(id + "-ipv4");
        family.button(Family.IPv6).setId(id + "-ipv6");
        if (hostField != null) {
            Runnable adjust = () -> {
                Ip literal = Ip.parse(hostField.getText().trim());
                boolean v6only = literal != null && literal.v6();
                family.button(Family.IPv4).setDisable(v6only);
                if (v6only) family.select(Family.IPv6);
            };
            hostField.textProperty().addListener((o, ov, nv) -> adjust.run());
            adjust.run();
        }
        return family;
    }

    private VBox dnsCard() {
        dnsHostname = view.node("dns_hostname");
        dnsHostname.setText(draft.dns().hostname);

        dnsRowsBox = view.node("dnsRows");
        for (Dns r: draft.dns().resolvers)
            dnsRowsBox.getChildren().add(dnsRow(r.name(), String.join(", ", r.servers().stream().map(Ip::text).toList())));

        Button add = button("Añadir servidor", I_ADD, false);
        add.setId("dns-add");
        add.getStyleClass().add("nx-btn-sm");
        add.setOnAction(e -> {
            dnsRowsBox.getChildren().add(dnsRow("", ""));
            requestConfigLayout();
        });

        FlowPane records = view.node("dnsRecords");
        for (String type: RECORD_TYPES) records.getChildren().add(recordTag(type, draft.dns().records.contains(type)));

        view.<HBox>node("dnsActions").getChildren().add(add);
        return card(view.node("dnsCard"), I_GLOBE, "Comprobación DNS", null, null);
    }

    private VBox ipv6Card() {
        Pane defaults = view.node("ipv6Defaults");
        for (String host: Ipv6.ANCHORS) {
            Label name = tag(host, "nx-tag-neutral");
            name.setId("ipv6-default-host");
            defaults.getChildren().add(name);
        }
        ipv6RowsBox = view.node("ipv6Rows");
        for (String host: draft.ipv6().hosts) ipv6RowsBox.getChildren().add(ipv6Row(host));
        Button add = button("Añadir destino", I_ADD, false);
        add.setId("ipv6-add");
        add.getStyleClass().add("nx-btn-sm");
        add.setOnAction(event -> {
            ipv6RowsBox.getChildren().add(ipv6Row(""));
            requestConfigLayout();
        });
        view.<HBox>node("ipv6Actions").getChildren().add(add);
        int total = NexusConfig.entry("ipv6.hosts").max() + Ipv6.ANCHORS.size();
        return info(card(view.node("ipv6Card"), I_GLOBE, "Doble pila / IPv6", null, null),
                "Mide TCP y TLS por IPv4 e IPv6 hacia cada destino. Los adicionales necesitan IPv4, IPv6 y HTTPS en el puerto 443, hasta "
                        + total + " destinos en total.");
    }

    private HBox ipv6Row(String host) {
        TextField field = input(host);
        field.setId("ipv6-host");
        field.setPromptText("example.com");
        HBox.setHgrow(field, Priority.ALWAYS);
        HBox row = new HBox(8, field);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setMinWidth(0);
        row.getChildren().add(iconButton(I_DELETE, "Quitar destino", () -> {
            ipv6RowsBox.getChildren().remove(row);
            requestConfigLayout();
        }));
        return row;
    }

    private VBox wifiCard() {
        wifiRefresh = view.node("wifi_refresh");
        Entry refresh = NexusConfig.entry("wifi.refreshSec");
        for (int seconds = refresh.min(); seconds <= refresh.max(); seconds++) wifiRefresh.getItems().add(seconds);
        wifiRefresh.setValue(draft.wifi().refreshSec);
        wifiRefresh.setConverter(new StringConverter<>() {
            @Override
            public String toString(Integer seconds) {
                return seconds == null ? "" : seconds + (seconds == 1 ? " segundo" : " segundos");
            }

            @Override
            public Integer fromString(String text) {
                return draft.wifi().refreshSec;
            }
        });
        return info(card(view.node("wifiCard"), I_WIFI, "Wi-Fi", null, null), "Lee la caché WLAN de Windows sin forzar un escaneo del espectro.");
    }

    private HBox dnsRow(String name, String ip) {
        TextField n = input(name);
        TextField i = input(ip);
        n.setId("dns-resolver-name");
        n.setPromptText("Nombre");
        i.setId("dns-resolver-ip");
        i.setPromptText("IP, separadas por coma");
        i.getStyleClass().add("nx-mono");
        HBox.setHgrow(n, Priority.ALWAYS);
        HBox.setHgrow(i, Priority.ALWAYS);
        HBox row = new HBox(8, n, i);
        row.setMinWidth(0);
        row.setAlignment(Pos.CENTER_LEFT);
        Button delete = iconButton(I_DELETE, "Quitar servidor", () -> {
            dnsRowsBox.getChildren().remove(row);
            requestConfigLayout();
        });
        delete.setId("dns-delete");
        row.getChildren().add(delete);
        return row;
    }

    private VBox networkCard(Runnable onNetwork) {
        Button edit = button("Editar IP y DNS", I_EDIT, false);
        edit.setOnAction(event -> onNetwork.run());
        view.<HBox>node("networkActions").getChildren().add(edit);
        return info(card(view.node("networkCard"), I_NETWORK, "Direccionamiento", null, null),
                "Los cambios piden UAC, comprueban DAD y se revierten solos si el enlace no vuelve.");
    }

    private Label recordTag(String name, boolean selected) {
        Label t = new Label(name);
        t.getStyleClass().addAll("nx-tag", "nx-clickable", selected ? "nx-tag-outline" : "nx-tag-neutral");
        t.setOnMouseClicked(e -> {
            if (t.getStyleClass().remove("nx-tag-outline")) t.getStyleClass().add("nx-tag-neutral");
            else {
                t.getStyleClass().remove("nx-tag-neutral");
                t.getStyleClass().add("nx-tag-outline");
            }
        });
        recordTags.add(t);
        return t;
    }

    // RECOGIDA DE VALORES

    // VUELCA LOS CONTROLES AL BORRADOR. UN ENTERO ILEGIBLE ABRE EL AVISO Y DETIENE EL GUARDADO
    private boolean collect() {
        for (NumberField number: numbers) {
            Entry entry = number.entry();
            try {
                entry.value(number.holder(), Integer.parseInt(number.input().getText().trim()));
            } catch (NumberFormatException invalid) {
                number.input().requestFocus();
                warn(number.input(), NexusConfig.group(number.holder().getClass()).label() + " · " + entry.label()
                        + ": ingresa un número entero entre " + entry.min() + " y " + entry.max() + ".");
                return false;
            }
        }
        for (SwitchField field: switches) field.entry().value(field.holder(), field.toggle().isSelected());
        draft.ping().host = pingHost.getText().trim();
        draft.ping().family = pingFamily.value();

        draft.trace().host = traceHost.getText().trim();
        draft.trace().resolve = traceResolve.isSelected();
        draft.trace().family = traceFamily.value();
        draft.vpn().networks = vpnNetworks.getText().strip();

        NexusConfig.Bandwidth bandwidth = draft.bandwidth();
        bandwidth.host = bandwidthHost.getText().trim();
        bandwidth.protocol = bandwidthProtocol.value();
        bandwidth.family = bandwidthFamily.value();
        // iPerf MIDE DESCARGA Y SUBIDA EN MITADES IGUALES: UNA DURACION IMPAR DENTRO DEL RANGO SUBE AL PAR SIGUIENTE
        Entry duration = NexusConfig.entry("bandwidth.durationSec");
        if (bandwidth.protocol == Protocol.IPERF && (bandwidth.durationSec & 1) == 1
                && bandwidth.durationSec >= duration.min() && bandwidth.durationSec < duration.max()) bandwidth.durationSec++;
        bandwidthDuration.setText(Integer.toString(bandwidth.durationSec));

        if (wifiRefresh.getValue() != null) draft.wifi().refreshSec = wifiRefresh.getValue();

        draft.dns().hostname = dnsHostname.getText().trim();
        List<Dns> resolvers = new ArrayList<>();
        for (Node n: dnsRowsBox.getChildren()) {
            HBox row = (HBox) n;
            String name = ((TextField) row.getChildren().get(0)).getText().trim();
            TextField field = (TextField) row.getChildren().get(1);
            List<Ip> servers = new ArrayList<>();
            for (String text: field.getText().split(",")) servers.add(Ip.parse(text));
            if (servers.contains(null)) {
                field.requestFocus();
                warn(field, "DNS · Servidores: \"" + field.getText().trim() + "\" no es una dirección IP.");
                return false;
            }
            resolvers.add(Dns.of(name.isBlank() ? servers.getFirst().text() : name, servers));
        }
        draft.dns().resolvers = resolvers;
        // LOS TIPOS SIN ETIQUETA EN LA TARJETA (EDITADOS EN EL ARCHIVO O POR MCP) SE CONSERVAN
        List<String> records = new ArrayList<>(draft.dns().records.stream()
                .filter(record -> Arrays.stream(RECORD_TYPES).noneMatch(record::equalsIgnoreCase)).toList());
        for (Label t: recordTags)
            if (t.getStyleClass().contains("nx-tag-outline")) records.add(t.getText());
        draft.dns().records = records;
        List<String> hosts = new ArrayList<>();
        for (Node node: ipv6RowsBox.getChildren())
            hosts.add(((TextField) ((HBox) node).getChildren().getFirst()).getText().trim().toLowerCase(Locale.ROOT));
        draft.ipv6().hosts = hosts;
        return true;
    }

    // UTILITY

    // ENLAZA UN CAMPO DE TEXTO AL ENTERO DECLARADO: VALOR, RANGO COMO PISTA Y RECOGIDA GENERICA
    private void bind(TextField input, Holder holder, String name) {
        Entry entry = NexusConfig.group(holder.getClass()).entries().stream()
                .filter(candidate -> candidate.field().getName().equals(name)).findFirst().orElseThrow();
        input.setText(String.valueOf(entry.value(holder)));
        input.setPromptText(entry.min() + "–" + entry.max());
        numbers.add(new NumberField(entry, holder, input));
    }

    private static void warn(Node source, String text) {
        if (source.getScene() != null && source.getScene().getRoot() instanceof StackPane owner)
            message(owner, I_WARN, State.AMBER, "Ajuste no válido", text);
    }

    private TextField input(String value) {
        TextField t = new TextField(value);
        t.getStyleClass().add("nx-input");
        return t;
    }
}
