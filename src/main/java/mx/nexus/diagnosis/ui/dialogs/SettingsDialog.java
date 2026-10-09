package mx.nexus.diagnosis.ui.dialogs;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.config.Timing;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.report.State;
import mx.nexus.diagnosis.ui.components.FxmlView;
import java.util.*;
import java.util.function.Consumer;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.util.StringConverter;

import static mx.nexus.diagnosis.config.Settings.*;
import static mx.nexus.diagnosis.config.Timing.DHCP_RETRY;
import static mx.nexus.diagnosis.config.Timing.DHCP_WINDOW;
import static mx.nexus.diagnosis.ui.components.Components.*;

// DIÁLOGO DE CONFIGURACIÓN: EDITA UN BORRADOR DE LOS AJUSTES DE SONDAS Y SERVIDORES DNS.
// AL GUARDAR, ENTREGA LOS VALORES AL CONTROLADOR PARA PERSISTIRLOS Y APLICARLOS.
public final class SettingsDialog {
    private static final String[] RECORD_TYPES = {"A", "AAAA", "MX", "TXT", "NS"};
    private static final double CONFIG_GAP = 14;

    private final VBox node;
    private final Settings settings;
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

    // CONTROLES CUYO VALOR SE RECOGE AL GUARDAR
    private TextField pingHost, pingCount, pingInterval, pingTimeout;
    private TextField traceHost, traceMaxHops, vpnNetworks;
    private CheckBox traceResolve;
    private ComboBox<String> bandwidthServer;
    private TextField bandwidthDuration, bandwidthRetries, bandwidthCustomHost;
    private CheckBox bandwidthConsent;
    private ComboBox<Integer> wifiRefresh;
    private final ToggleGroup bandwidthProtocol = new ToggleGroup();
    private final ToggleGroup pingFamily = new ToggleGroup();
    private final ToggleGroup traceFamily = new ToggleGroup();
    private final ToggleGroup bandwidthFamily = new ToggleGroup();
    private TextField dnsHostname;
    private VBox dnsRowsBox;
    private VBox ipv6RowsBox;
    private final List<Label> recordTags = new ArrayList<>();
    private final Map<Timing, TextField> timingFields = new EnumMap<>(Timing.class);

    public SettingsDialog(Settings settings, Runnable onCancel, Consumer<Settings> onSave, Runnable onNetwork) {
        this.settings = settings.copy();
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
            if (!validTimings()) return;
            collectSettings();
            String error = this.settings.validationError();
            if (!error.isEmpty()) {
                if (save.getScene() != null && save.getScene().getRoot() instanceof StackPane owner)
                    message(owner, I_WARN, State.AMBER, "Parámetro de análisis no válido", error);
                return;
            }
            onSave.accept(this.settings);
        });

        Button cancel = textButton("Cancelar", onCancel);
        cancel.setId("config-cancel");

        // CUERPO: TARJETAS DECLARATIVAS Y LÍMITES GENERADOS DESDE TIMING
        List<VBox> sections = new ArrayList<>(List.of(pingCard(), traceCard(), bandwidthCard(), dnsCard(), ipv6Card(), wifiCard(), networkCard(onNetwork)));
        for (String group: Arrays.stream(Timing.values()).map(Timing::group).distinct().toList()) {
            VBox fields = new VBox(10);
            for (Timing timing: Timing.values())
                if (timing.group().equals(group)) {
                    TextField value = input(Integer.toString(settings.timing(timing)));
                    value.setId("timing-" + timing.name());
                    value.setPromptText(timing.min() + "–" + timing.max());
                    value.setPrefWidth(100);
                    value.setMaxWidth(100);
                    value.setMinWidth(85);
                    timingFields.put(timing, value);
                    Label label = styled(timing.label() + " (" + timing.unit() + ")", "nx-field-label");
                    label.setWrapText(true);
                    label.setMinWidth(0);
                    label.setMaxWidth(Double.MAX_VALUE);
                    HBox.setHgrow(label, Priority.ALWAYS);
                    HBox row = new HBox(12, label, value);
                    row.setAlignment(Pos.CENTER_LEFT);
                    fields.getChildren().add(row);
                }
            if (group.equals("Monitorización")) {
                Label note = styled("Los intervalos guardados se aplican de inmediato. Una comprobación en curso termina antes de su siguiente ronda. "
                        + "Las pruebas de carga y las herramientas NeXus pausan las sondas automáticas de red.", "nx-sub");
                note.setWrapText(true);
                sections.addFirst(card(11.2, cardHeader(I_SETTING, group, "Comprobaciones automáticas de conexión"), fields, note));
            } else {
                fields.setVisible(false);
                fields.managedProperty().bind(fields.visibleProperty());
                fields.visibleProperty().addListener((observable, oldVisible, visible) -> requestConfigLayout());
                Button detail = textButton("Editar límites de tiempo", () -> fields.setVisible(!fields.isVisible()));
                sections.add(card(11.2, cardHeader(I_SETTING, group, "Tiempos de espera y ventanas de medición"), detail, fields));
            }
        }
        cards = sections.toArray(VBox[]::new);
        for (VBox c: cards) {
            c.setMaxWidth(Double.MAX_VALUE);
        }
        scroll.viewportBoundsProperty().addListener((o, oldBounds, bounds) -> reflowConfig(bounds.getWidth()));

        node = dialogPanel(I_SETTING, "Configuración", "Parámetros de las pruebas y monitorización automática", scroll, cancel, save);
        node.setId("config-dialog");
        node.getStyleClass().add("nx-config-dialog");
        reflowConfig(1100);
    }

    public VBox node() {
        return node;
    }

    // DISTRIBUYE SEGUN LA ALTURA GESTIONADA ACTUAL; SOLO MUTA EL ARBOL SI CAMBIA EL REPARTO.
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

    // ===================== TARJETAS =====================

    private VBox pingCard() {
        pingHost = view.node("ping_host");
        pingHost.setText(settings.pingHost);
        pingCount = view.node("ping_count");
        pingCount.setText(Integer.toString(settings.pingCount));
        pingInterval = view.node("ping_interval");
        pingInterval.setText(Integer.toString(settings.pingIntervalMs));
        pingTimeout = view.node("ping_timeout");
        pingTimeout.setText(Integer.toString(settings.pingTimeoutMs));
        view.<StackPane>node("pingFamily").getChildren().setAll(familySelector(pingFamily, pingHost, settings.pingFamily));
        view.<StackPane>node("pingIcon").getChildren().add(icon(I_HEART, 24, ACCENT_300));
        return view.node("pingCard");
    }

    private VBox traceCard() {
        traceHost = view.node("trace_host");
        traceHost.setText(settings.traceHost);
        traceMaxHops = view.node("trace_max_hops");
        traceMaxHops.setText(Integer.toString(settings.traceMaxHops));

        traceResolve = view.node("trace_resolve");
        traceResolve.setSelected(settings.traceResolve);
        vpnNetworks = view.node("vpn_networks");
        vpnNetworks.setText(settings.vpnNetworks);
        view.<StackPane>node("traceFamily").getChildren().setAll(familySelector(traceFamily, traceHost, settings.traceFamily));
        view.<StackPane>node("traceIcon").getChildren().add(icon(I_ROUTE, 24, ACCENT_300));
        return view.node("traceCard");
    }

    private VBox bandwidthCard() {
        bandwidthServer = view.node("bandwidth_server");
        bandwidthServer.getItems().addAll(Settings.BW_QRO, Settings.BW_DAL, Settings.BW_CUSTOM);
        // LOS ITEMS SON CLAVES ESTABLES; EL CONVERSOR MUESTRA LA ETIQUETA HUMANA SIN PERSISTIRLA
        bandwidthServer.setConverter(new StringConverter<>() {
            @Override
            public String toString(String key) {
                return Settings.bwLabel(key);
            }

            @Override
            public String fromString(String label) {
                for (String key: bandwidthServer.getItems()) if (Settings.bwLabel(key).equals(label)) return key;
                return Settings.BW_QRO;
            }
        });
        bandwidthServer.setValue(settings.bwServer);

        // FILA PERSONALIZADA: IP/URL + PROTOCOLO; SOLO VISIBLE CUANDO EL SERVIDOR ES "Personalizado"
        bandwidthCustomHost = view.node("bandwidth_custom_host");
        bandwidthCustomHost.setText(settings.bwCustomHost);
        VBox customRow = view.node("bandwidthCustom");
        view.<StackPane>node("bandwidthProtocol").getChildren().setAll(segmented(bandwidthProtocol, new String[]{"HTTP", "iPerf"}, settings.bwCustomProtocol));
        customRow.managedProperty().bind(customRow.visibleProperty());
        Runnable toggleCustom = () -> customRow.setVisible(Settings.BW_CUSTOM.equals(bandwidthServer.getValue()));
        bandwidthServer.valueProperty().addListener((o, ov, nv) -> toggleCustom.run());
        toggleCustom.run();
        customRow.visibleProperty().addListener((observable, oldVisible, visible) -> requestConfigLayout());

        bandwidthDuration = view.node("bandwidth_duration");
        bandwidthDuration.setText(Integer.toString(settings.bwDurationSec));
        bandwidthRetries = view.node("bandwidth_retries");
        bandwidthRetries.setText(Integer.toString(settings.bwRetries));
        bandwidthRetries.setPromptText(BANDWIDTH_RETRIES_MIN + "–" + BANDWIDTH_RETRIES_MAX);
        bandwidthConsent = view.node("bandwidth_consent");
        bandwidthConsent.setSelected(settings.bwConsent);

        view.<StackPane>node("bandwidthFamily").getChildren().setAll(familySelector(bandwidthFamily, null, settings.bwFamily));
        view.<StackPane>node("bandwidthIcon").getChildren().add(icon(I_SPEED, 24, ACCENT_300));
        return view.node("bandwidthCard");
    }

    // SELECTOR IPv4/IPv6: UN LITERAL IPv6 EN EL HOST FUERZA IPv6 Y DESHABILITA IPv4
    private HBox familySelector(ToggleGroup group, TextField hostField, String selected) {
        ToggleButton v4 = familyButton("IPv4", group);
        ToggleButton v6 = familyButton("IPv6", group);
        String familyId = group == pingFamily ? "ping" : group == traceFamily ? "trace" : "bandwidth";
        v4.setId(familyId + "-ipv4");
        v6.setId(familyId + "-ipv6");
        if ("IPv6".equalsIgnoreCase(selected)) v6.setSelected(true);
        else v4.setSelected(true);
        HBox seg = new HBox(v4, v6);
        seg.getStyleClass().add("nx-seg");
        group.selectedToggleProperty().addListener((o, old, now) -> {
            if (now == null && old != null) old.setSelected(true);
        });
        if (hostField != null) {
            Runnable adjust = () -> {
                boolean v6only = IpTools.isV6Literal(hostField.getText());
                v4.setDisable(v6only);
                if (v6only) v6.setSelected(true);
            };
            hostField.textProperty().addListener((o, ov, nv) -> adjust.run());
            adjust.run();
        }
        return seg;
    }

    private ToggleButton familyButton(String text, ToggleGroup group) {
        ToggleButton b = new ToggleButton(text);
        b.setToggleGroup(group);
        b.setMaxWidth(Double.MAX_VALUE);
        b.setFocusTraversable(false);
        HBox.setHgrow(b, Priority.ALWAYS);
        return b;
    }

    private VBox dnsCard() {
        dnsHostname = view.node("dns_hostname");
        dnsHostname.setText(settings.dnsHostname);

        dnsRowsBox = view.node("dnsRows");
        for (Settings.Resolver r: settings.resolvers) dnsRowsBox.getChildren().add(dnsRow(r.name(), r.ip()));

        Button add = button("Añadir servidor DNS", I_ADD, false);
        add.setId("dns-add");
        add.setOnAction(e -> {
            dnsRowsBox.getChildren().add(dnsRow("", ""));
            requestConfigLayout();
        });

        FlowPane records = view.node("dnsRecords");
        for (String type: RECORD_TYPES) records.getChildren().add(recordTag(type, settings.dnsRecords.contains(type)));

        view.<HBox>node("dnsActions").getChildren().add(add);
        view.<StackPane>node("dnsIcon").getChildren().add(icon(I_GLOBE, 24, ACCENT_300));
        return view.node("dnsCard");
    }

    private VBox ipv6Card() {
        VBox defaults = view.node("ipv6Defaults");
        for (String host: IPV6_DEFAULT_HOSTS) {
            Label name = styled(host, "nx-mono");
            name.setId("ipv6-default-host");
            defaults.getChildren().add(name);
        }
        ipv6RowsBox = view.node("ipv6Rows");
        for (String host: settings.ipv6Hosts) ipv6RowsBox.getChildren().add(ipv6Row(host));
        Button add = button("Añadir destino de doble pila", I_ADD, false);
        add.setId("ipv6-add");
        add.setOnAction(event -> {
            ipv6RowsBox.getChildren().add(ipv6Row(""));
            requestConfigLayout();
        });
        view.<Label>node("ipv6Note").setText("Se conservan los tres destinos predeterminados. Añade nombres con IPv4 e IPv6 y HTTPS en el puerto 443. Máximo "
                + IPV6_HOSTS_MAX + " destinos en total.");
        view.<HBox>node("ipv6Actions").getChildren().add(add);
        view.<StackPane>node("ipv6Icon").getChildren().add(icon(I_GLOBE, 24, ACCENT_300));
        return view.node("ipv6Card");
    }

    private HBox ipv6Row(String host) {
        TextField field = input(host);
        field.setId("ipv6-host");
        field.setPromptText("dominio, p. ej. example.com");
        HBox.setHgrow(field, Priority.ALWAYS);
        Button remove = iconButton(I_DELETE, "Eliminar destino adicional", () -> {});
        HBox row = new HBox(8, field, remove);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setMinWidth(0);
        remove.setOnAction(event -> {
            ipv6RowsBox.getChildren().remove(row);
            requestConfigLayout();
        });
        return row;
    }

    private VBox wifiCard() {
        wifiRefresh = view.node("wifi_refresh");
        for (int seconds = Settings.WIFI_REFRESH_MIN_SECONDS; seconds <= Settings.WIFI_REFRESH_MAX_SECONDS; seconds++)
            wifiRefresh.getItems().add(seconds);
        wifiRefresh.setValue(Settings.clampWifiRefreshSeconds(settings.wifiRefreshSeconds));
        wifiRefresh.setConverter(new StringConverter<>() {
            @Override
            public String toString(Integer seconds) {
                return seconds == null ? "" : seconds + (seconds == 1 ? " segundo" : " segundos");
            }

            @Override
            public Integer fromString(String text) {
                return settings.wifiRefreshSeconds;
            }
        });
        view.<StackPane>node("wifiIcon").getChildren().add(icon(I_WIFI, 24, ACCENT_300));
        return view.node("wifiCard");
    }

    private HBox dnsRow(String name, String ip) {
        TextField n = input(name);
        TextField i = input(ip);
        n.setId("dns-resolver-name");
        i.setId("dns-resolver-ip");
        i.getStyleClass().add("nx-mono");
        HBox.setHgrow(n, Priority.ALWAYS);
        HBox.setHgrow(i, Priority.ALWAYS);
        Button del = iconButton(I_DELETE, "Eliminar servidor DNS", () -> {});
        del.setId("dns-delete");
        HBox row = new HBox(8, n, i, del);
        row.setMinWidth(0);
        row.setAlignment(Pos.CENTER_LEFT);
        del.setOnAction(e -> {
            dnsRowsBox.getChildren().remove(row);
            requestConfigLayout();
        });
        return row;
    }

    private VBox networkCard(Runnable onNetwork) {
        Button edit = button("Editar direccionamiento", I_EDIT, false);
        edit.setOnAction(event -> onNetwork.run());
        view.<HBox>node("networkActions").getChildren().add(edit);
        view.<StackPane>node("networkIcon").getChildren().add(icon(I_NETWORK, 24, ACCENT_300));
        return view.node("networkCard");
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

    // ===================== RECOGIDA DE VALORES =====================

    // VUELCA LOS CONTROLES A Settings; SE LLAMA SOLO AL GUARDAR (CANCELAR DESCARTA)
    private void collectSettings() {
        timingFields.forEach((timing, field) -> settings.timing(timing, Integer.parseInt(field.getText().trim())));
        settings.pingHost = pingHost.getText().trim();
        settings.pingCount = integerValue(pingCount, settings.pingCount);
        settings.pingIntervalMs = integerValue(pingInterval, settings.pingIntervalMs);
        settings.pingTimeoutMs = integerValue(pingTimeout, settings.pingTimeoutMs);
        settings.pingFamily = selected(pingFamily, settings.pingFamily);

        settings.traceHost = traceHost.getText().trim();
        settings.traceMaxHops = integerValue(traceMaxHops, settings.traceMaxHops);
        settings.traceResolve = traceResolve.isSelected();
        settings.vpnNetworks = vpnNetworks.getText().strip();
        settings.traceFamily = selected(traceFamily, settings.traceFamily);

        if (bandwidthServer.getValue() != null) settings.bwServer = bandwidthServer.getValue();
        // EL SEGMENTED MUESTRA "iPerf"/"HTTP" PERO SE PERSISTE LA CLAVE EN MAYUSCULAS
        settings.bwCustomProtocol = selected(bandwidthProtocol, settings.bwCustomProtocol).toUpperCase(Locale.ROOT);
        settings.bwDurationSec = Settings.normalizeBandwidthDuration(settings.bwServer,
                settings.bwCustomProtocol, integerValue(bandwidthDuration, settings.bwDurationSec));
        bandwidthDuration.setText(Integer.toString(settings.bwDurationSec));
        settings.bwRetries = integerValue(bandwidthRetries, settings.bwRetries);
        settings.bwFamily = selected(bandwidthFamily, settings.bwFamily);
        settings.bwCustomHost = bandwidthCustomHost.getText().trim();
        settings.bwConsent = bandwidthConsent.isSelected();

        if (wifiRefresh.getValue() != null)
            settings.wifiRefreshSeconds = Settings.clampWifiRefreshSeconds(wifiRefresh.getValue());

        settings.dnsHostname = dnsHostname.getText().trim();
        settings.resolvers.clear();
        for (Node n: dnsRowsBox.getChildren()) {
            HBox row = (HBox) n;
            String name = ((TextField) row.getChildren().get(0)).getText().trim();
            String ip = ((TextField) row.getChildren().get(1)).getText().trim();
            settings.resolvers.add(new Settings.Resolver(name.isBlank() ? ip : name, ip));
        }

        List<String> unknownRecords = settings.dnsRecords.stream()
                .filter(record -> Arrays.stream(RECORD_TYPES).noneMatch(record::equalsIgnoreCase)).toList();
        settings.dnsRecords.clear();
        settings.dnsRecords.addAll(unknownRecords);
        for (Label t: recordTags)
            if (t.getStyleClass().contains("nx-tag-outline")) settings.dnsRecords.add(t.getText());
        settings.ipv6Hosts.clear();
        for (Node node: ipv6RowsBox.getChildren()) {
            TextField host = (TextField) ((HBox) node).getChildren().getFirst();
            settings.ipv6Hosts.add(host.getText().trim().toLowerCase(Locale.ROOT));
        }
    }

    // ===================== HELPERS =====================

    private boolean validTimings() {
        for (Map.Entry<Timing, TextField> entry: timingFields.entrySet()) {
            Timing timing = entry.getKey();
            if (!validRange(entry.getValue(), timing.min(), timing.max(), timing.label() + " (" + timing.unit() + ")"))
                return false;
        }
        if (!validRange(timingFields.get(DHCP_RETRY), DHCP_RETRY.min(),
                Math.min(DHCP_RETRY.max(), integerValue(timingFields.get(DHCP_WINDOW), 0) - 1), "Espera entre reintentos DHCP (ms)"))
            return false;
        return validRange(pingInterval, PING_INTERVAL_MIN, PING_INTERVAL_MAX, "Intervalo de Ping (ms)")
                && validRange(pingTimeout, PING_TIMEOUT_MIN, PING_TIMEOUT_MAX, "Tiempo de espera de Ping (ms)")
                && validRange(pingCount, PING_COUNT_MIN, PING_COUNT_MAX, "Cantidad de muestras de Ping")
                && validRange(traceMaxHops, TRACE_HOPS_MIN, TRACE_HOPS_MAX, "Saltos de traceroute")
                && validRange(bandwidthDuration, BANDWIDTH_DURATION_MIN, BANDWIDTH_DURATION_MAX, "Duración del ancho de banda (s)")
                && validRange(bandwidthRetries, BANDWIDTH_RETRIES_MIN, BANDWIDTH_RETRIES_MAX, "Reintentos máximos de ancho de banda");
    }

    private boolean validRange(TextField field, int min, int max, String label) {
        int value = integerValue(field, -1);
        if (value >= min && value <= max) return true;
        field.requestFocus();
        if (field.getScene() != null && field.getScene().getRoot() instanceof StackPane owner)
            message(owner, I_WARN, State.AMBER, "Parámetro de análisis no válido", label + ": ingresa un número entero entre " + min + " y " + max + ".");
        return false;
    }

    private VBox field(String label, Node control) {
        VBox field = new VBox(5, styled(label, "nx-field-label"), control);
        field.setMinWidth(0);
        return field;
    }

    private TextField input(String value) {
        TextField t = new TextField(value);
        t.getStyleClass().add("nx-input");
        return t;
    }

    private HBox segmented(ToggleGroup group, String[] options, String selected) {
        HBox seg = new HBox();
        seg.getStyleClass().add("nx-seg");
        for (String opt: options) {
            ToggleButton b = new ToggleButton(opt);
            if (group == bandwidthProtocol) b.setId("bandwidth-protocol-" + opt.toLowerCase(Locale.ROOT));
            b.setToggleGroup(group);
            b.setMaxWidth(Double.MAX_VALUE);
            b.setFocusTraversable(false);
            HBox.setHgrow(b, Priority.ALWAYS);
            if (opt.equalsIgnoreCase(selected)) b.setSelected(true);
            seg.getChildren().add(b);
        }
        if (group.getSelectedToggle() == null && !seg.getChildren().isEmpty()) {
            ((ToggleButton) seg.getChildren().get(0)).setSelected(true);
        }
        // NO PERMITE DESELECCIONAR: SIEMPRE HAY UNA OPCION ACTIVA
        group.selectedToggleProperty().addListener((obs, old, now) -> {
            if (now == null && old != null) old.setSelected(true);
        });
        return seg;
    }

    private static String selected(ToggleGroup group, String def) {
        ToggleButton t = (ToggleButton) group.getSelectedToggle();
        return t != null ? t.getText() : def;
    }

    private static int integerValue(TextField f, int def) {
        try {
            return Integer.parseInt(f.getText().trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
