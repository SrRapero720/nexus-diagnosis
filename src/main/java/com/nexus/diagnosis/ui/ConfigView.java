package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.config.Timing;
import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.report.State;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.util.StringConverter;

import java.util.*;
import java.util.function.Consumer;

import static com.nexus.diagnosis.config.Timing.DHCP_RETRY;
import static com.nexus.diagnosis.config.Timing.DHCP_WINDOW;
import static com.nexus.diagnosis.config.Settings.*;
import static com.nexus.diagnosis.ui.Fluent.*;

// PANTALLA DE CONFIGURACIÓN: EDITA UN BORRADOR DE LOS AJUSTES DE SONDAS Y SERVIDORES DNS.
// AL GUARDAR, ENTREGA LOS VALORES AL CONTROLADOR PARA PERSISTIRLOS Y APLICARLOS.
final class ConfigView {
    private static final String[] RECORD_TYPES = {"A", "AAAA", "MX", "TXT", "NS"};
    private static final double CONFIG_GAP = 14;

    private final VBox node;
    private final Settings settings;
    private final VBox leftColumn = new VBox(CONFIG_GAP);
    private final VBox rightColumn = new VBox(CONFIG_GAP);
    private final HBox columns = new HBox(CONFIG_GAP, leftColumn, rightColumn);
    private final VBox content;
    private final VBox[] cards;
    private final ScrollPane scroll;
    private int configBucket = -1;
    private double configWidth = 1100;
    private boolean reflowQueued;
    private boolean reflowing;

    // CONTROLES CUYO VALOR SE RECOGE AL GUARDAR
    private TextField pingHostF, pingCountF, pingIntervalF, pingTimeoutF;
    private TextField traceHostF, traceMaxF;
    private CheckBox traceResolveF;
    private ComboBox<String> bwServerF;
    private TextField bwDurationF, bwRetriesF, bwCustomHostF;
    private CheckBox bwConsentF;
    private ComboBox<Integer> wifiRefreshF;
    private final ToggleGroup bwProto = new ToggleGroup();
    private final ToggleGroup pingFamily = new ToggleGroup();
    private final ToggleGroup traceFamily = new ToggleGroup();
    private final ToggleGroup bwFamily = new ToggleGroup();
    private TextField dnsHostnameF;
    private VBox dnsRowsBox;
    private VBox ipv6RowsBox;
    private final List<Label> recordTags = new ArrayList<>();
    private final Map<Timing, TextField> timingFields = new EnumMap<>(Timing.class);

    ConfigView(Settings settings, Runnable onCancel, Consumer<Settings> onSave, Runnable onNetwork) {
        this.settings = settings.copy();

        Button save = button("Guardar cambios", I_CHECK, true);
        save.setId("config-save");
        save.setOnAction(e -> {
            if (!validTimings()) return;
            gather();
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

        content = new VBox(CONFIG_GAP);
        content.setId("config-content");
        content.setMinWidth(0);
        List<VBox> sections = new ArrayList<>(List.of(pingCard(), traceCard(), bwCard(), dnsCard(), ipv6Card(), wifiCard(), networkCard(onNetwork)));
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
                        + "Las pruebas de carga y el modo Nexus pausan las sondas automáticas de red.", "nx-sub");
                note.setWrapText(true);
                sections.addFirst(card(11.2, head(I_SETTING, group, "Comprobaciones automáticas de conexión"), fields, note));
            } else {
                fields.setVisible(false);
                fields.managedProperty().bind(fields.visibleProperty());
                fields.visibleProperty().addListener((observable, oldVisible, visible) -> requestConfigLayout());
                Button detail = textButton("Editar límites de tiempo", () -> fields.setVisible(!fields.isVisible()));
                sections.add(card(11.2, head(I_SETTING, group, "Tiempos de espera y ventanas de medición"), detail, fields));
            }
        }
        cards = sections.toArray(VBox[]::new);
        for (VBox c: cards) {
            c.setMaxWidth(Double.MAX_VALUE);
        }
        leftColumn.setId("config-column-left");
        rightColumn.setId("config-column-right");
        leftColumn.setMinWidth(0);
        rightColumn.setMinWidth(0);
        columns.setId("config-columns");
        columns.setMinWidth(0);
        HBox.setHgrow(leftColumn, Priority.ALWAYS);
        HBox.setHgrow(rightColumn, Priority.ALWAYS);

        scroll = new ScrollPane(content);
        scroll.setId("config-scroll");
        scroll.setFitToWidth(true);
        scroll.setMinSize(0, 0);
        scroll.getStyleClass().add("nx-edge-scroll");
        scroll.viewportBoundsProperty().addListener((o, oldBounds, bounds) -> reflowConfig(bounds.getWidth()));

        node = dialogPanel(I_SETTING, "Configuración", "Parámetros de las pruebas y monitorización automática", scroll, cancel, save);
        node.setId("config-dialog");
        node.getStyleClass().add("nx-config-dialog");
        reflowConfig(1100);
    }

    VBox node() {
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

    private Button textButton(String text, Runnable onCancel) {
        Button b = button(text, null, false);
        b.setOnAction(e -> onCancel.run());
        return b;
    }

    // ===================== TARJETAS =====================

    private VBox pingCard() {
        pingHostF = input(settings.pingHost);
        pingHostF.setId("ping-host");
        pingCountF = input(Integer.toString(settings.pingCount));
        pingCountF.setId("ping-count");
        pingIntervalF = input(Integer.toString(settings.pingIntervalMs));
        pingIntervalF.setId("ping-interval");
        pingTimeoutF = input(Integer.toString(settings.pingTimeoutMs));
        pingTimeoutF.setId("ping-timeout");
        HBox line = new HBox(12, field("Nº de paquetes", pingCountF),
                field("Intervalo (ms)", pingIntervalF), field("Tiempo de espera (ms)", pingTimeoutF));
        grow(line.getChildren());
        return card(11.2, head(I_HEART, "Ping", "Latencia y pérdida hacia un destino"),
                hostFamilyRow("Host / IP destino", pingHostF, pingFamily, settings.pingFamily), line);
    }

    private VBox traceCard() {
        traceHostF = input(settings.traceHost);
        traceHostF.setId("trace-host");
        traceMaxF = input(Integer.toString(settings.traceMaxHops));
        traceMaxF.setId("trace-max-hops");

        traceResolveF = new CheckBox("Resolver nombres de host (DNS inverso)");
        traceResolveF.setId("trace-resolve");
        traceResolveF.setWrapText(true);
        traceResolveF.setSelected(settings.traceResolve);
        return card(11.2, head(I_ROUTE, "Traceroute", "Ruta y saltos hasta el destino"),
                hostFamilyRow("Host / IP destino", traceHostF, traceFamily, settings.traceFamily),
                field("Máx. saltos", traceMaxF), traceResolveF);
    }

    private VBox bwCard() {
        bwServerF = new ComboBox<>();
        bwServerF.getItems().addAll(Settings.BW_QRO, Settings.BW_DAL, Settings.BW_CUSTOM);
        // LOS ITEMS SON CLAVES ESTABLES; EL CONVERSOR MUESTRA LA ETIQUETA HUMANA SIN PERSISTIRLA
        bwServerF.setConverter(new StringConverter<>() {
            @Override
            public String toString(String key) {
                return Settings.bwLabel(key);
            }

            @Override
            public String fromString(String label) {
                for (String key: bwServerF.getItems()) if (Settings.bwLabel(key).equals(label)) return key;
                return Settings.BW_QRO;
            }
        });
        bwServerF.setValue(settings.bwServer);
        bwServerF.setId("bandwidth-server");
        bwServerF.setMaxWidth(Double.MAX_VALUE);

        // FILA PERSONALIZADA: IP/URL + PROTOCOLO; SOLO VISIBLE CUANDO EL SERVIDOR ES "Personalizado"
        bwCustomHostF = input(settings.bwCustomHost);
        bwCustomHostF.setId("bandwidth-custom-host");
        bwCustomHostF.setPromptText("IP o URL del servidor");
        VBox customRow = new VBox(10, field("Host personalizado (IP / URL)", bwCustomHostF),
                field("Protocolo", segmented(bwProto, new String[]{"HTTP", "iPerf"}, settings.bwCustomProtocol)));
        customRow.managedProperty().bind(customRow.visibleProperty());
        Runnable toggleCustom = () -> customRow.setVisible(Settings.BW_CUSTOM.equals(bwServerF.getValue()));
        bwServerF.valueProperty().addListener((o, ov, nv) -> toggleCustom.run());
        toggleCustom.run();
        customRow.visibleProperty().addListener((observable, oldVisible, visible) -> requestConfigLayout());

        bwDurationF = input(Integer.toString(settings.bwDurationSec));
        bwDurationF.setId("bandwidth-duration");
        bwRetriesF = input(Integer.toString(settings.bwRetries));
        bwRetriesF.setId("bandwidth-retries");
        bwRetriesF.setPromptText(BANDWIDTH_RETRIES_MIN + "–" + BANDWIDTH_RETRIES_MAX);
        Label retryNote = styled("0 desactiva; adicionales al intento inicial.", "nx-sub");
        retryNote.setWrapText(true);
        bwConsentF = new CheckBox("Permitir pruebas automáticas después del intervalo configurado");
        bwConsentF.setId("bandwidth-consent");
        bwConsentF.setWrapText(true);
        bwConsentF.setSelected(settings.bwConsent);

        return card(11.2, head(I_SPEED, "Prueba de ancho de banda", "Capacidad bajo carga · requiere consentimiento"),
                serverFamilyRow(bwServerF), customRow, field("Duración total (s; iPerf usa valores pares)", bwDurationF),
                field("Reintentos máximos", bwRetriesF), retryNote, bwConsentF);
    }

    // FILA HOST/SERVIDOR + SELECTOR DE FAMILIA IPv4/IPv6
    private HBox hostFamilyRow(String label, TextField hostField, ToggleGroup group, String selected) {
        VBox host = field(label, hostField);
        HBox.setHgrow(host, Priority.ALWAYS);
        VBox fam = field("IP", familySelector(group, hostField, selected));
        fam.setMinWidth(150);
        fam.setMaxWidth(150);
        HBox row = new HBox(12, host, fam);
        row.setMinWidth(0);
        row.setAlignment(Pos.BOTTOM_LEFT);
        return row;
    }

    // BANDA NO TIENE HOST ESCRITO: EL SELECTOR VA JUNTO AL COMBO Y AMBAS FAMILIAS QUEDAN ELEGIBLES
    private HBox serverFamilyRow(ComboBox<String> server) {
        VBox srv = field("Servidor de prueba", server);
        HBox.setHgrow(srv, Priority.ALWAYS);
        VBox fam = field("IP", familySelector(bwFamily, null, settings.bwFamily));
        fam.setMinWidth(150);
        fam.setMaxWidth(150);
        HBox row = new HBox(12, srv, fam);
        row.setMinWidth(0);
        row.setAlignment(Pos.BOTTOM_LEFT);
        return row;
    }

    // SELECTOR IPv4/IPv6: UN LITERAL IPv6 EN EL HOST FUERZA IPv6 Y DESHABILITA IPv4
    private HBox familySelector(ToggleGroup group, TextField hostField, String selected) {
        ToggleButton v4 = famButton("IPv4", group);
        ToggleButton v6 = famButton("IPv6", group);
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

    private ToggleButton famButton(String text, ToggleGroup group) {
        ToggleButton b = new ToggleButton(text);
        b.setToggleGroup(group);
        b.setMaxWidth(Double.MAX_VALUE);
        b.setFocusTraversable(false);
        HBox.setHgrow(b, Priority.ALWAYS);
        return b;
    }

    private VBox dnsCard() {
        dnsHostnameF = input(settings.dnsHostname);
        dnsHostnameF.setId("dns-hostname");
        dnsHostnameF.setPromptText("dominio a resolver, p. ej. example.com");

        dnsRowsBox = new VBox(8);
        for (Settings.Resolver r: settings.resolvers) dnsRowsBox.getChildren().add(dnsRow(r.name(), r.ip()));

        Button add = button("Añadir servidor DNS", I_ADD, false);
        add.setId("dns-add");
        add.setOnAction(e -> {
            dnsRowsBox.getChildren().add(dnsRow("", ""));
            requestConfigLayout();
        });

        FlowPane records = new FlowPane(6, 6);
        for (String type: RECORD_TYPES) records.getChildren().add(recordTag(type, settings.dnsRecords.contains(type)));

        return card(11.2, head(I_GLOBE, "Comprobación DNS", "Resolución, cifrado y DNSSEC"), field("Nombre de host a comprobar", dnsHostnameF),
                dnsRowsBox, add, field("Registros a comprobar", records));
    }

    private VBox ipv6Card() {
        VBox defaults = new VBox(5);
        for (String host: IPV6_DEFAULT_HOSTS) {
            Label name = styled(host, "nx-mono");
            name.setId("ipv6-default-host");
            defaults.getChildren().add(name);
        }
        ipv6RowsBox = new VBox(8);
        for (String host: settings.ipv6Hosts) ipv6RowsBox.getChildren().add(ipv6Row(host));
        Button add = button("Añadir destino de doble pila", I_ADD, false);
        add.setId("ipv6-add");
        add.setOnAction(event -> {
            ipv6RowsBox.getChildren().add(ipv6Row(""));
            requestConfigLayout();
        });
        Label note = styled("Se conservan los tres destinos predeterminados. Añade nombres con IPv4 e IPv6 y HTTPS en el puerto 443. Máximo "
                + IPV6_HOSTS_MAX + " destinos en total.", "nx-sub");
        note.setWrapText(true);
        return card(11.2, head(I_GLOBE, "Doble pila / IPv6", "Conexiones TCP y TLS por IPv4 e IPv6"),
                field("Destinos predeterminados", defaults), ipv6RowsBox, add, note);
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
        wifiRefreshF = new ComboBox<>();
        for (int seconds = Settings.WIFI_REFRESH_MIN_SECONDS; seconds <= Settings.WIFI_REFRESH_MAX_SECONDS; seconds++)
            wifiRefreshF.getItems().add(seconds);
        wifiRefreshF.setValue(Settings.clampWifiRefreshSeconds(settings.wifiRefreshSeconds));
        wifiRefreshF.setId("wifi-refresh");
        wifiRefreshF.setMaxWidth(Double.MAX_VALUE);
        wifiRefreshF.setConverter(new StringConverter<>() {
            @Override
            public String toString(Integer seconds) {
                return seconds == null ? "" : seconds + (seconds == 1 ? " segundo" : " segundos");
            }

            @Override
            public Integer fromString(String text) {
                return settings.wifiRefreshSeconds;
            }
        });
        return card(11.2, head(I_WIFI, "Wi-Fi", "Radio, puntos de acceso y señal en vivo"),
                field("Intervalo de actualización", wifiRefreshF),
                styled("Consulta la caché WLAN de Windows; no fuerza un escaneo del espectro.", "nx-sub"));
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
        return card(11.2, head(I_NETWORK, "Red local", "IPv4, IPv6 estable, puerta de enlace, DNS y privacidad"),
                styled("Los cambios usan UAC, validación DAD y reversión automática si el enlace no reaparece.", "nx-sub"),
                edit);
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
    private void gather() {
        timingFields.forEach((timing, field) -> settings.timing(timing, Integer.parseInt(field.getText().trim())));
        settings.pingHost = pingHostF.getText().trim();
        settings.pingCount = intOr(pingCountF, settings.pingCount);
        settings.pingIntervalMs = intOr(pingIntervalF, settings.pingIntervalMs);
        settings.pingTimeoutMs = intOr(pingTimeoutF, settings.pingTimeoutMs);
        settings.pingFamily = selected(pingFamily, settings.pingFamily);

        settings.traceHost = traceHostF.getText().trim();
        settings.traceMaxHops = intOr(traceMaxF, settings.traceMaxHops);
        settings.traceResolve = traceResolveF.isSelected();
        settings.traceFamily = selected(traceFamily, settings.traceFamily);

        if (bwServerF.getValue() != null) settings.bwServer = bwServerF.getValue();
        // EL SEGMENTED MUESTRA "iPerf"/"HTTP" PERO SE PERSISTE LA CLAVE EN MAYUSCULAS
        settings.bwCustomProtocol = selected(bwProto, settings.bwCustomProtocol).toUpperCase(Locale.ROOT);
        settings.bwDurationSec = Settings.normalizeBandwidthDuration(settings.bwServer,
                settings.bwCustomProtocol, intOr(bwDurationF, settings.bwDurationSec));
        bwDurationF.setText(Integer.toString(settings.bwDurationSec));
        settings.bwRetries = intOr(bwRetriesF, settings.bwRetries);
        settings.bwFamily = selected(bwFamily, settings.bwFamily);
        settings.bwCustomHost = bwCustomHostF.getText().trim();
        settings.bwConsent = bwConsentF.isSelected();

        if (wifiRefreshF.getValue() != null)
            settings.wifiRefreshSeconds = Settings.clampWifiRefreshSeconds(wifiRefreshF.getValue());

        settings.dnsHostname = dnsHostnameF.getText().trim();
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
                Math.min(DHCP_RETRY.max(), intOr(timingFields.get(DHCP_WINDOW), 0) - 1), "Espera entre reintentos DHCP (ms)"))
            return false;
        return validRange(pingIntervalF, PING_INTERVAL_MIN, PING_INTERVAL_MAX, "Intervalo de Ping (ms)")
                && validRange(pingTimeoutF, PING_TIMEOUT_MIN, PING_TIMEOUT_MAX, "Tiempo de espera de Ping (ms)")
                && validRange(pingCountF, PING_COUNT_MIN, PING_COUNT_MAX, "Cantidad de muestras de Ping")
                && validRange(traceMaxF, TRACE_HOPS_MIN, TRACE_HOPS_MAX, "Saltos de traceroute")
                && validRange(bwDurationF, BANDWIDTH_DURATION_MIN, BANDWIDTH_DURATION_MAX, "Duración del ancho de banda (s)")
                && validRange(bwRetriesF, BANDWIDTH_RETRIES_MIN, BANDWIDTH_RETRIES_MAX, "Reintentos máximos de ancho de banda");
    }

    private boolean validRange(TextField field, int min, int max, String label) {
        int value = intOr(field, -1);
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
            if (group == bwProto) b.setId("bandwidth-protocol-" + opt.toLowerCase(Locale.ROOT));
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

    private void grow(Iterable<Node> nodes) {
        for (Node n: nodes) HBox.setHgrow(n, Priority.ALWAYS);
    }

    private static String selected(ToggleGroup group, String def) {
        ToggleButton t = (ToggleButton) group.getSelectedToggle();
        return t != null ? t.getText() : def;
    }

    private static int intOr(TextField f, int def) {
        try {
            return Integer.parseInt(f.getText().trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
