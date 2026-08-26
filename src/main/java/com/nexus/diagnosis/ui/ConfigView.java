package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.IpTools;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.util.StringConverter;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static com.nexus.diagnosis.ui.Fluent.I_ADD;
import static com.nexus.diagnosis.ui.Fluent.I_BACK;
import static com.nexus.diagnosis.ui.Fluent.I_CHECK;
import static com.nexus.diagnosis.ui.Fluent.I_DELETE;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_HEART;
import static com.nexus.diagnosis.ui.Fluent.I_EDIT;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_ROUTE;
import static com.nexus.diagnosis.ui.Fluent.I_SPEED;
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.card;
import static com.nexus.diagnosis.ui.Fluent.hgrow;
import static com.nexus.diagnosis.ui.Fluent.icon;
import static com.nexus.diagnosis.ui.Fluent.iconChip;
import static com.nexus.diagnosis.ui.Fluent.styled;

/**
 * Pantalla de configuracion: parametros de Ping, Traceroute, Ancho de banda y servidores DNS. Carga los
 * valores actuales de {@link Settings}, y al guardar los vuelca de vuelta para que el controlador persista y aplique.
 */
final class ConfigView {
    private static final String[] RECORD_TYPES = {"A", "AAAA", "MX", "TXT", "NS"};

    private final ScrollPane node;
    private final Settings settings;
    private GridPane grid;
    private VBox[] cards;
    private int configBucket = -1;

    // CONTROLES CUYO VALOR SE RECOGE AL GUARDAR
    private TextField pingHostF, pingCountF, pingIntervalF, pingTimeoutF;
    private TextField traceHostF, traceMaxF;
    private CheckBox traceResolveF;
    private ComboBox<String> bwServerF;
    private TextField bwDurationF, bwCustomHostF;
    private CheckBox bwConsentF;
    private final ToggleGroup bwProto = new ToggleGroup();
    private final ToggleGroup pingFamily = new ToggleGroup();
    private final ToggleGroup traceFamily = new ToggleGroup();
    private final ToggleGroup bwFamily = new ToggleGroup();
    private TextField dnsHostnameF;
    private VBox dnsRowsBox;
    private final List<Label> recordTags = new ArrayList<>();

    ConfigView(Settings settings, Runnable onCancel, Runnable onSave, Runnable onNetwork) {
        this.settings = settings;

        Button save = new Button("Guardar cambios");
        save.setGraphic(icon(I_CHECK, 13, Fluent.INK));
        save.getStyleClass().addAll("nx-btn", "nx-btn-accent");
        save.setOnAction(e -> {
            gather();
            onSave.run();
        });

        HBox header = new HBox(14, backButton(onCancel), headerTitle(), hgrow(),
                textButton("Cancelar", onCancel), save);
        header.setAlignment(Pos.CENTER_LEFT);
        header.setPadding(new Insets(16, 20, 16, 20));
        header.getStyleClass().add("nx-config-header");

        grid = new GridPane();
        grid.setHgap(14);
        grid.setVgap(14);
        grid.setPadding(new Insets(20));
        grid.getStyleClass().add("nx-config-grid");
        cards = new VBox[]{pingCard(), traceCard(), bwCard(), dnsCard(), networkCard(onNetwork)};
        for (VBox c: cards) {
            c.setMaxWidth(Double.MAX_VALUE);
            c.getStyleClass().add("nx-config-card");
            GridPane.setValignment(c, VPos.TOP);
        }
        reflowConfig(1300);

        VBox page = new VBox(header, grid);
        page.getStyleClass().add("nx-config-page");
        ScrollPane sp = new ScrollPane(page);
        sp.setFitToWidth(true);
        sp.getStyleClass().add("nx-edge-scroll");
        sp.widthProperty().addListener((o, ov, nv) -> reflowConfig(nv.doubleValue()));
        node = sp;
    }

    Node node() { return node; }

    // 2 COLUMNAS EN ANCHO, 1 APILADA EN ESTRECHO; CACHEA EL BUCKET Y SALE SIN RECONSTRUIR SI NO CAMBIA
    private void reflowConfig(double width) {
        int cols = width >= 760 ? 2 : 1;
        if (cols == configBucket) return;
        configBucket = cols;
        grid.getChildren().clear();
        grid.getColumnConstraints().clear();
        for (int i = 0; i < cols; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / cols);
            cc.setHgrow(Priority.ALWAYS);
            grid.getColumnConstraints().add(cc);
        }
        for (int i = 0; i < cards.length; i++) {
            if (cols == 2 && i == cards.length - 1 && (cards.length & 1) == 1)
                grid.add(cards[i], 0, i / cols, 2, 1);
            else grid.add(cards[i], i % cols, i / cols);
        }
    }

    // ===================== ENCABEZADO =====================

    private VBox headerTitle() {
        VBox v = new VBox(styled("Configuración", "nx-card-title-lg"), styled("Parámetros de las pruebas automáticas", "nx-sub"));
        HBox.setHgrow(v, Priority.ALWAYS);
        return v;
    }

    private Button backButton(Runnable onCancel) {
        Button b = new Button();
        b.setGraphic(icon(I_BACK, 16, TEXT));
        b.getStyleClass().add("nx-btn");
        b.setOnAction(e -> onCancel.run());
        return b;
    }

    private Button textButton(String text, Runnable onCancel) {
        Button b = new Button(text);
        b.getStyleClass().add("nx-btn");
        b.setOnAction(e -> onCancel.run());
        return b;
    }

    // ===================== TARJETAS =====================

    private VBox pingCard() {
        pingHostF = input(settings.pingHost);
        pingCountF = input(Integer.toString(settings.pingCount));
        pingIntervalF = input(Integer.toString(settings.pingIntervalMs));
        pingTimeoutF = input(Integer.toString(settings.pingTimeoutMs));
        HBox line = new HBox(12, field("Nº de paquetes", pingCountF),
                field("Intervalo (ms)", pingIntervalF), field("Timeout (ms)", pingTimeoutF));
        grow(line.getChildren());
        return card(11.2, head(I_HEART, "Ping", "Latencia y pérdida hacia un destino"),
                hostFamilyRow("Host / IP destino", pingHostF, pingFamily, settings.pingFamily), line);
    }

    private VBox traceCard() {
        traceHostF = input(settings.traceHost);
        traceMaxF = input(Integer.toString(settings.traceMaxHops));

        traceResolveF = new CheckBox("Resolver nombres de host (DNS inverso)");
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
            @Override public String toString(String key) { return Settings.bwLabel(key); }
            @Override public String fromString(String label) {
                for (String key: bwServerF.getItems()) if (Settings.bwLabel(key).equals(label)) return key;
                return Settings.BW_QRO;
            }
        });
        bwServerF.setValue(settings.bwServer);
        bwServerF.setMaxWidth(Double.MAX_VALUE);

        // FILA PERSONALIZADA: IP/URL + PROTOCOLO; SOLO VISIBLE CUANDO EL SERVIDOR ES "Personalizado"
        bwCustomHostF = input(settings.bwCustomHost);
        bwCustomHostF.setPromptText("IP o URL del servidor");
        VBox customRow = new VBox(10, field("Host personalizado (IP / URL)", bwCustomHostF),
                field("Protocolo", segmented(bwProto, new String[]{"HTTP", "iPerf"}, settings.bwCustomProtocol)));
        customRow.managedProperty().bind(customRow.visibleProperty());
        Runnable toggleCustom = () -> customRow.setVisible(Settings.BW_CUSTOM.equals(bwServerF.getValue()));
        bwServerF.valueProperty().addListener((o, ov, nv) -> toggleCustom.run());
        toggleCustom.run();

        bwDurationF = input(Integer.toString(settings.bwDurationSec));
        bwConsentF = new CheckBox("Permitir pruebas automáticas respetando el intervalo de 6 horas");
        bwConsentF.setSelected(settings.bwConsent);

        return card(11.2, head(I_SPEED, "Test de ancho de banda", "Capacidad bajo carga · requiere consentimiento"),
                serverFamilyRow(bwServerF), customRow, field("Duración (s)", bwDurationF), bwConsentF);
    }

    // FILA HOST/SERVIDOR + SELECTOR DE FAMILIA IPv4/IPv6
    private HBox hostFamilyRow(String label, TextField hostField, ToggleGroup group, String selected) {
        VBox host = field(label, hostField);
        HBox.setHgrow(host, Priority.ALWAYS);
        VBox fam = field("IP", familySelector(group, hostField, selected));
        fam.setMinWidth(150);
        fam.setMaxWidth(150);
        HBox row = new HBox(12, host, fam);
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
        row.setAlignment(Pos.BOTTOM_LEFT);
        return row;
    }

    // SELECTOR IPv4/IPv6: UN LITERAL IPv6 EN EL HOST FUERZA IPv6 Y DESHABILITA IPv4
    private HBox familySelector(ToggleGroup group, TextField hostField, String selected) {
        ToggleButton v4 = famButton("IPv4", group);
        ToggleButton v6 = famButton("IPv6", group);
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
        dnsHostnameF.setPromptText("dominio a resolver, p. ej. example.com");

        dnsRowsBox = new VBox(8);
        for (Settings.Resolver r: settings.resolvers) dnsRowsBox.getChildren().add(dnsRow(r.name(), r.ip()));

        Button add = new Button("Añadir servidor DNS");
        add.setGraphic(icon(I_ADD, 13, TEXT));
        add.getStyleClass().add("nx-btn");
        add.setOnAction(e -> dnsRowsBox.getChildren().add(dnsRow("", "")));

        FlowPane records = new FlowPane(6, 6);
        for (String type: RECORD_TYPES) records.getChildren().add(recordTag(type, settings.dnsRecords.contains(type)));

        return card(11.2, head(I_GLOBE, "DNS Checkers", "Resolución, cifrado y DNSSEC"), field("Hostname a comprobar", dnsHostnameF),
                dnsRowsBox, add, field("Registros a comprobar", records));
    }

    private HBox dnsRow(String name, String ip) {
        TextField n = input(name);
        TextField i = input(ip);
        i.getStyleClass().add("nx-mono");
        HBox.setHgrow(n, Priority.ALWAYS);
        HBox.setHgrow(i, Priority.ALWAYS);
        Button del = new Button();
        del.setGraphic(icon(I_DELETE, 14, TEXT));
        del.getStyleClass().add("nx-btn");
        HBox row = new HBox(8, n, i, del);
        row.setAlignment(Pos.CENTER_LEFT);
        del.setOnAction(e -> dnsRowsBox.getChildren().remove(row));
        return row;
    }

    private VBox networkCard(Runnable onNetwork) {
        Button edit = new Button("Editar direccionamiento");
        edit.setGraphic(icon(I_EDIT, 13, TEXT));
        edit.getStyleClass().add("nx-btn");
        edit.setOnAction(event -> onNetwork.run());
        return card(11.2, head(I_NETWORK, "Red local", "IPv4, IPv6 estable, gateway, DNS y privacidad"),
                styled("Los cambios usan UAC, validación DAD y rollback automático si el enlace no reaparece.", "nx-sub"),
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
        settings.pingHost = textOr(pingHostF, settings.pingHost);
        settings.pingCount = intOr(pingCountF, settings.pingCount);
        settings.pingIntervalMs = intOr(pingIntervalF, settings.pingIntervalMs);
        settings.pingTimeoutMs = intOr(pingTimeoutF, settings.pingTimeoutMs);
        settings.pingFamily = selected(pingFamily, settings.pingFamily);

        settings.traceHost = textOr(traceHostF, settings.traceHost);
        settings.traceMaxHops = intOr(traceMaxF, settings.traceMaxHops);
        settings.traceResolve = traceResolveF.isSelected();
        settings.traceFamily = selected(traceFamily, settings.traceFamily);

        if (bwServerF.getValue() != null) settings.bwServer = bwServerF.getValue();
        settings.bwDurationSec = intOr(bwDurationF, settings.bwDurationSec);
        settings.bwFamily = selected(bwFamily, settings.bwFamily);
        settings.bwCustomHost = bwCustomHostF.getText().trim();
        // EL SEGMENTED MUESTRA "iPerf"/"HTTP" PERO SE PERSISTE LA CLAVE EN MAYUSCULAS ("IPERF"/"HTTP")
        settings.bwCustomProtocol = selected(bwProto, settings.bwCustomProtocol).toUpperCase(Locale.ROOT);
        settings.bwConsent = bwConsentF.isSelected();

        settings.dnsHostname = textOr(dnsHostnameF, settings.dnsHostname);
        settings.resolvers.clear();
        for (Node n: dnsRowsBox.getChildren()) {
            HBox row = (HBox) n;
            String name = ((TextField) row.getChildren().get(0)).getText().trim();
            String ip = ((TextField) row.getChildren().get(1)).getText().trim();
            if (!ip.isBlank()) settings.resolvers.add(new Settings.Resolver(name.isBlank() ? ip : name, ip));
        }

        settings.dnsRecords.clear();
        for (Label t: recordTags) if (t.getStyleClass().contains("nx-tag-outline")) settings.dnsRecords.add(t.getText());
    }

    // ===================== HELPERS =====================

    private HBox head(String glyph, String title, String subtitle) {
        VBox labels = new VBox(2, styled(title, "nx-card-title-lg"), styled(subtitle, "nx-sub"));
        HBox h = new HBox(10, iconChip(glyph), labels);
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
    }

    private VBox field(String label, Node control) {
        return new VBox(5, styled(label, "nx-field-label"), control);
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

    private static String textOr(TextField f, String def) {
        String v = f.getText().trim();
        return v.isBlank() ? def : v;
    }

    private static int intOr(TextField f, int def) {
        try {
            return Integer.parseInt(f.getText().trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
