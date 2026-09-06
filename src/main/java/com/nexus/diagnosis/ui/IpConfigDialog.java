package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.DnsPreset;
import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.net.NetConfig;
import com.nexus.diagnosis.net.PingProbe;
import com.nexus.diagnosis.net.ThreadTool;
import com.nexus.diagnosis.report.State;
import com.nexus.diagnosis.win.IcmpEcho;
import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;

import java.net.Inet6Address;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.Function;

import static com.nexus.diagnosis.ui.Fluent.*;

// POPUP WINUI QUE REÚNE UNA TRANSACCIÓN DE RED SIN EJECUTAR COMANDOS NI SOLICITAR ELEVACIÓN POR SÍ MISMO.
final class IpConfigDialog {
    private IpConfigDialog() {}

    record Request(boolean ipv4Changed, boolean dhcpV4, String ipv4, int ipv4Prefix, String gatewayV4,
                   boolean dnsChanged, boolean dnsAutomatic, List<String> dns,
                   boolean gatewayV6Changed, String gatewayV6, int gatewayV6Metric,
                   boolean addStableV6, String observedV6, int ipv6Prefix, String ipv6Suffix,
                   boolean privacyChanged, boolean temporaryAddresses) {}

    static void show(StackPane owner, AdapterFacts.Nic nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose) {
        int timeout = Settings.get().pingTimeoutMs;
        show(owner, nic, privacy, onApply, onClose, preset -> measurePreset(preset, nic, timeout));
    }

    static void show(StackPane owner, AdapterFacts.Nic nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose, Function<DnsPreset, PingProbe.Result> probe) {
        IphlpUnicast currentV4 = nic.unicastV4().isEmpty() ? null : nic.unicastV4().getFirst();
        IphlpUnicast currentV6 = globalV6(nic.unicastV6());
        String originalV4 = currentV4 == null ? "" : currentV4.ip();
        int originalV4Prefix = currentV4 == null ? 24 : currentV4.prefix();
        String originalGateway = nic.gatewayV4() == null ? "" : nic.gatewayV4();
        List<String> originalDns = new ArrayList<>(nic.dnsV4());
        originalDns.addAll(nic.dnsV6());

        CheckBox dhcp = new CheckBox("IPv4 automática (DHCP)");
        dhcp.setId("ip-config-dhcp");
        dhcp.setSelected(nic.dhcpV4Enabled());
        TextField ipv4 = field(originalV4, "192.168.1.20");
        ipv4.setId("ip-config-ipv4");
        long mask = IpTools.maskOf(originalV4Prefix);
        TextField prefix4 = field((mask >>> 24 & 255) + "." + (mask >>> 16 & 255) + "."
                + (mask >>> 8 & 255) + "." + (mask & 255), "255.255.255.0 o 24");
        prefix4.setId("ip-config-mask");
        prefix4.setAccessibleText("Máscara de subred o prefijo CIDR");
        prefix4.setTooltip(new Tooltip("Máscara de subred, como 255.255.255.0, o prefijo CIDR, como 24"));
        prefix4.setPrefWidth(158);
        prefix4.setMaxWidth(158);
        TextField gateway = field(originalGateway, "192.168.1.1");
        gateway.setId("ip-config-gateway-v4");
        HBox address = new HBox(8, ipv4, styled("/", "nx-sub"), prefix4);
        address.setAlignment(Pos.CENTER_LEFT);
        address.setMinWidth(0);
        HBox.setHgrow(ipv4, Priority.ALWAYS);
        GridPane ipv4Grid = form();
        add(ipv4Grid, 0, "Dirección IP", address);
        add(ipv4Grid, 1, "Puerta de enlace", gateway);
        Runnable ipv4Mode = () -> {
            boolean manual = !dhcp.isSelected();
            ipv4.setDisable(!manual);
            prefix4.setDisable(!manual);
            gateway.setDisable(!manual);
        };
        dhcp.selectedProperty().addListener((o, before, after) -> ipv4Mode.run());
        ipv4Mode.run();
        Label ipv4Help = styled("La máscara define la red local; la puerta de enlace debe pertenecer a esa misma red.", "nx-sub");
        ipv4Help.setWrapText(true);
        ipv4Help.setMinHeight(Region.USE_PREF_SIZE);
        VBox ipv4Card = card(14, head(I_NETWORK, "IPv4 y puerta de enlace", ipv4Help, null),
                dhcp, ipv4Grid);

        DnsFields dns = new DnsFields(nic.dnsV4(), nic.dnsV6());
        Label dnsHelp = styled("Hasta " + NetConfig.MAX_DNS + " servidores por prioridad. Una familia vacía usa DNS automático.", "nx-sub");
        dnsHelp.setWrapText(true);
        dnsHelp.setMinHeight(Region.USE_PREF_SIZE);
        VBox dnsCard = card(14, head(I_GLOBE, "DNS", dnsHelp, null),
                dns.presets, dns.automatic, dns.rows, dns.add);

        CheckBox stable = new CheckBox("Añadir dirección IPv6 estable persistente");
        stable.setId("ip-config-ipv6-stable");
        String originalGatewayV6 = nic.gatewayV6() == null ? "" : nic.gatewayV6();
        TextField gateway6 = field(originalGatewayV6, "fe80::1");
        Label fixedPrefix = colored("Sin prefijo GUA asignado", Fluent.SCALE_TAG, N400);
        fixedPrefix.setWrapText(true);
        fixedPrefix.setMinHeight(Region.USE_PREF_SIZE);
        TextField suffix = field("", "::ffff");
        suffix.setId("ip-config-ipv6-suffix");
        suffix.setTooltip(new Tooltip("Usa :: para completar con ceros los grupos del sufijo; el prefijo se conserva."));
        Label preview = colored("—", Fluent.SCALE_TAG, ACCENT_300);
        preview.setId("ip-config-ipv6-preview");
        preview.setWrapText(true);
        preview.setMinWidth(0);
        int prefix6 = currentV6 == null ? 0 : currentV6.prefix();
        if (currentV6 != null && prefix6 > 0 && prefix6 < 128) {
            String fixed = NetConfig.colonizeIpv6Hex(NetConfig.ipv6FixedPrefixHex(currentV6.ip(), prefix6));
            fixedPrefix.setText(fixed + " [" + (128 - prefix6) + " bits editables] /" + prefix6);
            suffix.setText(formatSuffix(NetConfig.ipv6SuffixHex(currentV6.ip(), prefix6), prefix6));
        } else {
            stable.setDisable(true);
            suffix.setDisable(true);
        }
        Runnable previewV6 = () -> {
            boolean enabled = stable.isSelected() && currentV6 != null;
            suffix.setDisable(!enabled);
            String full = enabled ? NetConfig.combineIpv6Suffix(currentV6.ip(), prefix6, suffix.getText()) : "";
            preview.setText(full.isBlank() ? "—" : full + '/' + prefix6);
            preview.setTextFill(Color.web(full.isBlank() && enabled ? RED : ACCENT_300));
        };
        stable.selectedProperty().addListener((o, before, after) -> previewV6.run());
        suffix.textProperty().addListener((o, before, after) -> previewV6.run());
        previewV6.run();

        CheckBox temporary = new CheckBox("Usar direcciones temporales (privacidad IPv6)");
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        temporary.setSelected(privacyKnown && privacy.activeEnabled());
        if (!privacyKnown) {
            temporary.setDisable(true);
            Tooltip.install(temporary, new Tooltip("Windows no permitió leer el estado; no se cambia para conservar la reversión"));
        } else if (privacy.activeEnabled() != privacy.persistentEnabled()) {
            Tooltip.install(temporary, new Tooltip("El estado activo y el persistente difieren; aplicar los sincronizará"));
        }
        Label global = colored("Opción global de Windows; afecta todas las interfaces", Fluent.SCALE_TAG, AMBER);
        global.setWrapText(true);
        Label ipv6Help = styled("Conserva el prefijo de red. En el sufijo, :: completa con ceros los grupos omitidos.", "nx-sub");
        ipv6Help.setWrapText(true);
        ipv6Help.setMinHeight(Region.USE_PREF_SIZE);
        VBox ipv6Card = card(14, head(I_GLOBE, "IPv6 estable y privacidad", ipv6Help, null),
                labeled("Puerta de enlace IPv6", gateway6), stable, fixedPrefix,
                labeled("Sufijo / IID", suffix), labeled("Vista previa", preview), temporary, global);

        Label error = colored("", Fluent.SCALE_TAG, RED);
        error.setId("ip-config-error");
        error.setWrapText(true);
        error.setMinHeight(Region.USE_PREF_SIZE);
        error.managedProperty().bind(error.textProperty().isNotEmpty());
        VBox content = new VBox(12, ipv4Card, dnsCard, ipv6Card);
        content.setMinWidth(0);
        content.setPadding(new Insets(0, 6, 0, 0));
        ScrollPane scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.setMinSize(0, 0);
        scroll.getStyleClass().add("nx-edge-scroll");
        VBox.setVgrow(scroll, Priority.ALWAYS);
        Button apply = button("Aplicar con protección", null, true);
        apply.setId("ip-config-apply");
        Button cancel = button("Cancelar", null, false);
        cancel.setId("ip-config-cancel");
        VBox panel = dialogPanel(I_EDIT, "Editar IP y resolución", nic.friendly(), new VBox(10, scroll, error), cancel, apply);
        panel.setId("ip-config-popup");
        Runnable dismiss = popup(owner, panel, 740, 780, () -> {
            dns.close();
            onClose.run();
        });
        cancel.setOnAction(event -> dismiss.run());
        apply.setOnAction(event -> {
            String problem = validate(nic, currentV6, dhcp, ipv4, prefix4, gateway, gateway6,
                    dns, stable, suffix);
            if (!problem.isBlank()) {
                error.setText(problem);
                return;
            }
            Request selected = request(nic, currentV6, privacy, dhcp, ipv4, prefix4,
                    gateway, gateway6, dns, stable, suffix, temporary, originalV4, originalV4Prefix,
                    originalGateway, originalGatewayV6, originalDns);
            dismiss.run();
            onApply.accept(selected);
        });
        dns.measure(probe);
        dhcp.requestFocus();
    }

    private static Request request(AdapterFacts.Nic nic, IphlpUnicast currentV6,
                                   NetConfig.TemporaryAddressState privacy, CheckBox dhcp, TextField ipv4,
                                   TextField prefix4, TextField gateway, TextField gateway6, DnsFields dns,
                                   CheckBox stable, TextField suffix, CheckBox temporary, String originalV4,
                                   int originalPrefix, String originalGateway, String originalGatewayV6,
                                   List<String> originalDns) {
        int prefix = dhcp.isSelected() ? originalPrefix : ipv4Prefix(prefix4.getText());
        List<String> servers = dns.automatic.isSelected() ? List.of() : dns.servers();
        boolean ipv4Changed = dhcp.isSelected() != nic.dhcpV4Enabled() || !dhcp.isSelected()
                && (!ipv4.getText().trim().equals(originalV4) || prefix != originalPrefix
                || !gateway.getText().trim().equals(originalGateway));
        boolean dnsChanged = dns.automatic.isSelected() || !servers.equals(originalDns);
        boolean gatewayV6Changed = !gateway6.getText().trim().equalsIgnoreCase(originalGatewayV6);
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        boolean privacyChanged = privacyKnown && (temporary.isSelected() != privacy.activeEnabled()
                || temporary.isSelected() != privacy.persistentEnabled());
        return new Request(ipv4Changed, dhcp.isSelected(), ipv4.getText().trim(), prefix, gateway.getText().trim(),
                dnsChanged, dns.automatic.isSelected(), servers, gatewayV6Changed, gateway6.getText().trim(),
                Math.max(1, nic.ipv6Metric()), stable.isSelected(),
                currentV6 == null ? "" : currentV6.ip(), currentV6 == null ? 0 : currentV6.prefix(),
                suffix.getText().trim(), privacyChanged, temporary.isSelected());
    }

    private static String validate(AdapterFacts.Nic nic, IphlpUnicast currentV6, CheckBox dhcp,
                                   TextField ipv4, TextField prefix4, TextField gateway, TextField gateway6,
                                   DnsFields dns, CheckBox stable, TextField suffix) {
        if (!dhcp.isSelected()) {
            int prefix = ipv4Prefix(prefix4.getText());
            if (!IpTools.isV4Literal(ipv4.getText().trim()) || IpTools.v4Int(ipv4.getText().trim()) < 0)
                return "La dirección IPv4 no es válida.";
            if (prefix < 1 || prefix > 30) return "Usa una máscara continua o un prefijo IPv4 entre /1 y /30.";
            if (!IpTools.isV4Literal(gateway.getText().trim()) || IpTools.v4Int(gateway.getText().trim()) < 0)
                return "La puerta de enlace IPv4 no es válida.";
            if (IpTools.sameIp(ipv4.getText().trim(), gateway.getText().trim()))
                return "La dirección IPv4 no puede ser la puerta de enlace.";
            long mask = IpTools.maskOf(prefix);
            if ((IpTools.v4Int(ipv4.getText().trim()) & mask) != (IpTools.v4Int(gateway.getText().trim()) & mask))
                return "La puerta de enlace IPv4 no pertenece a la misma red del enlace local.";
        }
        if (!gateway6.getText().isBlank() && !(IpTools.parseIp(gateway6.getText().trim()) instanceof Inet6Address))
            return "La puerta de enlace IPv6 no es válida.";
        if (gateway6.getText().isBlank() && nic.gatewayV6() != null && !nic.gatewayV6().isBlank())
            return "La puerta de enlace IPv6 no puede quedar vacía; ingresa la nueva dirección.";
        String dnsProblem = dns.problem();
        if (!dnsProblem.isBlank()) return dnsProblem;
        if (stable.isSelected()) {
            if (currentV6 == null) return "No hay un prefijo IPv6 GUA que pueda conservarse.";
            String full = NetConfig.combineIpv6Suffix(currentV6.ip(), currentV6.prefix(), suffix.getText());
            if (full.isBlank()) return "El sufijo no es válido para los " + (128 - currentV6.prefix())
                    + " bits de host. Usa :: para completar con ceros.";
            if (IpTools.sameIp(full, currentV6.ip()))
                return "El sufijo genera la dirección actual; ingresa uno distinto para añadir una dirección estable.";
        }
        return "";
    }

    private static IphlpUnicast globalV6(List<IphlpUnicast> addresses) {
        if (addresses != null) for (IphlpUnicast address : addresses)
            if (address != null && IpTools.isGlobalV6(address.ip()) && address.prefix() > 0 && address.prefix() < 128)
                return address;
        return null;
    }

    private static GridPane form() {
        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(8);
        return grid;
    }

    private static void add(GridPane grid, int row, String label, Node value) {
        Label caption = styled(label, "nx-sub");
        caption.setMinWidth(Region.USE_PREF_SIZE);
        grid.add(caption, 0, row);
        grid.add(value, 1, row);
        GridPane.setHgrow(value, Priority.ALWAYS);
    }

    private static HBox labeled(String label, Node value) {
        HBox line = new HBox(10, styled(label, "nx-sub"), value);
        line.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(value, Priority.ALWAYS);
        return line;
    }

    private static TextField field(String value, String prompt) {
        TextField field = new TextField(value == null ? "" : value);
        field.setPromptText(prompt);
        field.setMaxWidth(Double.MAX_VALUE);
        field.setMinWidth(0);
        return field;
    }

    static int ipv4Prefix(String text) {
        try {
            String value = text.trim();
            if (value.matches("\\d{1,2}")) return Integer.parseInt(value);
            if (!IpTools.isV4Literal(value)) return -1;
            long mask = IpTools.v4Int(value);
            int prefix = Long.bitCount(mask);
            return mask >= 0 && mask == IpTools.maskOf(prefix) ? prefix : -1;
        } catch (RuntimeException ignored) {
            return -1;
        }
    }

    private static PingProbe.Result measurePreset(DnsPreset preset, AdapterFacts.Nic nic, int timeout) {
        InetAddress source = null;
        String destination = "";
        if (!nic.up() || !IcmpEcho.available()) return new PingProbe.Result("", -1, false, false);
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
        try {
            IcmpEcho.Reply reply = IcmpEcho.probe(source, IpTools.parseIp(destination), 128, timeout);
            return new PingProbe.Result(destination, reply.reached() ? reply.ms() : -1, true, true);
        } catch (RuntimeException | LinkageError e) {
            return new PingProbe.Result(destination, -1, false, false);
        }
    }

    // LAS FILAS VIVEN EN FX; LAS MEDICIONES SE CANCELAN Y DESCARTAN AL CERRAR ESTE EDITOR.
    private static final class DnsFields implements AutoCloseable {
        private final CheckBox automatic = new CheckBox("DNS automático (IPv4 e IPv6)");
        private final GridPane presets = new GridPane();
        private final VBox rows = new VBox(8);
        private final Button add = iconButton(I_ADD, "Añadir una fila de DNS IPv4 e IPv6", () -> {});
        private final List<DnsRow> fields = new ArrayList<>();
        private final List<Label> latencies = new ArrayList<>();
        private final ExecutorService probes = Executors.newFixedThreadPool(3, ThreadTool.daemon("nexus-dns-presets"));
        private volatile boolean closed;

        private DnsFields(List<String> ipv4, List<String> ipv6) {
            automatic.setId("ip-config-dns-auto");
            automatic.setSelected(ipv4.isEmpty() && ipv6.isEmpty());
            rows.disableProperty().bind(automatic.selectedProperty());
            add.setId("ip-config-dns-add");
            add.setOnAction(event -> addRow("", ""));
            automatic.selectedProperty().addListener((observable, before, after) ->
                    add.setDisable(after || fields.size() >= NetConfig.MAX_DNS));
            presets.setHgap(8);
            presets.setVgap(8);
            for (int column = 0; column < 3; column++) {
                ColumnConstraints size = new ColumnConstraints();
                size.setPercentWidth(100.0 / 3);
                size.setFillWidth(true);
                presets.getColumnConstraints().add(size);
            }
            presets.widthProperty().addListener((observable, before, after) -> {
                int columns = Math.max(1, Math.min(3, (int) ((after.doubleValue() + 8) / 208)));
                if (presets.getColumnConstraints().size() == columns) return;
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
            });
            for (DnsPreset preset: DnsPreset.values()) {
                String id = "ip-config-dns-" + preset.name().toLowerCase(Locale.ROOT);
                Label latency = styled("Midiendo…", "nx-state-badge");
                latency.setId(id + "-ping");
                badgeState(latency, State.NEUTRAL);
                latencies.add(latency);
                Label name = styled(preset.label(), "nx-dns-preset-name");
                name.setMinWidth(Region.USE_PREF_SIZE);
                name.setMaxWidth(Double.MAX_VALUE);
                HBox.setHgrow(name, Priority.ALWAYS);
                latency.setMinWidth(Region.USE_PREF_SIZE);
                HBox line = new HBox(8, name, latency);
                line.setAlignment(Pos.CENTER_LEFT);
                line.setMinWidth(0);
                Button choice = button("", null, false);
                choice.getStyleClass().add("nx-dns-preset");
                choice.setId(id);
                choice.setAccessibleText(preset.label());
                choice.setGraphic(line);
                choice.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
                choice.setMinWidth(0);
                choice.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
                line.prefWidthProperty().bind(Bindings.createDoubleBinding(() -> Math.max(0,
                        choice.getWidth() - choice.getInsets().getLeft() - choice.getInsets().getRight()),
                        choice.widthProperty(), choice.insetsProperty()));
                choice.setTooltip(new Tooltip(preset.description() + "\nIPv4: " + String.join(", ", preset.ipv4())
                        + "\nIPv6: " + String.join(", ", preset.ipv6()) + "\nRellena los campos; confirma con Aplicar con protección."));
                choice.setOnAction(event -> {
                    automatic.setSelected(false);
                    fields.clear();
                    for (int row = 0; row < Math.max(preset.ipv4().size(), preset.ipv6().size()); row++)
                        addRow(row < preset.ipv4().size() ? preset.ipv4().get(row) : "",
                                row < preset.ipv6().size() ? preset.ipv6().get(row) : "");
                });
                presets.add(choice, preset.ordinal() % 3, preset.ordinal() / 3);
            }
            for (int row = 0; row < Math.max(1, Math.max(ipv4.size(), ipv6.size())); row++)
                addRow(row < ipv4.size() ? ipv4.get(row) : "", row < ipv6.size() ? ipv6.get(row) : "");
        }

        private void addRow(String ipv4, String ipv6) {
            TextField v4 = field(ipv4, "1.1.1.1");
            TextField v6 = field(ipv6, "2606:4700:4700::1111");
            Button remove = iconButton(I_DELETE, "Eliminar esta fila DNS", () -> {});
            remove.setMinSize(32, 32);
            remove.setPrefSize(32, 32);
            remove.setMaxSize(32, 32);
            DnsRow row = new DnsRow(v4, v6, remove);
            remove.setOnAction(event -> {
                if (fields.size() == 1) {
                    v4.clear();
                    v6.clear();
                } else fields.remove(row);
                renderRows();
            });
            fields.add(row);
            renderRows();
        }

        private void renderRows() {
            rows.getChildren().clear();
            Label v4 = styled("DNS IPv4", "nx-kicker"), v6 = styled("DNS IPv6", "nx-kicker");
            v4.setMaxWidth(Double.MAX_VALUE);
            v6.setMaxWidth(Double.MAX_VALUE);
            v4.setPrefWidth(150);
            v6.setPrefWidth(150);
            HBox.setHgrow(v4, Priority.ALWAYS);
            HBox.setHgrow(v6, Priority.ALWAYS);
            Region space = new Region();
            space.setMinWidth(32);
            space.setPrefWidth(32);
            rows.getChildren().add(new HBox(8, v4, v6, space));
            for (int index = 0; index < fields.size(); index++) {
                DnsRow row = fields.get(index);
                row.ipv4().setId("ip-config-dns-v4-" + index);
                row.ipv6().setId("ip-config-dns-v6-" + index);
                row.ipv4().setAccessibleText("DNS IPv4 " + (index + 1));
                row.ipv6().setAccessibleText("DNS IPv6 " + (index + 1));
                HBox.setHgrow(row.ipv4(), Priority.ALWAYS);
                HBox.setHgrow(row.ipv6(), Priority.ALWAYS);
                HBox line = new HBox(8, row.ipv4(), row.ipv6(), row.remove());
                line.setAlignment(Pos.CENTER_LEFT);
                line.getStyleClass().add("nx-dns-row");
                rows.getChildren().add(line);
            }
            add.setDisable(automatic.isSelected() || fields.size() >= NetConfig.MAX_DNS);
        }

        private List<String> servers() {
            List<String> values = new ArrayList<>();
            for (DnsRow row: fields) if (!row.ipv4().getText().isBlank()) values.add(row.ipv4().getText().trim());
            for (DnsRow row: fields) if (!row.ipv6().getText().isBlank()) values.add(row.ipv6().getText().trim());
            return List.copyOf(values);
        }

        private String problem() {
            if (automatic.isSelected()) return "";
            if (servers().isEmpty()) return "Agrega al menos un servidor DNS o selecciona DNS automático.";
            if (servers().size() > NetConfig.MAX_DNS) return "Puedes configurar hasta " + NetConfig.MAX_DNS + " servidores DNS en total.";
            Set<InetAddress> seen = new HashSet<>();
            for (DnsRow row: fields) for (TextField field: List.of(row.ipv4(), row.ipv6())) {
                String value = field.getText().trim();
                if (value.isEmpty()) continue;
                boolean v6 = field == row.ipv6();
                InetAddress ip = v6 || IpTools.isV4Literal(value) ? IpTools.parseIp(value) : null;
                if (ip == null || (ip instanceof Inet6Address) != v6)
                    return "DNS IPv" + (v6 ? "6" : "4") + " inválido: " + value;
                if (ip.isAnyLocalAddress() || ip.isMulticastAddress() || "255.255.255.255".equals(value))
                    return "El servidor DNS debe ser una dirección unicast: " + value;
                if (!seen.add(ip)) return "El servidor DNS está repetido: " + value;
            }
            return "";
        }

        private void measure(Function<DnsPreset, PingProbe.Result> probe) {
            for (DnsPreset preset: DnsPreset.values()) probes.submit(() -> {
                if (closed) return;
                PingProbe.Result measured;
                try {
                    measured = probe.apply(preset);
                } catch (RuntimeException | LinkageError e) {
                    measured = new PingProbe.Result("", -1, false, false);
                }
                PingProbe.Result result = measured;
                if (closed || Thread.currentThread().isInterrupted()) return;
                Platform.runLater(() -> {
                    if (closed) return;
                    Label latency = latencies.get(preset.ordinal());
                    boolean available = result != null && result.icmp() && result.sent();
                    double millis = available && Double.isFinite(result.rtt()) ? result.rtt() : -1;
                    State state = millis < 0 ? State.NEUTRAL : millis <= 50 ? State.GOOD : millis <= 150 ? State.AMBER : State.BAD;
                    latency.setText(!available ? "No disponible" : millis < 0 ? "Sin respuesta" : Math.round(millis) + " ms");
                    badgeState(latency, state);
                    latency.setTooltip(new Tooltip((available ? "Ping ICMP a " + result.address() : "Ping ICMP no disponible en este adaptador")
                            + ". No mide la resolución DNS; algunos servidores no responden al eco."));
                });
            });
        }

        @Override
        public void close() {
            closed = true;
            probes.shutdownNow();
        }

        private record DnsRow(TextField ipv4, TextField ipv6, Button remove) {}
    }

    static String formatSuffix(String hex, int prefix) {
        if (hex == null || hex.isBlank()) return "";
        if ((prefix & 3) != 0) return NetConfig.colonizeIpv6Hex(hex);
        int first = 4 - ((prefix >>> 2) & 3);
        if (first == 0 || first > hex.length()) first = Math.min(4, hex.length());
        StringBuilder out = new StringBuilder(hex.length() + hex.length() / 4);
        int at = 0, width = first;
        while (at < hex.length()) {
            int end = Math.min(hex.length(), at + width);
            if (!out.isEmpty()) out.append(':');
            out.append(hex, at, end);
            at = end;
            width = 4;
        }
        return out.toString();
    }
}
