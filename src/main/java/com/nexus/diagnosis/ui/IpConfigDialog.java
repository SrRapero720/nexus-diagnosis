package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.net.NetConfig;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.net.Inet6Address;

import static com.nexus.diagnosis.ui.Fluent.ACCENT_300;
import static com.nexus.diagnosis.ui.Fluent.AMBER;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.N400;
import static com.nexus.diagnosis.ui.Fluent.RED;
import static com.nexus.diagnosis.ui.Fluent.card;
import static com.nexus.diagnosis.ui.Fluent.colored;
import static com.nexus.diagnosis.ui.Fluent.head;
import static com.nexus.diagnosis.ui.Fluent.popup;
import static com.nexus.diagnosis.ui.Fluent.dialogPanel;
import static com.nexus.diagnosis.ui.Fluent.button;
import static com.nexus.diagnosis.ui.Fluent.styled;

/** Popup WinUI que reúne una transacción de red sin ejecutar comandos ni solicitar elevación por sí mismo. */
final class IpConfigDialog {
    private IpConfigDialog() {}

    record Request(boolean ipv4Changed, boolean dhcpV4, String ipv4, int ipv4Prefix, String gatewayV4,
                   boolean dnsChanged, boolean dnsAutomatic, List<String> dns,
                   boolean gatewayV6Changed, String gatewayV6, int gatewayV6Metric,
                   boolean addStableV6, String observedV6, int ipv6Prefix, String ipv6Suffix,
                   boolean privacyChanged, boolean temporaryAddresses) {}

    static void show(StackPane owner, AdapterFacts.Nic nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose) {
        IphlpUnicast currentV4 = nic.unicastV4().isEmpty() ? null : nic.unicastV4().getFirst();
        IphlpUnicast currentV6 = globalV6(nic.unicastV6());
        String originalV4 = currentV4 == null ? "" : currentV4.ip();
        int originalV4Prefix = currentV4 == null ? 24 : currentV4.prefix();
        String originalGateway = nic.gatewayV4() == null ? "" : nic.gatewayV4();
        List<String> originalDns = new ArrayList<>(nic.dnsV4());
        originalDns.addAll(nic.dnsV6());

        CheckBox dhcp = new CheckBox("IPv4 automática (DHCP)");
        dhcp.setSelected(nic.dhcpV4Enabled());
        TextField ipv4 = field(originalV4, "192.168.1.20");
        TextField prefix4 = field(Integer.toString(originalV4Prefix), "24");
        TextField gateway = field(originalGateway, "192.168.1.1");
        GridPane ipv4Grid = form();
        add(ipv4Grid, 0, "Dirección", ipv4);
        add(ipv4Grid, 1, "Prefijo", prefix4);
        add(ipv4Grid, 2, "Puerta de enlace", gateway);
        Runnable ipv4Mode = () -> {
            boolean manual = !dhcp.isSelected();
            ipv4.setDisable(!manual);
            prefix4.setDisable(!manual);
            gateway.setDisable(!manual);
        };
        dhcp.selectedProperty().addListener((o, before, after) -> ipv4Mode.run());
        ipv4Mode.run();
        VBox ipv4Card = card(14, head(I_NETWORK, "IPv4 y puerta de enlace",
                styled("La dirección estática debe conservar una puerta de enlace en el enlace local", "nx-sub"), null),
                dhcp, ipv4Grid);

        CheckBox dnsAuto = new CheckBox("Restablecer DNS automático (IPv4 e IPv6)");
        TextField dns = field(String.join("; ", originalDns), "1.1.1.1; 2606:4700:4700::1111");
        dns.setDisable(false);
        dnsAuto.selectedProperty().addListener((o, before, after) -> dns.setDisable(after));
        VBox dnsCard = card(14, head(I_GLOBE, "DNS",
                styled("Acepta literales IPv4 e IPv6 separados por coma o punto y coma", "nx-sub"), null),
                dnsAuto, labeled("Servidores", dns));

        CheckBox stable = new CheckBox("Añadir dirección IPv6 estable persistente");
        String originalGatewayV6 = nic.gatewayV6() == null ? "" : nic.gatewayV6();
        TextField gateway6 = field(originalGatewayV6, "fe80::1");
        Label fixedPrefix = colored("Sin prefijo GUA asignado", Fluent.SCALE_TAG, N400);
        TextField suffix = field("", "0000:ffff:0000:ffff");
        Label preview = colored("—", Fluent.SCALE_TAG, ACCENT_300);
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
        VBox ipv6Card = card(14, head(I_GLOBE, "IPv6 estable y privacidad",
                styled("El prefijo real permanece bloqueado; solo se editan sus bits de host", "nx-sub"), null),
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
        VBox panel = dialogPanel("Editar IP y resolución", nic.friendly(), new VBox(10, scroll, error), cancel, apply);
        panel.setId("ip-config-popup");
        Runnable dismiss = popup(owner, panel, 740, 780, onClose);
        cancel.setOnAction(event -> dismiss.run());
        apply.setOnAction(event -> {
            String problem = validate(nic, currentV6, dhcp, ipv4, prefix4, gateway, gateway6,
                    dnsAuto, dns, stable, suffix);
            if (!problem.isBlank()) {
                error.setText(problem);
                return;
            }
            Request selected = request(nic, currentV6, privacy, dhcp, ipv4, prefix4,
                    gateway, gateway6, dnsAuto, dns, stable, suffix, temporary, originalV4, originalV4Prefix,
                    originalGateway, originalGatewayV6, originalDns);
            dismiss.run();
            onApply.accept(selected);
        });
        dhcp.requestFocus();
    }

    private static Request request(AdapterFacts.Nic nic, IphlpUnicast currentV6,
                                   NetConfig.TemporaryAddressState privacy, CheckBox dhcp, TextField ipv4,
                                   TextField prefix4, TextField gateway, TextField gateway6, CheckBox dnsAuto, TextField dns,
                                   CheckBox stable, TextField suffix, CheckBox temporary, String originalV4,
                                   int originalPrefix, String originalGateway, String originalGatewayV6,
                                   List<String> originalDns) {
        int prefix = integer(prefix4.getText(), originalPrefix);
        List<String> servers = dnsAuto.isSelected() ? List.of() : dns(dns.getText());
        boolean ipv4Changed = dhcp.isSelected() != nic.dhcpV4Enabled() || !dhcp.isSelected()
                && (!ipv4.getText().trim().equals(originalV4) || prefix != originalPrefix
                || !gateway.getText().trim().equals(originalGateway));
        boolean dnsChanged = dnsAuto.isSelected() || !servers.equals(originalDns);
        boolean gatewayV6Changed = !gateway6.getText().trim().equalsIgnoreCase(originalGatewayV6);
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        boolean privacyChanged = privacyKnown && (temporary.isSelected() != privacy.activeEnabled()
                || temporary.isSelected() != privacy.persistentEnabled());
        return new Request(ipv4Changed, dhcp.isSelected(), ipv4.getText().trim(), prefix, gateway.getText().trim(),
                dnsChanged, dnsAuto.isSelected(), servers, gatewayV6Changed, gateway6.getText().trim(),
                Math.max(1, nic.ipv6Metric()), stable.isSelected(),
                currentV6 == null ? "" : currentV6.ip(), currentV6 == null ? 0 : currentV6.prefix(),
                suffix.getText().trim(), privacyChanged, temporary.isSelected());
    }

    private static String validate(AdapterFacts.Nic nic, IphlpUnicast currentV6, CheckBox dhcp,
                                   TextField ipv4, TextField prefix4, TextField gateway, TextField gateway6,
                                   CheckBox dnsAuto, TextField dns, CheckBox stable, TextField suffix) {
        if (!dhcp.isSelected()) {
            int prefix = integer(prefix4.getText(), -1);
            if (!IpTools.isV4Literal(ipv4.getText().trim()) || IpTools.v4Int(ipv4.getText().trim()) < 0)
                return "La dirección IPv4 no es válida.";
            if (prefix < 1 || prefix > 30) return "El prefijo IPv4 debe estar entre /1 y /30.";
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
        if (!dnsAuto.isSelected()) for (String server: dns(dns.getText()))
            if (IpTools.parseIp(server) == null) return "DNS inválido: " + server;
        if (stable.isSelected()) {
            if (currentV6 == null) return "No hay un prefijo IPv6 GUA que pueda conservarse.";
            String full = NetConfig.combineIpv6Suffix(currentV6.ip(), currentV6.prefix(), suffix.getText());
            if (full.isBlank()) return "El sufijo no contiene exactamente " + (128 - currentV6.prefix())
                    + " bits válidos.";
            if (IpTools.sameIp(full, currentV6.ip()))
                return "El sufijo genera la dirección actual; ingresa uno distinto para añadir una dirección estable.";
        }
        return "";
    }

    private static IphlpUnicast globalV6(List<IphlpUnicast> addresses) {
        if (addresses != null) for (IphlpUnicast address: addresses)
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
        grid.add(styled(label, "nx-sub"), 0, row);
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
        return field;
    }

    private static int integer(String text, int fallback) {
        try {
            return Integer.parseInt(text.trim());
        } catch (RuntimeException ignored) {
            return fallback;
        }
    }

    private static List<String> dns(String text) {
        List<String> out = new ArrayList<>();
        if (text == null || text.isBlank()) return out;
        for (String value: text.trim().split("[;,\\s]+")) if (!value.isBlank() && !out.contains(value)) out.add(value);
        return List.copyOf(out);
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
