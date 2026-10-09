package mx.nexus.diagnosis.ui.dialogs;

import mx.nexus.diagnosis.config.DnsPreset;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.backend.NetConfig;
import mx.nexus.diagnosis.backend.PingProbe;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.components.DnsEditor;
import mx.nexus.diagnosis.ui.components.FxmlView;
import java.net.Inet6Address;
import java.util.ArrayList;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.List;
import javafx.scene.control.*;
import javafx.scene.layout.*;

import static mx.nexus.diagnosis.ui.components.Components.*;

// POPUP WINUI QUE REÚNE UNA TRANSACCIÓN DE RED SIN EJECUTAR COMANDOS NI SOLICITAR ELEVACIÓN POR SÍ MISMO.
public final class IpConfigDialog {
    private IpConfigDialog() {}

    public static void show(StackPane owner, AdapterFacts.Nic nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose) {
        show(owner, nic, privacy, onApply, onClose, null);
    }

    public static void show(StackPane owner, AdapterFacts.Nic nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose, Function<DnsPreset, PingProbe.Result> probe) {
        IphlpUnicast currentV4 = nic.unicastV4().isEmpty() ? null : nic.unicastV4().getFirst();
        IphlpUnicast currentV6 = globalV6(nic.unicastV6());
        String originalV4 = currentV4 == null ? "" : currentV4.ip();
        int originalV4Prefix = currentV4 == null ? 24 : currentV4.prefix();
        String originalGateway = nic.gatewayV4() == null ? "" : nic.gatewayV4();
        List<String> originalDns = new ArrayList<>(nic.dnsV4());
        originalDns.addAll(nic.dnsV6());

        // CUERPO: EL LAYOUT DECLARA LOS CONTROLES; EL BORRADOR CONSERVA LOS DATOS DEL ADAPTADOR.
        FxmlView view = new FxmlView("/ui/dialogs/ip-config.fxml");
        CheckBox dhcp = view.node("dhcp");
        dhcp.setSelected(nic.dhcpV4Enabled());
        TextField ipv4 = view.node("ipv4");
        ipv4.setText(originalV4);
        long mask = IpTools.maskOf(originalV4Prefix);
        TextField prefix4 = view.node("mask");
        prefix4.setText((mask >>> 24 & 255) + "." + (mask >>> 16 & 255) + "."
                + (mask >>> 8 & 255) + "." + (mask & 255));
        prefix4.setTooltip(Components.tooltip("Máscara de subred, como 255.255.255.0, o prefijo CIDR, como 24"));
        TextField gateway = view.node("gateway");
        gateway.setText(originalGateway);
        Runnable ipv4Mode = () -> {
            boolean manual = !dhcp.isSelected();
            ipv4.setDisable(!manual);
            prefix4.setDisable(!manual);
            gateway.setDisable(!manual);
        };
        dhcp.selectedProperty().addListener((o, before, after) -> ipv4Mode.run());
        ipv4Mode.run();
        // CABECERAS: ICONOS Y TÍTULOS COMPARTEN LA BASE VISUAL.
        view.<VBox>node("ipv4Card").getChildren().addFirst(
                cardHeader(I_NETWORK, "IPv4 y puerta de enlace", view.node("ipv4Help"), null));

        DnsEditor dns = new DnsEditor(nic.dnsV4(), nic.dnsV6());
        Label dnsHelp = view.node("dnsHelp");
        dnsHelp.setText("Hasta " + NetConfig.MAX_DNS + " servidores por prioridad. Una familia vacía usa DNS automático.");
        view.<VBox>node("dnsCard").getChildren().addAll(cardHeader(I_GLOBE, "DNS", dnsHelp, null), dns.node());

        // BLOQUE IPv6: VISTA PREVIA Y VALIDACIÓN DEL SUFIJO SOBRE EL PREFIJO REAL.
        CheckBox stable = view.node("stable");
        String originalGatewayV6 = nic.gatewayV6() == null ? "" : nic.gatewayV6();
        TextField gateway6 = view.node("gatewayV6");
        gateway6.setText(originalGatewayV6);
        Label fixedPrefix = view.node("fixedPrefix");
        TextField suffix = view.node("suffix");
        suffix.setTooltip(Components.tooltip("Usa :: para completar con ceros los grupos del sufijo; el prefijo se conserva."));
        Label preview = view.node("preview");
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
            preview.getStyleClass().removeAll("nx-text-tag-accent", "nx-text-tag-danger");
            preview.getStyleClass().add(full.isBlank() && enabled ? "nx-text-tag-danger" : "nx-text-tag-accent");
        };
        stable.selectedProperty().addListener((o, before, after) -> previewV6.run());
        suffix.textProperty().addListener((o, before, after) -> previewV6.run());
        previewV6.run();

        CheckBox temporary = view.node("temporary");
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        temporary.setSelected(privacyKnown && privacy.activeEnabled());
        if (!privacyKnown) {
            temporary.setDisable(true);
            Tooltip.install(temporary, Components.tooltip("Windows no permitió leer el estado; no se cambia para conservar la reversión"));
        } else if (privacy.activeEnabled() != privacy.persistentEnabled()) {
            Tooltip.install(temporary, Components.tooltip("El estado activo y el persistente difieren; aplicar los sincronizará"));
        }
        view.<VBox>node("ipv6Card").getChildren().addFirst(
                cardHeader(I_GLOBE, "IPv6 estable y privacidad", view.node("ipv6Help"), null));

        // ACCIONES: SÓLO LA CONFIRMACIÓN ENTREGA UNA TRANSACCIÓN VALIDADA AL CONTROLADOR.
        Label error = view.node("error");
        error.managedProperty().bind(error.textProperty().isNotEmpty());
        Button apply = view.node("apply"), cancel = view.node("cancel");
        VBox panel = dialogPanel(I_EDIT, "Editar IP y resolución", nic.friendly(), view.root(), cancel, apply);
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
        if (probe == null) dns.measure(nic, Settings.get().pingTimeoutMs);
        else dns.measure(probe);
        dhcp.requestFocus();
    }

    private static Request request(AdapterFacts.Nic nic, IphlpUnicast currentV6,
                                   NetConfig.TemporaryAddressState privacy, CheckBox dhcp, TextField ipv4,
                                   TextField prefix4, TextField gateway, TextField gateway6, DnsEditor dns,
                                   CheckBox stable, TextField suffix, CheckBox temporary, String originalV4,
                                   int originalPrefix, String originalGateway, String originalGatewayV6,
                                   List<String> originalDns) {
        int prefix = dhcp.isSelected() ? originalPrefix : ipv4Prefix(prefix4.getText());
        List<String> servers = dns.automatic().isSelected() ? List.of() : dns.servers();
        boolean ipv4Changed = dhcp.isSelected() != nic.dhcpV4Enabled() || !dhcp.isSelected()
                && (!ipv4.getText().trim().equals(originalV4) || prefix != originalPrefix
                || !gateway.getText().trim().equals(originalGateway));
        boolean dnsChanged = dns.automatic().isSelected() || !servers.equals(originalDns);
        boolean gatewayV6Changed = !gateway6.getText().trim().equalsIgnoreCase(originalGatewayV6);
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        boolean privacyChanged = privacyKnown && (temporary.isSelected() != privacy.activeEnabled()
                || temporary.isSelected() != privacy.persistentEnabled());
        return new Request(ipv4Changed, dhcp.isSelected(), ipv4.getText().trim(), prefix, gateway.getText().trim(),
                dnsChanged, dns.automatic().isSelected(), servers, gatewayV6Changed, gateway6.getText().trim(),
                Math.max(1, nic.ipv6Metric()), stable.isSelected(),
                currentV6 == null ? "" : currentV6.ip(), currentV6 == null ? 0 : currentV6.prefix(),
                suffix.getText().trim(), privacyChanged, temporary.isSelected());
    }

    private static String validate(AdapterFacts.Nic nic, IphlpUnicast currentV6, CheckBox dhcp,
                                   TextField ipv4, TextField prefix4, TextField gateway, TextField gateway6,
                                   DnsEditor dns, CheckBox stable, TextField suffix) {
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

    public static int ipv4Prefix(String text) {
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

    public static String formatSuffix(String hex, int prefix) {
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

    // TRANSACCIÓN PROPUESTA; EL CONTROLADOR ES EL ÚNICO QUE LA APLICA.
    public record Request(boolean ipv4Changed, boolean dhcpV4, String ipv4, int ipv4Prefix, String gatewayV4,
                          boolean dnsChanged, boolean dnsAutomatic, List<String> dns,
                          boolean gatewayV6Changed, String gatewayV6, int gatewayV6Metric,
                          boolean addStableV6, String observedV6, int ipv6Prefix, String ipv6Suffix,
                          boolean privacyChanged, boolean temporaryAddresses) {
        public List<NetConfig.Apply> plan(NetConfig.Target target) {
            List<NetConfig.Apply> plan = new ArrayList<>();
            if (ipv4Changed) plan.add(dhcpV4 ? NetConfig.dhcpIpv4(target) : NetConfig.staticIpv4(target, ipv4, gatewayV4, ipv4Prefix));
            if (dnsChanged) plan.add(NetConfig.dnsServers(target, dnsAutomatic ? List.of() : dns));
            if (gatewayV6Changed) plan.add(NetConfig.ipv6Gateway(target, gatewayV6, gatewayV6Metric));
            if (addStableV6) plan.add(NetConfig.manualIpv6(target, observedV6, ipv6Prefix, ipv6Suffix));
            if (privacyChanged) plan.add(NetConfig.temporaryAddresses(target, temporaryAddresses));
            return plan;
        }
    }
}
