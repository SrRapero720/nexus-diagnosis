package mx.nexus.diagnosis.ui.dialogs;

import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.ui.components.DnsEditor;
import mx.nexus.diagnosis.ui.components.FxmlView;
import mx.nexus.diagnosis.ui.components.ToggleSwitch;
import mx.nexus.diagnosis.data.Adapter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.List;
import java.util.Objects;
import javafx.scene.control.*;
import javafx.scene.layout.*;

import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static mx.nexus.diagnosis.ui.components.Components.*;

/** Popup WinUI que reúne una transacción de red sin ejecutar comandos ni solicitar elevación por sí mismo. */
public final class IpConfigDialog {
    private IpConfigDialog() {}

    /** Muestra el diálogo de configuración IP del adaptador. */
    public static void show(StackPane owner, Adapter nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose) {
        show(owner, nic, privacy, onApply, onClose, null);
    }

    /** Muestra el diálogo de configuración IP del adaptador con una acción de aplicar. */
    public static void show(StackPane owner, Adapter nic, NetConfig.TemporaryAddressState privacy,
                     Consumer<Request> onApply, Runnable onClose, Function<Dns, PingProbe.Result> probe) {
        // LA ASIGNACION ORIGINAL SE GUARDA SIN DAD NI ORIGEN PARA COMPARARLA CON LA QUE EL USUARIO ESCRIBA
        AssignedIp originalV4 = nic.unicastV4().isEmpty() ? null
                : AssignedIp.of(nic.unicastV4().getFirst().ip(), nic.unicastV4().getFirst().prefixLength());
        AssignedIp currentV6 = nic.unicastV6() == null ? null : nic.unicastV6().stream().filter(address -> address != null
                && address.ip().v6() && address.ip().global() && address.prefixLength() > 0 && address.prefixLength() < 128)
                .findFirst().orElse(null);
        List<Ip> originalDns = new ArrayList<>(nic.dnsV4());
        originalDns.addAll(nic.dnsV6());

        // CUERPO: EL LAYOUT DECLARA LOS CONTROLES Y EL BORRADOR CONSERVA LOS DATOS DEL ADAPTADOR.
        FxmlView view = new FxmlView("/ui/dialogs/ip-config.fxml");
        ToggleSwitch dhcp = view.node("dhcp");
        dhcp.setSelected(nic.dhcpV4Enabled());
        TextField ipv4 = view.node("ipv4");
        ipv4.setText(originalV4 == null ? "" : originalV4.ip().text());
        TextField prefix4 = view.node("mask");
        prefix4.setText(new Prefix(Ip.ANY_V4, originalV4 == null ? 24 : originalV4.prefixLength()).mask().text());
        tip(prefix4, "Máscara de subred, como 255.255.255.0, o prefijo CIDR, como 24");
        TextField gateway = view.node("gateway");
        gateway.setText(Objects.toString(nic.gatewayV4(), ""));
        Runnable ipv4Mode = () -> {
            boolean manual = !dhcp.isSelected();
            ipv4.setDisable(!manual);
            prefix4.setDisable(!manual);
            gateway.setDisable(!manual);
        };
        dhcp.selectedProperty().addListener((o, before, after) -> ipv4Mode.run());
        ipv4Mode.run();
        // CABECERAS: ICONOS Y TÍTULOS COMPARTEN LA BASE VISUAL.
        info(card(view.node("ipv4Card"), I_NETWORK, "IPv4", null, null),
                "La máscara define la red local y la puerta de enlace debe estar dentro de esa misma red.");

        DnsEditor dns = new DnsEditor(nic.dnsV4(), nic.dnsV6());
        view.<VBox>node("dnsCard").getChildren().add(dns.node());
        info(card(view.node("dnsCard"), I_GLOBE, "DNS", null, null),
                "Hasta " + NetConfig.MAX_DNS + " servidores por prioridad. Una familia vacía usa DNS automático. El ping de cada preajuste es solo una referencia.");

        // BLOQUE IPv6: VISTA PREVIA Y VALIDACIÓN DEL SUFIJO SOBRE EL PREFIJO REAL.
        ToggleSwitch stable = view.node("stable");
        TextField gateway6 = view.node("gatewayV6");
        gateway6.setText(Objects.toString(nic.gatewayV6(), ""));
        Label fixedPrefix = view.node("fixedPrefix");
        TextField suffix = view.node("suffix");
        tip(suffix, "Usa :: para completar con ceros los grupos del sufijo. El prefijo se conserva.");
        Label preview = view.node("preview");
        if (currentV6 != null) {
            int prefix6 = currentV6.prefixLength();
            String fixed = NetConfig.colonizeIpv6Hex(NetConfig.ipv6FixedPrefixHex(currentV6));
            fixedPrefix.setText(fixed + " [" + (128 - prefix6) + " bits editables] /" + prefix6);
            suffix.setText(formatSuffix(NetConfig.ipv6SuffixHex(currentV6), prefix6));
        } else {
            stable.setDisable(true);
            suffix.setDisable(true);
        }
        Runnable previewV6 = () -> {
            boolean enabled = stable.isSelected() && currentV6 != null;
            suffix.setDisable(!enabled);
            Ip full = enabled ? NetConfig.combineIpv6Suffix(currentV6, suffix.getText()) : null;
            // LA VISTA PREVIA MUESTRA LOS 32 DIGITOS SIN COMPRIMIR PARA QUE SE VEA DONDE CAE CADA BIT DEL SUFIJO
            preview.setText(full == null ? "-" : NetConfig.colonizeIpv6Hex(HexFormat.of().formatHex(full.bytes())) + '/' + currentV6.prefixLength());
            preview.getStyleClass().removeAll("nx-tone-accent", "nx-bad");
            preview.getStyleClass().add(full == null && enabled ? "nx-bad" : "nx-tone-accent");
        };
        stable.selectedProperty().addListener((o, before, after) -> previewV6.run());
        suffix.textProperty().addListener((o, before, after) -> previewV6.run());
        previewV6.run();

        ToggleSwitch temporary = view.node("temporary");
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        temporary.setSelected(privacyKnown && privacy.activeEnabled());
        if (!privacyKnown) {
            temporary.setDisable(true);
            tip(temporary, "Windows no permitió leer el estado. Se conserva para poder revertir.");
        } else if (privacy.activeEnabled() != privacy.persistentEnabled()) {
            tip(temporary, "El estado activo y el persistente difieren. Aplicar los sincroniza.");
        }
        info(card(view.node("ipv6Card"), I_GLOBE, "IPv6", null, null),
                "La IPv6 estable conserva el prefijo de red. En el sufijo, :: completa con ceros los grupos omitidos.");

        // ACCIONES: SOLO LA CONFIRMACIÓN ENTREGA UNA TRANSACCIÓN VALIDADA AL CONTROLADOR.
        Label error = collapseEmpty(view.node("error"));
        error.setGraphic(glyph(I_X_C, 14));
        Button apply = view.node("apply"), cancel = view.node("cancel");
        var dialog = dialog(owner, I_EDIT, "Editar IP y DNS", nic.friendly(), view.root(), 740, 780, () -> {
            dns.close();
            onClose.run();
        }, cancel, apply);
        dialog.panel().setId("ip-config-popup");
        Runnable dismiss = dialog.dismiss();
        apply.setOnAction(event -> {
            String problem = validate(nic, currentV6, dhcp, ipv4, prefix4, gateway, gateway6,
                    dns, stable, suffix);
            if (!problem.isBlank()) {
                error.setText(problem);
                return;
            }
            Request selected = request(nic, currentV6, privacy, dhcp, ipv4, prefix4,
                    gateway, gateway6, dns, stable, suffix, temporary, originalV4, originalDns);
            dismiss.run();
            onApply.accept(selected);
        });
        if (probe == null) dns.measure(nic, PING.timeoutMs);
        else dns.measure(probe);
        dhcp.requestFocus();
    }

    // LOS VALORES YA VALIDADOS SE COMPARAN TIPADOS: "2001:DB8::0001" NO ES UN CAMBIO RESPECTO A "2001:db8::1"
    private static Request request(Adapter nic, AssignedIp currentV6,
                                   NetConfig.TemporaryAddressState privacy, ToggleSwitch dhcp, TextField ipv4,
                                   TextField prefix4, TextField gateway, TextField gateway6, DnsEditor dns,
                                   ToggleSwitch stable, TextField suffix, ToggleSwitch temporary, AssignedIp originalV4,
                                   List<Ip> originalDns) {
        Ip typed = Ip.parse(ipv4.getText()), router = Ip.parse(gateway.getText()), router6 = Ip.parse(gateway6.getText());
        AssignedIp address = dhcp.isSelected() || typed == null ? null : AssignedIp.of(typed, ipv4Prefix(prefix4.getText()));
        List<Ip> servers = dns.automatic().isSelected() ? List.of() : dns.servers();
        boolean ipv4Changed = dhcp.isSelected() != nic.dhcpV4Enabled() || !dhcp.isSelected()
                && (!Objects.equals(address, originalV4) || !Objects.equals(router, nic.gatewayV4()));
        boolean dnsChanged = dns.automatic().isSelected() || !servers.equals(originalDns);
        boolean gatewayV6Changed = !Objects.equals(router6, nic.gatewayV6());
        boolean privacyKnown = privacy != null && privacy.activeKnown() && privacy.persistentKnown();
        boolean privacyChanged = privacyKnown && (temporary.isSelected() != privacy.activeEnabled()
                || temporary.isSelected() != privacy.persistentEnabled());
        return new Request(ipv4Changed, dhcp.isSelected(), address, router,
                dnsChanged, dns.automatic().isSelected(), servers, gatewayV6Changed, router6,
                Math.max(1, nic.ipv6Metric()), stable.isSelected(), currentV6,
                suffix.getText().trim(), privacyChanged, temporary.isSelected());
    }

    private static String validate(Adapter nic, AssignedIp currentV6, ToggleSwitch dhcp,
                                   TextField ipv4, TextField prefix4, TextField gateway, TextField gateway6,
                                   DnsEditor dns, ToggleSwitch stable, TextField suffix) {
        if (!dhcp.isSelected()) {
            int prefix = ipv4Prefix(prefix4.getText());
            Ip address = Ip.parse(ipv4.getText().trim()), router = Ip.parse(gateway.getText().trim());
            if (address == null || address.v6()) return "La dirección IPv4 no es válida.";
            if (prefix < 1 || prefix > 30) return "Usa una máscara continua o un prefijo IPv4 entre /1 y /30.";
            if (router == null || router.v6()) return "La puerta de enlace IPv4 no es válida.";
            if (address.equals(router)) return "La dirección IPv4 no puede ser la puerta de enlace.";
            if (!new Prefix(address, prefix).contains(router))
                return "La puerta de enlace IPv4 no pertenece a la misma red del enlace local.";
        }
        Ip router6 = Ip.parse(gateway6.getText().trim());
        if (!gateway6.getText().isBlank() && (router6 == null || !router6.v6()))
            return "La puerta de enlace IPv6 no es válida.";
        if (gateway6.getText().isBlank() && nic.gatewayV6() != null)
            return "La puerta de enlace IPv6 no puede quedar vacía. Ingresa la nueva dirección.";
        String dnsProblem = dns.problem();
        if (!dnsProblem.isBlank()) return dnsProblem;
        if (stable.isSelected()) {
            if (currentV6 == null) return "No hay un prefijo IPv6 GUA que pueda conservarse.";
            Ip full = NetConfig.combineIpv6Suffix(currentV6, suffix.getText());
            if (full == null) return "El sufijo no es válido para los " + (128 - currentV6.prefixLength())
                    + " bits de host. Usa :: para completar con ceros.";
            if (currentV6.ip().same(full))
                return "El sufijo genera la dirección actual. Ingresa uno distinto para añadir una dirección estable.";
        }
        return "";
    }

    /** Devuelve el prefijo de un texto CIDR (24) o de una máscara contigua (255.255.255.0), o -1 si no es ninguno. */
    public static int ipv4Prefix(String text) {
        String value = text == null ? "" : text.trim();
        if (value.matches("\\d{1,2}")) return Integer.parseInt(value);
        Ip mask = Ip.parse(value);
        return mask == null || mask.v6() ? -1 : Prefix.length(mask);
    }

    /** Devuelve el sufijo IPv6 en hex ajustado al prefijo. */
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

    /** Transacción propuesta que solo aplica el controlador, con ipv4 nulo si es DHCP y observedV6 como la IPv6 observada cuyo prefijo conserva la estable. */
    public record Request(boolean ipv4Changed, boolean dhcpV4, AssignedIp ipv4, Ip gatewayV4,
                          boolean dnsChanged, boolean dnsAutomatic, List<Ip> dns,
                          boolean gatewayV6Changed, Ip gatewayV6, int gatewayV6Metric,
                          boolean addStableV6, AssignedIp observedV6, String ipv6Suffix,
                          boolean privacyChanged, boolean temporaryAddresses) {
        /** Valida la solicitud. */
        public Request {
            dns = dns == null ? List.of() : List.copyOf(dns);
        }

        /** Devuelve el plan de cambios a aplicar sobre el destino. */
        public List<NetConfig.Apply> plan(Adapter.Target target) {
            List<NetConfig.Apply> plan = new ArrayList<>();
            if (ipv4Changed) plan.add(dhcpV4 ? NetConfig.dhcpIpv4(target) : NetConfig.staticIpv4(target, ipv4, gatewayV4));
            if (dnsChanged) plan.add(NetConfig.dnsServers(target, dnsAutomatic ? List.of() : dns));
            if (gatewayV6Changed) plan.add(NetConfig.ipv6Gateway(target, gatewayV6, gatewayV6Metric));
            if (addStableV6) plan.add(NetConfig.manualIpv6(target, observedV6, ipv6Suffix));
            if (privacyChanged) plan.add(NetConfig.temporaryAddresses(target, temporaryAddresses));
            return plan;
        }
    }
}
