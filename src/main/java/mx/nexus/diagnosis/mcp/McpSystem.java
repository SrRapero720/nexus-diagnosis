package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.Netfix;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.SystemControl;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AdapterBinding;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.BluetoothPan;
import mx.nexus.diagnosis.data.ControlResult;
import mx.nexus.diagnosis.data.HotspotState;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.NetProfile;
import mx.nexus.diagnosis.data.VpnEntry;
import mx.nexus.diagnosis.data.WifiInterface;
import mx.nexus.diagnosis.data.WifiNetwork;
import mx.nexus.diagnosis.data.WifiProfile;
import mx.nexus.diagnosis.mcp.McpTools.Args;
import mx.nexus.diagnosis.mcp.McpTools.Hints;
import mx.nexus.diagnosis.mcp.McpTools.Plan;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.NetAdapters;
import mx.nexus.diagnosis.ui.DiagnosisController;
import mx.nexus.diagnosis.ui.DiagnosisController.Secret;
import mx.nexus.diagnosis.ui.dialogs.IpConfigDialog;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;

import static mx.nexus.diagnosis.mcp.McpTools.ADAPTER;
import static mx.nexus.diagnosis.mcp.McpTools.LIMIT;
import static mx.nexus.diagnosis.mcp.McpTools.WAIT;
import static mx.nexus.diagnosis.mcp.McpTools.bool;
import static mx.nexus.diagnosis.mcp.McpTools.choice;
import static mx.nexus.diagnosis.mcp.McpTools.integer;
import static mx.nexus.diagnosis.mcp.McpTools.fields;
import static mx.nexus.diagnosis.mcp.McpTools.objects;
import static mx.nexus.diagnosis.mcp.McpTools.params;
import static mx.nexus.diagnosis.mcp.McpTools.strings;
import static mx.nexus.diagnosis.mcp.McpTools.text;

// INTERACCIONES CON EL SISTEMA: CADA CAMBIO LO CONFIRMA EL USUARIO EN UN DIALOGO DE NEXUS (DONDE TAMBIEN ESCRIBE LAS
// CONTRASEÑAS) Y CORRE EN UN TRABAJO BAJO EL CANDADO DE CAMBIOS. LAS LECTURAS QUE LOS ACOMPAÑAN VIVEN AQUI
final class McpSystem {
    // INTERFAZ WLAN POR SU GUID DE nexus_wifi, SIN ELLA LA PRIMERA
    private static final Map<String, Object> WLAN = text("");

    private McpSystem() {}

    static void register(McpTools tools) {
        tools.system("nexus_adapter_ip_set", "Sets adapter IPv4, DNS, IPv6 or privacy with rollback.", Hints.CHANGE,
                params("adapter", ADAPTER, "ipv4", fields("dhcp:true alone or address, prefix and gateway", McpTools.params("dhcp", bool(""),
                                "address", text(""), "prefix", integer("", 1, 32), "gateway", text(""))),
                        "dns", strings("[] = automatic", 8),
                        "ipv6", fields("observed, prefix and suffix and/or gateway and metric", McpTools.params("observed", text(""),
                                "prefix", integer("", 1, 128), "suffix", text("such as ::20"), "gateway", text(""), "metric", integer("", 0, 9_999))),
                        "temporaryAddresses", bool("")), List.of("adapter"), args -> ipSet(tools, args));
        tools.system("nexus_adapter_restore", "Restores the IP and DNS saved before the last change.",
                Hints.CHANGE, params("adapter", ADAPTER), List.of("adapter"), args -> {
                    Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
                    Adapter.Target target = new Adapter.Target(nic.ifIndex(), nic.guid());
                    return new Plan("Restaurar configuración IP", "restore the saved IP configuration of " + nic.friendly(), Map.of("adapter", nic.friendly(),
                            "effect", "The adapter returns to the IP/DNS configuration NeXus saved before its last change."),
                            List.of("Restaurar la configuración IP y DNS guardada de " + nic.friendly() + "."), List.of(), null, null, true,
                            (job, context, confirmation) -> batch(NetConfig.revertViaHelper(target)));
                });
        tools.system("nexus_adapter_power", "Enables, disables or restarts a network adapter.", Hints.CHANGE_REPEATS,
                params("adapter", ADAPTER, "action", choice("", "enable", "disable", "restart")), List.of("adapter", "action"), args -> {
                    Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
                    NetAdapters.Action action = NetAdapters.Action.valueOf(args.text("action", "").toUpperCase(Locale.ROOT));
                    String verb = switch (action) { case ENABLE -> "Habilitar"; case DISABLE -> "Deshabilitar"; case RESTART -> "Reiniciar"; };
                    return new Plan(verb + " adaptador", McpTools.name(action) + " adapter " + nic.friendly(),
                            Map.of("adapter", nic.friendly(), "action", McpTools.name(action), "up", nic.up(),
                                    "effect", action == NetAdapters.Action.ENABLE ? "The adapter comes back up." : "Traffic on this adapter stops" + (action == NetAdapters.Action.RESTART ? " for a few seconds." : ".")),
                            List.of(verb + " el adaptador " + nic.friendly() + (action == NetAdapters.Action.ENABLE ? "." : ". Su tráfico se corta.")), List.of(),
                            action == NetAdapters.Action.DISABLE ? "Deshabilitarlo aunque sea la única conexión con salida a la red" : null, null, true,
                            (job, context, confirmation) -> done(SystemControl.adapter(nic.ifIndex(), action, confirmation.option())));
                });
        tools.system("nexus_binding_set", "Enables or disables a component bound to an adapter.",
                Hints.CHANGE, params("adapter", ADAPTER, "component", text(""), "enabled", bool("")),
                List.of("adapter", "component", "enabled"), args -> binding(args));
        tools.system("nexus_driver_set", "Sets driver properties, verified with automatic rollback.", Hints.CHANGE, params("adapter", ADAPTER, "changes", objects("", 16, McpTools.params("key", text(""),
                        "value", text("")), List.of("key", "value")), "restart", bool("")),
                List.of("adapter", "changes"), args -> driver(args));
        tools.system("nexus_netfix", "Flushes DNS and neighbor caches or resets Winsock.",
                Hints.CHANGE, params("dns", bool(""), "neighbors", bool(""), "winsock", bool(""), "adapter", ADAPTER), List.of(), args -> netfix(args));
        tools.read("nexus_wifi", "Wi-Fi interfaces, current networks and saved profiles.",
                Hints.READ, params("wlan", WLAN), List.of(), args -> wifi(args));
        tools.read("nexus_wifi_networks", "Visible Wi-Fi networks with signal and security.",
                Hints.READ, params("wlan", WLAN, "rescan", bool(""), "limit", LIMIT), List.of(), args -> wifiNetworks(tools, args));
        tools.system("nexus_wifi_set", "Connects, joins, disconnects or forgets a Wi-Fi network.",
                Hints.CHANGE, params("action", choice("", "connect", "join", "disconnect", "forget"), "wlan", WLAN, "profile", text(""),
                        "ssid", text(""), "temporary", bool("join only")), List.of("action"), args -> wifiSet(args));
        tools.read("nexus_bluetooth_pan", "Bluetooth radio, paired devices and PAN adapters.",
                Hints.READ, params(), List.of(), args -> {
                    BluetoothPan pan = SystemControl.bluetoothPan();
                    return new McpServer.Reply(pan.devices().size() + " paired Bluetooth devices.", Map.of("radio", pan.radio(), "devices", pan.devices(), "links", pan.links()));
                });
        tools.system("nexus_bluetooth_pan_set", "Connects a phone network (NAP) or toggles PAN adapters.",
                Hints.CHANGE, params("action", choice("", "connect", "disconnect", "enable_adapter", "disable_adapter"), "address", text("")),
                List.of("action"), args -> pan(args));
        tools.read("nexus_vpns", "VPN and dial-up entries with protocol, server and status.",
                Hints.READ, params(), List.of(), args -> {
                    List<Map<String, Object>> rows = new ArrayList<>();
                    for (VpnEntry entry: SystemControl.vpnEntries()) {
                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("name", entry.name()); row.put("kind", McpTools.name(entry.kind())); row.put("protocol", McpTools.name(entry.protocol()));
                        row.put("server", entry.server()); row.put("allUsers", entry.allUsers()); row.put("presharedKey", entry.presharedKey());
                        row.put("status", McpTools.name(entry.status()));
                        rows.add(row);
                    }
                    return new McpServer.Reply(rows.size() + " VPN entries.", Map.of("items", rows));
                });
        tools.system("nexus_vpn_set", "Connects, disconnects or deletes a VPN entry by name.",
                Hints.CHANGE_OPEN, params("action", choice("", "connect", "disconnect", "delete"), "name", text(""), "user", text("")),
                List.of("action", "name"), args -> vpnSet(args));
        tools.system("nexus_vpn_add", "Creates an all-users VPN whose secrets the user types.", Hints.CHANGE,
                params("name", text(""), "server", text(""), "protocol", choice("", "ikev2", "sstp", "l2tp", "pptp"), "user", text("")),
                List.of("name", "server", "protocol"), args -> vpnAdd(args));
        tools.read("nexus_hotspot", "Mobile hotspot state, clients and SSID (no passphrase).",
                Hints.READ, params(), List.of(), args -> {
                    HotspotState state = SystemControl.hotspot();
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("available", state.available()); out.put("status", McpTools.name(state.status())); out.put("clients", state.clients());
                    out.put("maxClients", state.maxClients()); out.put("ssid", state.ssid());
                    if (!state.reason().isEmpty()) out.put("reason", state.reason());
                    return new McpServer.Reply("Mobile hotspot " + McpTools.name(state.status()) + ".", out);
                });
        tools.system("nexus_hotspot_set", "Starts, stops or configures the mobile hotspot.",
                Hints.CHANGE, params("action", choice("", "start", "stop", "configure"), "ssid", text(""), "passphrase", bool("ask the user for a new one")),
                List.of("action"), args -> hotspot(args));
        tools.read("nexus_proxy", "WinINet and WinHTTP proxy, PAC, auto-detection and WPAD.",
                Hints.READ, params(), List.of(), args -> {
                    ProxyConfig.ProxyState state = ProxyConfig.capture();
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("configs", state.configs()); out.put("wpadResolves", state.wpadResolves());
                    if (!state.pacProbe().isEmpty()) out.put("pacProbe", state.pacProbe());
                    return new McpServer.Reply(state.configs().stream().filter(ProxyConfig.Proxy::enabled).count() + " active proxy configurations.", out);
                });
        tools.system("nexus_proxy_set", "Sets the user proxy server, bypass, PAC or auto-detection.",
                Hints.CHANGE, params("server", text(""), "bypass", text(""), "pacUrl", text(""), "autoDetect", bool("")),
                List.of(), args -> proxy(args));
        tools.read("nexus_net_profiles", "Network profiles with category and connectivity.",
                Hints.READ, params(), List.of(), args -> {
                    List<Map<String, Object>> rows = new ArrayList<>();
                    for (NetProfile profile: SystemControl.netProfiles()) {
                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("name", profile.name()); row.put("adapter", profile.alias()); row.put("index", profile.ifIndex());
                        row.put("category", McpTools.name(profile.category())); row.put("ipv4", McpTools.name(profile.ipv4())); row.put("ipv6", McpTools.name(profile.ipv6()));
                        rows.add(row);
                    }
                    return new McpServer.Reply(rows.size() + " network profiles.", Map.of("items", rows));
                });
        tools.system("nexus_net_profile_set", "Sets the network of a connection to private or public.",
                Hints.CHANGE, params("adapter", ADAPTER, "category", choice("", "private", "public")), List.of("adapter", "category"), args -> {
                    Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
                    boolean privateNetwork = args.text("category", "").equals("private");
                    NetProfile current = SystemControl.netProfiles().stream().filter(profile -> profile.ifIndex() == nic.ifIndex()).findFirst()
                            .orElseThrow(() -> new IllegalArgumentException(nic.friendly() + " has no active network profile. See nexus_net_profiles."));
                    return new Plan("Cambiar privacidad de red", "set " + current.name() + " to " + args.text("category", ""),
                            Map.of("network", current.name(), "adapter", nic.friendly(), "from", McpTools.name(current.category()), "to", args.text("category", ""),
                                    "effect", privateNetwork ? "The firewall allows discovery and sharing on this network." : "The firewall blocks discovery and sharing on this network."),
                            List.of("Red " + current.name() + " (" + nic.friendly() + "): de " + spanish(current.category()) + " a " + (privateNetwork ? "privada" : "pública")
                                    + (privateNetwork ? ". El firewall permitirá la detección y el uso compartido." : ".")), List.of(), null, null, true,
                            (job, context, confirmation) -> done(SystemControl.netCategory(nic.ifIndex(), privateNetwork)));
                });
    }

    private static Plan ipSet(McpTools tools, Args args) {
        Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
        Adapter.Target target = new Adapter.Target(nic.ifIndex(), nic.guid());
        Map<String, Object> v4 = args.map("ipv4"), v6 = args.map("ipv6");
        boolean dnsChanged = args.has("dns"), privacy = args.has("temporaryAddresses");
        if (v4.isEmpty() && v6.isEmpty() && !dnsChanged && !privacy) throw new IllegalArgumentException("Pass at least one of ipv4, ipv6, dns or temporaryAddresses.");
        boolean dhcp = Boolean.TRUE.equals(v4.get("dhcp"));
        if (!v4.isEmpty() && (dhcp ? v4.size() != 1 : !v4.keySet().containsAll(Set.of("address", "prefix", "gateway"))))
            throw new IllegalArgumentException("ipv4 takes {dhcp:true} alone, or address, prefix and gateway for a static address.");
        if (!v6.isEmpty() && (!v6.containsKey("suffix") && !v6.containsKey("gateway")
                || v6.containsKey("suffix") && !v6.keySet().containsAll(Set.of("observed", "prefix", "suffix"))
                || !v6.containsKey("suffix") && (v6.containsKey("observed") || v6.containsKey("prefix"))
                || v6.containsKey("metric") && !v6.containsKey("gateway")))
            throw new IllegalArgumentException("ipv6 takes observed, prefix and suffix for a stable address and/or gateway with an optional metric.");
        List<Ip> dns = new ArrayList<>();
        for (Object server: args.list("dns")) dns.add(McpNetwork.ip((String) server));
        Ip address = v4.containsKey("address") ? McpNetwork.ip((String) v4.get("address")) : null;
        Ip gateway = v4.containsKey("gateway") ? McpNetwork.ip((String) v4.get("gateway")) : null;
        Ip observed = v6.containsKey("observed") ? McpNetwork.ip((String) v6.get("observed")) : null;
        Ip gatewayV6 = v6.containsKey("gateway") ? McpNetwork.ip((String) v6.get("gateway")) : null;
        int prefix = v4.get("prefix") instanceof Number number ? number.intValue() : 24, prefixV6 = v6.get("prefix") instanceof Number number ? number.intValue() : 64;
        if (address != null && prefix > address.bits() || observed != null && prefixV6 > observed.bits())
            throw new IllegalArgumentException("The prefix does not fit the address family.");
        String suffix = v6.get("suffix") instanceof String text ? text : "";
        IpConfigDialog.Request request = new IpConfigDialog.Request(!v4.isEmpty(), dhcp, address == null ? null : AssignedIp.of(address, prefix), gateway,
                dnsChanged, dnsChanged && dns.isEmpty(), dns, v6.containsKey("gateway"), gatewayV6, v6.get("metric") instanceof Number number ? number.intValue() : 0,
                v6.containsKey("suffix"), observed == null ? null : AssignedIp.of(observed, prefixV6), suffix, privacy, args.flag("temporaryAddresses", false));
        List<NetConfig.Apply> plan = request.plan(target);
        if (plan.isEmpty() || plan.stream().anyMatch(item -> item == null || NetConfig.validate(item) != null))
            throw new IllegalArgumentException("Invalid adapter configuration: check the addresses, the prefix and that the gateway is on the same network.");
        List<String> lines = new ArrayList<>();
        Map<String, Object> preview = new LinkedHashMap<>();
        preview.put("adapter", nic.friendly());
        preview.put("current", Map.of("ipv4", nic.unicastV4().stream().map(AssignedIp::text).toList(), "gateway", String.valueOf(nic.gatewayV4()),
                "dns", nic.dns().stream().map(Ip::text).toList(), "dhcp", nic.dhcpV4Enabled()));
        if (!v4.isEmpty()) {
            preview.put("ipv4", dhcp ? "dhcp" : address.text() + "/" + prefix + " via " + gateway.text());
            lines.add("IPv4 de " + nic.friendly() + ": " + (dhcp ? "automática por DHCP" : address.text() + "/" + prefix + " con puerta de enlace " + gateway.text()));
        }
        if (dnsChanged) {
            preview.put("dns", dns.isEmpty() ? "automatic" : dns.stream().map(Ip::text).toList());
            lines.add("DNS de " + nic.friendly() + ": " + (dns.isEmpty() ? "automático" : String.join(", ", dns.stream().map(Ip::text).toList())));
        }
        if (!v6.isEmpty()) {
            preview.put("ipv6", v6);
            if (v6.containsKey("suffix")) lines.add("IPv6 estable con sufijo " + suffix + " sobre " + observed.text() + "/" + prefixV6);
            if (gatewayV6 != null) lines.add("Puerta de enlace IPv6 " + gatewayV6.text());
        }
        if (privacy) {
            preview.put("temporaryAddresses", args.flag("temporaryAddresses", false));
            lines.add("Direcciones IPv6 temporales " + (args.flag("temporaryAddresses", false) ? "activadas" : "desactivadas") + " en todo Windows");
        }
        preview.put("effect", "Applied by the elevated helper. If the address, gateway or DNS do not answer within 16 s, NeXus restores the previous configuration.");
        lines.add("Si la red no vuelve en 16 s, NeXus restaura la configuración anterior.");
        return new Plan("Cambiar configuración IP", "change the IP configuration of " + nic.friendly(), preview, lines, List.of(), null, null, true,
                (job, context, confirmation) -> {
                    CountDownLatch rehomed = new CountDownLatch(1);
                    return batch(NetConfig.applyViaHelper(plan, DiagnosisController.rehome(target, request, rehomed), rehomed));
                });
    }

    private static Plan binding(Args args) throws Exception {
        Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
        String component = args.text("component", "");
        boolean enabled = args.flag("enabled", true);
        AdapterBinding current = SystemControl.bindings(nic.ifIndex()).stream().filter(binding -> binding.componentId().equalsIgnoreCase(component)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException(nic.friendly() + " has no component '" + McpJson.clean(component, 64) + "'. See nexus_bindings."));
        boolean ipv4 = current.componentId().equalsIgnoreCase("ms_tcpip");
        return new Plan(enabled ? "Habilitar componente" : "Deshabilitar componente", (enabled ? "enable " : "disable ") + current.componentId() + " on " + nic.friendly(),
                Map.of("adapter", nic.friendly(), "component", current.componentId(), "name", current.displayName(), "from", current.enabled(), "to", enabled),
                List.of((enabled ? "Habilitar " : "Deshabilitar ") + current.displayName() + " (" + current.componentId() + ") en " + nic.friendly() + "."),
                List.of(), !enabled && ipv4 ? "Quitar IPv4 aunque sea la única conexión con salida a la red" : null, null, true,
                (job, context, confirmation) -> done(SystemControl.binding(nic.ifIndex(), current.componentId(), enabled, confirmation.option())));
    }

    private static Plan driver(Args args) {
        Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
        Adapter.Target target = McpNetwork.target(nic);
        AdapterDriver.Snapshot snapshot = AdapterDriver.capture(target);
        boolean restart = args.flag("restart", false);
        List<AdapterDriver.Change> changes = new ArrayList<>();
        List<Map<String, Object>> preview = new ArrayList<>();
        List<String> lines = new ArrayList<>();
        for (Object item: args.list("changes")) {
            Map<String, Object> change = McpServer.object(item);
            String key = (String) change.get("key"), value = (String) change.get("value");
            AdapterDriver.Setting setting = snapshot.settings().stream().filter(candidate -> candidate.key().equalsIgnoreCase(key)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown driver property '" + McpJson.clean(key, 64) + "'. See nexus_driver_props."));
            if (setting.kind() == AdapterDriver.Kind.READ_ONLY) throw new IllegalArgumentException(setting.key() + " is read-only.");
            if (setting.values().size() > 1) throw new IllegalArgumentException(setting.key() + " holds several values. Change it in the NeXus window.");
            changes.add(new AdapterDriver.Change(setting.key(), setting.values(), List.of(value)));
            String from = String.join(",", setting.values());
            String label = setting.choices().stream().filter(choice -> choice.value().equals(value)).map(AdapterDriver.Choice::label).findFirst().orElse(value);
            preview.add(Map.of("key", setting.key(), "label", setting.label(), "from", from, "to", value));
            lines.add(setting.label() + " (" + setting.key() + "): " + from + " → " + label);
        }
        AdapterDriver.Edit edit = new AdapterDriver.Edit(target, snapshot.deviceId(), changes, restart);
        String invalid = AdapterDriver.validate(edit, snapshot);
        if (!invalid.isEmpty()) throw new IllegalArgumentException("Invalid driver change: " + invalid);
        if (restart) lines.add("Reiniciar el adaptador " + nic.friendly() + " para aplicarlo. La red se corta unos segundos.");
        return new Plan("Cambiar propiedades del controlador", changes.size() + " driver properties of " + nic.friendly(),
                Map.of("adapter", nic.friendly(), "changes", preview, "restart", restart), lines, List.of(), null, null, true,
                (job, context, confirmation) -> {
                    // COMPARAR Y FIJAR: SI ALGUIEN CAMBIO LA PROPIEDAD DESDE LA VISTA PREVIA, LA VALIDACION LO RECHAZA
                    String stale = AdapterDriver.validate(edit, AdapterDriver.capture(target));
                    if (!stale.isEmpty()) throw new IllegalStateException("The driver changed after the preview: " + stale);
                    AdapterDriver.Result result = DiagnosisController.applyAdapterSettings(edit);
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("confirmed", true); out.put("applied", result.applied()); out.put("reverted", result.reverted());
                    out.put("restartRequired", result.restartRequired()); out.put("message", result.reason());
                    return out;
                });
    }

    private static Plan netfix(Args args) {
        boolean dns = args.flag("dns", true), neighbors = args.flag("neighbors", true), winsock = args.flag("winsock", false);
        if (!dns && !neighbors && !winsock) throw new IllegalArgumentException("Choose at least one step: dns, neighbors or winsock.");
        Adapter nic = args.has("adapter") ? McpTools.adapter(AdapterFacts.capture(), args.text("adapter", "")) : null;
        List<String> lines = new ArrayList<>(), steps = new ArrayList<>();
        if (dns) { lines.add("Vaciar la caché DNS de Windows."); steps.add("flush DNS cache"); }
        if (neighbors) {
            lines.add("Vaciar la caché ARP/NDP de " + (nic == null ? "todos los adaptadores activos." : nic.friendly() + "."));
            steps.add("flush neighbor cache");
        }
        if (winsock) { lines.add("Restablecer el catálogo de Winsock. Windows necesitará reiniciarse."); steps.add("reset Winsock (restart required)"); }
        return new Plan("Reparar la red", String.join(", ", steps), Map.of("steps", steps, "adapter", nic == null ? "all" : nic.friendly()), lines, List.of(), null,
                null, true, (job, context, confirmation) -> Map.of("confirmed", true, "result", Netfix.run(dns, neighbors, winsock, nic == null ? 0 : nic.ifIndex())));
    }

    private static McpServer.Reply wifi(Args args) throws Exception {
        List<Map<String, Object>> rows = new ArrayList<>();
        String wanted = args.text("wlan", "");
        String chosen = "";
        for (WifiInterface wlan: SystemControl.wifiInterfaces()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("guid", wlan.guid()); row.put("description", wlan.description()); row.put("state", McpTools.name(wlan.state()));
            for (WifiNetwork network: SystemControl.wifiNetworks(wlan.guid(), false)) if (network.connected())
                row.put("connected", Map.of("ssid", network.ssid(), "signal", network.signal(), "security", McpTools.name(network.security())));
            rows.add(row);
            if (chosen.isEmpty() || wlan.guid().equalsIgnoreCase(wanted)) chosen = wlan.guid();
        }
        List<Map<String, Object>> profiles = new ArrayList<>();
        if (!chosen.isEmpty()) for (WifiProfile profile: SystemControl.wifiProfiles(chosen)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", profile.name()); row.put("ssid", profile.ssid()); row.put("authentication", profile.authentication());
            row.put("autoConnect", profile.autoConnect());
            if (profile.allUsers()) row.put("allUsers", true);
            if (profile.groupPolicy()) row.put("groupPolicy", true);
            profiles.add(row);
        }
        return new McpServer.Reply(rows.size() + " Wi-Fi interfaces, " + profiles.size() + " saved profiles.", Map.of("interfaces", rows, "profiles", profiles));
    }

    private static McpServer.Reply wifiNetworks(McpTools tools, Args args) throws Exception {
        String wlan = args.text("wlan", "");
        int limit = args.limit();
        if (!args.flag("rescan", false)) {
            List<Map<String, Object>> rows = networks(SystemControl.wifiNetworks(wlan.isEmpty() ? null : wlan, false), limit);
            return new McpServer.Reply(rows.size() + " visible Wi-Fi networks.", Map.of("items", rows));
        }
        McpJobs.Job job = tools.probe("wifi_scan", running -> Map.of("items", networks(SystemControl.wifiNetworks(wlan.isEmpty() ? null : wlan, true), limit)),
                (raw, full) -> raw);
        return tools.reply(job, args.waitMs(10), false);
    }

    // REDES VISIBLES ORDENADAS POR SEÑAL
    private static List<Map<String, Object>> networks(List<WifiNetwork> networks, int limit) {
        List<Map<String, Object>> rows = new ArrayList<>();
        networks.stream().sorted((a, b) -> Integer.compare(b.signal(), a.signal())).limit(limit).forEach(network -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ssid", network.ssid()); row.put("signal", network.signal()); row.put("security", McpTools.name(network.security()));
            if (network.connected()) row.put("connected", true);
            if (!network.profile().isEmpty()) row.put("profile", network.profile());
            if (!network.connectable()) row.put("connectable", false);
            rows.add(row);
        });
        return rows;
    }

    private static Plan wifiSet(Args args) throws Exception {
        String action = args.text("action", ""), wlan = args.text("wlan", ""), profile = args.text("profile", ""), ssid = args.text("ssid", "");
        String guid = wlan.isEmpty() ? null : wlan;
        String current = "";
        for (WifiNetwork network: SystemControl.wifiNetworks(guid, false)) if (network.connected()) current = network.ssid();
        String now = current.isEmpty() ? "" : " Se desconecta de " + current + ".";
        return switch (action) {
            case "connect" -> {
                if (profile.isEmpty()) throw new IllegalArgumentException("connect needs profile (see nexus_wifi).");
                yield new Plan("Conectar Wi-Fi", "connect Wi-Fi profile " + profile, Map.of("action", action, "profile", profile, "current", current),
                        List.of("Conectar el Wi-Fi al perfil guardado " + profile + "." + now), List.of(), null, null, true,
                        (job, context, confirmation) -> done(SystemControl.wifiConnect(guid, profile)));
            }
            case "join" -> {
                if (ssid.isEmpty()) throw new IllegalArgumentException("join needs ssid (see nexus_wifi_networks).");
                if (ssid.getBytes(StandardCharsets.UTF_8).length > 32) throw new IllegalArgumentException("An SSID has at most 32 bytes.");
                WifiNetwork network = SystemControl.wifiNetworks(guid, false).stream().filter(item -> item.ssid().equals(ssid)).findFirst().orElse(null);
                boolean open = network != null && network.security() == WifiNetwork.Security.OPEN, temporary = args.flag("temporary", false);
                List<Secret> secrets = open ? List.of() : List.of(new Secret("passphrase", "Contraseña de la red " + ssid + (network == null ? " (vacía si es abierta)" : ""), network != null));
                yield new Plan("Unirse a una red Wi-Fi", "join Wi-Fi " + ssid, Map.of("action", action, "ssid", ssid, "security", network == null ? "hidden or not visible"
                                : McpTools.name(network.security()), "temporary", temporary, "current", current),
                        List.of("Unirse a la red Wi-Fi " + ssid + (temporary ? " sin guardar el perfil." : " y guardar su perfil para todos los usuarios.") + now), secrets,
                        temporary ? null : "Conectarse sola a esta red cuando esté al alcance", null, true, (job, context, confirmation) ->
                                done(SystemControl.wifiJoin(guid, ssid, confirmation.secrets().get("passphrase"), temporary, !temporary && confirmation.option())));
            }
            case "disconnect" -> new Plan("Desconectar Wi-Fi", "disconnect Wi-Fi", Map.of("action", action, "current", current),
                    List.of(current.isEmpty() ? "Desconectar el Wi-Fi." : "Desconectar el Wi-Fi de " + current + "."), List.of(), null, null, true,
                    (job, context, confirmation) -> done(SystemControl.wifiDisconnect(guid)));
            default -> {
                if (profile.isEmpty()) throw new IllegalArgumentException("forget needs profile (see nexus_wifi).");
                yield new Plan("Olvidar red Wi-Fi", "forget Wi-Fi profile " + profile, Map.of("action", action, "profile", profile),
                        List.of("Borrar el perfil Wi-Fi guardado " + profile + " y su contraseña."), List.of(), null, null, true,
                        (job, context, confirmation) -> done(SystemControl.wifiForget(guid, profile)));
            }
        };
    }

    private static Plan pan(Args args) {
        String action = args.text("action", ""), address = args.text("address", "");
        if ((action.equals("connect") || action.equals("disconnect")) && address.isEmpty())
            throw new IllegalArgumentException(action + " needs the address of a paired device (see nexus_bluetooth_pan).");
        return switch (action) {
            case "connect" -> new Plan("Conectar red Bluetooth", "connect Bluetooth PAN " + address, Map.of("action", action, "address", address),
                    List.of("Abrir la red de área personal Bluetooth con el dispositivo " + address + "."), List.of(), null, null, true,
                    (job, context, confirmation) -> done(SystemControl.panConnect(address)));
            case "disconnect" -> new Plan("Desconectar red Bluetooth", "disconnect Bluetooth PAN " + address, Map.of("action", action, "address", address),
                    List.of("Cerrar la red de área personal Bluetooth con " + address + ". Windows quita el controlador de su servicio NAP."), List.of(), null, null, true,
                    (job, context, confirmation) -> done(SystemControl.panDisconnect(address)));
            default -> {
                boolean enable = action.equals("enable_adapter");
                yield new Plan(enable ? "Habilitar adaptador PAN" : "Deshabilitar adaptador PAN", action.replace('_', ' '), Map.of("action", action),
                        List.of((enable ? "Habilitar" : "Deshabilitar") + " los adaptadores PAN Bluetooth de Windows."), List.of(), null, null, true,
                        (job, context, confirmation) -> done(SystemControl.panAdapter(enable)));
            }
        };
    }

    private static Plan vpnSet(Args args) throws Exception {
        String action = args.text("action", ""), name = args.text("name", ""), user = args.text("user", "");
        VpnEntry entry = SystemControl.vpnEntries().stream().filter(item -> item.name().equalsIgnoreCase(name)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown VPN '" + McpJson.clean(name, 64) + "'. See nexus_vpns."));
        if (!user.isEmpty() && !action.equals("connect")) throw new IllegalArgumentException("'user' only applies to connect.");
        Map<String, Object> preview = Map.of("action", action, "name", entry.name(), "server", entry.server(), "status", McpTools.name(entry.status()));
        return switch (action) {
            case "connect" -> new Plan("Conectar VPN", "connect VPN " + entry.name(), preview,
                    List.of("Conectar la VPN " + entry.name() + " (" + entry.server() + ")" + (user.isEmpty() ? " con las credenciales guardadas." : " como " + user + ".")),
                    user.isEmpty() ? List.of() : List.of(new Secret("password", "Contraseña de " + user + " para " + entry.name(), true)), null, null, true,
                    (job, context, confirmation) -> done(SystemControl.vpnConnect(entry.name(), user.isEmpty() ? null : user, confirmation.secrets().get("password"))));
            case "disconnect" -> new Plan("Desconectar VPN", "disconnect VPN " + entry.name(), preview, List.of("Desconectar la VPN " + entry.name() + "."),
                    List.of(), null, null, true, (job, context, confirmation) -> done(SystemControl.vpnDisconnect(entry.name())));
            default -> new Plan("Borrar VPN", "delete VPN " + entry.name(), preview, List.of("Borrar la VPN " + entry.name() + " (" + entry.server() + ")"
                    + (entry.status() == VpnEntry.Status.DISCONNECTED ? "." : ". Antes se desconecta.")), List.of(), null, null, true,
                    (job, context, confirmation) -> done(SystemControl.vpnDelete(entry.name())));
        };
    }

    private static Plan vpnAdd(Args args) {
        String name = args.text("name", ""), server = args.text("server", ""), user = args.text("user", "");
        VpnEntry.Protocol protocol = VpnEntry.Protocol.valueOf(args.text("protocol", "").toUpperCase(Locale.ROOT));
        List<Secret> secrets = new ArrayList<>();
        secrets.add(new Secret("password", "Contraseña" + (user.isEmpty() ? "" : " de " + user), false));
        if (protocol == VpnEntry.Protocol.L2TP) secrets.add(new Secret("presharedKey", "Clave precompartida L2TP/IPsec", false));
        return new Plan("Agregar VPN", "add VPN " + name, Map.of("name", name, "server", server, "protocol", McpTools.name(protocol), "user", user, "phonebook", "all users"),
                List.of("Crear la VPN " + name + " (" + protocol + ") hacia " + server + " para todos los usuarios" + (user.isEmpty() ? "." : " con el usuario " + user + ".")),
                secrets, null, null, false, (job, context, confirmation) -> done(SystemControl.vpnAdd(name, server, protocol, user.isEmpty() ? null : user,
                        confirmation.secrets().get("password"), confirmation.secrets().get("presharedKey"))));
    }

    private static Plan hotspot(Args args) {
        String action = args.text("action", ""), ssid = args.text("ssid", "");
        boolean passphrase = args.flag("passphrase", false);
        return switch (action) {
            case "start" -> new Plan("Encender punto de acceso", "start the mobile hotspot", Map.of("action", action),
                    List.of("Encender el punto de acceso móvil y compartir la conexión de este equipo."), List.of(), null, null, false,
                    (job, context, confirmation) -> done(SystemControl.hotspotStart()));
            case "stop" -> new Plan("Apagar punto de acceso", "stop the mobile hotspot", Map.of("action", action),
                    List.of("Apagar el punto de acceso móvil. Sus clientes se desconectan."), List.of(), null, null, false,
                    (job, context, confirmation) -> done(SystemControl.hotspotStop()));
            default -> {
                if (ssid.isEmpty() && !passphrase) throw new IllegalArgumentException("configure needs ssid, passphrase:true or both.");
                List<String> lines = new ArrayList<>();
                if (!ssid.isEmpty()) lines.add("Cambiar el SSID del punto de acceso a " + ssid + ".");
                if (passphrase) lines.add("Cambiar la contraseña del punto de acceso por la que escribas aquí.");
                yield new Plan("Configurar punto de acceso", "configure the mobile hotspot", Map.of("action", action, "ssid", ssid, "passphrase", passphrase ? "typed by the user" : "kept"),
                        lines, passphrase ? List.of(new Secret("passphrase", "Nueva contraseña (8 a 63 caracteres)", true)) : List.of(), null, null, false,
                        (job, context, confirmation) -> done(SystemControl.hotspotConfigure(ssid.isEmpty() ? null : ssid, passphrase ? confirmation.secrets().get("passphrase") : null)));
            }
        };
    }

    private static Plan proxy(Args args) {
        String server = args.text("server", ""), bypass = args.text("bypass", ""), pac = args.text("pacUrl", "");
        boolean auto = args.flag("autoDetect", false);
        List<String> lines = new ArrayList<>();
        if (!server.isEmpty()) lines.add("Proxy manual " + server + (bypass.isEmpty() ? "." : " con excepciones " + bypass + "."));
        if (!pac.isEmpty()) lines.add("Script de configuración automática " + pac + ".");
        if (auto) lines.add("Detectar la configuración automáticamente (WPAD).");
        if (lines.isEmpty()) lines.add("Conexión directa, sin proxy.");
        lines.add("Aplica al usuario actual (WinINet).");
        Map<String, Object> preview = new LinkedHashMap<>();
        preview.put("server", server.isEmpty() ? "none" : server); preview.put("bypass", bypass); preview.put("pacUrl", pac); preview.put("autoDetect", auto);
        preview.put("current", ProxyConfig.capture().configs());
        // UN PAC POR http LO PUEDE CAMBIAR CUALQUIERA EN LA RED: SOLO LA CASILLA QUE MARCA EL USUARIO LO ACEPTA
        boolean plain = pac.regionMatches(true, 0, "http://", 0, 7);
        return new Plan("Cambiar proxy", server.isEmpty() && pac.isEmpty() && !auto ? "set a direct connection" : "change the user proxy", preview, lines, List.of(),
                plain ? "Usar el script PAC aunque llegue sin cifrar (http)" : null, null, false, (job, context, confirmation) -> done(SystemControl.proxy(auto,
                        pac.isEmpty() ? null : pac, server.isEmpty() ? null : server, bypass.isEmpty() ? null : bypass, plain && confirmation.option())));
    }

    // UTILITY

    // RESULTADO DE UNA ACCION DEL SISTEMA PARA EL AGENTE (EL MENSAJE LO REDACTA WINDOWS O NEXUS EN ESPAÑOL)
    private static Map<String, Object> done(ControlResult result) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("confirmed", true); out.put("ok", result.ok()); out.put("code", result.code()); out.put("message", result.message());
        return out;
    }

    private static Map<String, Object> batch(NetConfig.BatchResult result) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("confirmed", true); out.put("committed", result.committed()); out.put("reverted", result.reverted());
        if (!result.reason().isEmpty()) out.put("reason", result.reason());
        out.put("steps", result.results().stream().map(step -> Map.of("op", String.valueOf(step.op()), "ok", step.ok(), "code", step.win32())).toList());
        return out;
    }

    private static String spanish(NetProfile.Category category) {
        return switch (category) { case PUBLIC -> "pública"; case PRIVATE -> "privada"; case DOMAIN -> "de dominio"; };
    }
}
