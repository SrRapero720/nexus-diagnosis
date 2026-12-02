package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.DeviceOverrides;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.SystemControl;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AdapterBinding;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Neighbor;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.mcp.McpTools.Args;
import mx.nexus.diagnosis.mcp.McpTools.Hints;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.report.DiagnosisReport;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static mx.nexus.diagnosis.mcp.McpTools.ADAPTER;
import static mx.nexus.diagnosis.mcp.McpTools.CURSOR;
import static mx.nexus.diagnosis.mcp.McpTools.DETAIL;
import static mx.nexus.diagnosis.mcp.McpTools.LIMIT;
import static mx.nexus.diagnosis.mcp.McpTools.bool;
import static mx.nexus.diagnosis.mcp.McpTools.choice;
import static mx.nexus.diagnosis.mcp.McpTools.page;
import static mx.nexus.diagnosis.mcp.McpTools.params;
import static mx.nexus.diagnosis.mcp.McpTools.text;
import static mx.nexus.diagnosis.mcp.McpTools.time;

// INFORMACION DE RED: ADAPTADORES, RUTAS, VECINOS, TRAMOS, WAN, DISPOSITIVOS, ENLACES Y PROPIEDADES DEL CONTROLADOR.
// TODO SALE DE LECTURAS NATIVAS EN VIVO O DE LA FOTO CANONICA, NINGUNA LECTURA INICIA UN BARRIDO
final class McpNetwork {
    private static final List<String> FAMILIES = List.of("any", "ipv4", "ipv6");
    // NL_NEIGHBOR_STATE: 0 INALCANZABLE, 1 INCOMPLETA, 2 SONDEO, 3 DEMORA, 4 OBSOLETA, 5 ALCANZABLE, 6 PERMANENTE
    private static final List<String> NEIGHBOR_STATES = List.of("unreachable", "incomplete", "probe", "delay", "stale", "reachable", "permanent");
    static final String STALE = "Monitoring runs in background mode: the inventory is not refreshed. Run nexus_test_run {test:\"topology\"} to rediscover it "
            + "or nexus_window {action:\"show\"} to resume full monitoring.";

    private McpNetwork() {}

    // DISPOSITIVO ENCONTRADO CON SU ADAPTADOR Y SU TRAMO
    record Found(Computer.Link link, Segment segment, Device device) {}

    static void register(McpTools tools) {
        tools.read("nexus_adapters", "Adapters with GUID, ifIndex, state, addresses and DNS.",
                Hints.READ, params("upOnly", bool(""), "type", choice("", "ethernet", "wifi", "bluetooth", "tunnel", "other"),
                        "detail", DETAIL, "limit", LIMIT, "cursor", CURSOR), List.of(), args -> adapters(args));
        tools.read("nexus_adapter", "One adapter: config, addresses, counters or path MTU.",
                Hints.READ, params("adapter", ADAPTER, "section", choice("", "config", "addresses", "counters", "paths")),
                List.of("adapter"), args -> adapter(args));
        tools.read("nexus_routes", "Live routing table with next hop, ifIndex and metric.",
                Hints.READ, params("adapter", ADAPTER, "family", choice("", FAMILIES), "defaultOnly", bool(""), "limit", LIMIT, "cursor", CURSOR),
                List.of(), args -> routes(args));
        tools.read("nexus_neighbors", "Live ARP and NDP cache with IP, MAC and state.",
                Hints.READ, params("adapter", ADAPTER, "family", choice("", FAMILIES), "address", text(""), "limit", LIMIT, "cursor", CURSOR),
                List.of(), args -> neighbors(args));
        tools.read("nexus_networks", "Topology segments (LAN, VPN, routers, WAN) with ids.",
                Hints.READ, params("adapter", ADAPTER, "limit", LIMIT, "cursor", CURSOR), List.of(), args -> networks(tools, args));
        tools.read("nexus_wan", "WAN exits and public IP, ISP, ASN and CGNAT verdict.",
                Hints.READ, params("adapter", ADAPTER), List.of(), args -> wan(tools, args));
        tools.read("nexus_devices", "LAN devices with id, IP, name, type, vendor and MAC.",
                Hints.READ, params("network", text(""), "adapter", ADAPTER, "kind", text(""), "q", text("name, host, vendor, IP or MAC"),
                        "online", bool(""), "limit", LIMIT, "cursor", CURSOR), List.of(), args -> devices(tools, args));
        tools.read("nexus_device", "One device with addresses, identity evidence and services.",
                Hints.READ, params("device", text(""), "network", text("")), List.of("device"), args -> device(tools, args));
        tools.read("nexus_device_kind_set", "Sets the type shown for a device, or auto (needs control).",
                Hints.ACTION_IDEMPOTENT, params("device", text(""), "network", text(""), "kind", text("")),
                List.of("device", "kind"), args -> kind(tools, args));
        tools.read("nexus_bindings", "Components bound to an adapter, such as ms_tcpip6.",
                Hints.READ, params("adapter", ADAPTER), List.of("adapter"), args -> bindings(args));
        tools.read("nexus_driver_props", "Advanced driver properties, or one key with its values.",
                Hints.READ, params("adapter", ADAPTER, "key", text(""), "q", text(""), "editableOnly", bool(""), "limit", LIMIT, "cursor", CURSOR),
                List.of("adapter"), args -> driverProps(args));
    }

    private static McpServer.Reply adapters(Args args) {
        Adapter.Snapshot facts = AdapterFacts.capture();
        String type = args.text("type", "");
        List<Map<String, Object>> rows = new ArrayList<>();
        if (facts != null) for (Adapter nic: facts.nics()) {
            if (nic.category() == Adapter.Category.LOOPBACK || args.flag("upOnly", false) && !nic.up()) continue;
            if (!type.isEmpty() && !type.equals(McpTools.name(nic.category()))) continue;
            rows.add(adapterRow(nic, facts.primary(), args.full()));
        }
        long up = rows.stream().filter(row -> Boolean.TRUE.equals(row.get("up"))).count();
        return new McpServer.Reply(rows.size() + " adapters, " + up + " up.", page(rows, args));
    }

    // FILA DE ADAPTADOR: IDENTIDAD, ESTADO, VELOCIDAD, DIRECCIONES, PUERTAS DE ENLACE Y DNS
    static Map<String, Object> adapterRow(Adapter nic, Adapter primary, boolean full) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", nic.guid()); row.put("index", nic.ifIndex()); row.put("name", nic.friendly());
        row.put("type", McpTools.name(nic.category())); row.put("up", nic.up());
        long speed = Math.max(nic.txSpeed(), nic.rxSpeed());
        if (speed > 0) row.put("speedMbps", speed / 1_000_000);
        row.put("mac", nic.mac());
        row.put("ipv4", nic.unicastV4().stream().map(AssignedIp::text).toList());
        row.put("ipv6", nic.unicastV6().stream().filter(address -> full || address.ip().scope() != Ip.Scope.LINK).map(AssignedIp::text).toList());
        row.put("gateway", nic.gatewayV4()); row.put("gatewayV6", nic.gatewayV6());
        row.put("dns", nic.dns());
        row.put("dhcp", nic.dhcpV4Enabled());
        if (primary != null && primary.guid().equals(nic.guid())) row.put("primary", true);
        if (full) {
            row.put("description", nic.description()); row.put("ipv6Index", nic.ipv6IfIndex());
            row.put("mtuV4", nic.mtuV4()); row.put("mtuV6", nic.mtuV6());
            row.put("metricV4", nic.ipv4Metric()); row.put("metricV6", nic.ipv6Metric());
            row.put("dhcpServer", nic.dhcpV4());
            if (!nic.dnsSuffix().isEmpty()) row.put("dnsSuffix", nic.dnsSuffix());
            if (nic.defaultV4Disabled()) row.put("defaultV4Disabled", true);
            if (nic.defaultV6Disabled()) row.put("defaultV6Disabled", true);
        }
        return row;
    }

    private static McpServer.Reply adapter(Args args) {
        Adapter.Snapshot facts = AdapterFacts.capture();
        Adapter nic = McpTools.adapter(facts, args.text("adapter", ""));
        String section = args.text("section", "config");
        Map<String, Object> out = new LinkedHashMap<>();
        switch (section) {
            case "addresses" -> {
                List<Map<String, Object>> rows = new ArrayList<>();
                for (AssignedIp address: nic.addresses()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("ip", address.ip()); row.put("prefix", address.prefixLength()); row.put("scope", McpTools.name(address.ip().scope()));
                    row.put("origin", McpTools.name(address.origin())); row.put("preferred", address.preferred());
                    if (address.duplicate()) row.put("duplicate", true);
                    if (address.tentative()) row.put("tentative", true);
                    rows.add(row);
                }
                out.put("addresses", rows);
            }
            case "counters" -> {
                for (Iphlp.IfStats stats: AdapterFacts.stats()) if (stats.ifIndex() == nic.ifIndex()) {
                    Map<String, Object> counters = new LinkedHashMap<>();
                    counters.put("connected", stats.connected()); counters.put("txMbps", stats.txSpeed() / 1_000_000); counters.put("rxMbps", stats.rxSpeed() / 1_000_000);
                    counters.put("inBytes", stats.inOctets()); counters.put("outBytes", stats.outOctets());
                    counters.put("inPackets", stats.inUcastPkts() + stats.inNUcastPkts()); counters.put("outPackets", stats.outUcastPkts() + stats.outNUcastPkts());
                    counters.put("inErrors", stats.inErrors()); counters.put("outErrors", stats.outErrors());
                    counters.put("inDiscards", stats.inDiscards()); counters.put("outDiscards", stats.outDiscards());
                    if (stats.paused()) counters.put("paused", true);
                    if (stats.lowPower()) counters.put("lowPower", true);
                    if (stats.notAuthenticated()) counters.put("notAuthenticated", true);
                    out.put("counters", counters);
                }
            }
            case "paths" -> {
                List<Map<String, Object>> rows = new ArrayList<>();
                Iphlp.PathSnapshot paths = Iphlp.pathSnapshot();
                for (Iphlp.IpPath path: paths.paths()) {
                    if ((path.ifIndex() != nic.ifIndex() && path.ifIndex() != nic.ipv6IfIndex()) || rows.size() >= 50) continue;
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("destination", path.destination()); row.put("source", path.source()); row.put("nextHop", path.nextHop());
                    row.put("pathMtu", path.pathMtu()); row.put("reachable", path.reachable());
                    rows.add(row);
                }
                out.put("paths", rows);
                if (!paths.ok()) out.put("hint", "Windows did not return its path table. The list may be incomplete.");
            }
            default -> {
                out.put("adapter", adapterRow(nic, facts.primary(), true));
                List<Map<String, Object>> interfaces = new ArrayList<>();
                for (Iphlp.IfRow row: Iphlp.interfaces()) {
                    if (row.ifIndex() != nic.ifIndex() && row.ifIndex() != nic.ipv6IfIndex()) continue;
                    Map<String, Object> item = new LinkedHashMap<>();
                    // AF_INET6 ES 23 EN WINDOWS
                    item.put("family", row.family() == 23 ? "ipv6" : "ipv4"); item.put("mtu", row.mtu()); item.put("metric", row.metric());
                    if (row.weakHostSend()) item.put("weakHostSend", true);
                    if (row.defaultRoutesDisabled()) item.put("defaultRoutesDisabled", true);
                    interfaces.add(item);
                }
                out.put("interfaces", interfaces);
                out.put("temporaryAddresses", NetConfig.temporaryAddressState());
            }
        }
        return new McpServer.Reply(nic.friendly() + " (" + section + ").", out);
    }

    private static McpServer.Reply routes(Args args) {
        Adapter.Snapshot facts = AdapterFacts.capture();
        Adapter nic = args.has("adapter") ? McpTools.adapter(facts, args.text("adapter", "")) : null;
        String family = args.text("family", "any");
        List<Map<String, Object>> rows = new ArrayList<>();
        if (facts != null) for (Route route: facts.routes()) {
            if (route.loopback() || nic != null && route.ifIndex() != nic.ifIndex() && route.ifIndex() != nic.ipv6IfIndex()) continue;
            if (args.flag("defaultOnly", false) && !route.isDefault() || !family(route.v6(), family)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("destination", route.destination().text());
            Ip via = route.gateway();
            if (via != null) row.put("via", via);
            row.put("adapter", route.ifIndex()); row.put("metric", route.metric());
            rows.add(row);
        }
        return new McpServer.Reply(rows.size() + " routes.", page(rows, args));
    }

    private static McpServer.Reply neighbors(Args args) {
        Adapter.Snapshot facts = AdapterFacts.capture();
        Adapter nic = args.has("adapter") ? McpTools.adapter(facts, args.text("adapter", "")) : null;
        Ip address = args.has("address") ? ip(args.text("address", "")) : null;
        String family = args.text("family", "any");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Neighbor neighbor: Iphlp.neighbors()) {
            if (nic != null && neighbor.ifIndex() != nic.ifIndex() && neighbor.ifIndex() != nic.ipv6IfIndex()) continue;
            if (address != null && !address.same(neighbor.ip()) || !family(neighbor.ip().v6(), family)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ip", neighbor.ip()); row.put("mac", neighbor.mac()); row.put("adapter", neighbor.ifIndex());
            row.put("state", neighbor.state() >= 0 && neighbor.state() < NEIGHBOR_STATES.size() ? NEIGHBOR_STATES.get(neighbor.state()) : "unknown");
            rows.add(row);
        }
        return new McpServer.Reply(rows.size() + " neighbors.", page(rows, args));
    }

    private static McpServer.Reply networks(McpTools tools, Args args) {
        Computer computer = tools.controller.computerSnapshot();
        String guid = args.has("adapter") ? McpTools.adapter(AdapterFacts.capture(), args.text("adapter", "")).guid() : "";
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Computer.Link link: computer.adapters()) {
            if (!guid.isEmpty() && !link.adapter().guid().equalsIgnoreCase(guid)) continue;
            for (Segment segment: link.networks()) rows.add(segmentRow(link, segment));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revision", computer.revision()); out.put("observedAt", time(computer.observedAt()));
        out.putAll(page(rows, args));
        if (tools.controller.monitoring().mode() != Monitoring.Mode.FULL) out.put("hint", STALE);
        return new McpServer.Reply(rows.size() + " network segments.", out);
    }

    // FILA DE TRAMO: PADRE, CLASE, PREFIJO, ROUTER Y CUENTAS
    static Map<String, Object> segmentRow(Computer.Link link, Segment segment) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", segment.id()); row.put("adapter", link.adapter().friendly());
        if (!segment.parentId().isEmpty()) row.put("parent", segment.parentId());
        row.put("kind", McpTools.name(segment.kind())); row.put("label", segment.label());
        row.put("prefix", segment.network()); row.put("router", segment.router());
        row.put("devices", segment.devices().size());
        if (!segment.wans().isEmpty()) row.put("wans", segment.wans().size());
        if (!segment.detail().isEmpty()) row.put("detail", segment.detail());
        return row;
    }

    private static McpServer.Reply wan(McpTools tools, Args args) {
        Computer computer = tools.controller.computerSnapshot();
        String guid = args.has("adapter") ? McpTools.adapter(AdapterFacts.capture(), args.text("adapter", "")).guid() : "";
        List<Map<String, Object>> connections = new ArrayList<>();
        for (Computer.Link link: computer.adapters()) {
            if (!guid.isEmpty() && !link.adapter().guid().equalsIgnoreCase(guid)) continue;
            for (WanPath path: link.wanPaths()) connections.add(wanRow(link, path));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("connections", connections);
        DiagnosisReport.Identity identity = tools.controller.buildReport().identity();
        if (identity != null) out.put("identity", identity(identity));
        if (connections.isEmpty() || identity == null)
            out.put("hint", "Missing WAN or identity evidence. Run nexus_test_run {test:\"wan\"} or {test:\"identity\"} to measure it now.");
        return new McpServer.Reply(connections.size() + " WAN connections" + (identity != null && identity.external() != null && identity.external().publicV4() != null
                ? ", public IPv4 " + identity.external().publicV4() + "." : "."), out);
    }

    // CONEXION CON SUS SALIDAS VALIDADAS: SALTO PRIVADO, IP PUBLICA Y FLUJOS
    static Map<String, Object> wanRow(Computer.Link link, WanPath path) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("adapter", link.adapter().friendly());
        row.put("connection", path.connection().name()); row.put("source", path.connection().source()); row.put("gateway", path.connection().gateway());
        row.put("sufficient", path.sufficient()); row.put("multipleEgress", path.multipleEgress());
        List<Map<String, Object>> wans = new ArrayList<>();
        for (Wan wan: path.wans()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("public", wan.publicIp()); item.put("hop", wan.hop());
            if (!wan.branchId().isEmpty()) item.put("network", wan.branchId());
            item.put("flows", wan.flows()); item.put("validatedAt", time(wan.validatedAt()));
            wans.add(item);
        }
        row.put("wans", wans);
        return row;
    }

    // IDENTIDAD PUBLICA CON EL VEREDICTO CGNAT Y LOS CODIGOS DE SUS CRITERIOS
    static Map<String, Object> identity(DiagnosisReport.Identity identity) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("at", time(identity.at()));
        if (identity.external() != null) {
            out.put("publicV4", identity.external().publicV4()); out.put("publicV6", identity.external().publicV6());
            out.put("isp", identity.external().isp());
            if (identity.external().asnV4() != null) out.put("asn", Map.of("number", identity.external().asnV4().number(),
                    "name", String.valueOf(identity.external().asnV4().name()), "country", String.valueOf(identity.external().asnV4().country())));
        }
        out.put("localV4", identity.localV4()); out.put("gatewayV4", identity.gatewayV4());
        out.put("cgnat", identity.cgnat());
        if (!identity.cgnatReasons().isEmpty()) out.put("cgnatReasons", identity.cgnatReasons().stream().map(DiagnosisReport.CgnatReason::code).toList());
        return out;
    }

    private static McpServer.Reply devices(McpTools tools, Args args) {
        Computer computer = tools.controller.computerSnapshot();
        String guid = args.has("adapter") ? McpTools.adapter(AdapterFacts.capture(), args.text("adapter", "")).guid() : "";
        String network = args.text("network", ""), kind = args.text("kind", ""), q = args.text("q", "").toLowerCase(Locale.ROOT);
        if (!kind.isEmpty() && !kinds(false).contains(kind)) throw new IllegalArgumentException("Unknown kind. Use one of: " + String.join(", ", kinds(false)) + ".");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Computer.Link link: computer.adapters()) {
            if (!guid.isEmpty() && !link.adapter().guid().equalsIgnoreCase(guid)) continue;
            for (Segment segment: link.networks()) {
                if (!network.isEmpty() && !network.equals(segment.id())) continue;
                for (Device device: segment.devices()) {
                    if (!kind.isEmpty() && !kind.equals(McpTools.name(device.kind()))) continue;
                    if (args.flag("online", false) && device.presence() != Device.Presence.OBSERVED) continue;
                    if (!q.isEmpty() && (device.name() + ' ' + device.hostname() + ' ' + device.vendor() + ' ' + device.addresses() + ' ' + device.mac())
                            .toLowerCase(Locale.ROOT).indexOf(q) < 0) continue;
                    rows.add(deviceRow(segment, device));
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revision", computer.revision());
        out.putAll(page(rows, args));
        if (tools.controller.monitoring().mode() != Monitoring.Mode.FULL) out.put("hint", STALE);
        return new McpServer.Reply(rows.size() + " devices.", out);
    }

    // FILA DE DISPOSITIVO: ID ESTABLE, TRAMO, IP, NOMBRE, TIPO, FABRICANTE, MAC Y PRESENCIA
    static Map<String, Object> deviceRow(Segment segment, Device device) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", device.id()); row.put("network", segment.id()); row.put("ip", device.ip());
        if (!device.name().isEmpty()) row.put("name", device.name());
        row.put("kind", McpTools.name(device.kind()));
        if (!device.vendor().isEmpty()) row.put("vendor", device.vendor());
        row.put("mac", device.mac());
        if (device.router()) row.put("router", true);
        if (device.presence() != Device.Presence.OBSERVED) row.put("presence", McpTools.name(device.presence()));
        return row;
    }

    private static McpServer.Reply device(McpTools tools, Args args) {
        Found found = find(tools.controller.computerSnapshot(), args.text("device", ""), args.text("network", ""));
        Device device = found.device();
        Map<String, Object> row = deviceRow(found.segment(), device);
        row.put("adapter", found.link().adapter().friendly());
        row.put("addresses", device.addresses());
        if (!device.reported().isEmpty()) row.put("reported", device.reported());
        if (!device.hostname().isEmpty()) row.put("hostname", device.hostname());
        if (device.evidence().chosen()) row.put("chosen", true);
        row.put("seenAt", time(device.seenAt())); row.put("metadataAt", time(device.metadataAt()));
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("label", device.evidence().label());
        evidence.put("sources", device.evidence().sources());
        evidence.put("signals", device.evidence().observed().stream().map(McpTools::name).toList());
        if (!device.evidence().model().isEmpty()) evidence.put("model", device.evidence().model());
        if (!device.evidence().services().model().isEmpty()) evidence.put("serviceModel", device.evidence().services().model());
        if (!device.evidence().services().portals().isEmpty()) evidence.put("portals", device.evidence().services().portals());
        row.put("evidence", evidence);
        return new McpServer.Reply(device.ip() + " " + device.name() + ".", Map.of("device", row));
    }

    private static McpServer.Reply kind(McpTools tools, Args args) {
        args.control();
        Found found = find(tools.controller.computerSnapshot(), args.text("device", ""), args.text("network", ""));
        String wanted = args.text("kind", "auto");
        if (!kinds(true).contains(wanted)) throw new IllegalArgumentException("Unknown kind. Use one of: " + String.join(", ", kinds(true)) + ".");
        DeviceKind kind = wanted.equals("auto") ? null : DeviceKind.valueOf(wanted.toUpperCase(Locale.ROOT).replace('-', '_'));
        tools.controller.diagnosis().kind(found.segment().id(), found.device(), kind);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("device", DeviceOverrides.key(found.segment().id(), found.device())); out.put("network", found.segment().id());
        out.put("kind", wanted); out.put("chosen", kind != null);
        return new McpServer.Reply("Device " + found.device().ip() + " type " + wanted + ".", out);
    }

    private static McpServer.Reply bindings(Args args) throws Exception {
        Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
        List<Map<String, Object>> rows = new ArrayList<>();
        for (AdapterBinding binding: SystemControl.bindings(nic.ifIndex())) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("component", binding.componentId()); row.put("name", binding.displayName()); row.put("enabled", binding.enabled());
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("adapter", nic.friendly()); out.put("items", rows); out.put("temporaryAddresses", NetConfig.temporaryAddressState());
        return new McpServer.Reply(rows.size() + " bindings on " + nic.friendly() + ".", out);
    }

    private static McpServer.Reply driverProps(Args args) {
        Adapter nic = McpTools.adapter(AdapterFacts.capture(), args.text("adapter", ""));
        AdapterDriver.Snapshot snapshot = AdapterDriver.capture(target(nic));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("adapter", nic.friendly()); out.put("deviceId", snapshot.deviceId());
        String key = args.text("key", "");
        if (!key.isEmpty()) {
            AdapterDriver.Setting setting = snapshot.settings().stream().filter(candidate -> candidate.key().equalsIgnoreCase(key)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown driver property '" + McpJson.clean(key, 64) + "' on " + nic.friendly()
                            + ". List them with nexus_driver_props {adapter} first."));
            out.put("property", property(setting, true));
            return new McpServer.Reply(setting.key() + " = " + String.join(",", setting.values()) + ".", out);
        }
        String q = args.text("q", "").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (AdapterDriver.Setting setting: snapshot.settings()) {
            if (args.flag("editableOnly", false) && setting.kind() == AdapterDriver.Kind.READ_ONLY) continue;
            if (!q.isEmpty() && !(setting.key() + ' ' + setting.label()).toLowerCase(Locale.ROOT).contains(q)) continue;
            rows.add(property(setting, false));
        }
        out.putAll(page(rows, args));
        if (!snapshot.notes().isEmpty()) out.put("notes", snapshot.notes());
        return new McpServer.Reply(rows.size() + " driver properties on " + nic.friendly() + ".", out);
    }

    // PROPIEDAD DEL CONTROLADOR: CONCISA (VALOR Y CUANTAS OPCIONES) O COMPLETA (OPCIONES, RANGO Y NOTA)
    static Map<String, Object> property(AdapterDriver.Setting setting, boolean full) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("key", setting.key()); row.put("label", setting.label());
        row.put("value", String.join(",", setting.values()));
        row.put("kind", McpTools.name(setting.kind()));
        if (!full) {
            if (!setting.choices().isEmpty()) row.put("choices", setting.choices().size());
            if (setting.min() != null) row.put("range", setting.min() + ".." + setting.max());
            return row;
        }
        if (!setting.choices().isEmpty()) row.put("choices", setting.choices().stream().map(choice -> Map.of("value", choice.value(), "label", choice.label())).toList());
        row.put("min", setting.min()); row.put("max", setting.max()); row.put("step", setting.step()); row.put("maxLength", setting.maxLength());
        if (setting.note() != null && !setting.note().isEmpty()) row.put("note", setting.note());
        if (setting.optional()) row.put("optional", true);
        return row;
    }

    // UTILITY

    // DISPOSITIVO POR ID, IP O MAC, OPCIONALMENTE EN UN TRAMO. UNO AMBIGUO PIDE EL TRAMO Y UNO DESCONOCIDO EXPLICA DONDE BUSCARLO
    static Found find(Computer computer, String query, String network) {
        String wanted = query.strip();
        Ip ip = Ip.parse(wanted);
        Mac mac = Mac.parse(wanted);
        List<Found> found = new ArrayList<>();
        for (Computer.Link link: computer.adapters()) for (Segment segment: link.networks()) {
            if (!network.isEmpty() && !network.equals(segment.id())) continue;
            for (Device device: segment.devices())
                if (device.id().equals(wanted) || ip != null && device.addresses().stream().anyMatch(ip::same) || mac != null && mac.equals(device.mac()))
                    found.add(new Found(link, segment, device));
        }
        if (found.size() == 1) return found.getFirst();
        if (found.isEmpty()) throw new IllegalArgumentException("Unknown device '" + McpJson.clean(wanted, 64) + "'" + (network.isEmpty() ? "" : " in network "
                + McpJson.clean(network, 128)) + ". List devices with nexus_devices.");
        throw new IllegalArgumentException("Device '" + McpJson.clean(wanted, 64) + "' appears in several networks: "
                + String.join(", ", found.stream().map(item -> item.segment().id()).toList()) + ". Pass network.");
    }

    // OBJETIVO NATIVO DEL ADAPTADOR (ifIndex IPV4 O, SIN ESA PILA, EL DE IPV6)
    static Adapter.Target target(Adapter nic) {
        return new Adapter.Target(nic.ifIndex() > 0 ? nic.ifIndex() : nic.ipv6IfIndex(), nic.guid());
    }

    static Ip ip(String text) {
        Ip ip = Ip.parse(text.strip());
        if (ip == null) throw new IllegalArgumentException("'" + McpJson.clean(text, 64) + "' is not an IP address literal.");
        return ip;
    }

    private static boolean family(boolean v6, String family) {
        return family.equals("any") || family.equals("ipv6") == v6;
    }

    // TIPOS DE DISPOSITIVO EN MINUSCULAS CON GUIONES, MAS auto PARA VOLVER A LA DETECCION
    private static List<String> kinds(boolean auto) {
        List<String> out = new ArrayList<>(Arrays.stream(DeviceKind.values()).map(McpTools::name).toList());
        if (auto) out.add("auto");
        return out;
    }
}
