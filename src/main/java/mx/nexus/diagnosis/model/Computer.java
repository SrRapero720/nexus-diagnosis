package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.backend.MultiWan;
import mx.nexus.diagnosis.backend.NetworkMap;
import mx.nexus.diagnosis.backend.DeviceInventory;
import mx.nexus.diagnosis.backend.Topology;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.LinkedHashMap;
import java.util.stream.Collectors;

// UNA FOTO INMUTABLE POR PUBLICACIÓN; LA UI Y LOS REPORTES COMPARTEN EL MISMO GRAFO.
public final class Computer {
    private volatile Snapshot snapshot = new Snapshot(0, 0, List.of());

    public record Snapshot(long revision, long observedAt, List<NetworkAdapter> adapters) {
        public Snapshot { adapters = List.copyOf(adapters); }
    }

    public Snapshot snapshot() { return snapshot; }

    public synchronized Snapshot update(AdapterFacts.Snapshot facts, NetworkMap.Frame frame, MultiWan.Result multiWan,
                                        DeviceInventory inventory, List<Wan> wans) {
        List<NetworkAdapter> adapters = new ArrayList<>();
        long now = System.currentTimeMillis();
        for (AdapterFacts.Nic nic: facts.nics()) {
            List<IpAddress> addresses = new ArrayList<>();
            for (IphlpUnicast address: nic.unicastV4()) addresses.add(assigned(address, nic, false));
            for (IphlpUnicast address: nic.unicastV6()) addresses.add(assigned(address, nic, true));
            List<DnsServer> dns = new ArrayList<>();
            for (String ip: nic.dnsV4()) if (IpTools.parseIp(ip) != null) dns.add(new DnsServer(IpAddress.observed(ip), dns.size()));
            for (String ip: nic.dnsV6()) if (IpTools.parseIp(ip) != null) dns.add(new DnsServer(IpAddress.observed(ip), dns.size()));
            List<Network> networks = new ArrayList<>();
            String root = frame == null ? "" : frame.nodes().stream().filter(node -> node.interfaceIndex() == nic.ifIndex()
                    && node.kind().local()).map(node -> node.id()).findFirst().orElse("");
            List<Wan> adapterWans = wans.stream().filter(wan -> wan.adapterId().equalsIgnoreCase(nic.guid())).toList();
            if (root.isBlank() && !adapterWans.isEmpty()) {
                root = "lan:" + nic.ifIndex() + ":connection:" + nic.guid();
                String cidr = addresses.stream().filter(address -> !address.ipv6() && address.prefix() != null)
                        .map(address -> address.prefix().cidr()).findFirst().orElse("");
                networks.add(new Network(root, "", nic.ifIndex(), nic.friendly(), cidr, "", nic.category() == AdapterFacts.Category.TUNNEL
                        ? Topology.Kind.VPN : Topology.Kind.LAN, Topology.Layout.CHAIN, 0, List.of(), adapterWans.stream()
                        .filter(wan -> wan.knowledge() == Wan.Knowledge.UNKNOWN).toList(),
                        "Conexión observada desde la configuración del adaptador; no identifica un router físico.", ""));
            }
            String rootId = root;
            if (frame != null) for (var node: frame.nodes()) {
                if (node.interfaceIndex() != nic.ifIndex()) continue;
                List<NetworkDevice> devices = inventory == null ? List.of() : inventory.snapshot(node.id());
                List<Wan> networkWans = wans.stream().filter(wan -> wan.adapterId().equalsIgnoreCase(nic.guid())
                        && (wan.branchId().equals(node.id()) || wan.knowledge() == Wan.Knowledge.UNKNOWN && node.id().equals(rootId))).toList();
                networks.add(new Network(node.id(), node.parentId(), nic.ifIndex(), node.label(), node.cidr(), "", node.kind(),
                        node.layout(), node.order(), devices, networkWans, node.coverage(), node.detail()));
            }
            List<WanPath> paths = new ArrayList<>(multiWan == null ? List.of() : multiWan.paths().stream()
                    .filter(path -> path.candidate().ifIndex() == nic.ifIndex() && path.candidate().guid().equalsIgnoreCase(nic.guid()))
                    .map(path -> WanPath.from(path, wans.stream().filter(wan -> wan.adapterId().equalsIgnoreCase(nic.guid())
                            && wan.connectionSource().equals(path.candidate().localIp())).toList())).toList());
            Set<String> represented = paths.stream().flatMap(path -> path.exits().stream()).map(Wan::id).collect(Collectors.toSet());
            adapterWans.stream().filter(wan -> !represented.contains(wan.id())).collect(Collectors.groupingBy(Wan::connectionSource,
                    LinkedHashMap::new, Collectors.toList())).forEach((source, exits) ->
                    paths.add(new WanPath(nic.ifIndex(), source, "", exits, 0, 0, 0)));
            adapters.add(new NetworkAdapter(nic.guid(), nic.ifIndex(), nic.ipv6IfIndex(), nic.friendly(), nic.description(), nic.mac(),
                    nic.category(), nic.up(), nic.txSpeed(), nic.rxSpeed(), addresses, dns,
                    facts.routes().stream().filter(route -> route.ifIndex() == nic.ifIndex() || route.ifIndex() == nic.ipv6IfIndex()).toList(), networks, paths, nic));
        }
        snapshot = new Snapshot(snapshot.revision() + 1, now, adapters);
        return snapshot;
    }

    private static IpAddress assigned(IphlpUnicast address, AdapterFacts.Nic nic, boolean ipv6) {
        IpAddress.Assignment origin = ipv6 && address.suffixOrigin() == 5 ? IpAddress.Assignment.TEMPORARY : switch (address.assignment()) {
                    case SLAAC -> IpAddress.Assignment.SLAAC;
                    case DHCPV6 -> IpAddress.Assignment.DHCP;
                    case FIXED -> IpAddress.Assignment.FIXED;
                    case UNKNOWN -> IpAddress.Assignment.UNKNOWN;
                };
        return new IpAddress(address.ip(), address.prefix(), origin, null, true, address.duplicate(), ipv6 ? nic.mtuV6() : nic.mtuV4());
    }
}
