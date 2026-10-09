package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.model.IpPrefix;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.function.Supplier;

// EL ORIGEN, LA INTERFAZ Y LOS PARÁMETROS FORMAN LA IDENTIDAD DE CADA EXPERIMENTO.
public final class Diagnostics {
    private static final ProbeCoordinator PROBES = new ProbeCoordinator(2048);
    private static volatile String selectedGuid = "";
    private static volatile long selectionEpoch;
    private static final Duration PING_FRESHNESS = Duration.ofMillis(100);
    private static final Duration POLICY_FRESHNESS = Duration.ofMillis(250);

    private Diagnostics() {}

    public record Source(int interfaceIndex, InetAddress address) {}
    record EchoKey(int interfaceIndex, String source, String destination, int ttl, int timeout) {}

    public static String selectedGuid() { return selectedGuid; }
    public static long selectionEpoch() { return selectionEpoch; }

    public static synchronized void select(String guid) {
        selectedGuid = guid == null ? "" : guid;
        selectionEpoch++;
        invalidate();
    }

    // EL EPOCH Y LA PUBLICACIÓN SON ATÓMICOS; LOS LOOPS SE BLOQUEAN DESPUÉS DE ESTE MONITOR.
    public static synchronized void publish(long epoch, Runnable update) {
        if (selectionEpoch == epoch) update.run();
    }

    public static AdapterFacts.Nic selected(AdapterFacts.Snapshot adapters) {
        return selected(adapters, selectedGuid);
    }

    static AdapterFacts.Nic selected(AdapterFacts.Snapshot adapters, String guid) {
        if (guid == null || guid.isBlank()) return adapters.primary();
        return adapters.nics().stream().filter(nic -> nic.guid().equalsIgnoreCase(guid)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("La interfaz de pruebas seleccionada ya no está disponible."));
    }

    public static Source requireRoute(InetAddress destination) {
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        Source origin = source(adapters, destination);
        if (!selectedGuid.isBlank() && !destination.isLoopbackAddress()) requireRoute(adapters, destination, origin, interfaces());
        return origin;
    }

    public static void requireRoute(int interfaceIndex, InetAddress source, InetAddress destination) {
        requireRoute(AdapterFacts.capture(), destination, new Source(interfaceIndex, source), interfaces());
    }

    private static List<Iphlp.IfRow> interfaces() {
        return PROBES.measure(Iphlp.IfRow.class, POLICY_FRESHNESS, Iphlp::interfaces);
    }

    static void requireRoute(AdapterFacts.Snapshot adapters, InetAddress destination, Source origin, List<Iphlp.IfRow> interfaces) {
        // STRONG HOST LIMITA EL BIND A LAS RUTAS DE SU ORIGEN, AUN CON OTRA NIC DE MENOR MÉTRICA.
        // WEAK HOST SE RECHAZA: PERMITIRÍA ENVIAR ESE ORIGEN POR UNA INTERFAZ DISTINTA.
        int family = destination instanceof Inet6Address ? 23 : 2;
        boolean known = interfaces.stream().anyMatch(row -> row.family() == family && row.ifIndex() == origin.interfaceIndex());
        boolean weak = interfaces.stream().anyMatch(row -> row.family() == family && row.weakHostSend()
                && adapters.nics().stream().anyMatch(nic -> nic.up() && nic.category() != AdapterFacts.Category.LOOPBACK
                && (family == 23 ? nic.ipv6IfIndex() : nic.ifIndex()) == row.ifIndex())
                && AdapterFacts.routeIfIndex(new AdapterFacts.Snapshot(adapters.nics(), adapters.primary(),
                adapters.routes().stream().filter(route -> route.ifIndex() == row.ifIndex()).toList()),
                destination.getHostAddress(), -1) == row.ifIndex());
        if (!known || weak)
            throw new IllegalArgumentException("No se puede garantizar la interfaz de salida: Windows no confirma Strong Host para esta familia IP.");
        AdapterFacts.Snapshot scoped = new AdapterFacts.Snapshot(adapters.nics(), adapters.primary(),
                adapters.routes().stream().filter(route -> route.ifIndex() == origin.interfaceIndex()).toList());
        if (AdapterFacts.routeIfIndex(scoped, destination.getHostAddress(), -1) != origin.interfaceIndex())
            throw new IllegalArgumentException("Windows no ofrece una ruta al destino por la interfaz de pruebas seleccionada.");
    }

    public static void invalidate() { PROBES.invalidate(); }
    public static long generation() { return PROBES.generation(); }

    public static <T> T measure(Object key, Duration freshness, Supplier<T> action) {
        return PROBES.measure(key, freshness, action);
    }

    public static Source source(InetAddress destination) {
        return requireRoute(destination);
    }

    static Source source(AdapterFacts.Snapshot adapters, InetAddress destination) {
        return source(adapters, destination, -1);
    }

    public static Source source(AdapterFacts.Snapshot adapters, InetAddress destination, int selectedIndex) {
        if (destination == null) throw new IllegalArgumentException("Missing destination");
        // LOOPBACK SE RESUELVE EN EL HOST; NUNCA SE FUERZA EL ORIGEN DE UNA NIC FÍSICA.
        if (destination.isLoopbackAddress() && selectedIndex <= 0) return new Source(-1, null);
        if (selectedIndex <= 0 && !selectedGuid.isBlank()) selectedIndex = selected(adapters).ifIndex();
        int index = selectedIndex > 0 ? selectedIndex : destination instanceof Inet6Address scoped && scoped.getScopeId() > 0 ? scoped.getScopeId()
                : AdapterFacts.routeIfIndex(adapters, destination.getHostAddress(), -1);
        boolean ipv6 = destination instanceof Inet6Address;
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (!nic.up() || (selectedIndex > 0 ? nic.ifIndex() : ipv6 ? nic.ipv6IfIndex() : nic.ifIndex()) != index) continue;
            index = ipv6 ? nic.ipv6IfIndex() : nic.ifIndex();
            if (destination instanceof Inet6Address v6 && v6.getScopeId() > 0 && v6.getScopeId() != index)
                throw new IllegalArgumentException("El ámbito IPv6 no corresponde a la conexión seleccionada.");
            List<IphlpUnicast> addresses = ipv6 ? nic.unicastV6() : nic.unicastV4();
            InetAddress first = null;
            for (IphlpUnicast assigned: addresses) {
                if (assigned.duplicate() || assigned.dadState() == 1) continue;
                InetAddress address = IpTools.parseIp(assigned.ip());
                if (address == null || address.isAnyLocalAddress()) continue;
                if (ipv6 && address.isLinkLocalAddress() != destination.isLinkLocalAddress()) continue;
                address = scoped(address, index);
                if (first == null) first = address;
                if (new IpPrefix(assigned.ip(), assigned.prefix()).contains(destination.getHostAddress())) {
                    first = address;
                    break;
                }
            }
            if (selectedIndex > 0 && first == null)
                throw new IllegalArgumentException("La conexión no tiene un origen válido para esta familia IP.");
            if (selectedIndex > 0 && first != null && !first.isLinkLocalAddress()) {
                InetAddress chosen = first;
                long owners = adapters.nics().stream().filter(AdapterFacts.Nic::up).filter(item ->
                        (ipv6 ? item.unicastV6() : item.unicastV4()).stream()
                                .anyMatch(ip -> IpTools.sameIp(ip.ip(), chosen.getHostAddress()))).count();
                if (owners > 1) throw new IllegalArgumentException("La IP de origen está repetida en varios adaptadores; no se puede garantizar la interfaz de salida.");
            }
            return new Source(index, first);
        }
        if (selectedIndex > 0) throw new IllegalArgumentException("La conexión seleccionada ya no está disponible.");
        return new Source(index, null);
    }

    public static IcmpEcho.Reply echo(InetAddress destination, int ttl, int timeoutMs) {
        Source origin = source(destination);
        return echo(origin.interfaceIndex(), origin.address(), destination, ttl, timeoutMs);
    }

    public static IcmpEcho.Reply echo(InetAddress source, InetAddress destination, int ttl, int timeoutMs) {
        int index = source instanceof Inet6Address v6 && v6.getScopeId() > 0 ? v6.getScopeId() : -1;
        if (source != null) for (AdapterFacts.Nic nic: AdapterFacts.capture().nics()) {
            if (index > 0 && nic.ipv6IfIndex() != index) continue;
            List<IphlpUnicast> addresses = source instanceof Inet6Address ? nic.unicastV6() : nic.unicastV4();
            if (addresses.stream().anyMatch(address -> IpTools.sameIp(address.ip(), source.getHostAddress()))) {
                index = source instanceof Inet6Address ? nic.ipv6IfIndex() : nic.ifIndex();
                break;
            }
        }
        return echo(index, source, destination, ttl, timeoutMs);
    }

    public static IcmpEcho.Reply echo(int interfaceIndex, InetAddress source, InetAddress destination, int ttl, int timeoutMs) {
        return echo(interfaceIndex, source, destination, ttl, timeoutMs, true);
    }

    public static IcmpEcho.Reply echo(int interfaceIndex, InetAddress source, InetAddress destination, int ttl, int timeoutMs, boolean reuse) {
        if (source instanceof Inet6Address v6 && v6.getScopeId() > 0 && interfaceIndex > 0 && v6.getScopeId() != interfaceIndex
                || destination instanceof Inet6Address targetV6 && targetV6.getScopeId() > 0 && interfaceIndex > 0 && targetV6.getScopeId() != interfaceIndex)
            throw new IllegalArgumentException("IPv6 scope does not match the selected interface");
        InetAddress origin = scoped(source, interfaceIndex), target = scoped(destination, interfaceIndex);
        if (!selectedGuid.isBlank() && origin != null) requireRoute(interfaceIndex, origin, target);
        if (!reuse) return origin == null ? IcmpEcho.probe(target, ttl, timeoutMs) : IcmpEcho.probe(origin, target, ttl, timeoutMs);
        return echo(PROBES, interfaceIndex, origin, target, ttl, timeoutMs,
                () -> origin == null ? IcmpEcho.probe(target, ttl, timeoutMs) : IcmpEcho.probe(origin, target, ttl, timeoutMs));
    }

    static IcmpEcho.Reply echo(ProbeCoordinator coordinator, int interfaceIndex, InetAddress source,
                              InetAddress destination, int ttl, int timeoutMs, Supplier<IcmpEcho.Reply> probe) {
        if (destination == null || ttl < 1 || ttl > 255 || timeoutMs < 1)
            throw new IllegalArgumentException("Invalid echo request");
        EchoKey key = new EchoKey(interfaceIndex, source == null ? "" : source.getHostAddress(), destination.getHostAddress(), ttl, timeoutMs);
        return coordinator.measure(key, PING_FRESHNESS, probe);
    }

    public static double rtt(InetAddress destination, int timeoutMs) {
        return rtt(destination, timeoutMs, true);
    }

    public static double rtt(InetAddress destination, int timeoutMs, boolean reuse) {
        if (!IcmpEcho.available()) return -1;
        Source source = source(destination);
        IcmpEcho.Reply reply = echo(source.interfaceIndex(), source.address(), destination, 128, timeoutMs, reuse);
        return reply.reached() ? reply.ms() : -1;
    }

    public static InetAddress scoped(InetAddress address, int interfaceIndex) {
        if (!(address instanceof Inet6Address v6) || !v6.isLinkLocalAddress() || v6.getScopeId() != 0 || interfaceIndex <= 0)
            return address;
        try { return Inet6Address.getByAddress(null, v6.getAddress(), interfaceIndex); }
        catch (UnknownHostException impossible) { throw new IllegalArgumentException(impossible); }
    }
}
