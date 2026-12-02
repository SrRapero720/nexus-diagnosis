package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import mx.nexus.diagnosis.data.Adapter;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Acciones puntuales para equipos descubiertos, ligadas a su conexión local o remota. */
public final class LanActions {
    private static final int WAKE_PORT = 9;

    private LanActions() {}

    /** Ruta de un paquete de activación: interfaz, origen y destinos de broadcast. */
    public record WakeRoute(int ifIndex, Ip source, List<Ip> targets) {
        /** Copia la lista de destinos para que el registro sea inmutable. */
        public WakeRoute { targets = List.copyOf(targets); }
    }
    /** Resultado de una activación: si se envió y el motivo cuando falla. */
    public record WakeResult(boolean sent, String reason) {}

    /** Calcula la interfaz, el origen y los destinos para despertar al equipo según la red seleccionada. */
    public static WakeRoute wakeRoute(Adapter.Snapshot snapshot, int selectedIndex, Ip target, List<Prefix> vpnNetworks) {
        Ip.Scope scope = target == null ? Ip.Scope.UNSPECIFIED : target.scope();
        boolean unicast = scope != Ip.Scope.UNSPECIFIED && scope != Ip.Scope.MULTICAST && scope != Ip.Scope.LOOPBACK;
        if (unicast && target.v6()) {
            Diagnostics.Source origin = Diagnostics.source(snapshot, target.inet(), selectedIndex);
            if (origin.address() == null) throw new IllegalArgumentException("La conexión no tiene origen IPv6.");
            return new WakeRoute(origin.interfaceIndex(), Ip.of(origin.address()),
                    List.of(target.zoned(origin.interfaceIndex())));
        }
        if (!unicast || target.equals(Ip.BROADCAST))
            throw new IllegalArgumentException("El dispositivo necesita una dirección IPv4 válida.");
        int index = selectedIndex > 0 ? selectedIndex : AdapterFacts.routeIfIndex(snapshot, target, -1);
        Adapter nic = snapshot == null ? null : snapshot.nics().stream()
                .filter(item -> item.ifIndex() == index && item.up()).findFirst().orElse(null);
        if (nic == null) throw new IllegalArgumentException("La conexión del dispositivo ya no está disponible.");
        // EL ORIGEN ES LA DIRECCION PROPIA CUYA RED MAS ESPECIFICA CONTIENE AL EQUIPO; SI NINGUNA, LA IPV4 DE LA CONEXION
        AssignedIp chosen = nic.source(target);
        boolean onLink = chosen != null && chosen.prefixLength() > 0 && chosen.network().contains(target);
        Ip source = onLink ? chosen.ip() : nic.localV4();
        int localPrefix = onLink ? chosen.prefixLength() : -1;
        List<Prefix> networks = new ArrayList<>();
        for (AssignedIp assigned: nic.unicastV4()) if (!assigned.duplicate()) networks.add(assigned.network());
        if (source == null || source.v6())
            throw new IllegalArgumentException("La conexión del dispositivo no tiene una IPv4 de origen.");
        for (Route route: snapshot.routes())
            if (route.ifIndex() == index && !route.loopback() && route.destination().length() < 32 && !route.v6())
                networks.add(route.destination());
        if (nic.category() == Adapter.Category.TUNNEL) networks.addAll(vpnNetworks);
        // LA MASCARA CONOCIDA MAS LARGA DE UNA RED RFC 1918 QUE CONTIENE AL EQUIPO DEFINE SU DIFUSION DIRIGIDA
        int prefix = localPrefix;
        for (Prefix network: networks)
            if (network.length() >= 8 && network.network().scope() == Ip.Scope.PRIVATE && !network.network().v6()
                    && network.contains(target)) prefix = Math.max(prefix, network.length());
        // UNA VENTANA /24 INFERIDA POR TRACEROUTE NO ES UNA MASCARA PARA BROADCAST; SOLO SE USAN PREFIJOS CONOCIDOS.
        List<Ip> targets = new ArrayList<>(List.of(target));
        if (prefix >= 8 && prefix < 31) {
            Ip broadcast = new Prefix(target, prefix).last();
            if (!targets.contains(broadcast)) targets.add(broadcast);
        }
        return new WakeRoute(index, source, targets);
    }

    /** Envía un paquete mágico Wake-on-LAN para la MAC por la ruta dada. */
    public static WakeResult wakeOnLan(Mac mac, WakeRoute route) {
        return wakeOnLan(mac, route, (index, source, destination, packet, broadcast) -> {
            try (InterfaceDatagram socket = new InterfaceDatagram(index, source, new InetSocketAddress(destination, WAKE_PORT), broadcast)) {
                socket.send(packet);
            }
        });
    }

    @FunctionalInterface
    interface WakeSender {
        void send(int index, InetAddress source, InetAddress destination, byte[] packet, boolean broadcast) throws IOException;
    }

    static WakeResult wakeOnLan(Mac mac, WakeRoute route, WakeSender sender) {
        if (mac == null || !mac.unicast()) return new WakeResult(false, "MAC inválida");
        if (route == null || route.source() == null || route.ifIndex() <= 0 || route.targets().isEmpty())
            return new WakeResult(false, "Conexión de salida inválida");
        // PAQUETE MAGICO WAKE-ON-LAN: SEIS 0xFF SEGUIDOS DE LA MAC REPETIDA 16 VECES; LA NIC DORMIDA LO RECONOCE
        byte[] hardware = mac.bytes(), packet = new byte[6 + 16 * hardware.length];
        Arrays.fill(packet, 0, 6, (byte) 0xFF);
        for (int offset = 6; offset < packet.length; offset += hardware.length)
            System.arraycopy(hardware, 0, packet, offset, hardware.length);
        List<String> sent = new ArrayList<>(), failed = new ArrayList<>();
        for (int index = 0; index < route.targets().size(); index++) {
            Ip target = route.targets().get(index);
            if (target.v6() != route.source().v6()) { failed.add(target.text()); continue; }
            try {
                sender.send(route.ifIndex(), route.source().zoned(route.ifIndex()).inet(),
                        target.zoned(route.ifIndex()).inet(), packet, index > 0);
                sent.add(target + ":" + WAKE_PORT);
            } catch (IOException failure) { failed.add(target + " (" + failure.getMessage() + ')'); }
        }
        String reason = sent.isEmpty() ? "No se pudo enviar el paquete mágico." : "Paquete mágico enviado a " + String.join(", ", sent) + '.';
        if (!failed.isEmpty()) reason += " Sin envío a " + String.join(", ", failed) + '.';
        if (!sent.isEmpty()) reason += " El envío no confirma el encendido; el equipo y la ruta deben admitir WoL.";
        return new WakeResult(!sent.isEmpty(), reason);
    }
}
