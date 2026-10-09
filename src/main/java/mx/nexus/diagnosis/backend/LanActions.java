package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

// ACCIONES PUNTUALES PARA EQUIPOS DESCUBIERTOS, LIGADAS A SU CONEXION LOCAL O REMOTA.
public final class LanActions {
    private static final int WAKE_PORT = 9;

    private LanActions() {}

    public record WakeRoute(int ifIndex, String source, List<String> targets) {
        public WakeRoute { targets = List.copyOf(targets); }
    }
    public record WakeResult(boolean sent, String reason) {}

    public static WakeRoute wakeRoute(AdapterFacts.Snapshot snapshot, int selectedIndex, String target, List<String> vpnNetworks) {
        InetAddress destination = IpTools.parseIp(target);
        if (destination instanceof Inet6Address && !destination.isAnyLocalAddress() && !destination.isMulticastAddress()
                && !destination.isLoopbackAddress()) {
            Diagnostics.Source origin = Diagnostics.source(snapshot, destination, selectedIndex);
            if (origin.address() == null) throw new IllegalArgumentException("La conexión no tiene origen IPv6.");
            return new WakeRoute(origin.interfaceIndex(), origin.address().getHostAddress(),
                    List.of(Diagnostics.scoped(destination, origin.interfaceIndex()).getHostAddress()));
        }
        if (!(destination instanceof Inet4Address) || destination.isAnyLocalAddress() || destination.isMulticastAddress()
                || destination.isLoopbackAddress() || "255.255.255.255".equals(target))
            throw new IllegalArgumentException("El dispositivo necesita una dirección IPv4 válida.");
        int index = selectedIndex > 0 ? selectedIndex : AdapterFacts.routeIfIndex(snapshot, target, -1);
        AdapterFacts.Nic nic = snapshot == null ? null : snapshot.nics().stream()
                .filter(item -> item.ifIndex() == index && item.up()).findFirst().orElse(null);
        if (nic == null) throw new IllegalArgumentException("La conexión del dispositivo ya no está disponible.");
        String source = MultiWan.preferredAddress(nic.unicastV4(), nic.gatewayV4());
        long address = IpTools.v4Int(target);
        List<String> networks = new ArrayList<>();
        int localPrefix = -1;
        for (IphlpUnicast assigned: nic.unicastV4()) {
            if (assigned.duplicate()) continue;
            networks.add(assigned.ip() + '/' + assigned.prefix());
            long mask = IpTools.maskOf(assigned.prefix());
            if (assigned.prefix() > localPrefix && assigned.prefix() > 0
                    && (address & mask) == (IpTools.v4Int(assigned.ip()) & mask)) {
                source = assigned.ip();
                localPrefix = assigned.prefix();
            }
        }
        if (!(IpTools.parseIp(source) instanceof Inet4Address))
            throw new IllegalArgumentException("La conexión del dispositivo no tiene una IPv4 de origen.");
        for (IphlpRoute route: snapshot.routes())
            if (route.ifIndex() == index && !route.loopback() && route.prefixLen() < 32 && IpTools.isV4Literal(route.destPrefix()))
                networks.add(route.destPrefix() + '/' + route.prefixLen());
        if (nic.category() == AdapterFacts.Category.TUNNEL) networks.addAll(vpnNetworks);
        int prefix = localPrefix;
        for (String network: networks) {
            String[] parts = network.split("/");
            if (parts.length != 2) continue;
            int length;
            try { length = Integer.parseInt(parts[1]); } catch (NumberFormatException invalid) { continue; }
            long base = IpTools.v4Int(parts[0]);
            if (base < 0 || length < 8 || length > 32 || !IpTools.isPrivate(parts[0]) || IpTools.isCgnat(parts[0])) continue;
            long mask = IpTools.maskOf(length);
            if ((address & mask) == (base & mask)) prefix = Math.max(prefix, length);
        }
        // UNA VENTANA /24 INFERIDA POR TRACEROUTE NO ES UNA MASCARA PARA BROADCAST; SOLO SE USAN PREFIJOS CONOCIDOS.
        List<String> targets = new ArrayList<>(List.of(destination.getHostAddress()));
        if (prefix >= 8 && prefix < 31) {
            String broadcast = IpTools.broadcastOf(target, prefix);
            if (!targets.contains(broadcast)) targets.add(broadcast);
        }
        return new WakeRoute(index, source, targets);
    }

    public static WakeResult wakeOnLan(String mac, WakeRoute route) {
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

    static WakeResult wakeOnLan(String mac, WakeRoute route, WakeSender sender) {
        String normalized = normalizeMac(mac);
        if (normalized == null) return new WakeResult(false, "MAC inválida");
        InetAddress source = route == null ? null : IpTools.parseIp(route.source());
        if (source == null || route.ifIndex() <= 0 || route.targets().isEmpty())
            return new WakeResult(false, "Conexión de salida inválida");
        byte[] packet = magicPacket(normalized);
        List<String> sent = new ArrayList<>(), failed = new ArrayList<>();
        for (int index = 0; index < route.targets().size(); index++) {
            String target = route.targets().get(index);
            InetAddress destination = Diagnostics.scoped(IpTools.parseIp(target), route.ifIndex());
            if (destination == null || destination.getAddress().length != source.getAddress().length) { failed.add(target); continue; }
            try {
                sender.send(route.ifIndex(), Diagnostics.scoped(source, route.ifIndex()), destination, packet, index > 0);
                sent.add(target + ':' + WAKE_PORT);
            } catch (IOException failure) { failed.add(target + " (" + failure.getMessage() + ')'); }
        }
        String reason = sent.isEmpty() ? "No se pudo enviar el paquete mágico." : "Paquete mágico enviado a " + String.join(", ", sent) + '.';
        if (!failed.isEmpty()) reason += " Sin envío a " + String.join(", ", failed) + '.';
        if (!sent.isEmpty()) reason += " El envío no confirma el encendido; el equipo y la ruta deben admitir WoL.";
        return new WakeResult(!sent.isEmpty(), reason);
    }

    public static String normalizeMac(String mac) {
        if (mac == null) return null;
        String hex = mac.strip().replace(":", "").replace("-", "").replace(".", "");
        if (!hex.matches("(?i)[0-9a-f]{12}") || hex.equals("000000000000") || (Integer.parseInt(hex.substring(0, 2), 16) & 1) != 0) return null;
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(HexFormat.of().parseHex(hex));
    }

    private static byte[] magicPacket(String mac) {
        byte[] hardware = new byte[6];
        String[] octets = mac.split(":");
        for (int i = 0; i < hardware.length; i++) hardware[i] = (byte) Integer.parseInt(octets[i], 16);
        byte[] packet = new byte[6 + 16 * hardware.length];
        Arrays.fill(packet, 0, 6, (byte) 0xFF);
        for (int offset = 6; offset < packet.length; offset += hardware.length)
            System.arraycopy(hardware, 0, packet, offset, hardware.length);
        return packet;
    }
}
