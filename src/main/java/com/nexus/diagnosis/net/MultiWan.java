package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.Asn;
import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.win.Iphlp;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Detecta salidas IPv4 distintas sondeando cada interfaz fisica con ruta predeterminada. */
public final class MultiWan {
    private static final String[] STUN_HOSTS = {"stun.cloudflare.com", "stun.l.google.com"};
    private static final int STUN_PORT = 3478;
    private static final int MAGIC_COOKIE = 0x2112A442;
    private static final int BINDING_REQUEST = 0x0001, BINDING_SUCCESS = 0x0101;
    private static final int XOR_MAPPED_ADDRESS = 0x0020, MAPPED_ADDRESS = 0x0001;
    private static final int TIMEOUT_MS = 1_500;
    private static final SecureRandom RANDOM = new SecureRandom();

    private MultiWan() {}

    /** Una salida candidata y la identidad futura de su operador. */
    public record Exit(String interfaceName, int ifIndex, String localIp, String gateway,
                       String publicIp, String isp, Asn asn) {
        public Exit {
            interfaceName = text(interfaceName);
            localIp = text(localIp);
            gateway = text(gateway);
            publicIp = text(publicIp);
            isp = text(isp);
        }

        private static String text(String value) {
            return value == null ? "" : value;
        }
    }

    /** Resultado de una ronda; una ronda incompleta nunca se presenta como Multi-WAN. */
    public record Result(List<Exit> exits, boolean conclusive) {
        public Result {
            exits = exits == null ? List.of() : List.copyOf(exits);
        }

        /** Número de IPs públicas distintas confirmado en la ronda. */
        public int detectedCount() {
            if (!conclusive) return 0;
            Map<Integer, String> byInterface = new LinkedHashMap<>();
            for (Exit exit: exits) {
                if (exit != null && exit.ifIndex() > 0 && !exit.publicIp().isBlank())
                    byInterface.putIfAbsent(exit.ifIndex(), exit.publicIp());
            }
            if (byInterface.isEmpty()) return 0;
            if (byInterface.size() == 1) return 1;
            return (int) byInterface.values().stream().distinct().count();
        }

        public boolean multiWan() {
            return conclusive && detectedCount() > 1;
        }
    }

    /** Ejecuta una ronda STUN por cada IPv4 local de cada interfaz física con ruta default. */
    public static Result detect() {
        List<Candidate> candidates = candidates(Iphlp.adapters(), Iphlp.routes());
        if (candidates.isEmpty()) return new Result(List.of(), true);
        List<Exit> exits = new ArrayList<>(candidates.size());
        boolean complete = true;
        for (Candidate candidate: candidates) {
            String publicIp = stun(candidate.localIp());
            if (publicIp.isBlank()) complete = false;
            exits.add(new Exit(candidate.interfaceName(), candidate.ifIndex(), candidate.localIp(),
                    candidate.gateway(), publicIp, "", null));
        }
        return new Result(deduplicate(exits), complete);
    }

    /** Construye candidatos deterministas sin red para pruebas y para explicar qué interfaces se sondean. */
    static List<Candidate> candidates(List<IphlpAdapter> adapters, List<IphlpRoute> routes) {
        if (adapters == null || routes == null) return List.of();
        Map<Integer, IphlpAdapter> byIndex = new LinkedHashMap<>();
        for (IphlpAdapter adapter: adapters) {
            if (adapter == null || !adapter.up() || !physical(adapter.ifType()) || adapter.unicastV4().isEmpty()) continue;
            byIndex.put(adapter.ifIndex(), adapter);
        }
        Map<Integer, IphlpRoute> defaults = new LinkedHashMap<>();
        for (IphlpRoute route: routes) {
            if (route == null || !route.isDefault() || route.loopback() || route.destPrefix().indexOf(':') >= 0) continue;
            IphlpAdapter adapter = byIndex.get(route.ifIndex());
            if (adapter == null) continue;
            IphlpRoute current = defaults.get(route.ifIndex());
            if (current == null || route.metric() < current.metric()) defaults.put(route.ifIndex(), route);
        }
        List<Candidate> out = new ArrayList<>();
        for (Map.Entry<Integer, IphlpRoute> entry: defaults.entrySet()) {
            IphlpAdapter adapter = byIndex.get(entry.getKey());
            String gateway = entry.getValue().nextHop() == null ? "" : entry.getValue().nextHop().trim();
            if (gateway.isBlank()) gateway = adapter.gatewayV4() == null ? "" : adapter.gatewayV4().trim();
            String localIp = preferredAddress(adapter.unicastV4(), gateway);
            if (!localIp.isBlank()) out.add(new Candidate(adapter.friendly(), adapter.ifIndex(), localIp, gateway));
        }
        return List.copyOf(out);
    }

    /** Deduplica interfaces que salen por la misma IP pública, conservando la primera ruta observada. */
    static List<Exit> deduplicate(List<Exit> exits) {
        if (exits == null || exits.isEmpty()) return List.of();
        Map<String, Exit> unique = new LinkedHashMap<>();
        for (Exit exit: exits) {
            if (exit == null || exit.publicIp().isBlank()) continue;
            unique.putIfAbsent(exit.publicIp(), exit);
        }
        return List.copyOf(unique.values());
    }

    static String parseMappedAddress(byte[] packet, byte[] transaction) {
        if (packet == null || packet.length < 20 || transaction == null || transaction.length != 12) return "";
        ByteBuffer header = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        if ((header.getShort(0) & 0xFFFF) != BINDING_SUCCESS || header.getInt(4) != MAGIC_COOKIE) return "";
        if (!Arrays.equals(transaction, Arrays.copyOfRange(packet, 8, 20))) return "";
        int messageLength = Math.min(packet.length - 20, header.getShort(2) & 0xFFFF);
        int offset = 20, end = 20 + messageLength;
        String fallback = "";
        while (offset + 4 <= end) {
            int type = unsignedShort(packet, offset), length = unsignedShort(packet, offset + 2);
            offset += 4;
            if (length > end - offset) return "";
            String value = mappedAddress(packet, offset, length, type, transaction);
            if (type == XOR_MAPPED_ADDRESS && !value.isBlank()) return value;
            if (type == MAPPED_ADDRESS) fallback = value;
            offset += (length + 3) & ~3;
        }
        return fallback;
    }

    private static String stun(String localIp) {
        byte[] transaction = new byte[12];
        RANDOM.nextBytes(transaction);
        byte[] request = request(transaction);
        for (String host: STUN_HOSTS) {
            try {
                InetAddress server = InetAddress.getByName(host);
                if (!(server instanceof Inet4Address)) continue;
                try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(localIp, 0))) {
                    socket.setSoTimeout(TIMEOUT_MS);
                    DatagramPacket sent = new DatagramPacket(request, request.length,
                            new InetSocketAddress(server, STUN_PORT));
                    socket.send(sent);
                    byte[] data = new byte[2048];
                    DatagramPacket received = new DatagramPacket(data, data.length);
                    socket.receive(received);
                    return parseMappedAddress(Arrays.copyOf(received.getData(), received.getLength()), transaction);
                }
            } catch (IOException | RuntimeException ignored) {
                // CADA INTERFAZ PUEDE ESTAR AISLADA; EL LLAMADOR RECIBE UNA RONDA INCONCLUSA.
            }
        }
        return "";
    }

    private static byte[] request(byte[] transaction) {
        ByteBuffer buffer = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN);
        buffer.putShort((short) BINDING_REQUEST).putShort((short) 0).putInt(MAGIC_COOKIE).put(transaction);
        return buffer.array();
    }

    private static String mappedAddress(byte[] packet, int offset, int length, int type,
                                        byte[] transaction) {
        if (length < 8 || (packet[offset] & 0xFF) != 0 || (packet[offset + 1] & 0xFF) != 1) return "";
        int port = unsignedShort(packet, offset + 2);
        byte[] address = Arrays.copyOfRange(packet, offset + 4, offset + 8);
        if (type == XOR_MAPPED_ADDRESS) {
            port ^= MAGIC_COOKIE >>> 16;
            int cookie = MAGIC_COOKIE;
            for (int i = 0; i < 4; i++) address[i] ^= (byte) (cookie >>> (24 - i * 8));
        }
        try {
            return InetAddress.getByAddress(address).getHostAddress();
        } catch (IOException e) {
            return "";
        }
    }

    private static int unsignedShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static boolean physical(int ifType) {
        return ifType == 6 || ifType == 71;
    }

    // UNA NIC MULTIHOMED SIGUE SIENDO UNA SOLA SALIDA: EL GATEWAY DE LA RUTA ELIGE SU DIRECCION ON-LINK.
    private static String preferredAddress(List<IphlpUnicast> addresses, String gateway) {
        String best = "";
        int bestScore = -1;
        long gatewayValue = IpTools.v4Int(gateway);
        for (IphlpUnicast address: addresses) {
            if (address == null) continue;
            String ip = address.ip();
            long value = IpTools.v4Int(ip);
            if (value < 0 || apipa(value) || unusable(value)) continue;
            int score = IpTools.isPrivate(ip) && !IpTools.isCgnat(ip) ? 3 : IpTools.isCgnat(ip) ? 1 : 2;
            if (gatewayValue >= 0 && address.prefix() > 0 && address.prefix() <= 32
                    && (value & IpTools.maskOf(address.prefix())) == (gatewayValue & IpTools.maskOf(address.prefix())))
                score += 10;
            if (score > bestScore) {
                best = ip;
                bestScore = score;
            }
        }
        return best;
    }

    private static boolean apipa(long address) {
        return (address & 0xFFFF0000L) == 0xA9FE0000L;
    }

    private static boolean unusable(long address) {
        int first = (int) (address >>> 24);
        return first == 0 || first == 127 || first >= 224;
    }

    record Candidate(String interfaceName, int ifIndex, String localIp, String gateway) {}
}
