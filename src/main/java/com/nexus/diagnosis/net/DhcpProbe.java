package com.nexus.diagnosis.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.nexus.diagnosis.data.LanAnomalies.DhcpScan;
import com.nexus.diagnosis.data.LanAnomalies.DhcpServer;

/**
 * Codec DHCPv4 acotado para la sonda LAN: construye DHCPINFORM sobre UDP crudo, valida respuestas IPv4 completas
 * y agrega como maximo ocho servidores por Server Identifier (o IP origen si falta la opcion 54).
 */
public final class DhcpProbe {
    private static final int DHCP_BYTES = 300, UDP_HEADER = 8, COOKIE_AT = 236, OPTIONS_AT = 240;
    private static final int DHCP_OFFER = 2, DHCP_ACK = 5, MAX_SERVERS = 8, MAX_DNS = 4, MAX_OPTIONS = 128;
    private static final byte[] COOKIE = {99, (byte) 130, 83, 99};
    private static final byte[] REQUESTED = {1, 3, 6, 15, 26, 54, 119, 121, (byte) 249, (byte) 252};

    private DhcpProbe() {}

    /** Construye UDP/68→67 con un DHCPINFORM de 300 bytes; la IPv4 debe estar asignada al adaptador real. */
    public static byte[] inform(String localV4, String mac, int xid) {
        byte[] local = ipv4Bytes(localV4);
        byte[] hardware = macBytes(mac);
        if (local == null || hardware == null) throw new IllegalArgumentException("IPv4 o MAC invalida");

        byte[] udp = new byte[UDP_HEADER + DHCP_BYTES];
        put16(udp, 0, 68);
        put16(udp, 2, 67);
        put16(udp, 4, udp.length);
        int bootp = UDP_HEADER;
        udp[bootp] = 1;
        udp[bootp + 1] = 1;
        udp[bootp + 2] = 6;
        put32(udp, bootp + 4, xid);
        System.arraycopy(local, 0, udp, bootp + 12, 4);
        System.arraycopy(hardware, 0, udp, bootp + 28, 6);
        System.arraycopy(COOKIE, 0, udp, bootp + COOKIE_AT, COOKIE.length);

        int o = bootp + OPTIONS_AT;
        udp[o++] = 53;
        udp[o++] = 1;
        udp[o++] = 8;
        udp[o++] = 55;
        udp[o++] = (byte) REQUESTED.length;
        System.arraycopy(REQUESTED, 0, udp, o, REQUESTED.length);
        o += REQUESTED.length;
        udp[o++] = 57;
        udp[o++] = 2;
        put16(udp, o, 1472);
        o += 2;
        udp[o] = (byte) 255;

        byte[] broadcast = {(byte) 255, (byte) 255, (byte) 255, (byte) 255};
        int checksum = checksum(local, broadcast, udp, 0, udp.length);
        put16(udp, 6, checksum == 0 ? 0xFFFF : checksum);
        return udp;
    }

    /** Crea el agregador estricto de respuestas para una transaccion y una MAC concretas. */
    public static Collector collector(int xid, String mac, String localV4) {
        byte[] hardware = macBytes(mac);
        byte[] local = ipv4Bytes(localV4);
        if (hardware == null || local == null) throw new IllegalArgumentException("IPv4 o MAC invalida");
        return new Collector(xid, hardware, local);
    }

    /** Indica si dos respuestas conocidas difieren en mascara, puerta de enlace o lista ordenada de DNS. */
    public static boolean divergent(DhcpScan scan) {
        if (scan == null) return false;
        if (scan.identityConflict()) return true;
        if (scan.servers().size() < 2) return false;
        List<DhcpServer> servers = scan.servers();
        for (int i = 0; i < servers.size(); i++) {
            for (int j = i + 1; j < servers.size(); j++) {
                if (fingerprintDivergent(servers.get(i), servers.get(j))) return true;
            }
        }
        return false;
    }

    /** Codifica el resultado acotado para transportarlo por el canal autenticado del helper. */
    public static byte[] encode(DhcpScan scan) {
        DhcpScan value = scan == null ? new DhcpScan(System.currentTimeMillis(), false,
                "Resultado DHCP ausente", false, List.of()) : scan;
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeByte(2);
            out.writeLong(value.at());
            out.writeBoolean(value.attempted());
            out.writeBoolean(value.identityConflict());
            out.writeUTF(safe(value.error(), 256));
            int count = Math.min(MAX_SERVERS, value.servers().size());
            out.writeByte(count);
            for (int i = 0; i < count; i++) {
                DhcpServer server = value.servers().get(i);
                out.writeUTF(safe(server.serverId(), 64));
                out.writeUTF(safe(server.source(), 64));
                out.writeUTF(safe(server.offeredIp(), 64));
                out.writeUTF(safe(server.subnetMask(), 64));
                out.writeUTF(safe(server.gateway(), 64));
                int dnsCount = Math.min(MAX_DNS, server.dns().size());
                out.writeByte(dnsCount);
                for (int d = 0; d < dnsCount; d++) out.writeUTF(safe(server.dns().get(d), 64));
                out.writeUTF(safe(server.domain(), 128));
                out.writeUTF(safe(server.search(), 256));
                out.writeUTF(safe(server.wpad(), 256));
                int routeCount = Math.min(2, server.routes().size());
                out.writeByte(routeCount);
                for (int r = 0; r < routeCount; r++) out.writeUTF(safe(server.routes().get(r), 512));
                out.writeLong(server.leaseSeconds());
            }
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("No se pudo codificar el resultado DHCP", e);
        }
    }

    /** Decodifica el resultado del helper; devuelve null ante versión, cotas o contenido malformados. */
    public static DhcpScan decode(byte[] payload) {
        if (payload == null || payload.length < 4 || payload.length > HelperProtocol.MAX_RESPONSE_PAYLOAD) return null;
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
            if (in.readUnsignedByte() != 2) return null;
            long at = in.readLong();
            if (at < 0) return null;
            boolean attempted = in.readBoolean();
            boolean identityConflict = in.readBoolean();
            String error = in.readUTF();
            if (error.length() > 256) return null;
            int count = in.readUnsignedByte();
            if (count > MAX_SERVERS) return null;
            List<DhcpServer> servers = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                String serverId = in.readUTF(), source = in.readUTF(), offered = in.readUTF();
                String subnet = in.readUTF(), gateway = in.readUTF();
                if (serverId.length() > 64 || source.length() > 64 || offered.length() > 64
                        || subnet.length() > 64 || gateway.length() > 64) return null;
                int dnsCount = in.readUnsignedByte();
                if (dnsCount > MAX_DNS) return null;
                List<String> dns = new ArrayList<>(dnsCount);
                for (int d = 0; d < dnsCount; d++) {
                    String address = in.readUTF();
                    if (address.length() > 64) return null;
                    dns.add(address);
                }
                String domain = in.readUTF(), search = in.readUTF(), wpad = in.readUTF();
                if (domain.length() > 128 || search.length() > 256 || wpad.length() > 256) return null;
                int routeCount = in.readUnsignedByte();
                if (routeCount > 2) return null;
                List<String> routes = new ArrayList<>(routeCount);
                for (int r = 0; r < routeCount; r++) {
                    String route = in.readUTF();
                    if (route.length() > 512) return null;
                    routes.add(route);
                }
                long lease = in.readLong();
                if (lease < 0) return null;
                servers.add(new DhcpServer(serverId, source, offered, subnet, gateway, dns,
                        domain, search, wpad, routes, lease));
            }
            return in.available() == 0 ? new DhcpScan(at, attempted, error, identityConflict, servers) : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** Agregador incremental; descarta trafico ajeno y nunca conserva mas de ocho identidades DHCP. */
    public static final class Collector {
        private final int xid;
        private final byte[] mac, local;
        private final long at = System.currentTimeMillis();
        private final Map<String, DhcpServer> servers = new LinkedHashMap<>();
        private boolean identityConflict;

        private Collector(int xid, byte[] mac, byte[] local) {
            this.xid = xid;
            this.mac = mac;
            this.local = local;
        }

        /** Consume un datagrama IPv4 completo recibido por SIO_RCVALL. */
        public void accept(byte[] packet, int length) {
            DhcpServer server = parse(packet, length, xid, mac, local, false);
            if (server == null) return;
            String key = !server.serverId().isBlank() ? server.serverId() : server.source();
            DhcpServer previous = servers.get(key);
            if (previous != null) {
                if (fingerprintDivergent(previous, server)) identityConflict = true;
                if (score(server) > score(previous)) servers.put(key, server);
            } else if (servers.size() < MAX_SERVERS) {
                servers.put(key, server);
            }
        }

        /** Devuelve una foto inmutable de las respuestas aceptadas. */
        public DhcpScan result() {
            return new DhcpScan(at, true, "", identityConflict, List.copyOf(servers.values()));
        }
    }

    // PARSER DE PAQUETE COMPLETO: IPv4 + UDP + BOOTP/DHCP. offerAllowed SOLO SE USA EN PRUEBAS DEL CODEC GENERICO.
    static DhcpServer parse(byte[] packet, int length, int xid, byte[] mac, byte[] local, boolean offerAllowed) {
        if (packet == null || mac == null || mac.length != 6 || local == null || local.length != 4
                || length < 20 || length > packet.length) return null;
        int ihl = (packet[0] & 0x0F) * 4;
        if ((packet[0] & 0xF0) != 0x40 || ihl < 20 || ihl + UDP_HEADER + OPTIONS_AT + 3 > length) return null;
        int total = u16(packet, 2);
        if (total < ihl + UDP_HEADER || total > length || total > 4096 || packet[9] != 17) return null;
        if ((u16(packet, 6) & 0x3FFF) != 0) return null;
        boolean localDestination = true, broadcastDestination = true;
        for (int i = 0; i < 4; i++) {
            if (packet[16 + i] != local[i]) localDestination = false;
            if ((packet[16 + i] & 0xFF) != 255) broadcastDestination = false;
        }
        if (!localDestination && !broadcastDestination) return null;

        int udpAt = ihl;
        int udpLen = u16(packet, udpAt + 4);
        if (u16(packet, udpAt) != 67 || u16(packet, udpAt + 2) != 68
                || udpLen < UDP_HEADER + OPTIONS_AT + 3 || udpAt + udpLen > total) return null;
        if (u16(packet, udpAt + 6) != 0 && checksum(packet, 12, packet, 16, packet, udpAt, udpLen) != 0) return null;

        int bootp = udpAt + UDP_HEADER;
        if ((packet[bootp] & 0xFF) != 2 || (packet[bootp + 1] & 0xFF) != 1
                || (packet[bootp + 2] & 0xFF) != 6 || i32(packet, bootp + 4) != xid) return null;
        for (int i = 0; i < 6; i++) if (packet[bootp + 28 + i] != mac[i]) return null;
        for (int i = 0; i < COOKIE.length; i++) if (packet[bootp + COOKIE_AT + i] != COOKIE[i]) return null;

        Options options = new Options();
        if (!parseOptions(packet, bootp + OPTIONS_AT, udpAt + udpLen, options, true)) return null;
        if ((options.overload & 1) != 0 && !parseOptions(packet, bootp + 108, bootp + 236, options, false)) return null;
        if ((options.overload & 2) != 0 && !parseOptions(packet, bootp + 44, bootp + 108, options, false)) return null;
        if (options.messageType != DHCP_ACK && !(offerAllowed && options.messageType == DHCP_OFFER)) return null;
        if (options.messageType == DHCP_ACK) {
            for (int i = 0; i < 4; i++) if (packet[bootp + 12 + i] != local[i]) return null;
            if (!ipv4(packet, bootp + 16).isBlank()) return null;
        }

        String source = ipv4(packet, 12);
        if (source.isBlank()) return null;
        String serverId = options.serverId == null ? "" : ipv4(options.serverId, 0);
        if (serverId.isBlank()) serverId = source;
        options.routes.sort(String::compareTo);
        return new DhcpServer(serverId, source, ipv4(packet, bootp + 16),
                options.subnet == null ? "" : ipv4(options.subnet, 0),
                options.gateway == null ? "" : ipv4(options.gateway, 0),
                List.copyOf(options.dns), options.domain, options.search, options.wpad,
                List.copyOf(options.routes), options.lease);
    }

    static boolean udpChecksumValid(byte[] packet, int length) {
        if (packet == null || length < 28 || length > packet.length) return false;
        int ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || ihl + 8 > length || packet[9] != 17) return false;
        int udpLen = u16(packet, ihl + 4);
        return udpLen >= 8 && ihl + udpLen <= length
                && (u16(packet, ihl + 6) == 0 || checksum(packet, 12, packet, 16, packet, ihl, udpLen) == 0);
    }

    static int checksum(byte[] source, byte[] destination, byte[] udp, int off, int len) {
        return checksum(source, 0, destination, 0, udp, off, len);
    }

    private static int checksum(byte[] source, int sourceAt, byte[] destination, int destinationAt,
                                byte[] udp, int off, int len) {
        long sum = words(source, sourceAt, 4) + words(destination, destinationAt, 4) + 17 + len + words(udp, off, len);
        while ((sum >>> 16) != 0) sum = (sum & 0xFFFF) + (sum >>> 16);
        return (int) (~sum) & 0xFFFF;
    }

    private static long words(byte[] bytes, int off, int len) {
        long sum = 0;
        int end = off + len;
        for (int i = off; i < end; i += 2) {
            int word = (bytes[i] & 0xFF) << 8;
            if (i + 1 < end) word |= bytes[i + 1] & 0xFF;
            sum += word;
        }
        return sum;
    }

    private static boolean parseOptions(byte[] packet, int start, int end, Options out, boolean allowOverload) {
        int i = start, count = 0;
        while (i < end && count++ < MAX_OPTIONS) {
            int code = packet[i++] & 0xFF;
            if (code == 0) continue;
            if (code == 255) return true;
            if (i >= end) return false;
            int len = packet[i++] & 0xFF;
            if (i + len > end) return false;
            if (code == 53 && len == 1 && out.messageType < 0) out.messageType = packet[i] & 0xFF;
            else if (code == 54 && len == 4 && out.serverId == null) out.serverId = Arrays.copyOfRange(packet, i, i + 4);
            else if (code == 1 && len == 4 && out.subnet == null) out.subnet = Arrays.copyOfRange(packet, i, i + 4);
            else if (code == 3 && len >= 4 && len % 4 == 0 && out.gateway == null)
                out.gateway = Arrays.copyOfRange(packet, i, i + 4);
            else if (code == 6 && len >= 4 && len % 4 == 0 && out.dns.isEmpty()) {
                for (int p = i; p + 4 <= i + len && out.dns.size() < MAX_DNS; p += 4) {
                    String address = ipv4(packet, p);
                    if (!address.isBlank() && !out.dns.contains(address)) out.dns.add(address);
                }
            } else if (code == 15 && len > 0 && out.domain.isEmpty()) out.domain = text(packet, i, len);
            else if (code == 119 && len > 0 && out.search.isEmpty()) out.search = Hex.hex(Arrays.copyOfRange(packet, i, i + len));
            else if ((code == 121 || code == 249) && len > 0 && out.routes.size() < 2) {
                String route = Hex.hex(Arrays.copyOfRange(packet, i, i + len));
                if (!out.routes.contains(route)) out.routes.add(route);
            } else if (code == 252 && len > 0 && out.wpad.isEmpty()) out.wpad = text(packet, i, len);
            else if (code == 51 && len == 4 && out.lease == 0) out.lease = u32(packet, i);
            else if (allowOverload && code == 52 && len == 1) out.overload = packet[i] & 3;
            i += len;
        }
        return false;
    }

    private static int score(DhcpServer server) {
        int score = server.serverId().isBlank() ? 0 : 1;
        if (!server.offeredIp().isBlank()) score++;
        if (!server.subnetMask().isBlank()) score++;
        if (!server.gateway().isBlank()) score++;
        if (!server.domain().isBlank()) score++;
        if (!server.search().isBlank()) score++;
        if (!server.wpad().isBlank()) score++;
        return score + server.dns().size() + server.routes().size() + (server.leaseSeconds() > 0 ? 1 : 0);
    }

    private static String safe(String value, int max) {
        if (value == null || value.isEmpty()) return "";
        return value.length() <= max ? value : value.substring(0, max);
    }

    private static boolean fingerprintDivergent(DhcpServer a, DhcpServer b) {
        return different(a.subnetMask(), b.subnetMask()) || different(a.gateway(), b.gateway())
                || different(a.domain(), b.domain()) || different(a.search(), b.search())
                || different(a.wpad(), b.wpad()) || !a.dns().equals(b.dns()) || !a.routes().equals(b.routes());
    }

    private static boolean different(String a, String b) {
        String first = a == null ? "" : a;
        String second = b == null ? "" : b;
        return !first.equals(second);
    }

    private static String text(byte[] bytes, int off, int len) {
        String value = new String(bytes, off, Math.min(len, 128), StandardCharsets.US_ASCII).trim();
        for (int i = 0; i < value.length(); i++) if (value.charAt(i) < 0x20 || value.charAt(i) > 0x7E) return "";
        return value;
    }

    private static byte[] ipv4Bytes(String value) {
        if (value == null) return null;
        try {
            InetAddress address = InetAddress.ofLiteral(value);
            return address instanceof Inet4Address ? address.getAddress() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static byte[] macBytes(String value) {
        if (value == null) return null;
        String[] parts = value.split("[:-]", -1);
        if (parts.length != 6) return null;
        byte[] out = new byte[6];
        try {
            for (int i = 0; i < out.length; i++) {
                if (parts[i].length() != 2) return null;
                out[i] = (byte) Integer.parseInt(parts[i], 16);
            }
            return out;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String ipv4(byte[] bytes, int off) {
        if (off < 0 || off + 4 > bytes.length) return "";
        if ((bytes[off] | bytes[off + 1] | bytes[off + 2] | bytes[off + 3]) == 0) return "";
        return (bytes[off] & 0xFF) + "." + (bytes[off + 1] & 0xFF) + "."
                + (bytes[off + 2] & 0xFF) + "." + (bytes[off + 3] & 0xFF);
    }

    private static int u16(byte[] bytes, int off) {
        return ((bytes[off] & 0xFF) << 8) | (bytes[off + 1] & 0xFF);
    }

    private static long u32(byte[] bytes, int off) {
        return i32(bytes, off) & 0xFFFFFFFFL;
    }

    private static int i32(byte[] bytes, int off) {
        return ((bytes[off] & 0xFF) << 24) | ((bytes[off + 1] & 0xFF) << 16)
                | ((bytes[off + 2] & 0xFF) << 8) | (bytes[off + 3] & 0xFF);
    }

    private static void put16(byte[] bytes, int off, int value) {
        bytes[off] = (byte) (value >>> 8);
        bytes[off + 1] = (byte) value;
    }

    private static void put32(byte[] bytes, int off, int value) {
        bytes[off] = (byte) (value >>> 24);
        bytes[off + 1] = (byte) (value >>> 16);
        bytes[off + 2] = (byte) (value >>> 8);
        bytes[off + 3] = (byte) value;
    }

    private static final class Options {
        int messageType = -1, overload;
        byte[] serverId, subnet, gateway;
        final List<String> dns = new ArrayList<>();
        final List<String> routes = new ArrayList<>();
        String domain = "", search = "", wpad = "";
        long lease;
    }
}
