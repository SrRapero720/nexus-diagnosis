package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.LanAnomalies.DhcpScan;
import mx.nexus.diagnosis.data.LanAnomalies.DhcpServer;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.nativebridge.DhcpRaw;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.support.Hex;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

import static mx.nexus.diagnosis.config.NexusConfig.Deep.DHCP_RETRY_MAX;
import static mx.nexus.diagnosis.config.NexusConfig.Deep.DHCP_RETRY_MIN;
import static mx.nexus.diagnosis.config.NexusConfig.Deep.DHCP_WINDOW_MAX;
import static mx.nexus.diagnosis.config.NexusConfig.Deep.DHCP_WINDOW_MIN;

/** Códec DHCPv4 acotado para la sonda LAN: construye DHCPINFORM sobre UDP crudo, valida respuestas IPv4 completas y agrega como máximo ocho servidores por server identifier (o IP origen si falta la opción 54). */
public final class DhcpProbe {
    // BOOTP TIENE CAMPOS FIJOS: op@0, htype@1, hlen@2, xid@4, ciaddr@12, yiaddr@16, chaddr@28, sname@44 (64 B),
    // file@108 (128 B) Y LA COOKIE MAGICA 99.130.83.99 @236, TRAS LA CUAL EMPIEZAN LAS OPCIONES DHCP (@240)
    private static final int DHCP_BYTES = 300, UDP_HEADER = 8, COOKIE_AT = 236, OPTIONS_AT = 240;
    private static final int DHCP_OFFER = 2, DHCP_ACK = 5, MAX_SERVERS = 8, MAX_DNS = 4, MAX_OPTIONS = 128;
    private static final byte[] COOKIE = {99, (byte) 130, 83, 99};
    // OPCIONES PEDIDAS (55): MASCARA, ROUTER, DNS, DOMINIO, MTU, SERVIDOR, BUSQUEDA DNS, RUTAS SIN CLASE (121 Y LA 249
    // DE MICROSOFT) Y WPAD (252)
    private static final byte[] REQUESTED = {1, 3, 6, 15, 26, 54, 119, 121, (byte) 249, (byte) 252};

    private static final int IF_TYPE_LOOPBACK = 24, IF_TYPE_TUNNEL = 131;
    private static final SecureRandom RANDOM = new SecureRandom();

    private DhcpProbe() {}

    /**
     * Audita el adaptador cuyo GUID e IPv4 coinciden con la misma interfaz activa y requiere elevación.
     * Acota la observación al plazo en milisegundos, aun si no llega ninguna respuesta.
     */
    public static DhcpScan audit(String ifGuid, Ip localV4, int windowMs, int retryMs) {
        if (windowMs < DHCP_WINDOW_MIN || windowMs > DHCP_WINDOW_MAX || retryMs < DHCP_RETRY_MIN || retryMs > DHCP_RETRY_MAX
                || retryMs >= windowMs)
            throw new IllegalArgumentException("invalid DHCP observation timing");
        if (!Privilege.elevated()) return failed("La sonda DHCP raw requiere elevacion");
        if (!DhcpRaw.available()) return failed("Winsock raw no esta disponible");
        Adapter adapter = target(ifGuid, localV4);
        if (adapter == null) return failed("GUID o IPv4 no corresponden a un adaptador activo");
        int xid = RANDOM.nextInt();
        byte[] request;
        try {
            request = inform(localV4, adapter.mac(), xid);
        } catch (IllegalArgumentException e) {
            return failed(e.getMessage());
        }
        Collector collector = collector(xid, adapter.mac(), localV4);
        DhcpRaw.Exchange exchange = DhcpRaw.exchange(localV4, request, windowMs, retryMs, packet -> collector.accept(packet, packet.length));
        DhcpScan result = collector.result();
        // UN FALLO A MITAD DE LA VENTANA CONSERVA LAS RESPUESTAS QUE YA LLEGARON
        return exchange.failure() == null ? result
                : new DhcpScan(result.at(), exchange.attempted(), exchange.failure(), result.identityConflict(), result.servers());
    }

    // ADAPTADOR ACTIVO, NO LOOPBACK NI TUNEL, CON ESE GUID, ESA IPV4 ASIGNADA Y UNA MAC UNICAST
    private static Adapter target(String guid, Ip localV4) {
        if (guid == null || localV4 == null) return null;
        // LA SONDA SOLO PARTE DE UNA IPV4 DE LEASE REAL: NUNCA 0.0.0.0, LOOPBACK, APIPA NI MULTICAST
        Ip.Scope scope = localV4.scope();
        if (localV4.v6() || scope == Ip.Scope.UNSPECIFIED || scope == Ip.Scope.LOOPBACK || scope == Ip.Scope.LINK
                || scope == Ip.Scope.MULTICAST) return null;
        for (Adapter adapter: Iphlp.adapters()) {
            if (!adapter.up() || adapter.ifType() == IF_TYPE_LOOPBACK || adapter.ifType() == IF_TYPE_TUNNEL
                    || adapter.guid() == null || !adapter.guid().equalsIgnoreCase(guid)) continue;
            if (adapter.unicastV4().stream().anyMatch(address -> localV4.equals(address.ip()))
                    && adapter.mac() != null && adapter.mac().unicast()) return adapter;
        }
        return null;
    }

    private static DhcpScan failed(String reason) {
        return new DhcpScan(System.currentTimeMillis(), false, reason == null ? "Fallo DHCP" : reason, false, List.of());
    }

    /** Construye UDP 68 a 67 con un DHCPINFORM de 300 bytes, la IPv4 debe estar asignada al adaptador real. */
    public static byte[] inform(Ip localV4, Mac mac, int xid) {
        if (localV4 == null || localV4.v6() || mac == null) throw new IllegalArgumentException("IPv4 o MAC invalida");
        byte[] local = localV4.bytes(), hardware = mac.bytes();

        byte[] udp = new byte[UDP_HEADER + DHCP_BYTES];
        put16(udp, 0, 68);
        put16(udp, 2, 67);
        put16(udp, 4, udp.length);
        // op 1 = PETICION, ETHERNET (1) CON MAC DE 6 BYTES; ciaddr ES NUESTRA IPV4 PORQUE INFORM NO PIDE DIRECCION
        int bootp = UDP_HEADER;
        udp[bootp] = 1;
        udp[bootp + 1] = 1;
        udp[bootp + 2] = 6;
        put32(udp, bootp + 4, xid);
        System.arraycopy(local, 0, udp, bootp + 12, 4);
        System.arraycopy(hardware, 0, udp, bootp + 28, 6);
        System.arraycopy(COOKIE, 0, udp, bootp + COOKIE_AT, COOKIE.length);

        // CADA OPCION ES CODIGO-LONGITUD-VALOR: 53 TIPO DE MENSAJE (8 = INFORM), 55 LISTA DE OPCIONES PEDIDAS,
        // 57 TAMAÑO MAXIMO DE RESPUESTA ACEPTADO (1472 = MTU 1500 MENOS CABECERAS IP Y UDP) Y 255 FIN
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

        // EL INFORM VA A LA DIFUSION LIMITADA: CUALQUIER SERVIDOR DHCP DEL ENLACE PUEDE RESPONDER
        byte[] broadcast = Ip.BROADCAST.bytes();
        int checksum = checksum(local, broadcast, udp, 0, udp.length);
        put16(udp, 6, checksum == 0 ? 0xFFFF : checksum);
        return udp;
    }

    /** Crea el agregador estricto de respuestas para una transacción y una MAC concretas. */
    public static Collector collector(int xid, Mac mac, Ip localV4) {
        if (localV4 == null || localV4.v6() || mac == null) throw new IllegalArgumentException("IPv4 o MAC invalida");
        return new Collector(xid, mac.bytes(), localV4.bytes());
    }

    /** Indica si dos respuestas conocidas difieren en máscara, puerta de enlace o lista ordenada de DNS. */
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

    /** Agregador incremental que descarta tráfico ajeno y nunca conserva más de ocho identidades DHCP. */
    public static final class Collector {
        private final int xid;
        private final byte[] mac, local;
        private final long at = System.currentTimeMillis();
        private final Map<Ip, DhcpServer> servers = new LinkedHashMap<>();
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
            Ip key = server.serverId() != null ? server.serverId() : server.source();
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

        // LA OPCION 52 (OVERLOAD) PERMITE AL SERVIDOR SEGUIR LAS OPCIONES DENTRO DE LOS CAMPOS file (BIT 1) Y sname
        // (BIT 2) CUANDO NO CABEN; ESOS CAMPOS SE LEEN DESPUES, EN ESE ORDEN, COMO MARCA EL RFC 2131
        Options options = new Options();
        if (!parseOptions(packet, bootp + OPTIONS_AT, udpAt + udpLen, options, true)) return null;
        if ((options.overload & 1) != 0 && !parseOptions(packet, bootp + 108, bootp + 236, options, false)) return null;
        if ((options.overload & 2) != 0 && !parseOptions(packet, bootp + 44, bootp + 108, options, false)) return null;
        if (options.messageType != DHCP_ACK && !(offerAllowed && options.messageType == DHCP_OFFER)) return null;
        if (options.messageType == DHCP_ACK) {
            for (int i = 0; i < 4; i++) if (packet[bootp + 12 + i] != local[i]) return null;
            if (ipv4(packet, bootp + 16) != null) return null;
        }

        Ip source = ipv4(packet, 12);
        if (source == null) return null;
        Ip serverId = options.serverId == null ? null : ipv4(options.serverId, 0);
        if (serverId == null) serverId = source;
        options.routes.sort(String::compareTo);
        return new DhcpServer(serverId, source, ipv4(packet, bootp + 16),
                options.subnet == null ? null : ipv4(options.subnet, 0),
                options.gateway == null ? null : ipv4(options.gateway, 0),
                List.copyOf(options.dns), options.domain, options.search, options.wpad,
                List.copyOf(options.routes), options.lease);
    }

    static int checksum(byte[] source, byte[] destination, byte[] udp, int off, int len) {
        return checksum(source, 0, destination, 0, udp, off, len);
    }

    // SUMA DE COMPROBACION UDP: SUMA EN COMPLEMENTO A UNO DE PALABRAS DE 16 BITS SOBRE UNA PSEUDO-CABECERA (ORIGEN,
    // DESTINO, PROTOCOLO 17 Y LONGITUD) MAS EL DATAGRAMA; LOS ACARREOS SE VUELVEN A SUMAR Y EL RESULTADO SE INVIERTE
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

    // RECORRE CODIGO-LONGITUD-VALOR: 0 ES RELLENO SIN LONGITUD Y 255 CIERRA LA LISTA; SE CONSERVA SOLO LA PRIMERA
    // APARICION DE CADA OPCION Y UNA LONGITUD QUE SE SALE DEL CAMPO INVALIDA TODA LA RESPUESTA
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
            else if (code == 54 && len == 4 && out.serverId == null)
                out.serverId = Arrays.copyOfRange(packet, i, i + 4);
            else if (code == 1 && len == 4 && out.subnet == null) out.subnet = Arrays.copyOfRange(packet, i, i + 4);
            else if (code == 3 && len >= 4 && len % 4 == 0 && out.gateway == null)
                out.gateway = Arrays.copyOfRange(packet, i, i + 4);
            else if (code == 6 && len >= 4 && len % 4 == 0 && out.dns.isEmpty()) {
                for (int p = i; p + 4 <= i + len && out.dns.size() < MAX_DNS; p += 4) {
                    Ip address = ipv4(packet, p);
                    if (address != null && !out.dns.contains(address)) out.dns.add(address);
                }
            } else if (code == 15 && len > 0 && out.domain.isEmpty()) out.domain = text(packet, i, len);
            else if (code == 119 && len > 0 && out.search.isEmpty())
                out.search = Hex.hex(Arrays.copyOfRange(packet, i, i + len));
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
        int score = server.serverId() == null ? 0 : 1;
        if (server.offeredIp() != null) score++;
        if (server.subnetMask() != null) score++;
        if (server.gateway() != null) score++;
        if (!server.domain().isBlank()) score++;
        if (!server.search().isBlank()) score++;
        if (!server.wpad().isBlank()) score++;
        return score + server.dns().size() + server.routes().size() + (server.leaseSeconds() > 0 ? 1 : 0);
    }

    private static boolean fingerprintDivergent(DhcpServer a, DhcpServer b) {
        return !Objects.equals(a.subnetMask(), b.subnetMask()) || !Objects.equals(a.gateway(), b.gateway())
                || !Objects.equals(a.domain(), b.domain()) || !Objects.equals(a.search(), b.search())
                || !Objects.equals(a.wpad(), b.wpad()) || !a.dns().equals(b.dns()) || !a.routes().equals(b.routes());
    }

    private static String text(byte[] bytes, int off, int len) {
        String value = new String(bytes, off, Math.min(len, 128), StandardCharsets.US_ASCII).trim();
        for (int i = 0; i < value.length(); i++) if (value.charAt(i) < 0x20 || value.charAt(i) > 0x7E) return "";
        return value;
    }

    // IPV4 DE 4 BYTES DEL PAQUETE; 0.0.0.0 SIGNIFICA "SIN VALOR" EN BOOTP Y SE DEVUELVE COMO null
    private static Ip ipv4(byte[] bytes, int off) {
        if (off < 0 || off + 4 > bytes.length) return null;
        Ip ip = Ip.of(Arrays.copyOfRange(bytes, off, off + 4));
        return ip.scope() == Ip.Scope.UNSPECIFIED ? null : ip;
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
        final List<Ip> dns = new ArrayList<>();
        final List<String> routes = new ArrayList<>();
        String domain = "", search = "", wpad = "";
        long lease;
    }
}
