package com.nexus.diagnosis.win;

import static com.nexus.diagnosis.config.Timing.DHCP_WINDOW;
import static com.nexus.diagnosis.config.Timing.DHCP_RETRY;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.util.List;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.data.LanAnomalies.DhcpScan;
import com.nexus.diagnosis.net.DhcpProbe;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED;

/**
 * Sonda DHCPv4 elevada sobre Winsock raw. Valida GUID e IPv4 contra el adaptador real, escucha con SIO_RCVALL
 * y emite dos DHCPINFORM acotados sin enlazar ni desplazar al servicio DHCP de Windows de UDP/68.
 */
@SuppressWarnings("restricted")
public final class DhcpRaw {
    private static final Marker IT = MarkerManager.getMarker(DhcpRaw.class.getSimpleName());
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int AF_INET = 2, SOCK_RAW = 3, IPPROTO_IP = 0, IPPROTO_UDP = 17;
    private static final int SOL_SOCKET = 0xFFFF, SO_BROADCAST = 0x0020, SO_SNDTIMEO = 0x1005, SO_RCVTIMEO = 0x1006;
    private static final int SIO_RCVALL = (int) 0x98000001L, RCVALL_OFF = 0, RCVALL_IPLEVEL = 3;
    private static final int SOCKET_ERROR = -1, WSAETIMEDOUT = 10060, WSAEWOULDBLOCK = 10035, WSAEINTR = 10004;
    private static final long INVALID_SOCKET = -1L;
    private static final int RECEIVE_MS = 180, PACKET_CAP = 50_000, IF_TYPE_LOOPBACK = 24, IF_TYPE_TUNNEL = 131;

    /** Descriptores FFM puros para el registro anticipado de native-image. */
    public static final class Desc {
        public static final FunctionDescriptor STARTUP = FunctionDescriptor.of(JAVA_INT, JAVA_SHORT, ADDRESS);
        public static final FunctionDescriptor CLEANUP = FunctionDescriptor.of(JAVA_INT);
        public static final FunctionDescriptor SOCKET = FunctionDescriptor.of(JAVA_LONG, JAVA_INT, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, JAVA_LONG);
        public static final FunctionDescriptor BIND = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor SET_OPT = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor IOCTL = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT,
                ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor SEND_TO = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT,
                JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor RECV = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor LAST_ERROR = FunctionDescriptor.of(JAVA_INT);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle STARTUP, CLEANUP, SOCKET, CLOSE, BIND, SET_OPT, IOCTL, SEND_TO, RECV, LAST_ERROR;

    static {
        MethodHandle startup = null, cleanup = null, socket = null, close = null, bind = null, setOpt = null;
        MethodHandle ioctl = null, sendTo = null, recv = null, lastError = null;
        try {
            SymbolLookup ws = SymbolLookup.libraryLookup("ws2_32.dll", Arena.global());
            startup = LINKER.downcallHandle(ws.findOrThrow("WSAStartup"), Desc.STARTUP);
            cleanup = LINKER.downcallHandle(ws.findOrThrow("WSACleanup"), Desc.CLEANUP);
            socket = LINKER.downcallHandle(ws.findOrThrow("socket"), Desc.SOCKET);
            close = LINKER.downcallHandle(ws.findOrThrow("closesocket"), Desc.CLOSE);
            bind = LINKER.downcallHandle(ws.findOrThrow("bind"), Desc.BIND);
            setOpt = LINKER.downcallHandle(ws.findOrThrow("setsockopt"), Desc.SET_OPT);
            ioctl = LINKER.downcallHandle(ws.findOrThrow("WSAIoctl"), Desc.IOCTL);
            sendTo = LINKER.downcallHandle(ws.findOrThrow("sendto"), Desc.SEND_TO);
            recv = LINKER.downcallHandle(ws.findOrThrow("recv"), Desc.RECV);
            lastError = LINKER.downcallHandle(ws.findOrThrow("WSAGetLastError"), Desc.LAST_ERROR);
            LOGGER.info(IT, "Native DHCP raw path bound (SIO_RCVALL + DHCPINFORM)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native DHCP raw path unavailable: {}", t.toString());
        }
        STARTUP = startup;
        CLEANUP = cleanup;
        SOCKET = socket;
        CLOSE = close;
        BIND = bind;
        SET_OPT = setOpt;
        IOCTL = ioctl;
        SEND_TO = sendTo;
        RECV = recv;
        LAST_ERROR = lastError;
    }

    private DhcpRaw() {}

    /** Indica si todos los simbolos Winsock requeridos quedaron enlazados. */
    public static boolean available() {
        return STARTUP != null && CLEANUP != null && SOCKET != null && CLOSE != null && BIND != null
                && SET_OPT != null && IOCTL != null && SEND_TO != null && RECV != null && LAST_ERROR != null;
    }

    /**
     * Audita el adaptador identificado por GUID e IPv4. Ambos deben coincidir con la misma interfaz activa; la
     * operacion exige elevacion y termina en menos de cinco segundos aun si no llega ninguna respuesta.
     */
    public static DhcpScan audit(String ifGuid, String localV4, int windowMs, int retryMs) {
        if (windowMs != DHCP_WINDOW.clamp(windowMs) || retryMs != DHCP_RETRY.clamp(retryMs) || retryMs >= windowMs)
            throw new IllegalArgumentException("invalid DHCP observation timing");
        long startedAt = System.nanoTime(), deadline = startedAt + windowMs * 1_000_000L;
        if (!Privilege.elevated()) return failed(false, "La sonda DHCP raw requiere elevacion");
        if (!available()) return failed(false, "Winsock raw no esta disponible");
        IphlpAdapter adapter = target(ifGuid, localV4);
        if (adapter == null) return failed(false, "GUID o IPv4 no corresponden a un adaptador activo");

        int xid = RANDOM.nextInt();
        byte[] request;
        try {
            request = DhcpProbe.inform(localV4, adapter.mac(), xid);
        } catch (IllegalArgumentException e) {
            return failed(false, e.getMessage());
        }
        DhcpProbe.Collector collector = DhcpProbe.collector(xid, adapter.mac(), localV4);

        Arena arena = Arena.ofConfined();
        long receiveSocket = INVALID_SOCKET, sendSocket = INVALID_SOCKET;
        boolean startupDone = false, captureOn = false, attempted = false;
        try {
            MemorySegment wsaData = arena.allocate(512, 8);
            int rc = (int) STARTUP.invokeExact((short) 0x0202, wsaData);
            if (rc != 0) return failed(false, "WSAStartup fallo con " + rc);
            startupDone = true;

            receiveSocket = (long) SOCKET.invokeExact(AF_INET, SOCK_RAW, IPPROTO_IP);
            if (receiveSocket == INVALID_SOCKET) return failed(false, error("socket de captura"));
            MemorySegment local = sockaddr(arena, localV4);
            if ((int) BIND.invokeExact(receiveSocket, local, 16) == SOCKET_ERROR)
                return failed(false, error("bind de captura"));
            MemorySegment timeout = arena.allocate(JAVA_INT);
            timeout.set(JAVA_INT, 0, RECEIVE_MS);
            if ((int) SET_OPT.invokeExact(receiveSocket, SOL_SOCKET, SO_RCVTIMEO, timeout, 4) == SOCKET_ERROR)
                return failed(false, error("timeout de captura"));

            MemorySegment mode = arena.allocate(JAVA_INT), returned = arena.allocate(JAVA_INT);
            mode.set(JAVA_INT, 0, RCVALL_IPLEVEL);
            if ((int) IOCTL.invokeExact(receiveSocket, SIO_RCVALL, mode, 4, MemorySegment.NULL, 0,
                    returned, MemorySegment.NULL, MemorySegment.NULL) == SOCKET_ERROR)
                return failed(false, error("SIO_RCVALL"));
            captureOn = true;

            sendSocket = (long) SOCKET.invokeExact(AF_INET, SOCK_RAW, IPPROTO_UDP);
            if (sendSocket == INVALID_SOCKET) return failed(true, error("socket de envio"));
            if ((int) BIND.invokeExact(sendSocket, local, 16) == SOCKET_ERROR)
                return failed(true, error("bind de envio"));
            MemorySegment enabled = arena.allocate(JAVA_INT);
            enabled.set(JAVA_INT, 0, 1);
            if ((int) SET_OPT.invokeExact(sendSocket, SOL_SOCKET, SO_BROADCAST, enabled, 4) == SOCKET_ERROR)
                return failed(true, error("SO_BROADCAST"));
            if ((int) SET_OPT.invokeExact(sendSocket, SOL_SOCKET, SO_SNDTIMEO, timeout, 4) == SOCKET_ERROR)
                return failed(true, error("timeout de envio"));

            MemorySegment destination = sockaddr(arena, "255.255.255.255");
            MemorySegment wire = arena.allocate(request.length, 1);
            for (int i = 0; i < request.length; i++) wire.set(JAVA_BYTE, i, request[i]);
            attempted = true;
            if ((int) SEND_TO.invokeExact(sendSocket, wire, request.length, 0, destination, 16) != request.length)
                return failed(true, error("primer DHCPINFORM"));

            long retryAt = System.nanoTime() + retryMs * 1_000_000L;
            boolean retried = false;
            int packets = 0;
            MemorySegment buffer = arena.allocate(65_535, 1);
            while (System.nanoTime() < deadline) {
                if (!retried && System.nanoTime() >= retryAt) {
                    retried = true;
                    if ((int) SEND_TO.invokeExact(sendSocket, wire, request.length, 0, destination, 16) != request.length)
                        return withServers(collector, "El segundo DHCPINFORM fallo: " + error("sendto"));
                }
                int read = (int) RECV.invokeExact(receiveSocket, buffer, 65_535, 0);
                if (read == SOCKET_ERROR) {
                    int code = lastError();
                    if (code == WSAETIMEDOUT || code == WSAEWOULDBLOCK || code == WSAEINTR) continue;
                    return withServers(collector, "recv fallo con Winsock " + code);
                }
                if (++packets > PACKET_CAP) return withServers(collector, "Captura DHCP saturada");
                if (!dhcpCandidate(buffer, read)) continue;
                collector.accept(buffer.asSlice(0, read).toArray(JAVA_BYTE), read);
            }
            return collector.result();
        } catch (Throwable t) {
            LOGGER.warn(IT, "DHCP raw audit failed", t);
            return withServers(collector, "Fallo nativo DHCP: " + t.getClass().getSimpleName());
        } finally {
            if (captureOn && receiveSocket != INVALID_SOCKET) {
                try {
                    MemorySegment mode = arena.allocate(JAVA_INT), returned = arena.allocate(JAVA_INT);
                    mode.set(JAVA_INT, 0, RCVALL_OFF);
                    int ignored = (int) IOCTL.invokeExact(receiveSocket, SIO_RCVALL, mode, 4, MemorySegment.NULL, 0,
                            returned, MemorySegment.NULL, MemorySegment.NULL);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "Could not disable SIO_RCVALL", t);
                }
            }
            close(sendSocket);
            close(receiveSocket);
            if (startupDone) {
                try {
                    int ignored = (int) CLEANUP.invokeExact();
                } catch (Throwable t) {
                    LOGGER.debug(IT, "WSACleanup failed", t);
                }
            }
            arena.close();
            if (attempted && System.nanoTime() - startedAt > (windowMs + 1000L) * 1_000_000L)
                LOGGER.warn(IT, "DHCP raw audit exceeded its absolute five-second contract");
        }
    }

    private static IphlpAdapter target(String guid, String localV4) {
        if (guid == null || localV4 == null) return null;
        InetAddress parsed;
        try {
            parsed = InetAddress.ofLiteral(localV4);
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (!(parsed instanceof Inet4Address) || parsed.isAnyLocalAddress() || parsed.isLoopbackAddress()
                || parsed.isLinkLocalAddress() || parsed.isMulticastAddress()) return null;
        for (IphlpAdapter adapter: Iphlp.adapters()) {
            if (!adapter.up() || adapter.ifType() == IF_TYPE_LOOPBACK || adapter.ifType() == IF_TYPE_TUNNEL
                    || adapter.guid() == null || !adapter.guid().equalsIgnoreCase(guid)) continue;
            boolean owns = false;
            for (IphlpUnicast address: adapter.unicastV4()) if (localV4.equals(address.ip())) { owns = true; break; }
            if (owns && validMac(adapter.mac())) return adapter;
        }
        return null;
    }

    private static boolean validMac(String value) {
        if (value == null) return false;
        String[] parts = value.split("[:-]", -1);
        if (parts.length != 6) return false;
        try {
            int nonzero = 0, first = -1;
            for (int i = 0; i < parts.length; i++) {
                String part = parts[i];
                if (part.length() != 2) return false;
                int octet = Integer.parseInt(part, 16);
                if (i == 0) first = octet;
                nonzero |= octet;
            }
            return nonzero != 0 && (first & 1) == 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static MemorySegment sockaddr(Arena arena, String ipv4) {
        byte[] address = InetAddress.ofLiteral(ipv4).getAddress();
        MemorySegment socketAddress = arena.allocate(16, 4);
        socketAddress.fill((byte) 0);
        socketAddress.set(JAVA_SHORT_UNALIGNED, 0, (short) AF_INET);
        for (int i = 0; i < 4; i++) socketAddress.set(JAVA_BYTE, 4 + i, address[i]);
        return socketAddress;
    }

    private static boolean dhcpCandidate(MemorySegment packet, int length) {
        if (length < 28 || (packet.get(JAVA_BYTE, 0) & 0xF0) != 0x40 || packet.get(JAVA_BYTE, 9) != 17) return false;
        int ihl = (packet.get(JAVA_BYTE, 0) & 0x0F) * 4;
        if (ihl < 20 || ihl + 8 > length) return false;
        int source = ((packet.get(JAVA_BYTE, ihl) & 0xFF) << 8) | (packet.get(JAVA_BYTE, ihl + 1) & 0xFF);
        int destination = ((packet.get(JAVA_BYTE, ihl + 2) & 0xFF) << 8) | (packet.get(JAVA_BYTE, ihl + 3) & 0xFF);
        return source == 67 && destination == 68;
    }

    private static DhcpScan failed(boolean attempted, String reason) {
        return new DhcpScan(System.currentTimeMillis(), attempted,
                reason == null ? "Fallo DHCP" : reason, false, List.of());
    }

    private static DhcpScan withServers(DhcpProbe.Collector collector, String reason) {
        DhcpScan result = collector.result();
        return new DhcpScan(result.at(), true, reason, result.identityConflict(), result.servers());
    }

    private static String error(String operation) {
        return operation + " fallo con Winsock " + lastError();
    }

    private static int lastError() {
        if (LAST_ERROR == null) return -1;
        try {
            return (int) LAST_ERROR.invokeExact();
        } catch (Throwable t) {
            return -1;
        }
    }

    private static void close(long socket) {
        if (socket == INVALID_SOCKET || CLOSE == null) return;
        try {
            int ignored = (int) CLOSE.invokeExact(socket);
        } catch (Throwable t) {
            LOGGER.debug(IT, "closesocket failed", t);
        }
    }
}
