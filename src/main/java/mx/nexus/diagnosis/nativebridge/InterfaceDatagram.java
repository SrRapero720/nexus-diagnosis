package mx.nexus.diagnosis.nativebridge;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteOrder;

import static java.lang.foreign.ValueLayout.*;

/** UDP no bloqueante con origen e interfaz explícitos, no cambia rutas ni requiere elevación. */
@SuppressWarnings("restricted")
public final class InterfaceDatagram implements AutoCloseable {
    private static final int AF_INET = 2, AF_INET6 = 23, SOCK_DGRAM = 2, IPPROTO_UDP = 17;
    // IP_UNICAST_IF E IPV6_UNICAST_IF (31) FIJAN LA INTERFAZ DE SALIDA; IP_TTL E IPV6_UNICAST_HOPS COMPARTEN EL VALOR 4:
    // SALTOS QUE EL PAQUETE PUEDE DAR ANTES DE QUE UN ROUTER LO DESCARTE Y RESPONDA CON ICMP TIME EXCEEDED
    private static final int IPPROTO_IP = 0, IPPROTO_IPV6 = 41, UNICAST_IF = 31, HOP_LIMIT = 4;
    private static final int SOL_SOCKET = 0xFFFF, SO_BROADCAST = 0x20;
    private static final int FIONBIO = (int) 0x8004667EL, WSAEWOULDBLOCK = 10035;
    /** Descriptores FFM puros de Winsock para ForeignFeature. */
    public static final class Desc {
        public static final FunctionDescriptor IOCTL = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor SOCKNAME = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, ADDRESS);
        private Desc() {}
    }
    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup WS = SymbolLookup.libraryLookup("ws2_32.dll", Arena.global());
    private static final MethodHandle STARTUP = LINKER.downcallHandle(WS.findOrThrow("WSAStartup"), DhcpRaw.Desc.STARTUP);
    private static final MethodHandle CLEANUP = LINKER.downcallHandle(WS.findOrThrow("WSACleanup"), DhcpRaw.Desc.CLEANUP);
    private static final MethodHandle SOCKET = LINKER.downcallHandle(WS.findOrThrow("socket"), DhcpRaw.Desc.SOCKET, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle CLOSE = LINKER.downcallHandle(WS.findOrThrow("closesocket"), DhcpRaw.Desc.CLOSE);
    private static final MethodHandle BIND = LINKER.downcallHandle(WS.findOrThrow("bind"), DhcpRaw.Desc.BIND, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle CONNECT = LINKER.downcallHandle(WS.findOrThrow("connect"), DhcpRaw.Desc.BIND, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle SET_OPT = LINKER.downcallHandle(WS.findOrThrow("setsockopt"), DhcpRaw.Desc.SET_OPT, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle NONBLOCK = LINKER.downcallHandle(WS.findOrThrow("ioctlsocket"), Desc.IOCTL, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle SEND = LINKER.downcallHandle(WS.findOrThrow("send"), DhcpRaw.Desc.RECV, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle RECV = LINKER.downcallHandle(WS.findOrThrow("recv"), DhcpRaw.Desc.RECV, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle SOCKNAME = LINKER.downcallHandle(WS.findOrThrow("getsockname"), Desc.SOCKNAME, DhcpRaw.Desc.CAPTURE);
    private final Arena arena = Arena.ofShared();
    private final MemorySegment buffer = arena.allocate(8192);
    private final MemorySegment state = arena.allocate(DhcpRaw.Desc.STATE);
    private long socket = -1;
    private boolean started, closed;
    private boolean ipv6;

    /** Fallo Winsock con el código nativo de la operación. */
    public static final class Failure extends IOException {
        private final int code;
        /** Crea el fallo con la operación y el código Winsock. */
        public Failure(String operation, int code) { super(operation + ": " + code); this.code = code; }
        /** Devuelve el código Winsock. */
        public int code() { return code; }
    }

    /** Crea un datagrama UDP no bloqueante por la interfaz y el origen dados. */
    public InterfaceDatagram(int ifIndex, InetAddress source, InetSocketAddress destination) throws IOException {
        this(ifIndex, source, destination, false);
    }

    /** Crea el datagrama UDP, con difusión opcional. */
    public InterfaceDatagram(int ifIndex, InetAddress source, InetSocketAddress destination, boolean broadcast) throws IOException {
        try {
            boolean v6 = source instanceof Inet6Address;
            ipv6 = v6;
            if (ifIndex <= 0 || v6 != (destination.getAddress() instanceof Inet6Address))
                throw new IOException("Invalid interface or datagram address family");
            int status = (int) STARTUP.invokeExact((short) 0x0202, arena.allocate(408));
            if (status != 0) throw new IOException("WSAStartup: " + status);
            started = true;
            socket = (long) SOCKET.invokeExact(state, v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (socket == -1) throw error("socket");
            MemorySegment option = arena.allocate(JAVA_INT);
            // IPV4 ESPERA EL INDICE EN ORDEN DE RED; IPV6 LO ESPERA EN ORDEN DEL HOST.
            option.set(JAVA_INT.withOrder(v6 ? ByteOrder.nativeOrder() : ByteOrder.BIG_ENDIAN), 0, ifIndex);
            if ((int) SET_OPT.invokeExact(state, socket, v6 ? IPPROTO_IPV6 : IPPROTO_IP, UNICAST_IF, option, 4) != 0)
                throw error("UNICAST_IF");
            if (broadcast) {
                if (v6) throw new IOException("IPv6 does not support broadcast");
                option.set(JAVA_INT, 0, 1);
                if ((int) SET_OPT.invokeExact(state, socket, SOL_SOCKET, SO_BROADCAST, option, 4) != 0) throw error("SO_BROADCAST");
            }
            MemorySegment local = address(source, 0), remote = address(destination.getAddress(), destination.getPort());
            if ((int) BIND.invokeExact(state, socket, local, (int) local.byteSize()) != 0) throw error("bind");
            if ((int) CONNECT.invokeExact(state, socket, remote, (int) remote.byteSize()) != 0) throw error("connect");
            option.set(JAVA_INT, 0, 1);
            if ((int) NONBLOCK.invokeExact(state, socket, FIONBIO, option) != 0) throw error("FIONBIO");
        } catch (Throwable failure) {
            close();
            if (failure instanceof IOException io) throw io;
            throw new IOException("Unable to open interface datagram", failure);
        }
    }

    /** Envía el paquete por el socket y falla si está cerrado o excede el búfer. */
    public synchronized void send(byte[] packet) throws IOException {
        if (closed || packet.length > buffer.byteSize()) throw new IOException("Datagram closed or oversized");
        MemorySegment.copy(packet, 0, buffer, JAVA_BYTE, 0, packet.length);
        try {
            if ((int) SEND.invokeExact(state, socket, buffer, packet.length, 0) != packet.length) throw error("send");
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("Datagram send failed", failure);
        }
    }

    /** Lee un datagrama pendiente o devuelve {@code null} si no hay datos. */
    public synchronized byte[] receive() throws IOException {
        if (closed) throw new IOException("Datagram closed");
        try {
            int count = (int) RECV.invokeExact(state, socket, buffer, (int) buffer.byteSize(), 0);
            if (count < 0) {
                int status = (int) DhcpRaw.Desc.ERROR.get(state, 0L);
                if (status == WSAEWOULDBLOCK) return null;
                throw new Failure("recv", status);
            }
            return buffer.asSlice(0, count).toArray(JAVA_BYTE);
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("Datagram receive failed", failure);
        }
    }

    /** Devuelve el puerto UDP de origen asignado, leído con getsockname. */
    public synchronized int localPort() throws IOException {
        try {
            MemorySegment address = arena.allocate(28, 4), length = arena.allocate(JAVA_INT);
            length.set(JAVA_INT, 0, 28);
            if ((int) SOCKNAME.invokeExact(state, socket, address, length) != 0) throw error("getsockname");
            return address.get(JAVA_SHORT.withOrder(ByteOrder.BIG_ENDIAN), 2) & 0xFFFF;
        } catch (IOException failure) { throw failure; }
        catch (Throwable failure) { throw new IOException("Unable to inspect UDP source port", failure); }
    }

    /** Fija el límite de saltos del socket, entre 1 y 255. */
    public synchronized void hopLimit(int value) throws IOException {
        if (closed || value < 1 || value > 255) throw new IOException("Invalid hop limit or closed socket");
        try {
            MemorySegment option = arena.allocate(JAVA_INT);
            option.set(JAVA_INT, 0, value);
            if ((int) SET_OPT.invokeExact(state, socket, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, HOP_LIMIT, option, 4) != 0)
                throw error("HOP_LIMIT");
        } catch (IOException failure) { throw failure; }
        catch (Throwable failure) { throw new IOException("Unable to set UDP hop limit", failure); }
    }

    // SOCKADDR_IN (16 B: FAMILIA @0, PUERTO EN ORDEN DE RED @2, IPV4 @4) O SOCKADDR_IN6 (28 B: IPV6 @8 Y EL INDICE DE
    // INTERFAZ DE UNA LINK-LOCAL @24)
    private MemorySegment address(InetAddress ip, int port) {
        boolean v6 = ip instanceof Inet6Address;
        MemorySegment value = arena.allocate(v6 ? 28 : 16, 4);
        value.set(JAVA_SHORT, 0, (short) (v6 ? AF_INET6 : AF_INET));
        value.set(JAVA_SHORT.withOrder(ByteOrder.BIG_ENDIAN), 2, (short) port);
        byte[] bytes = ip.getAddress();
        MemorySegment.copy(bytes, 0, value, JAVA_BYTE, v6 ? 8 : 4, bytes.length);
        if (v6) value.set(JAVA_INT, 24, ((Inet6Address) ip).getScopeId());
        return value;
    }

    private IOException error(String operation) throws Throwable {
        return new Failure(operation, (int) DhcpRaw.Desc.ERROR.get(state, 0L));
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        try {
            if (socket != -1) { int ignored = (int) CLOSE.invokeExact(socket); }
        } catch (Throwable ignored) {
        } finally {
            try {
                if (started) { int ignored = (int) CLEANUP.invokeExact(); }
            } catch (Throwable ignored) {
            } finally {
                arena.close();
            }
        }
    }
}
