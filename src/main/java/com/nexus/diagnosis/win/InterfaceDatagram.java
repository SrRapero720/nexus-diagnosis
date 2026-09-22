package com.nexus.diagnosis.win;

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

// UDP NO BLOQUEANTE CON ORIGEN E INTERFAZ EXPLICITOS; NO CAMBIA RUTAS NI REQUIERE ELEVACION.
@SuppressWarnings("restricted")
public final class InterfaceDatagram implements AutoCloseable {
    private static final int AF_INET = 2, AF_INET6 = 23, SOCK_DGRAM = 2, IPPROTO_UDP = 17;
    private static final int IPPROTO_IP = 0, IPPROTO_IPV6 = 41, UNICAST_IF = 31;
    private static final int SOL_SOCKET = 0xFFFF, SO_BROADCAST = 0x20;
    private static final int FIONBIO = (int) 0x8004667EL, WSAEWOULDBLOCK = 10035;
    public static final class Desc {
        public static final FunctionDescriptor IOCTL = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS);
        private Desc() {}
    }
    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup WS = SymbolLookup.libraryLookup("ws2_32.dll", Arena.global());
    private static final MethodHandle STARTUP = LINKER.downcallHandle(WS.findOrThrow("WSAStartup"), DhcpRaw.Desc.STARTUP);
    private static final MethodHandle CLEANUP = LINKER.downcallHandle(WS.findOrThrow("WSACleanup"), DhcpRaw.Desc.CLEANUP);
    private static final MethodHandle SOCKET = LINKER.downcallHandle(WS.findOrThrow("socket"), DhcpRaw.Desc.SOCKET);
    private static final MethodHandle CLOSE = LINKER.downcallHandle(WS.findOrThrow("closesocket"), DhcpRaw.Desc.CLOSE);
    private static final MethodHandle BIND = LINKER.downcallHandle(WS.findOrThrow("bind"), DhcpRaw.Desc.BIND);
    private static final MethodHandle CONNECT = LINKER.downcallHandle(WS.findOrThrow("connect"), DhcpRaw.Desc.BIND);
    private static final MethodHandle SET_OPT = LINKER.downcallHandle(WS.findOrThrow("setsockopt"), DhcpRaw.Desc.SET_OPT);
    private static final MethodHandle NONBLOCK = LINKER.downcallHandle(WS.findOrThrow("ioctlsocket"), Desc.IOCTL);
    private static final MethodHandle SEND = LINKER.downcallHandle(WS.findOrThrow("send"), DhcpRaw.Desc.RECV);
    private static final MethodHandle RECV = LINKER.downcallHandle(WS.findOrThrow("recv"), DhcpRaw.Desc.RECV);
    private static final MethodHandle ERROR = LINKER.downcallHandle(WS.findOrThrow("WSAGetLastError"), DhcpRaw.Desc.LAST_ERROR);
    private final Arena arena = Arena.ofShared();
    private final MemorySegment buffer = arena.allocate(8192);
    private long socket = -1;
    private boolean started, closed;

    public InterfaceDatagram(int ifIndex, InetAddress source, InetSocketAddress destination) throws IOException {
        this(ifIndex, source, destination, false);
    }

    public InterfaceDatagram(int ifIndex, InetAddress source, InetSocketAddress destination, boolean broadcast) throws IOException {
        try {
            boolean v6 = source instanceof Inet6Address;
            if (ifIndex <= 0 || v6 != (destination.getAddress() instanceof Inet6Address))
                throw new IOException("Invalid interface or datagram address family");
            int status = (int) STARTUP.invokeExact((short) 0x0202, arena.allocate(408));
            if (status != 0) throw new IOException("WSAStartup: " + status);
            started = true;
            socket = (long) SOCKET.invokeExact(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (socket == -1) throw error("socket");
            MemorySegment option = arena.allocate(JAVA_INT);
            // IPV4 ESPERA EL INDICE EN ORDEN DE RED; IPV6 LO ESPERA EN ORDEN DEL HOST.
            option.set(JAVA_INT.withOrder(v6 ? ByteOrder.nativeOrder() : ByteOrder.BIG_ENDIAN), 0, ifIndex);
            if ((int) SET_OPT.invokeExact(socket, v6 ? IPPROTO_IPV6 : IPPROTO_IP, UNICAST_IF, option, 4) != 0)
                throw error("UNICAST_IF");
            if (broadcast) {
                if (v6) throw new IOException("IPv6 does not support broadcast");
                option.set(JAVA_INT, 0, 1);
                if ((int) SET_OPT.invokeExact(socket, SOL_SOCKET, SO_BROADCAST, option, 4) != 0) throw error("SO_BROADCAST");
            }
            MemorySegment local = address(source, 0), remote = address(destination.getAddress(), destination.getPort());
            if ((int) BIND.invokeExact(socket, local, (int) local.byteSize()) != 0) throw error("bind");
            if ((int) CONNECT.invokeExact(socket, remote, (int) remote.byteSize()) != 0) throw error("connect");
            option.set(JAVA_INT, 0, 1);
            if ((int) NONBLOCK.invokeExact(socket, FIONBIO, option) != 0) throw error("FIONBIO");
        } catch (Throwable failure) {
            close();
            if (failure instanceof IOException io) throw io;
            throw new IOException("Unable to open interface datagram", failure);
        }
    }

    public void send(byte[] packet) throws IOException {
        if (closed || packet.length > buffer.byteSize()) throw new IOException("Datagram closed or oversized");
        MemorySegment.copy(packet, 0, buffer, JAVA_BYTE, 0, packet.length);
        try {
            if ((int) SEND.invokeExact(socket, buffer, packet.length, 0) != packet.length) throw error("send");
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("Datagram send failed", failure);
        }
    }

    public byte[] receive() throws IOException {
        if (closed) throw new IOException("Datagram closed");
        try {
            int count = (int) RECV.invokeExact(socket, buffer, (int) buffer.byteSize(), 0);
            if (count < 0) {
                int status = (int) ERROR.invokeExact();
                if (status == WSAEWOULDBLOCK) return null;
                throw new IOException("recv: " + status);
            }
            return buffer.asSlice(0, count).toArray(JAVA_BYTE);
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("Datagram receive failed", failure);
        }
    }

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

    private static IOException error(String operation) throws Throwable {
        return new IOException(operation + ": " + (int) ERROR.invokeExact());
    }

    @Override
    public void close() {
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
