package mx.nexus.diagnosis.nativebridge;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.net.Inet4Address;
import java.net.InetAddress;
import static java.lang.foreign.ValueLayout.*;

/** Escucha ICMP del origen seleccionado y solo expone citas UDP que el sondeo puede correlacionar. */
@SuppressWarnings("restricted")
public final class IcmpListener implements AutoCloseable {
    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup WS = SymbolLookup.libraryLookup("ws2_32.dll", Arena.global());
    private static final MethodHandle STARTUP = LINKER.downcallHandle(WS.findOrThrow("WSAStartup"), DhcpRaw.Desc.STARTUP);
    private static final MethodHandle CLEANUP = LINKER.downcallHandle(WS.findOrThrow("WSACleanup"), DhcpRaw.Desc.CLEANUP);
    private static final MethodHandle SOCKET = LINKER.downcallHandle(WS.findOrThrow("socket"), DhcpRaw.Desc.SOCKET, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle BIND = LINKER.downcallHandle(WS.findOrThrow("bind"), DhcpRaw.Desc.BIND, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle CLOSE = LINKER.downcallHandle(WS.findOrThrow("closesocket"), DhcpRaw.Desc.CLOSE);
    private static final MethodHandle NONBLOCK = LINKER.downcallHandle(WS.findOrThrow("ioctlsocket"), InterfaceDatagram.Desc.IOCTL, DhcpRaw.Desc.CAPTURE);
    private static final MethodHandle RECV = LINKER.downcallHandle(WS.findOrThrow("recv"), DhcpRaw.Desc.RECV, DhcpRaw.Desc.CAPTURE);
    private final Arena arena = Arena.ofConfined();
    private final MemorySegment buffer = arena.allocate(65536);
    private final MemorySegment state = arena.allocate(DhcpRaw.Desc.STATE);
    private long socket = -1;
    private boolean started, closed;

    /** Abre un socket ICMP crudo no bloqueante atado al origen IPv4, requiere elevación. */
    public IcmpListener(InetAddress source) throws IOException {
        if (!(source instanceof Inet4Address)) { close(); throw new IOException("UDP route correlation requires IPv4"); }
        try {
            // WINSOCK 2.2 (0x0202); WSADATA OCUPA 408 BYTES EN x64 Y NO SE LEE
            int status = (int) STARTUP.invokeExact((short) 0x0202, arena.allocate(408));
            if (status != 0) throw new IOException("WSAStartup: " + status);
            started = true;
            // socket(AF_INET=2, SOCK_RAW=3, IPPROTO_ICMP=1): RECIBE LOS ICMP COMPLETOS (TIME EXCEEDED, UNREACHABLE) QUE
            // CITAN NUESTRO UDP. WINDOWS SOLO PERMITE SOCKETS CRUDOS A ADMINISTRADORES, POR ESO EXIGE LA APP ELEVADA
            socket = (long) SOCKET.invokeExact(state, 2, 3, 1);
            if (socket == -1) throw error("ICMP socket");
            // SOCKADDR_IN (16 BYTES): FAMILIA AF_INET @0 Y LA IPV4 @4; ATAR AL ORIGEN LIMITA LA ESCUCHA A ESA INTERFAZ
            MemorySegment local = arena.allocate(16, 4);
            local.set(JAVA_SHORT, 0, (short) 2);
            MemorySegment.copy(source.getAddress(), 0, local, JAVA_BYTE, 4, 4);
            if ((int) BIND.invokeExact(state, socket, local, 16) != 0) throw error("ICMP bind");
            // FIONBIO (0x8004667E) CON 1 VUELVE EL SOCKET NO BLOQUEANTE: recv DEVUELVE WSAEWOULDBLOCK (10035) SIN DATOS
            MemorySegment option = arena.allocate(JAVA_INT);
            option.set(JAVA_INT, 0, 1);
            if ((int) NONBLOCK.invokeExact(state, socket, (int) 0x8004667EL, option) != 0) throw error("ICMP nonblocking");
        } catch (Throwable failure) {
            close();
            if (failure instanceof IOException io) throw io;
            throw new IOException("Unable to listen for UDP route replies", failure);
        }
    }

    /** Lee un ICMP completo pendiente o devuelve {@code null} si no hay datos. */
    public byte[] receive() throws IOException {
        if (closed) throw new IOException("ICMP listener closed");
        try {
            int count = (int) RECV.invokeExact(state, socket, buffer, (int) buffer.byteSize(), 0);
            if (count < 0) {
                int code = (int) DhcpRaw.Desc.ERROR.get(state, 0L);
                if (code == 10035) return null;
                throw new IOException("ICMP recv: " + code);
            }
            return buffer.asSlice(0, count).toArray(JAVA_BYTE);
        } catch (IOException failure) { throw failure; }
        catch (Throwable failure) { throw new IOException("Unable to read ICMP reply", failure); }
    }

    private IOException error(String action) throws Throwable {
        return new IOException(action + ": " + (int) DhcpRaw.Desc.ERROR.get(state, 0L));
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        try { if (socket != -1) { int ignored = (int) CLOSE.invokeExact(socket); } }
        catch (Throwable ignored) {}
        finally {
            try { if (started) { int ignored = (int) CLEANUP.invokeExact(); } }
            catch (Throwable ignored) {}
            finally { arena.close(); }
        }
    }
}
