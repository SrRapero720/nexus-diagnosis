package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Ip;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

// INTERCAMBIO DHCPV4 CRUDO PARA DhcpProbe: ENVIA SU PETICION POR DIFUSION Y CAPTURA LAS RESPUESTAS CON SIO_RCVALL,
// SIN ENLAZAR UDP/68 NI DESPLAZAR AL SERVICIO DHCP DE WINDOWS. EL CODEC Y LA VALIDACION VIVEN EN EL COMPONENTE
@SuppressWarnings("restricted")
public final class DhcpRaw {
    private static final Marker IT = MarkerManager.getMarker(DhcpRaw.class.getSimpleName());
    private static final int AF_INET = 2, SOCK_RAW = 3, IPPROTO_IP = 0, IPPROTO_UDP = 17;
    private static final int SOL_SOCKET = 0xFFFF, SO_BROADCAST = 0x0020, SO_SNDTIMEO = 0x1005, SO_RCVTIMEO = 0x1006;
    private static final int SIO_RCVALL = (int) 0x98000001L, RCVALL_OFF = 0, RCVALL_IPLEVEL = 3;
    private static final int SOCKET_ERROR = -1, WSAETIMEDOUT = 10060, WSAEWOULDBLOCK = 10035, WSAEINTR = 10004;
    private static final long INVALID_SOCKET = -1L;
    private static final int RECEIVE_MS = 180, PACKET_CAP = 50_000;

    // DESCRIPTORES FFM PUROS PARA EL REGISTRO ANTICIPADO DE NATIVE-IMAGE.
    public static final class Desc {
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("WSAGetLastError");
        public static final StructLayout STATE = Linker.Option.captureStateLayout();
        public static final VarHandle ERROR = STATE.varHandle(MemoryLayout.PathElement.groupElement("WSAGetLastError"));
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

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle STARTUP, CLEANUP, SOCKET, CLOSE, BIND, SET_OPT, IOCTL, SEND_TO, RECV;

    static {
        MethodHandle startup = null, cleanup = null, socket = null, close = null, bind = null, setOpt = null;
        MethodHandle ioctl = null, sendTo = null, recv = null;
        try {
            SymbolLookup ws = SymbolLookup.libraryLookup("ws2_32.dll", Arena.global());
            startup = LINKER.downcallHandle(ws.findOrThrow("WSAStartup"), Desc.STARTUP);
            cleanup = LINKER.downcallHandle(ws.findOrThrow("WSACleanup"), Desc.CLEANUP);
            socket = LINKER.downcallHandle(ws.findOrThrow("socket"), Desc.SOCKET, Desc.CAPTURE);
            close = LINKER.downcallHandle(ws.findOrThrow("closesocket"), Desc.CLOSE);
            bind = LINKER.downcallHandle(ws.findOrThrow("bind"), Desc.BIND, Desc.CAPTURE);
            setOpt = LINKER.downcallHandle(ws.findOrThrow("setsockopt"), Desc.SET_OPT, Desc.CAPTURE);
            ioctl = LINKER.downcallHandle(ws.findOrThrow("WSAIoctl"), Desc.IOCTL, Desc.CAPTURE);
            sendTo = LINKER.downcallHandle(ws.findOrThrow("sendto"), Desc.SEND_TO, Desc.CAPTURE);
            recv = LINKER.downcallHandle(ws.findOrThrow("recv"), Desc.RECV, Desc.CAPTURE);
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
    }

    private DhcpRaw() {}

    // INDICA SI TODOS LOS SIMBOLOS WINSOCK REQUERIDOS QUEDARON ENLAZADOS.
    public static boolean available() {
        return STARTUP != null && CLEANUP != null && SOCKET != null && CLOSE != null && BIND != null
                && SET_OPT != null && IOCTL != null && SEND_TO != null && RECV != null;
    }

    // RESULTADO DE UN INTERCAMBIO: attempted ES VERDADERO EN CUANTO LA CAPTURA QUEDO ACTIVA Y failure ES EL MOTIVO DE UN
    // FALLO, O null SI LA VENTANA DE OBSERVACION TERMINO CON NORMALIDAD
    public record Exchange(boolean attempted, String failure) {}

    // ENVIA request POR DIFUSION DESDE localV4, LO REPITE A retryMs Y ENTREGA A sink CADA DATAGRAMA IPV4 UDP 67->68
    // CAPTURADO HASTA windowMs; LA CAPTURA RAW (SIO_RCVALL) SOLO FUNCIONA ELEVADA
    public static Exchange exchange(Ip localV4, byte[] request, int windowMs, int retryMs, Consumer<byte[]> sink) {
        long startedAt = System.nanoTime(), deadline = startedAt + windowMs * 1_000_000L;
        Arena arena = Arena.ofConfined();
        MemorySegment state = arena.allocate(Desc.STATE);
        long receiveSocket = INVALID_SOCKET, sendSocket = INVALID_SOCKET;
        boolean startupDone = false, captureOn = false, attempted = false;
        try {
            MemorySegment wsaData = arena.allocate(512, 8);
            int rc = (int) STARTUP.invokeExact((short) 0x0202, wsaData);
            if (rc != 0) return new Exchange(false, "WSAStartup fallo con " + rc);
            startupDone = true;

            // EL SOCKET CRUDO IP ATADO A NUESTRA IPV4 CON SIO_RCVALL VE TODOS LOS DATAGRAMAS DE LA INTERFAZ, INCLUIDAS LAS
            // RESPUESTAS AL PUERTO 68 QUE EL SERVICIO DHCP DE WINDOWS YA TIENE ENLAZADO
            receiveSocket = (long) SOCKET.invokeExact(state, AF_INET, SOCK_RAW, IPPROTO_IP);
            if (receiveSocket == INVALID_SOCKET) return new Exchange(false, error("socket de captura", state));
            MemorySegment local = sockaddr(arena, localV4);
            if ((int) BIND.invokeExact(state, receiveSocket, local, 16) == SOCKET_ERROR)
                return new Exchange(false, error("bind de captura", state));
            MemorySegment timeout = arena.allocate(JAVA_INT);
            timeout.set(JAVA_INT, 0, RECEIVE_MS);
            if ((int) SET_OPT.invokeExact(state, receiveSocket, SOL_SOCKET, SO_RCVTIMEO, timeout, 4) == SOCKET_ERROR)
                return new Exchange(false, error("timeout de captura", state));

            MemorySegment mode = arena.allocate(JAVA_INT), returned = arena.allocate(JAVA_INT);
            mode.set(JAVA_INT, 0, RCVALL_IPLEVEL);
            if ((int) IOCTL.invokeExact(state, receiveSocket, SIO_RCVALL, mode, 4, MemorySegment.NULL, 0,
                    returned, MemorySegment.NULL, MemorySegment.NULL) == SOCKET_ERROR)
                return new Exchange(false, error("SIO_RCVALL", state));
            captureOn = true;

            // EL ENVIO VA POR UN SOCKET CRUDO UDP: request YA TRAE LA CABECERA UDP 68->67 Y WINDOWS SOLO PONE LA IP
            sendSocket = (long) SOCKET.invokeExact(state, AF_INET, SOCK_RAW, IPPROTO_UDP);
            if (sendSocket == INVALID_SOCKET) return new Exchange(true, error("socket de envio", state));
            if ((int) BIND.invokeExact(state, sendSocket, local, 16) == SOCKET_ERROR)
                return new Exchange(true, error("bind de envio", state));
            MemorySegment enabled = arena.allocate(JAVA_INT);
            enabled.set(JAVA_INT, 0, 1);
            if ((int) SET_OPT.invokeExact(state, sendSocket, SOL_SOCKET, SO_BROADCAST, enabled, 4) == SOCKET_ERROR)
                return new Exchange(true, error("SO_BROADCAST", state));
            if ((int) SET_OPT.invokeExact(state, sendSocket, SOL_SOCKET, SO_SNDTIMEO, timeout, 4) == SOCKET_ERROR)
                return new Exchange(true, error("timeout de envio", state));

            // LA PETICION VA A LA DIFUSION LIMITADA DEL ENLACE: RESPONDE CUALQUIER SERVIDOR DHCP PRESENTE
            MemorySegment destination = sockaddr(arena, Ip.BROADCAST);
            MemorySegment wire = arena.allocate(request.length, 1);
            for (int i = 0; i < request.length; i++) wire.set(JAVA_BYTE, i, request[i]);
            attempted = true;
            if ((int) SEND_TO.invokeExact(state, sendSocket, wire, request.length, 0, destination, 16) != request.length)
                return new Exchange(true, error("primer DHCPINFORM", state));

            long retryAt = System.nanoTime() + retryMs * 1_000_000L;
            boolean retried = false;
            int packets = 0;
            MemorySegment buffer = arena.allocate(65_535, 1);
            while (System.nanoTime() < deadline) {
                if (!retried && System.nanoTime() >= retryAt) {
                    retried = true;
                    if ((int) SEND_TO.invokeExact(state, sendSocket, wire, request.length, 0, destination, 16) != request.length)
                        return new Exchange(true, "El segundo DHCPINFORM fallo: " + error("sendto", state));
                }
                int read = (int) RECV.invokeExact(state, receiveSocket, buffer, 65_535, 0);
                if (read == SOCKET_ERROR) {
                    int code = (int) Desc.ERROR.get(state, 0L);
                    if (code == WSAETIMEDOUT || code == WSAEWOULDBLOCK || code == WSAEINTR) continue;
                    return new Exchange(true, "recv fallo con Winsock " + code);
                }
                if (++packets > PACKET_CAP) return new Exchange(true, "Captura DHCP saturada");
                if (dhcpCandidate(buffer, read)) sink.accept(buffer.asSlice(0, read).toArray(JAVA_BYTE));
            }
            return new Exchange(true, null);
        } catch (Throwable t) {
            LOGGER.warn(IT, "DHCP raw exchange failed", t);
            return new Exchange(attempted || captureOn, "Fallo nativo DHCP: " + t.getClass().getSimpleName());
        } finally {
            if (captureOn && receiveSocket != INVALID_SOCKET) {
                try {
                    MemorySegment mode = arena.allocate(JAVA_INT), returned = arena.allocate(JAVA_INT);
                    mode.set(JAVA_INT, 0, RCVALL_OFF);
                    int ignored = (int) IOCTL.invokeExact(state, receiveSocket, SIO_RCVALL, mode, 4, MemorySegment.NULL, 0,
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
                LOGGER.warn(IT, "DHCP raw exchange exceeded its observation window by more than a second");
        }
    }

    private static MemorySegment sockaddr(Arena arena, Ip ipv4) {
        byte[] address = ipv4.bytes();
        MemorySegment socketAddress = arena.allocate(16, 4);
        socketAddress.fill((byte) 0);
        socketAddress.set(JAVA_SHORT_UNALIGNED, 0, (short) AF_INET);
        for (int i = 0; i < 4; i++) socketAddress.set(JAVA_BYTE, 4 + i, address[i]);
        return socketAddress;
    }

    // DATAGRAMA IPV4 (NIBBLE ALTO 4) Y UDP (PROTOCOLO 17 @9) DEL PUERTO 67 DEL SERVIDOR AL 68 DEL CLIENTE; LA CABECERA
    // IP MIDE EL NIBBLE BAJO DEL PRIMER BYTE POR 4 Y LOS PUERTOS UDP VAN JUSTO DESPUES
    private static boolean dhcpCandidate(MemorySegment packet, int length) {
        if (length < 28 || (packet.get(JAVA_BYTE, 0) & 0xF0) != 0x40 || packet.get(JAVA_BYTE, 9) != 17) return false;
        int ihl = (packet.get(JAVA_BYTE, 0) & 0x0F) * 4;
        if (ihl < 20 || ihl + 8 > length) return false;
        int source = ((packet.get(JAVA_BYTE, ihl) & 0xFF) << 8) | (packet.get(JAVA_BYTE, ihl + 1) & 0xFF);
        int destination = ((packet.get(JAVA_BYTE, ihl + 2) & 0xFF) << 8) | (packet.get(JAVA_BYTE, ihl + 3) & 0xFF);
        return source == 67 && destination == 68;
    }

    private static String error(String operation, MemorySegment state) {
        return operation + " fallo con Winsock " + (int) Desc.ERROR.get(state, 0L);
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
