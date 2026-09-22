package com.nexus.diagnosis.win;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.net.*;
import java.util.ArrayList;
import java.util.List;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

// SONDAS ICMP NATIVAS IPV4/IPV6 SIN ELEVACIÓN, CON TTL Y RTT PARA TRACEROUTE.
// EL SONDEO PMTU IPV4 USA CARGA VARIABLE CON DF; IPV6 ALIMENTA LA CACHE PathMtu QUE EXPONE IP HELPER.
@SuppressWarnings("restricted")
public final class IcmpEcho {
    private static final Marker IT = MarkerManager.getMarker(IcmpEcho.class.getSimpleName());

    // IP_STATUS RELEVANTES: DESTINO ALCANZADO, "PAQUETE DEMASIADO GRANDE" (DF NO CABE) Y "SIN RESPUESTA"
    public static final int IP_SUCCESS = 0;
    public static final int IP_PACKET_TOO_BIG = 11009;
    public static final int IP_REQ_TIMED_OUT = 11010;

    private static final int AF_INET6 = 23;
    private static final short PAYLOAD = 32;   // MISMOS 32 BYTES DE DATOS QUE tracert
    private static final int TTL_REACH = 128;  // TTL ALTO PARA QUE EL ECO DF LLEGUE AL DESTINO, NO EXPIRE EN RUTA
    private static final int IP_FLAG_DF = 0x02;    // IP_OPTION_INFORMATION.Flags: NO FRAGMENTAR
    private static final int RR_SIZE = 39;
    private static final int REPLY_HDR = 48;       // COTA HOLGADA DE ICMP(V6)_ECHO_REPLY EN x64; + payload + ERROR ICMP

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor CREATE = FunctionDescriptor.of(ADDRESS);
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor SEND4 = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_SHORT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor SEND4_EX = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_SHORT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor SEND6 = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_SHORT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle CREATE4, CREATE6, CLOSE, SEND4, SEND4_CAP, SEND4_EX, SEND6;
    // CAPTURA DE GetLastError EN LA SONDA DF: DISTINGUE IP_PACKET_TOO_BIG (PPPoE/TUNEL) DE UN TIMEOUT (AGUJERO NEGRO)
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));

    static {
        MethodHandle create4 = null, create6 = null, close = null, send4 = null, send4cap = null, send4ex = null, send6 = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            create4 = LINKER.downcallHandle(ip.findOrThrow("IcmpCreateFile"), Desc.CREATE);
            create6 = LINKER.downcallHandle(ip.findOrThrow("Icmp6CreateFile"), Desc.CREATE);
            close = LINKER.downcallHandle(ip.findOrThrow("IcmpCloseHandle"), Desc.CLOSE);
            send4 = LINKER.downcallHandle(ip.findOrThrow("IcmpSendEcho"), Desc.SEND4);
            send4cap = LINKER.downcallHandle(ip.findOrThrow("IcmpSendEcho"), Desc.SEND4, Desc.CAPTURE);
            send6 = LINKER.downcallHandle(ip.findOrThrow("Icmp6SendEcho2"), Desc.SEND6);
            LOGGER.info(IT, "Native ICMP bound to iphlpapi (IcmpSendEcho, Icmp6SendEcho2)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native ICMP unavailable, iphlpapi not bound: {}", t.toString());
        }
        if (create4 != null && close != null) {
            try {
                SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
                send4ex = LINKER.downcallHandle(ip.findOrThrow("IcmpSendEcho2Ex"), Desc.SEND4_EX, Desc.CAPTURE);
            } catch (Throwable t) {
                LOGGER.warn(IT, "Source-bound ICMP unavailable: {}", t.toString());
            }
        }
        CREATE4 = create4;
        CREATE6 = create6;
        CLOSE = close;
        SEND4 = send4;
        SEND4_CAP = send4cap;
        SEND4_EX = send4ex;
        SEND6 = send6;
    }

    private IcmpEcho() {}

    // RESULTADO DE UNA SONDA: ESTADO IP_STATUS, QUIEN RESPONDIO (NULL SI NADIE) Y EL RTT MEDIDO EN MS.
    public record Reply(int status, InetAddress from, double ms) {
        public boolean reached() {
            return status == IP_SUCCESS;
        }

        public boolean answered() {
            return from != null;
        }

        public boolean tooBig() {
            return status == IP_PACKET_TOO_BIG;
        }
    }

    // RESULTADO ICMP Y RUTA IPV4 REGISTRADA POR LOS ROUTERS QUE ACEPTARON LA OPCION RECORD ROUTE.
    public record RouteReply(Reply reply, List<InetAddress> route) {
        public RouteReply {
            route = List.copyOf(route);
        }
    }

    // INDICA SI EL ENLACE NATIVO CONTRA IPHLPAPI QUEDO ENLAZADO Y LAS SONDAS SON INVOCABLES.
    public static boolean available() {
        return SEND4 != null && SEND6 != null;
    }

    // UNA SONDA ICMP CON EL TTL DADO; DELEGA POR FAMILIA. MIDE SOLO LA LLAMADA NATIVA CON nanoTime
    public static Reply probe(InetAddress dest, int ttl, int timeoutMs) {
        return dest instanceof Inet6Address v6 ? send6(null, v6, ttl, PAYLOAD, timeoutMs)
                : send4(null, dest, ttl, false, PAYLOAD & 0xFFFF, timeoutMs, false).reply();
    }

    // SONDEA UN DESTINO DESDE UNA DIRECCION CONCRETA DE LA MISMA FAMILIA, SIN SUSTITUIR EL ORIGEN POR LA RUTA PREDETERMINADA.
    public static Reply probe(InetAddress source, InetAddress dest, int ttl, int timeoutMs) {
        if (source instanceof Inet6Address src6 && dest instanceof Inet6Address dst6) {
            validateSourceProbe(source, dest, ttl, timeoutMs);
            return send6(src6, dst6, ttl, PAYLOAD, timeoutMs);
        }
        if (!(source instanceof Inet4Address) || !(dest instanceof Inet4Address))
            throw new IllegalArgumentException("Source and destination must use the same IP family");
        validateSourceProbe(source, dest, ttl, timeoutMs);
        return send4(source, dest, ttl, false, PAYLOAD & 0xFFFF, timeoutMs, false).reply();
    }

    // REGISTRA HASTA NUEVE SALTOS IPV4 DESDE UNA DIRECCION DE ORIGEN CONCRETA.
    public static RouteReply route(InetAddress source, InetAddress dest, int timeoutMs) {
        if (!(source instanceof Inet4Address) || !(dest instanceof Inet4Address))
            throw new IllegalArgumentException("Record Route requires IPv4 source and destination");
        validateSourceProbe(source, dest, TTL_REACH, timeoutMs);
        return send4(source, dest, TTL_REACH, false, PAYLOAD & 0xFFFF, timeoutMs, true);
    }

    // SONDA PMTU CON PAYLOAD ELEGIDO: IPV4 ACTIVA DF; IPV6 DEJA QUE LA PILA APRENDA ICMPV6 PACKET TOO BIG.
    public static Reply probeDf(InetAddress dest, int payload, int timeoutMs) {
        // LOS ROUTERS IPV6 NO FRAGMENTAN; WINDOWS PUEDE FRAGMENTAR EN ORIGEN SEGUN SU CACHE PMTU.
        return dest instanceof Inet6Address v6 ? send6(null, v6, TTL_REACH, payload, timeoutMs)
                : send4(null, dest, TTL_REACH, true, payload, timeoutMs, false).reply();
    }

    // VARIANTE FIJADA AL ORIGEN: PERMITE QUE LA CACHÉ PMTU DE WINDOWS QUEDE ASOCIADA A LA IP Y NIC CORRECTAS.
    public static Reply probeDf(InetAddress source, InetAddress dest, int payload, int timeoutMs) {
        validateSourceProbe(source, dest, TTL_REACH, timeoutMs);
        return dest instanceof Inet6Address dst6
                ? send6((Inet6Address) source, dst6, TTL_REACH, payload, timeoutMs)
                : send4(source, dest, TTL_REACH, true, payload, timeoutMs, false).reply();
    }

    // RTT EN MILISEGUNDOS AL DESTINO RESUELTO, O -1 SI NO RESPONDE.
    // SIN ICMP NATIVO, MIDE EL TIEMPO DE CONEXIÓN TCP AL PUERTO 443 COMO INDICIO DE ALCANCE.
    public static double rtt(InetAddress addr, int timeoutMs) {
        validateProbe(addr, TTL_REACH, PAYLOAD, timeoutMs);
        if (available()) {
            Reply r = probe(addr, TTL_REACH, timeoutMs);
            // SIN ECO DE VUELTA = PERDIDA REAL; NO SE MAQUILLA CON UN TIEMPO TCP
            return r.reached() ? r.ms() : -1;
        }
        // SIN ICMP NATIVO: EL TIEMPO DE CONEXION TCP:443 SIRVE DE PROXY DE ALCANCE
        return tcpConnect(addr, 443, timeoutMs);
    }

    private static double tcpConnect(InetAddress addr, int port, int timeoutMs) {
        try (Socket s = new Socket()) {
            long t0 = System.nanoTime();
            s.connect(new InetSocketAddress(addr, port), timeoutMs);
            return (System.nanoTime() - t0) / 1_000_000.0;
        } catch (IOException e) {
            return -1;
        }
    }

    private static RouteReply send4(InetAddress source, InetAddress dest, int ttl, boolean df, int payload,
                                    int timeoutMs, boolean recordRoute) {
        validateProbe(dest, ttl, payload, timeoutMs);
        byte[] a = dest.getAddress();
        // IPAddr VA EN ORDEN DE RED: EL DWORD LITTLE-ENDIAN DEBE TENER LOS OCTETOS a.b.c.d EN MEMORIA
        int dw = (a[0] & 0xFF) | ((a[1] & 0xFF) << 8) | ((a[2] & 0xFF) << 16) | ((a[3] & 0xFF) << 24);
        int src = 0;
        if (source != null) {
            byte[] s = source.getAddress();
            src = (s[0] & 0xFF) | ((s[1] & 0xFF) << 8) | ((s[2] & 0xFF) << 16) | ((s[3] & 0xFF) << 24);
        }
        MemorySegment h;
        try {
            h = (MemorySegment) CREATE4.invokeExact();
        } catch (Throwable t) {
            throw new IllegalStateException("IcmpCreateFile failed", t);
        }
        if (h.address() == -1L) return new RouteReply(new Reply(IP_REQ_TIMED_OUT, null, 0), List.of());
        int size = payload;
        try (Arena ar = Arena.ofConfined()) {
            long optionPointer = ADDRESS.byteSize() == Long.BYTES ? 8 : 4;
            MemorySegment opt = ar.allocate(optionPointer + ADDRESS.byteSize());
            opt.set(JAVA_BYTE, 0, (byte) ttl);
            if (df) opt.set(JAVA_BYTE, 2, (byte) IP_FLAG_DF);
            if (recordRoute) {
                MemorySegment routeMemory = ar.allocate(RR_SIZE);
                routeMemory.set(JAVA_BYTE, 0, (byte) 7);
                routeMemory.set(JAVA_BYTE, 1, (byte) RR_SIZE);
                routeMemory.set(JAVA_BYTE, 2, (byte) 4);
                opt.set(JAVA_BYTE, 3, (byte) RR_SIZE);
                opt.set(ADDRESS, optionPointer, routeMemory);
            }
            MemorySegment req = ar.allocate(Math.max(1, size));
            // IcmpSendEcho2Ex RESERVA TAMBIEN UN IO_STATUS_BLOCK DE DOS CAMPOS DEL TAMANO DE UN PUNTERO.
            int cap = REPLY_HDR + size + RR_SIZE + 8 + (source == null ? 0 : (int) (2 * ADDRESS.byteSize()));
            MemorySegment reply = ar.allocate(cap);
            long t0 = System.nanoTime();
            int n;
            int lastErr = 0;
            // LA SONDA DF NECESITA GetLastError: SI n==0, EL MOTIVO (TOO_BIG vs TIMEOUT) SOLO VIVE AHI
            if (source != null) {
                MemorySegment capSeg = ar.allocate(CAP_LAYOUT);
                n = (int) SEND4_EX.invokeExact(capSeg, h, MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL,
                        src, dw, req, (short) size, opt, reply, cap, timeoutMs);
                if (n == 0) lastErr = (int) LAST_ERROR.get(capSeg, 0L);
            } else if (df && SEND4_CAP != null) {
                MemorySegment capSeg = ar.allocate(CAP_LAYOUT);
                n = (int) SEND4_CAP.invokeExact(capSeg, h, dw, req, (short) size, opt, reply, cap, timeoutMs);
                if (n == 0) lastErr = (int) LAST_ERROR.get(capSeg, 0L);
            } else {
                n = (int) SEND4.invokeExact(h, dw, req, (short) size, opt, reply, cap, timeoutMs);
            }
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            if (n == 0)
                return new RouteReply(new Reply(lastErr != 0 ? lastErr : IP_REQ_TIMED_OUT, null, ms), List.of());
            // ICMP_ECHO_REPLY: Address(IPAddr)@0, Status@4 — SOLO LA CABECERA, ASI EL PUNTERO 32/64-bit NO ESTORBA
            byte[] ip = new byte[4];
            MemorySegment.copy(reply, 0, MemorySegment.ofArray(ip), 0, 4);
            int status = reply.get(JAVA_INT, 4);
            Reply result = new Reply(status, addr(ip), ms);
            if (!recordRoute) return new RouteReply(result, List.of());
            byte[] raw = reply.toArray(JAVA_BYTE);
            return new RouteReply(result, parseRoute(raw, reply.address()));
        } catch (Throwable t) {
            throw new IllegalStateException(source == null ? "IcmpSendEcho failed" : "IcmpSendEcho2Ex failed", t);
        } finally {
            close(h);
        }
    }

    static List<InetAddress> parseRoute(byte[] reply, long base) {
        if (reply.length < 28) return List.of();
        long pointer;
        int optionSize;
        if (ADDRESS.byteSize() == Long.BYTES) {
            if (reply.length < 40) return List.of();
            optionSize = Byte.toUnsignedInt(reply[27]);
            pointer = 0;
            for (int i = 0; i < Long.BYTES; i++) pointer |= (long) (reply[32 + i] & 0xFF) << (i * 8);
        } else {
            optionSize = Byte.toUnsignedInt(reply[23]);
            pointer = Integer.toUnsignedLong((reply[24] & 0xFF) | ((reply[25] & 0xFF) << 8)
                    | ((reply[26] & 0xFF) << 16) | ((reply[27] & 0xFF) << 24));
            base = Integer.toUnsignedLong((int) base);
        }
        if (optionSize < 3) return List.of();
        long offset = pointer - base;
        if (offset < 0 || offset + 3 > reply.length) return List.of();
        int start = (int) offset;
        int type = Byte.toUnsignedInt(reply[start]);
        int length = Byte.toUnsignedInt(reply[start + 1]);
        int next = Byte.toUnsignedInt(reply[start + 2]);
        if (type != 7 || length < 3 || length > RR_SIZE || start + length > reply.length
                || next < 4 || next > length + 1 || (next - 4) % 4 != 0) return List.of();
        int count = Math.min((next - 4) / 4, (length - 3) / 4);
        List<InetAddress> route = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int at = start + 3 + i * 4;
            byte[] ip = {reply[at], reply[at + 1], reply[at + 2], reply[at + 3]};
            InetAddress address = addr(ip);
            if (address != null && !address.isAnyLocalAddress()) route.add(address);
        }
        return route;
    }

    // LA LONGITUD NATIVA ES USHORT: VALIDAR ANTES DE ASIGNAR MEMORIA O TRUNCAR EL PAYLOAD.
    private static void validateProbe(InetAddress dest, int ttl, int payload, int timeoutMs) {
        if (dest == null || dest.isAnyLocalAddress()) throw new IllegalArgumentException("A specific destination is required");
        if (ttl < 1 || ttl > 255) throw new IllegalArgumentException("TTL must be 1..255");
        if (payload < 1 || payload > 65507) throw new IllegalArgumentException("ICMP payload must be 1..65507 bytes");
        if (timeoutMs < 1 || timeoutMs > 60000) throw new IllegalArgumentException("ICMP timeout must be 1..60000 ms");
    }

    private static void validateSourceProbe(InetAddress source, InetAddress dest, int ttl, int timeoutMs) {
        if (source == null || dest == null || source.isAnyLocalAddress()
                || source instanceof Inet4Address != dest instanceof Inet4Address)
            throw new IllegalArgumentException("Source and destination must be specific addresses of the same family");
        validateProbe(dest, ttl, PAYLOAD, timeoutMs);
        if (source instanceof Inet4Address && SEND4_EX == null || source instanceof Inet6Address && SEND6 == null)
            throw new IllegalStateException("Source-bound native ICMP is unavailable");
    }

    private static Reply send6(Inet6Address source, Inet6Address dest, int ttl, int payload, int timeoutMs) {
        validateProbe(dest, ttl, payload, timeoutMs);
        MemorySegment h;
        try {
            h = (MemorySegment) CREATE6.invokeExact();
        } catch (Throwable t) {
            throw new IllegalStateException("Icmp6CreateFile failed", t);
        }
        if (h.address() == -1L) return new Reply(IP_REQ_TIMED_OUT, null, 0);
        int size = payload;
        try (Arena ar = Arena.ofConfined()) {
            // sockaddr_in6: family@0, port@2, flowinfo@4, addr@8 (16), scope_id@24.
            MemorySegment src = ar.allocate(28);
            src.set(JAVA_SHORT, 0, (short) AF_INET6);
            if (source != null) {
                MemorySegment.copy(MemorySegment.ofArray(source.getAddress()), 0, src, 8, 16);
                src.set(JAVA_INT, 24, source.getScopeId());
            }
            MemorySegment dst = ar.allocate(28);
            dst.set(JAVA_SHORT, 0, (short) AF_INET6);
            MemorySegment.copy(MemorySegment.ofArray(dest.getAddress()), 0, dst, 8, 16);
            dst.set(JAVA_INT, 24, dest.getScopeId());
            MemorySegment opt = ar.allocate(16);
            opt.set(JAVA_BYTE, 0, (byte) ttl);
            MemorySegment req = ar.allocate(Math.max(1, size));
            int cap = REPLY_HDR + size + 8;
            MemorySegment reply = ar.allocate(cap);
            long t0 = System.nanoTime();
            int n = (int) SEND6.invokeExact(h, MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL,
                    src, dst, req, (short) size, opt, reply, cap, timeoutMs);
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            if (n == 0) return new Reply(IP_REQ_TIMED_OUT, null, ms);
            // ICMPV6_ECHO_REPLY: IPV6_ADDRESS_EX EMPAQUETADO (sin6_addr@6, 16 bytes) Y Status@28 (RE-ALINEADO A 4)
            byte[] ip = new byte[16];
            MemorySegment.copy(reply, 6, MemorySegment.ofArray(ip), 0, 16);
            int status = reply.get(JAVA_INT, 28);
            return new Reply(status, addr(ip), ms);
        } catch (Throwable t) {
            throw new IllegalStateException("Icmp6SendEcho2 failed", t);
        } finally {
            close(h);
        }
    }

    private static void close(MemorySegment handle) {
        try {
            int ignored = (int) CLOSE.invokeExact(handle);
        } catch (Throwable t) {
            LOGGER.debug(IT, "IcmpCloseHandle failed", t);
        }
    }

    // 4 O 16 BYTES SIEMPRE FORMAN UNA DIRECCION VALIDA; EL catch ES INALCANZABLE
    private static InetAddress addr(byte[] raw) {
        try {
            return InetAddress.getByAddress(raw);
        } catch (UnknownHostException e) {
            return null;
        }
    }
}
