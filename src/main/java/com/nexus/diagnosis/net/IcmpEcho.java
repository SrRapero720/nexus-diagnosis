package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Sonda ICMP nativa sobre iphlpapi (IcmpSendEcho para v4, Icmp6SendEcho2 para v6), sin privilegios de
 * administrador. Fuerza el TTL por IP_OPTION_INFORMATION y mide el RTT con nanoTime; base de Traceroute.
 */
@SuppressWarnings("restricted")
public final class IcmpEcho {
    private static final Marker IT = MarkerManager.getMarker(IcmpEcho.class.getSimpleName());

    // IP_STATUS RELEVANTES: DESTINO ALCANZADO Y "SIN RESPUESTA" (TIMEOUT); v4 Y v6 COMPARTEN CODIGOS
    public static final int IP_SUCCESS = 0;
    public static final int IP_REQ_TIMED_OUT = 11010;

    private static final int AF_INET6 = 23;
    private static final short PAYLOAD = 32;   // MISMOS 32 BYTES DE DATOS QUE tracert
    private static final int REPLY_CAP = 256;  // HOLGADO: ICMP(V6)_ECHO_REPLY + payload + error ICMP, sirve en 32/64-bit

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle CREATE4, CREATE6, CLOSE, SEND4, SEND6;

    static {
        MethodHandle create4 = null, create6 = null, close = null, send4 = null, send6 = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            create4 = LINKER.downcallHandle(ip.findOrThrow("IcmpCreateFile"), FunctionDescriptor.of(ADDRESS));
            create6 = LINKER.downcallHandle(ip.findOrThrow("Icmp6CreateFile"), FunctionDescriptor.of(ADDRESS));
            close = LINKER.downcallHandle(ip.findOrThrow("IcmpCloseHandle"), FunctionDescriptor.of(JAVA_INT, ADDRESS));
            // HANDLE, IPAddr(DWORD), RequestData, RequestSize(WORD), Options, ReplyBuffer, ReplySize, Timeout
            send4 = LINKER.downcallHandle(ip.findOrThrow("IcmpSendEcho"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_SHORT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT));
            // HANDLE, Event, ApcRoutine, ApcContext, SourceAddr, DestAddr, RequestData, RequestSize, Options, ReplyBuffer, ReplySize, Timeout
            send6 = LINKER.downcallHandle(ip.findOrThrow("Icmp6SendEcho2"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_SHORT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT));
            LOGGER.info(IT, "Native ICMP bound to iphlpapi (IcmpSendEcho, Icmp6SendEcho2)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native ICMP unavailable, iphlpapi not bound: {}", t.toString());
        }
        CREATE4 = create4;
        CREATE6 = create6;
        CLOSE = close;
        SEND4 = send4;
        SEND6 = send6;
    }

    private IcmpEcho() {}

    /** Resultado de una sonda: estado IP_STATUS, quien respondio (null si nadie) y el RTT medido en ms. */
    public record Reply(int status, InetAddress from, double ms) {
        public boolean reached() {
            return status == IP_SUCCESS;
        }

        public boolean answered() {
            return from != null;
        }
    }

    /** Indica si el binding contra iphlpapi quedo enlazado y las sondas son invocables. */
    public static boolean available() {
        return SEND4 != null && SEND6 != null;
    }

    // UNA SONDA ICMP CON EL TTL DADO; DELEGA POR FAMILIA. MIDE SOLO LA LLAMADA NATIVA CON nanoTime
    public static Reply probe(InetAddress dest, int ttl, int timeoutMs) {
        return dest instanceof Inet6Address v6 ? probe6(v6, ttl, timeoutMs) : probe4(dest, ttl, timeoutMs);
    }

    private static Reply probe4(InetAddress dest, int ttl, int timeoutMs) {
        byte[] a = dest.getAddress();
        // IPAddr VA EN ORDEN DE RED: EL DWORD LITTLE-ENDIAN DEBE TENER LOS OCTETOS a.b.c.d EN MEMORIA
        int dw = (a[0] & 0xFF) | ((a[1] & 0xFF) << 8) | ((a[2] & 0xFF) << 16) | ((a[3] & 0xFF) << 24);
        MemorySegment h;
        try {
            h = (MemorySegment) CREATE4.invokeExact();
        } catch (Throwable t) {
            throw new IllegalStateException("IcmpCreateFile failed", t);
        }
        if (h.address() == -1L) return new Reply(IP_REQ_TIMED_OUT, null, 0);  // INVALID_HANDLE_VALUE
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment opt = ar.allocate(16);       // IP_OPTION_INFORMATION: SOLO EL Ttl, EL RESTO A CERO
            opt.set(JAVA_BYTE, 0, (byte) ttl);
            MemorySegment req = ar.allocate(PAYLOAD);
            MemorySegment reply = ar.allocate(REPLY_CAP);
            long t0 = System.nanoTime();
            int n = (int) SEND4.invokeExact(h, dw, req, PAYLOAD, opt, reply, REPLY_CAP, timeoutMs);
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            if (n == 0) return new Reply(IP_REQ_TIMED_OUT, null, ms);
            // ICMP_ECHO_REPLY: Address(IPAddr)@0, Status@4 — SOLO LA CABECERA, ASI EL PUNTERO 32/64-bit NO ESTORBA
            byte[] ip = new byte[4];
            MemorySegment.copy(reply, 0, MemorySegment.ofArray(ip), 0, 4);
            int status = reply.get(JAVA_INT, 4);
            return new Reply(status, addr(ip), ms);
        } catch (Throwable t) {
            throw new IllegalStateException("IcmpSendEcho failed", t);
        } finally {
            close(h);
        }
    }

    private static Reply probe6(Inet6Address dest, int ttl, int timeoutMs) {
        MemorySegment h;
        try {
            h = (MemorySegment) CREATE6.invokeExact();
        } catch (Throwable t) {
            throw new IllegalStateException("Icmp6CreateFile failed", t);
        }
        if (h.address() == -1L) return new Reply(IP_REQ_TIMED_OUT, null, 0);
        try (Arena ar = Arena.ofConfined()) {
            // sockaddr_in6: family@0, port@2, flowinfo@4, addr@8 (16), scope_id@24. ORIGEN = in6addr_any (solo family)
            MemorySegment src = ar.allocate(28);
            src.set(JAVA_SHORT, 0, (short) AF_INET6);
            MemorySegment dst = ar.allocate(28);
            dst.set(JAVA_SHORT, 0, (short) AF_INET6);
            MemorySegment.copy(MemorySegment.ofArray(dest.getAddress()), 0, dst, 8, 16);
            dst.set(JAVA_INT, 24, dest.getScopeId());
            MemorySegment opt = ar.allocate(16);
            opt.set(JAVA_BYTE, 0, (byte) ttl);
            MemorySegment req = ar.allocate(PAYLOAD);
            MemorySegment reply = ar.allocate(REPLY_CAP);
            long t0 = System.nanoTime();
            int n = (int) SEND6.invokeExact(h, MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL,
                    src, dst, req, PAYLOAD, opt, reply, REPLY_CAP, timeoutMs);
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
