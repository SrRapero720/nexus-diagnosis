package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED;

/**
 * Binding nativo de iphlpapi via java.lang.foreign: reemplaza a route/ipconfig/arp con dos llamadas directas.
 * {@code GetAdaptersAddresses} entrega adaptadores (nombre, MAC, MTU, IPs, DNS, puertas de enlace y DHCP) y
 * {@code GetIpNetTable2} entrega la tabla de vecinos ARP/NDP. Los offsets son los de la ABI x64 de Windows.
 */
@SuppressWarnings("restricted")
public final class Iphlp {
    private static final Marker IT = MarkerManager.getMarker(Iphlp.class.getSimpleName());

    private static final int AF_UNSPEC = 0, AF_INET = 2, AF_INET6 = 23;
    // FLAGS DE GetAdaptersAddresses: SIN ANYCAST NI MULTICAST, CON PUERTAS DE ENLACE (SUSTITUYE A route print)
    private static final int GAA_SKIP_ANYCAST = 0x0002, GAA_SKIP_MULTICAST = 0x0004, GAA_INCLUDE_GATEWAYS = 0x0080;
    private static final int GAA_FLAGS = GAA_SKIP_ANYCAST | GAA_SKIP_MULTICAST | GAA_INCLUDE_GATEWAYS;
    private static final int ERROR_BUFFER_OVERFLOW = 111;

    // OFFSETS x64 DE IP_ADAPTER_ADDRESSES_LH (VER SDK iptypes.h); SIZEOF = 448, VALIDADO CONTRA EL CAMPO Length
    private static final long OFF_LENGTH = 0, OFF_NEXT = 8, OFF_FIRST_UNICAST = 24, OFF_FIRST_DNS = 48,
            OFF_DNS_SUFFIX = 56, OFF_DESCRIPTION = 64, OFF_FRIENDLY = 72, OFF_MAC = 80, OFF_MAC_LEN = 88,
            OFF_MTU = 96, OFF_IF_TYPE = 100, OFF_OPER = 104, OFF_FIRST_GATEWAY = 208, OFF_DHCP_V4 = 232;
    public static final long ADAPTER_SIZEOF = 448;

    // NODO DE LISTA DE DIRECCIONES (UNICAST/DNS/GATEWAY COMPARTEN PREFIJO): Next@8, SOCKET_ADDRESS.lpSockaddr@16
    private static final long OFF_A_NEXT = 8, OFF_A_SOCKADDR = 16;
    private static final long ADDR_NODE_SIZE = 24;

    // MIB_IPNET_TABLE2 (NumEntries@0, filas@8) Y MIB_IPNET_ROW2 x64 (88 BYTES)
    private static final long TABLE_ROWS_OFF = 8, ROW_SIZE = 88;
    private static final long OFF_ROW_ADDR = 0, OFF_ROW_MAC = 40, OFF_ROW_MAC_LEN = 72, OFF_ROW_STATE = 76;
    // NL_NEIGHBOR_STATE: 0 UNREACHABLE, 1 INCOMPLETE, 2 PROBE, 3 DELAY, 4 STALE, 5 REACHABLE, 6 PERMANENT
    private static final int NLNS_INCOMPLETE = 1, NLNS_PERMANENT = 6;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle GAA, GET_NEIGH, FREE_MIB;

    static {
        MethodHandle gaa = null, getNeigh = null, freeMib = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            // ULONG Family, ULONG Flags, PVOID Reserved, PIP_ADAPTER_ADDRESSES Buffer, PULONG SizePointer
            gaa = LINKER.downcallHandle(ip.findOrThrow("GetAdaptersAddresses"),
                    FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
            // ADDRESS_FAMILY Family, PMIB_IPNET_TABLE2 *Table
            getNeigh = LINKER.downcallHandle(ip.findOrThrow("GetIpNetTable2"),
                    FunctionDescriptor.of(JAVA_INT, JAVA_SHORT, ADDRESS));
            freeMib = LINKER.downcallHandle(ip.findOrThrow("FreeMibTable"), FunctionDescriptor.ofVoid(ADDRESS));
            LOGGER.info(IT, "Native iphlpapi bound (GetAdaptersAddresses, GetIpNetTable2, FreeMibTable)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native iphlpapi unavailable: {}", t.toString());
        }
        GAA = gaa;
        GET_NEIGH = getNeigh;
        FREE_MIB = freeMib;
    }

    private Iphlp() {}

    /** Un adaptador de red con sus datos crudos; {@link #up()} indica IfOperStatusUp. */
    public record Adapter(String friendly, String description, String mac, int mtu, int ifType, int operStatus,
                          List<String> unicastV4, List<String> unicastV6, List<String> dnsV4, List<String> dnsV6,
                          String gatewayV4, String gatewayV6, String dhcpV4, String dnsSuffix) {
        public boolean up() {
            return operStatus == 1;
        }
    }

    /** Un vecino de la tabla ARP/NDP: IP, MAC y estado NL_NEIGHBOR_STATE. */
    public record Neighbor(String ip, String mac, int state) {
        public boolean permanent() {
            return state == NLNS_PERMANENT;
        }
    }

    /** Indica si el binding contra iphlpapi quedo enlazado y las llamadas son invocables. */
    public static boolean available() {
        return GAA != null && GET_NEIGH != null && FREE_MIB != null;
    }

    // TODOS LOS ADAPTADORES: RECORRE LA LISTA ENLAZADA DE GetAdaptersAddresses Y EXTRAE CADA CAMPO
    public static List<Adapter> adapters() {
        List<Adapter> out = new ArrayList<>();
        if (GAA == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment buf = fill(ar);
            if (buf == null) return out;
            for (long a = buf.address(); a != 0; ) {
                MemorySegment node = MemorySegment.ofAddress(a).reinterpret(ADAPTER_SIZEOF);
                // AUTO-VALIDACION: EL CAMPO Length ES EL sizeof DE WINDOWS; UN DESAJUSTE DELATA OFFSETS MAL CALCULADOS
                int length = node.get(JAVA_INT_UNALIGNED, OFF_LENGTH);
                if (length != ADAPTER_SIZEOF) {
                    LOGGER.warn(IT, "IP_ADAPTER_ADDRESSES Length={} != computed sizeof {} — layout mismatch", length, ADAPTER_SIZEOF);
                }

                List<String> uniV4 = new ArrayList<>(), uniV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_UNICAST), uniV4, uniV6);
                List<String> dnsV4 = new ArrayList<>(), dnsV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_DNS), dnsV4, dnsV6);
                List<String> gwV4 = new ArrayList<>(), gwV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_GATEWAY), gwV4, gwV6);
                String dhcp = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_DHCP_V4));

                out.add(new Adapter(wstr(node.get(JAVA_LONG_UNALIGNED, OFF_FRIENDLY)),
                        wstr(node.get(JAVA_LONG_UNALIGNED, OFF_DESCRIPTION)),
                        mac(node, OFF_MAC, node.get(JAVA_INT_UNALIGNED, OFF_MAC_LEN)),
                        node.get(JAVA_INT_UNALIGNED, OFF_MTU), node.get(JAVA_INT_UNALIGNED, OFF_IF_TYPE),
                        node.get(JAVA_INT_UNALIGNED, OFF_OPER), uniV4, uniV6, dnsV4, dnsV6,
                        first(gwV4), first(gwV6), dhcp, wstr(node.get(JAVA_LONG_UNALIGNED, OFF_DNS_SUFFIX))));

                a = node.get(JAVA_LONG_UNALIGNED, OFF_NEXT);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "adapters() failed", e);
        }
        return out;
    }

    // TABLA DE VECINOS ARP/NDP (AF_UNSPEC): FILTRA A VECINOS CON MAC RESUELTA, SIN MULTICAST NI BROADCAST
    public static List<Neighbor> neighbors() {
        List<Neighbor> out = new ArrayList<>();
        if (GET_NEIGH == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment tablePtr = ar.allocate(JAVA_LONG);
            int rc;
            try {
                rc = (int) GET_NEIGH.invokeExact((short) AF_UNSPEC, tablePtr);
            } catch (Throwable t) {
                throw new IllegalStateException("GetIpNetTable2 failed", t);
            }
            if (rc != 0) {
                LOGGER.warn(IT, "GetIpNetTable2 rc={}", rc);
                return out;
            }
            long tableAddr = tablePtr.get(JAVA_LONG_UNALIGNED, 0);
            if (tableAddr == 0) return out;
            int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
            if (num > 0) {
                MemorySegment table = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF + (long) num * ROW_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * ROW_SIZE, ROW_SIZE);
                    int state = row.get(JAVA_INT_UNALIGNED, OFF_ROW_STATE);
                    if (state <= NLNS_INCOMPLETE) continue;   // SIN MAC RESUELTA
                    if (row.get(JAVA_INT_UNALIGNED, OFF_ROW_MAC_LEN) != 6) continue;
                    String m = mac(row, OFF_ROW_MAC, 6);
                    if (m.equals("FF:FF:FF:FF:FF:FF") || m.startsWith("01:00:5E") || m.startsWith("33:33")) continue;
                    String neighborIp = sockaddrAt(row, OFF_ROW_ADDR);
                    if (neighborIp == null || multicastOrUnspecified(neighborIp)) continue;
                    out.add(new Neighbor(neighborIp, m, state));
                }
            }
            try {
                FREE_MIB.invokeExact(MemorySegment.ofAddress(tableAddr));
            } catch (Throwable t) {
                LOGGER.debug(IT, "FreeMibTable failed", t);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "neighbors() failed", e);
        }
        return out;
    }

    /** Longitud del primer adaptador segun Windows; solo para la prueba de auto-validacion del layout. */
    public static long adapterLengthField() {
        if (GAA == null) return -1;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment buf = fill(ar);
            return buf == null ? -1 : Integer.toUnsignedLong(buf.get(JAVA_INT_UNALIGNED, OFF_LENGTH));
        }
    }

    // ===================== HELPERS NATIVOS =====================

    // LLENA UN BUFFER CON GetAdaptersAddresses CRECIENDOLO SI DESBORDA; DEVUELVE EL PRIMER ADAPTADOR O NULL
    private static MemorySegment fill(Arena ar) {
        long size = 16384;
        for (int attempt = 0; attempt < 4; attempt++) {
            MemorySegment buf = ar.allocate(size);
            MemorySegment sizePtr = ar.allocate(JAVA_INT);
            sizePtr.set(JAVA_INT, 0, (int) size);
            int rc;
            try {
                rc = (int) GAA.invokeExact(AF_UNSPEC, GAA_FLAGS, MemorySegment.NULL, buf, sizePtr);
            } catch (Throwable t) {
                throw new IllegalStateException("GetAdaptersAddresses failed", t);
            }
            if (rc == ERROR_BUFFER_OVERFLOW) {
                size = Integer.toUnsignedLong(sizePtr.get(JAVA_INT, 0));
                continue;
            }
            if (rc != 0) {
                LOGGER.warn(IT, "GetAdaptersAddresses rc={}", rc);
                return null;
            }
            return buf.address() == 0 ? null : buf;
        }
        return null;
    }

    // RECORRE UNA LISTA DE NODOS DE DIRECCION Y REPARTE CADA IP EN v4 O v6
    private static void collectAddrs(long head, List<String> v4, List<String> v6) {
        for (long n = head; n != 0; ) {
            MemorySegment node = MemorySegment.ofAddress(n).reinterpret(ADDR_NODE_SIZE);
            String ip = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_A_SOCKADDR));
            if (ip != null) {
                if (ip.indexOf(':') >= 0) {
                    if (!v6.contains(ip)) v6.add(ip);
                } else if (!v4.contains(ip)) {
                    v4.add(ip);
                }
            }
            n = node.get(JAVA_LONG_UNALIGNED, OFF_A_NEXT);
        }
    }

    // PARSEA UN sockaddr APUNTADO POR lpSockaddr (v4 O v6), O null SI ES NULL / FAMILIA DESCONOCIDA
    private static String sockaddr(long lpSockaddr) {
        return lpSockaddr == 0 ? null : sockaddrAt(MemorySegment.ofAddress(lpSockaddr).reinterpret(28), 0);
    }

    // PARSEA UN sockaddr EMBEBIDO EN seg A PARTIR DE off: family@0, sin_addr@4 (v4) O sin6_addr@8 (v6)
    private static String sockaddrAt(MemorySegment seg, long off) {
        int fam = seg.get(JAVA_SHORT_UNALIGNED, off) & 0xFFFF;
        try {
            if (fam == AF_INET) {
                byte[] b = new byte[4];
                MemorySegment.copy(seg, JAVA_BYTE, off + 4, b, 0, 4);
                return InetAddress.getByAddress(b).getHostAddress();
            }
            if (fam == AF_INET6) {
                byte[] b = new byte[16];
                MemorySegment.copy(seg, JAVA_BYTE, off + 8, b, 0, 16);
                return IpTool.stripZone(InetAddress.getByAddress(b).getHostAddress());
            }
        } catch (UnknownHostException e) {
            // 4 O 16 BYTES SIEMPRE FORMAN UNA DIRECCION VALIDA: INALCANZABLE
        }
        return null;
    }

    // MAC EN MAYUSCULAS AA:BB:CC:... TOMANDO len BYTES DESDE off
    private static String mac(MemorySegment seg, long off, int len) {
        if (len <= 0) return "";
        if (len > 32) len = 32;
        StringBuilder b = new StringBuilder(len * 3);
        for (int i = 0; i < len; i++) {
            if (i > 0) b.append(':');
            int v = seg.get(JAVA_BYTE, off + i) & 0xFF;
            b.append(Character.forDigit(v >>> 4, 16)).append(Character.forDigit(v & 0xF, 16));
        }
        return b.toString().toUpperCase();
    }

    // CADENA UTF-16 TERMINADA EN NULO APUNTADA POR ptr (PWCHAR), ACOTADA DEFENSIVAMENTE
    private static String wstr(long ptr) {
        if (ptr == 0) return "";
        MemorySegment s = MemorySegment.ofAddress(ptr).reinterpret(1024);
        StringBuilder b = new StringBuilder(64);
        for (long i = 0; i < 512; i++) {
            char c = (char) (s.get(JAVA_SHORT_UNALIGNED, i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }

    private static boolean multicastOrUnspecified(String ip) {
        if (ip.equals("0.0.0.0") || ip.equals("::")) return true;
        if (ip.indexOf(':') < 0) {
            int dot = ip.indexOf('.');
            int a = dot < 0 ? -1 : parseOctet(ip.substring(0, dot));
            return a >= 224 && a <= 239;
        }
        String low = ip.toLowerCase();
        return low.startsWith("ff");
    }

    private static int parseOctet(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String first(List<String> list) {
        return list.isEmpty() ? "" : list.get(0);
    }
}
