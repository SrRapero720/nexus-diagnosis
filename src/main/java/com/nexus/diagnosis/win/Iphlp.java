package com.nexus.diagnosis.win;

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

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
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
import com.nexus.diagnosis.net.IpTools;

/**
 * Binding nativo de iphlpapi via java.lang.foreign: reemplaza a route/ipconfig/arp con llamadas directas.
 * {@code GetAdaptersAddresses} entrega adaptadores (nombre, MAC, MTU, velocidades, IPs con prefijo, DNS,
 * puertas de enlace, metricas y DHCP); {@code GetIpForwardTable2} entrega la tabla de rutas completa;
 * {@code GetIpInterfaceTable} entrega la MTU y la metrica por familia; {@code GetIpNetTable2} entrega la
 * tabla de vecinos ARP/NDP; {@code GetIfTable2} entrega los contadores y el estado de medio por interfaz.
 * Los offsets son los de la ABI x64 de Windows y se autovalidan donde se puede.
 */
@SuppressWarnings("restricted")
public final class Iphlp {
    private static final Marker IT = MarkerManager.getMarker(Iphlp.class.getSimpleName());

    private static final int AF_UNSPEC = 0, AF_INET = 2, AF_INET6 = 23;
    // FLAGS DE GetAdaptersAddresses: SIN ANYCAST NI MULTICAST, CON PUERTAS DE ENLACE (SUSTITUYE A route print)
    private static final int GAA_SKIP_ANYCAST = 0x0002, GAA_SKIP_MULTICAST = 0x0004, GAA_INCLUDE_GATEWAYS = 0x0080;
    private static final int GAA_FLAGS = GAA_SKIP_ANYCAST | GAA_SKIP_MULTICAST | GAA_INCLUDE_GATEWAYS;
    private static final int ERROR_BUFFER_OVERFLOW = 111, IP_ADAPTER_DHCP_ENABLED = 0x0004;

    // OFFSETS x64 DE IP_ADAPTER_ADDRESSES_LH (VER SDK iptypes.h); SIZEOF = 448, VALIDADO CONTRA EL CAMPO Length.
    // AdapterName ES UN PCHAR (ANSI) CON EL GUID {8-4-4-4-12}; VA ENTRE Next@8 Y FirstUnicastAddress@24
    private static final long OFF_LENGTH = 0, OFF_IF_INDEX = 4, OFF_NEXT = 8, OFF_ADAPTER_NAME = 16, OFF_FIRST_UNICAST = 24,
            OFF_FIRST_DNS = 48, OFF_DNS_SUFFIX = 56, OFF_DESCRIPTION = 64, OFF_FRIENDLY = 72, OFF_MAC = 80,
            OFF_MAC_LEN = 88, OFF_FLAGS = 92, OFF_MTU = 96, OFF_IF_TYPE = 100, OFF_OPER = 104, OFF_IPV6_IF_INDEX = 108,
            OFF_TX_SPEED = 184, OFF_RX_SPEED = 192, OFF_FIRST_GATEWAY = 208, OFF_IPV4_METRIC = 216,
            OFF_IPV6_METRIC = 220, OFF_DHCP_V4 = 232;
    public static final long ADAPTER_SIZEOF = 448;

    // NODO DE DNS/GATEWAY (Next@8, SOCKET_ADDRESS.lpSockaddr@16); LEER 24 BYTES BASTA PARA AMBOS CAMPOS
    private static final long OFF_A_NEXT = 8, OFF_A_SOCKADDR = 16;
    private static final long ADDR_NODE_SIZE = 24;
    // IP_ADAPTER_UNICAST_ADDRESS_LH x64 (SIZEOF 64): ORIGENES@32/36, DadState@40 Y OnLinkPrefixLength@56
    private static final long OFF_U_PREFIX_ORIGIN = 32, OFF_U_SUFFIX_ORIGIN = 36, OFF_U_DAD_STATE = 40,
            OFF_U_ONLINK_PREFIX = 56, UNICAST_NODE_SIZE = 64;

    // TABLAS MIB (NumEntries@0, filas@8) — TODAS COMPARTEN LA CABECERA Y SE LIBERAN CON FreeMibTable
    private static final long TABLE_ROWS_OFF = 8;
    // MIB_IPNET_ROW2 x64 (88 BYTES): VECINOS ARP/NDP
    private static final long ROW_SIZE = 88;
    private static final long OFF_ROW_ADDR = 0, OFF_ROW_IFINDEX = 28, OFF_ROW_MAC = 40, OFF_ROW_MAC_LEN = 72,
            OFF_ROW_STATE = 76;
    // NL_NEIGHBOR_STATE: 0 UNREACHABLE, 1 INCOMPLETE, 2 PROBE, 3 DELAY, 4 STALE, 5 REACHABLE, 6 PERMANENT
    private static final int NLNS_INCOMPLETE = 1, NLNS_PERMANENT = 6;

    // MIB_IPFORWARD_ROW2 x64 (104 BYTES): Luid@0, ifIndex@8, DestinationPrefix(SOCKADDR_INET@12 + len@40),
    // NextHop(SOCKADDR_INET@44), SitePrefixLen@72, ValidLifetime@76, PreferredLifetime@80, Metric@84,
    // Protocol@88, Loopback@92. LA ALINEACION DE SOCKADDR_INET ES 4 (NO 8), POR ESO DestinationPrefix ES @12
    private static final long ROUTE_ROW_SIZE = 104;
    private static final long OFF_R_IFINDEX = 8, OFF_R_DEST = 12, OFF_R_DEST_PREFIXLEN = 40,
            OFF_R_NEXTHOP = 44, OFF_R_METRIC = 84, OFF_R_LOOPBACK = 92;

    // MIB_IPINTERFACE_ROW x64 (168 BYTES): Family@0, ifIndex@16, DadTransmits@56, ZoneIndices[16]@80,
    // SitePrefixLen@144, Metric@148, NlMtu@152. ES LA MTU AUTORITATIVA POR FAMILIA
    private static final long IF_ROW_SIZE = 168;
    private static final long OFF_IF_FAMILY = 0, OFF_IF_INDEX_ROW = 16, OFF_IF_DAD_TRANSMITS = 56,
            OFF_IF_RETRANSMIT = 64,
            OFF_IF_METRIC = 148, OFF_IF_MTU = 152;

    // MIB_IF_ROW2 x64 (1352 BYTES, MIB_IF_TABLE2 CON NumEntries@0 Y FILAS@8): CONTADORES, ESTADO DE MEDIO Y
    // ENLACE POR INTERFAZ. InterfaceIndex@8, Alias[257]@28, Description[257]@542, Mtu@1124, MediaType@1136,
    // PhysicalMediumType@1140, OperStatus@1156 (TRAS EL BITFIELD DE 1 BYTE @1152), AdminStatus@1160,
    // MediaConnectState@1164, Tx/RxLinkSpeed@1192/1200 Y LOS CONTADORES ULONG64 DESDE InOctets@1208
    private static final long IFROW2_SIZE = 1352;
    private static final long OFF_I2_INDEX = 8, OFF_I2_ALIAS = 28, OFF_I2_DESC = 542, OFF_I2_MTU = 1124,
            OFF_I2_MEDIATYPE = 1136, OFF_I2_PHYSMEDIUM = 1140, OFF_I2_OPER = 1156, OFF_I2_ADMIN = 1160,
            OFF_I2_CONNECT = 1164, OFF_I2_TXSPEED = 1192, OFF_I2_RXSPEED = 1200,
            OFF_I2_INOCTETS = 1208, OFF_I2_INUCAST = 1216, OFF_I2_INNUCAST = 1224, OFF_I2_INDISCARDS = 1232,
            OFF_I2_INERRORS = 1240, OFF_I2_INMCASTOCTETS = 1264, OFF_I2_INBCASTOCTETS = 1272,
            OFF_I2_OUTOCTETS = 1280, OFF_I2_OUTUCAST = 1288, OFF_I2_OUTNUCAST = 1296,
            OFF_I2_OUTDISCARDS = 1304, OFF_I2_OUTERRORS = 1312, OFF_I2_OUTMCASTOCTETS = 1328,
            OFF_I2_OUTBCASTOCTETS = 1336;
    private static final int IF_STR_CHARS = 257;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor GAA = FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor MIB_TABLE = FunctionDescriptor.of(JAVA_INT, JAVA_SHORT, ADDRESS);
        public static final FunctionDescriptor IF2 = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor RESOLVE_NEIGHBOR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE_MIB = FunctionDescriptor.ofVoid(ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle GAA, GET_NEIGH, GET_ROUTES, GET_IFTABLE, GET_IF2, RESOLVE_NEIGHBOR, FREE_MIB;

    static {
        MethodHandle gaa = null, getNeigh = null, getRoutes = null, getIfTable = null, getIf2 = null,
                resolveNeighbor = null, freeMib = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            gaa = LINKER.downcallHandle(ip.findOrThrow("GetAdaptersAddresses"), Desc.GAA);
            getNeigh = LINKER.downcallHandle(ip.findOrThrow("GetIpNetTable2"), Desc.MIB_TABLE);
            getRoutes = LINKER.downcallHandle(ip.findOrThrow("GetIpForwardTable2"), Desc.MIB_TABLE);
            getIfTable = LINKER.downcallHandle(ip.findOrThrow("GetIpInterfaceTable"), Desc.MIB_TABLE);
            getIf2 = LINKER.downcallHandle(ip.findOrThrow("GetIfTable2"), Desc.IF2);
            resolveNeighbor = LINKER.downcallHandle(ip.findOrThrow("ResolveIpNetEntry2"), Desc.RESOLVE_NEIGHBOR);
            freeMib = LINKER.downcallHandle(ip.findOrThrow("FreeMibTable"), Desc.FREE_MIB);
            LOGGER.info(IT, "Native iphlpapi bound (adapters, routes, interfaces, neighbors, counters, ARP resolve)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native iphlpapi unavailable: {}", t.toString());
        }
        GAA = gaa;
        GET_NEIGH = getNeigh;
        GET_ROUTES = getRoutes;
        GET_IFTABLE = getIfTable;
        GET_IF2 = getIf2;
        RESOLVE_NEIGHBOR = resolveNeighbor;
        FREE_MIB = freeMib;
    }

    private Iphlp() {}

    /** MTU, metrica y cantidad de sondas DAD de una interfaz/familia, de GetIpInterfaceTable. */
    public record IfRow(int family, int ifIndex, long mtu, long metric, int dadTransmits,
                        int retransmitTimeMs) {}

    /**
     * Estado y contadores por interfaz de GetIfTable2: velocidades de enlace, tipo y conexion del medio, y los
     * contadores crudos de octetos, paquetes unicast, errores y descartes por sentido. Los contadores son
     * monotonos; la diferencia entre dos lecturas da la tasa de errores/descartes por segundo.
     */
    public record IfStats(int ifIndex, String alias, String description, int mediaType, int physicalMediumType,
                          int mediaConnectState, int operStatus, int adminStatus, long txSpeed, long rxSpeed,
                          long inOctets, long inUcastPkts, long inNUcastPkts, long inMulticastOctets,
                          long inBroadcastOctets, long inErrors, long inDiscards,
                          long outOctets, long outUcastPkts, long outNUcastPkts, long outMulticastOctets,
                          long outBroadcastOctets, long outErrors, long outDiscards) {
        public boolean connected() {
            return mediaConnectState == 1;
        }

        public boolean disconnected() {
            return mediaConnectState == 2;
        }
    }

    /** Un vecino de la tabla ARP/NDP: interfaz, IP, MAC y estado NL_NEIGHBOR_STATE. */
    public record Neighbor(int ifIndex, String ip, String mac, int state) {
        public boolean permanent() {
            return state == NLNS_PERMANENT;
        }
    }

    /** Foto de la tabla vecinal que distingue una tabla vacía de un fallo de lectura nativo. */
    public record NeighborSnapshot(boolean ok, List<Neighbor> neighbors) {
        public NeighborSnapshot {
            neighbors = neighbors == null ? List.of() : List.copyOf(neighbors);
        }
    }

    /** Resultado de una resolución ARP fresca y dirigida a una interfaz concreta. */
    public record NeighborResolution(boolean checked, String mac, int code) {}

    /** Indica si el binding contra iphlpapi quedo enlazado y las llamadas son invocables. */
    public static boolean available() {
        return GAA != null && GET_NEIGH != null && FREE_MIB != null;
    }

    /**
     * Fuerza una resolución ARP/NDP sobre la interfaz indicada. Una MAC vacía con {@code checked=true}
     * significa que la consulta terminó sin encontrar un vecino; {@code checked=false} es un fallo no concluyente.
     */
    public static NeighborResolution resolveNeighbor(int ifIndex, String ip) {
        if (RESOLVE_NEIGHBOR == null || ifIndex <= 0 || ip == null) return new NeighborResolution(false, "", -1);
        byte[] address;
        try {
            address = InetAddress.ofLiteral(IpTools.stripZone(ip)).getAddress();
        } catch (IllegalArgumentException e) {
            return new NeighborResolution(false, "", -1);
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment row = arena.allocate(ROW_SIZE, 8);
            row.fill((byte) 0);
            if (address.length == 4) {
                row.set(JAVA_SHORT_UNALIGNED, OFF_ROW_ADDR, (short) AF_INET);
                for (int i = 0; i < address.length; i++) row.set(JAVA_BYTE, OFF_ROW_ADDR + 4 + i, address[i]);
            } else if (address.length == 16) {
                row.set(JAVA_SHORT_UNALIGNED, OFF_ROW_ADDR, (short) AF_INET6);
                for (int i = 0; i < address.length; i++) row.set(JAVA_BYTE, OFF_ROW_ADDR + 8 + i, address[i]);
                if ((address[0] & 0xFF) == 0xFE && (address[1] & 0xC0) == 0x80)
                    row.set(JAVA_INT_UNALIGNED, OFF_ROW_ADDR + 24, ifIndex);
            } else {
                return new NeighborResolution(false, "", -1);
            }
            row.set(JAVA_INT_UNALIGNED, OFF_ROW_IFINDEX, ifIndex);
            int rc;
            try {
                rc = (int) RESOLVE_NEIGHBOR.invokeExact(row, MemorySegment.NULL);
            } catch (Throwable t) {
                throw new IllegalStateException("ResolveIpNetEntry2 failed", t);
            }
            if (rc == 0 && row.get(JAVA_INT_UNALIGNED, OFF_ROW_MAC_LEN) == 6)
                return new NeighborResolution(true, mac(row, OFF_ROW_MAC, 6), 0);
            // SIN RESPUESTA ARP: NOT_FOUND, BAD_NET_NAME, HOST_UNREACHABLE, WAIT_TIMEOUT O TIMEOUT
            if (rc == 1168 || rc == 67 || rc == 1232 || rc == 258 || rc == 1460)
                return new NeighborResolution(true, "", rc);
            return new NeighborResolution(false, "", rc);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "ResolveIpNetEntry2 failed for ifIndex={} ip={}", ifIndex, ip, e);
            return new NeighborResolution(false, "", -1);
        }
    }

    // TODOS LOS ADAPTADORES: RECORRE LA LISTA ENLAZADA DE GetAdaptersAddresses Y EXTRAE CADA CAMPO
    public static List<IphlpAdapter> adapters() {
        List<IphlpAdapter> out = new ArrayList<>();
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

                List<IphlpUnicast> uniV4 = new ArrayList<>(), uniV6 = new ArrayList<>();
                collectUnicast(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_UNICAST), uniV4, uniV6);
                List<String> dnsV4 = new ArrayList<>(), dnsV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_DNS), dnsV4, dnsV6);
                List<String> gwV4 = new ArrayList<>(), gwV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_GATEWAY), gwV4, gwV6);
                String dhcp = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_DHCP_V4));

                out.add(new IphlpAdapter(WinTools.wstr(node.get(JAVA_LONG_UNALIGNED, OFF_FRIENDLY)),
                        WinTools.wstr(node.get(JAVA_LONG_UNALIGNED, OFF_DESCRIPTION)),
                        mac(node, OFF_MAC, node.get(JAVA_INT_UNALIGNED, OFF_MAC_LEN)),
                        WinTools.astr(node.get(JAVA_LONG_UNALIGNED, OFF_ADAPTER_NAME)),
                        node.get(JAVA_INT_UNALIGNED, OFF_IF_INDEX), node.get(JAVA_INT_UNALIGNED, OFF_IPV6_IF_INDEX),
                        node.get(JAVA_INT_UNALIGNED, OFF_MTU), node.get(JAVA_INT_UNALIGNED, OFF_IF_TYPE),
                        node.get(JAVA_INT_UNALIGNED, OFF_OPER), node.get(JAVA_LONG_UNALIGNED, OFF_TX_SPEED),
                        node.get(JAVA_LONG_UNALIGNED, OFF_RX_SPEED), node.get(JAVA_INT_UNALIGNED, OFF_IPV4_METRIC),
                        node.get(JAVA_INT_UNALIGNED, OFF_IPV6_METRIC), uniV4, uniV6, dnsV4, dnsV6,
                        first(gwV4), first(gwV6),
                        (node.get(JAVA_INT_UNALIGNED, OFF_FLAGS) & IP_ADAPTER_DHCP_ENABLED) != 0, dhcp,
                        WinTools.wstr(node.get(JAVA_LONG_UNALIGNED, OFF_DNS_SUFFIX))));

                a = node.get(JAVA_LONG_UNALIGNED, OFF_NEXT);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "adapters() failed", e);
        }
        return out;
    }

    // TABLA DE RUTAS COMPLETA (AF_UNSPEC): DELATA MULTIPLES RUTAS POR DEFECTO Y CONFLICTOS DE METRICA
    public static List<IphlpRoute> routes() {
        List<IphlpRoute> out = new ArrayList<>();
        if (GET_ROUTES == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            long tableAddr = mibTableAddr(GET_ROUTES, ar, "GetIpForwardTable2");
            if (tableAddr == 0) return out;
            int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
            if (num > 0) {
                MemorySegment table = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF + (long) num * ROUTE_ROW_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * ROUTE_ROW_SIZE, ROUTE_ROW_SIZE);
                    String dest = sockaddrAt(row, OFF_R_DEST);
                    if (dest == null) continue;
                    int prefixLen = row.get(JAVA_BYTE, OFF_R_DEST_PREFIXLEN) & 0xFF;
                    String nextHop = sockaddrAt(row, OFF_R_NEXTHOP);
                    long metric = Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_R_METRIC));
                    boolean loopback = row.get(JAVA_BYTE, OFF_R_LOOPBACK) != 0;
                    out.add(new IphlpRoute(dest, prefixLen, nextHop == null ? "" : nextHop,
                            row.get(JAVA_INT_UNALIGNED, OFF_R_IFINDEX), metric, loopback));
                }
            }
            freeMib(tableAddr);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "routes() failed", e);
        }
        return out;
    }

    // MTU Y METRICA POR FAMILIA E INTERFAZ: LA MTU v6 PUEDE SER MENOR QUE LA v4 (TUNEL / PPPoE)
    public static List<IfRow> interfaces() {
        List<IfRow> out = new ArrayList<>();
        if (GET_IFTABLE == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            long tableAddr = mibTableAddr(GET_IFTABLE, ar, "GetIpInterfaceTable");
            if (tableAddr == 0) return out;
            int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
            if (num > 0) {
                MemorySegment table = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF + (long) num * IF_ROW_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * IF_ROW_SIZE, IF_ROW_SIZE);
                    int family = row.get(JAVA_SHORT_UNALIGNED, OFF_IF_FAMILY) & 0xFFFF;
                    long metric = Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_IF_METRIC));
                    long mtu = Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_IF_MTU));
                    out.add(new IfRow(family, row.get(JAVA_INT_UNALIGNED, OFF_IF_INDEX_ROW), mtu, metric,
                            row.get(JAVA_INT_UNALIGNED, OFF_IF_DAD_TRANSMITS),
                            row.get(JAVA_INT_UNALIGNED, OFF_IF_RETRANSMIT)));
                }
            }
            freeMib(tableAddr);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "interfaces() failed", e);
        }
        return out;
    }

    // CONTADORES Y ESTADO DE MEDIO POR INTERFAZ (GetIfTable2): LA SEÑAL HONESTA DE ERRORES/DESCARTES DEL NIC
    public static List<IfStats> ifStats() {
        List<IfStats> out = new ArrayList<>();
        if (GET_IF2 == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment tablePtr = ar.allocate(JAVA_LONG);
            int rc;
            try {
                rc = (int) GET_IF2.invokeExact(tablePtr);
            } catch (Throwable t) {
                throw new IllegalStateException("GetIfTable2 failed", t);
            }
            if (rc != 0) {
                LOGGER.warn(IT, "GetIfTable2 rc={}", rc);
                return out;
            }
            long tableAddr = tablePtr.get(JAVA_LONG_UNALIGNED, 0);
            if (tableAddr == 0) return out;
            int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
            if (num > 0) {
                MemorySegment table = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF + (long) num * IFROW2_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * IFROW2_SIZE, IFROW2_SIZE);
                    out.add(new IfStats(row.get(JAVA_INT_UNALIGNED, OFF_I2_INDEX),
                            wstrAt(row, OFF_I2_ALIAS, IF_STR_CHARS), wstrAt(row, OFF_I2_DESC, IF_STR_CHARS),
                            row.get(JAVA_INT_UNALIGNED, OFF_I2_MEDIATYPE), row.get(JAVA_INT_UNALIGNED, OFF_I2_PHYSMEDIUM),
                            row.get(JAVA_INT_UNALIGNED, OFF_I2_CONNECT), row.get(JAVA_INT_UNALIGNED, OFF_I2_OPER),
                            row.get(JAVA_INT_UNALIGNED, OFF_I2_ADMIN), row.get(JAVA_LONG_UNALIGNED, OFF_I2_TXSPEED),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_RXSPEED), row.get(JAVA_LONG_UNALIGNED, OFF_I2_INOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INUCAST), row.get(JAVA_LONG_UNALIGNED, OFF_I2_INNUCAST),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INMCASTOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INBCASTOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INERRORS), row.get(JAVA_LONG_UNALIGNED, OFF_I2_INDISCARDS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTOCTETS), row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTUCAST),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTNUCAST),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTMCASTOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTBCASTOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTERRORS), row.get(JAVA_LONG_UNALIGNED, OFF_I2_OUTDISCARDS)));
                }
            }
            freeMib(tableAddr);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "ifStats() failed", e);
        }
        return out;
    }

    // TABLA DE VECINOS ARP/NDP (AF_UNSPEC): FILTRA A VECINOS CON MAC RESUELTA, SIN MULTICAST NI BROADCAST
    public static List<Neighbor> neighbors() {
        return neighborSnapshot().neighbors();
    }

    /** Lee la tabla ARP/NDP conservando si la llamada nativa terminó correctamente. */
    public static NeighborSnapshot neighborSnapshot() {
        List<Neighbor> out = new ArrayList<>();
        if (GET_NEIGH == null) return new NeighborSnapshot(false, out);
        long tableAddr = 0;
        try (Arena ar = Arena.ofConfined()) {
            tableAddr = mibTableAddr(GET_NEIGH, ar, "GetIpNetTable2");
            if (tableAddr == 0) return new NeighborSnapshot(false, out);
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
                    out.add(new Neighbor(row.get(JAVA_INT_UNALIGNED, OFF_ROW_IFINDEX), neighborIp, m, state));
                }
            }
            freeMib(tableAddr);
            tableAddr = 0;
            return new NeighborSnapshot(true, out);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "neighborSnapshot() failed", e);
            if (tableAddr != 0) freeMib(tableAddr);
            return new NeighborSnapshot(false, out);
        }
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

    // INVOCA UN GETTER MIB (Family, *Table)->DWORD Y DEVUELVE LA DIRECCION DE LA TABLA, O 0 SI FALLA
    private static long mibTableAddr(MethodHandle getter, Arena ar, String name) {
        MemorySegment tablePtr = ar.allocate(JAVA_LONG);
        int rc;
        try {
            rc = (int) getter.invokeExact((short) AF_UNSPEC, tablePtr);
        } catch (Throwable t) {
            throw new IllegalStateException(name + " failed", t);
        }
        if (rc != 0) {
            LOGGER.warn(IT, "{} rc={}", name, rc);
            return 0;
        }
        return tablePtr.get(JAVA_LONG_UNALIGNED, 0);
    }

    // LIBERA UNA TABLA MIB ASIGNADA POR EL SISTEMA; UN FALLO AQUI SOLO FILTRA MEMORIA, NO ROMPE EL RESULTADO
    private static void freeMib(long tableAddr) {
        try {
            FREE_MIB.invokeExact(MemorySegment.ofAddress(tableAddr));
        } catch (Throwable t) {
            LOGGER.debug(IT, "FreeMibTable failed", t);
        }
    }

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

    // RECORRE LA LISTA DE NODOS UNICAST Y REPARTE CADA IP (CON SU PREFIJO OnLinkPrefixLength) EN v4 O v6
    private static void collectUnicast(long head, List<IphlpUnicast> v4, List<IphlpUnicast> v6) {
        for (long n = head; n != 0; ) {
            MemorySegment node = MemorySegment.ofAddress(n).reinterpret(UNICAST_NODE_SIZE);
            String ip = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_A_SOCKADDR));
            if (ip != null) {
                IphlpUnicast u = new IphlpUnicast(ip, node.get(JAVA_BYTE, OFF_U_ONLINK_PREFIX) & 0xFF,
                        node.get(JAVA_INT_UNALIGNED, OFF_U_DAD_STATE),
                        node.get(JAVA_INT_UNALIGNED, OFF_U_PREFIX_ORIGIN),
                        node.get(JAVA_INT_UNALIGNED, OFF_U_SUFFIX_ORIGIN));
                if (ip.indexOf(':') >= 0) {
                    if (!hasIp(v6, ip)) v6.add(u);
                } else if (!hasIp(v4, ip)) {
                    v4.add(u);
                }
            }
            n = node.get(JAVA_LONG_UNALIGNED, OFF_A_NEXT);
        }
    }

    private static boolean hasIp(List<IphlpUnicast> list, String ip) {
        for (IphlpUnicast u: list) if (u.ip().equals(ip)) return true;
        return false;
    }

    // RECORRE UNA LISTA DE NODOS DNS/GATEWAY Y REPARTE CADA IP EN v4 O v6 (SIN PREFIJO, NO APLICA)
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

    // PARSEA UN sockaddr/SOCKADDR_INET EMBEBIDO EN seg DESDE off: family@0, sin_addr@4 (v4) O sin6_addr@8 (v6)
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
                return IpTools.stripZone(InetAddress.getByAddress(b).getHostAddress());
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

    // CADENA UTF-16 EMBEBIDA EN seg DESDE off (WCHAR[maxChars]), TERMINADA EN NULO; NO ES UN PUNTERO
    private static String wstrAt(MemorySegment seg, long off, int maxChars) {
        StringBuilder b = new StringBuilder(64);
        for (int i = 0; i < maxChars; i++) {
            char c = (char) (seg.get(JAVA_SHORT_UNALIGNED, off + (long) i * 2) & 0xFFFF);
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
