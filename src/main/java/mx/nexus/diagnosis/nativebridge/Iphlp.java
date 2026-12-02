package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Neighbor;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/** Consulta adaptadores, rutas, PMTU por destino, interfaces, vecinos ARP y NDP y contadores mediante IPHLPAPI y FFM. */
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

    // TABLAS MIB (NumEntries@0, FILAS@8), TODAS COMPARTEN LA CABECERA Y SE LIBERAN CON FreeMibTable
    private static final long TABLE_ROWS_OFF = 8;
    // MIB_IPNET_ROW2 x64 (88 BYTES): VECINOS ARP/NDP
    private static final long ROW_SIZE = 88;
    private static final long OFF_ROW_ADDR = 0, OFF_ROW_IFINDEX = 28, OFF_ROW_MAC = 40, OFF_ROW_MAC_LEN = 72,
            OFF_ROW_STATE = 76;
    // NL_NEIGHBOR_STATE: 0 UNREACHABLE, 1 INCOMPLETE, 2 PROBE, 3 DELAY, 4 STALE, 5 REACHABLE, 6 PERMANENT
    private static final int NLNS_INCOMPLETE = 1;

    // MIB_IPFORWARD_ROW2 x64 (104 BYTES): ifIndex@8, DestinationPrefix(SOCKADDR_INET@12 + len@40), NextHop@44,
    // Metric@84, Loopback@92. SOCKADDR_INET SE ALINEA A 4 (NO 8), POR ESO DestinationPrefix ES @12
    private static final long ROUTE_ROW_SIZE = 104;
    private static final long OFF_R_IFINDEX = 8, OFF_R_DEST = 12, OFF_R_DEST_PREFIXLEN = 40,
            OFF_R_NEXTHOP = 44, OFF_R_METRIC = 84, OFF_R_LOOPBACK = 92;

    // MIB_IPPATH_ROW x64 (136 BYTES): Source@0, Destination@28, Luid@56, ifIndex@64, NextHop@68,
    // PathMtu@96, RTT@100/104, MARCA DE ALCANCE@108, IsReachable@112, VELOCIDADES@120/128.
    private static final long PATH_ROW_SIZE = 136;
    private static final long OFF_P_SOURCE = 0, OFF_P_DEST = 28, OFF_P_IFINDEX = 64, OFF_P_NEXTHOP = 68,
            OFF_P_MTU = 96, OFF_P_REACHABLE = 112;

    // MIB_IPINTERFACE_ROW x64 (168 BYTES): Family@0, ifIndex@16, DadTransmits@56, ZoneIndices[16]@80,
    // SitePrefixLen@144, Metric@148, NlMtu@152. ES LA MTU AUTORITATIVA POR FAMILIA
    private static final long IF_ROW_SIZE = 168;
    private static final long OFF_IF_FAMILY = 0, OFF_IF_INDEX_ROW = 16, OFF_IF_DAD_TRANSMITS = 56,
            OFF_IF_RETRANSMIT = 64, OFF_IF_FORWARDING = 41, OFF_IF_WEAK_HOST_SEND = 42,
            OFF_IF_METRIC = 148, OFF_IF_MTU = 152, OFF_IF_DISABLE_DEFAULT = 166;

    // MIB_IF_ROW2 x64 (1352 BYTES, FILAS@8 DE MIB_IF_TABLE2): CONTADORES, ESTADO DE MEDIO Y ENLACE POR INTERFAZ.
    // OperStatus@1156 VA TRAS EL BITFIELD DE 1 BYTE @1152; LOS CONTADORES ULONG64 EMPIEZAN EN InOctets@1208
    private static final long IFROW2_SIZE = 1352;
    private static final long OFF_I2_INDEX = 8, OFF_I2_GUID = 12, OFF_I2_ALIAS = 28, OFF_I2_DESC = 542, OFF_I2_MTU = 1124,
            OFF_I2_MEDIATYPE = 1136, OFF_I2_PHYSMEDIUM = 1140, OFF_I2_OPER = 1156, OFF_I2_ADMIN = 1160,
            OFF_I2_FLAGS = 1152, OFF_I2_CONNECT = 1164, OFF_I2_TXSPEED = 1192, OFF_I2_RXSPEED = 1200,
            OFF_I2_INOCTETS = 1208, OFF_I2_INUCAST = 1216, OFF_I2_INNUCAST = 1224, OFF_I2_INDISCARDS = 1232,
            OFF_I2_INERRORS = 1240, OFF_I2_INUNKNOWN = 1248, OFF_I2_INMCASTOCTETS = 1264, OFF_I2_INBCASTOCTETS = 1272,
            OFF_I2_OUTOCTETS = 1280, OFF_I2_OUTUCAST = 1288, OFF_I2_OUTNUCAST = 1296,
            OFF_I2_OUTDISCARDS = 1304, OFF_I2_OUTERRORS = 1312, OFF_I2_OUTMCASTOCTETS = 1328,
            OFF_I2_OUTBCASTOCTETS = 1336;
    private static final int IF_STR_CHARS = 257;

    /** Descriptores FFM puros de IP Helper, separados para que ForeignFeature los lea sin cargar la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor GAA = FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor MIB_TABLE = FunctionDescriptor.of(JAVA_INT, JAVA_SHORT, ADDRESS);
        public static final FunctionDescriptor IF2 = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor RESOLVE_NEIGHBOR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE_MIB = FunctionDescriptor.ofVoid(ADDRESS);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle GAA, GET_NEIGH, GET_ROUTES, GET_PATHS, GET_IFTABLE, GET_IF2, GET_IF_ENTRY2,
            RESOLVE_NEIGHBOR, FREE_MIB;

    static {
        MethodHandle gaa = null, getNeigh = null, getRoutes = null, getPaths = null, getIfTable = null, getIf2 = null, getIfEntry2 = null,
                resolveNeighbor = null, freeMib = null;
        try {
            SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            gaa = LINKER.downcallHandle(ip.findOrThrow("GetAdaptersAddresses"), Desc.GAA);
            getNeigh = LINKER.downcallHandle(ip.findOrThrow("GetIpNetTable2"), Desc.MIB_TABLE);
            getRoutes = LINKER.downcallHandle(ip.findOrThrow("GetIpForwardTable2"), Desc.MIB_TABLE);
            getPaths = LINKER.downcallHandle(ip.findOrThrow("GetIpPathTable"), Desc.MIB_TABLE);
            getIfTable = LINKER.downcallHandle(ip.findOrThrow("GetIpInterfaceTable"), Desc.MIB_TABLE);
            getIf2 = LINKER.downcallHandle(ip.findOrThrow("GetIfTable2"), Desc.IF2);
            getIfEntry2 = LINKER.downcallHandle(ip.findOrThrow("GetIfEntry2"), Desc.IF2);
            resolveNeighbor = LINKER.downcallHandle(ip.findOrThrow("ResolveIpNetEntry2"), Desc.RESOLVE_NEIGHBOR);
            freeMib = LINKER.downcallHandle(ip.findOrThrow("FreeMibTable"), Desc.FREE_MIB);
            LOGGER.info(IT, "Native iphlpapi bound (adapters, routes, paths, interfaces, neighbors, counters, ARP resolve)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native iphlpapi unavailable", t);
        }
        GAA = gaa;
        GET_NEIGH = getNeigh;
        GET_ROUTES = getRoutes;
        GET_PATHS = getPaths;
        GET_IFTABLE = getIfTable;
        GET_IF2 = getIf2;
        GET_IF_ENTRY2 = getIfEntry2;
        RESOLVE_NEIGHBOR = resolveNeighbor;
        FREE_MIB = freeMib;
    }

    private Iphlp() {}

    /** MTU, métrica y cantidad de sondas DAD de una interfaz y familia, de GetIpInterfaceTable. */
    public record IfRow(int family, int ifIndex, long mtu, long metric, int dadTransmits,
                        int retransmitTimeMs, boolean defaultRoutesDisabled, boolean weakHostSend) {}

    // ENTRADA PMTU APRENDIDA POR WINDOWS PARA UN ORIGEN, DESTINO E INTERFAZ CONCRETOS.
    public record IpPath(int ifIndex, Ip source, Ip destination, Ip nextHop, int pathMtu, boolean reachable) {}

    // FOTO QUE DIFERENCIA UNA CACHÉ VACÍA DE UN FALLO DE GetIpPathTable.
    public record PathSnapshot(boolean ok, List<IpPath> paths) {
        public PathSnapshot {
            paths = paths == null ? List.of() : List.copyOf(paths);
        }
    }

    /** Estado del medio, velocidades y contadores acumulados de octetos, paquetes, errores y descartes, las tasas por segundo salen de la diferencia entre lecturas. */
    public record IfStats(int ifIndex, String alias, String description, int mediaType, int physicalMediumType,
                          int mediaConnectState, int operStatus, int adminStatus, int statusFlags,
                          long txSpeed, long rxSpeed,
                          long inOctets, long inUcastPkts, long inNUcastPkts, long inMulticastOctets,
                          long inBroadcastOctets, long inErrors, long inDiscards, long inUnknownProtos,
                          long outOctets, long outUcastPkts, long outNUcastPkts, long outMulticastOctets,
                          long outBroadcastOctets, long outErrors, long outDiscards) {
        /** Indica si el medio está conectado. */
        public boolean connected() {
            return mediaConnectState == 1;
        }

        /** Indica si el medio está desconectado. */
        public boolean disconnected() {
            return mediaConnectState == 2;
        }

        /** Indica si la interfaz está en pausa. */
        public boolean paused() {
            return (statusFlags & 0x20) != 0;
        }

        /** Indica si la interfaz está en bajo consumo. */
        public boolean lowPower() {
            return (statusFlags & 0x40) != 0;
        }

        /** Indica si la interfaz no está autenticada. */
        public boolean notAuthenticated() {
            return (statusFlags & 0x08) != 0;
        }
    }

    /** Foto de la tabla vecinal que distingue una tabla vacía de un fallo de lectura nativo. */
    public record NeighborSnapshot(boolean ok, List<Neighbor> neighbors) {
        /** Copia defensivamente los vecinos, vacía si es {@code null}. */
        public NeighborSnapshot {
            neighbors = neighbors == null ? List.of() : List.copyOf(neighbors);
        }
    }

    /** Resultado de una resolución ARP fresca en una interfaz concreta, la MAC es {@code null} si nadie respondió. */
    public record NeighborResolution(boolean checked, Mac mac, int code) {}

    /** Indica si el enlace nativo contra IPHLPAPI quedó enlazado y las llamadas son invocables. */
    public static boolean available() {
        return GAA != null && GET_NEIGH != null && FREE_MIB != null;
    }

    /** Resuelve ARP o NDP en la interfaz indicada, una consulta comprobada con MAC vacía no encontró vecino y una no comprobada indica un fallo sin conclusión. */
    public static NeighborResolution resolveNeighbor(int ifIndex, Ip ip) {
        if (RESOLVE_NEIGHBOR == null || ifIndex <= 0 || ip == null) return new NeighborResolution(false, null, -1);
        byte[] address = ip.bytes();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment row = arena.allocate(ROW_SIZE, 8);
            row.fill((byte) 0);
            if (ip.v6()) {
                row.set(JAVA_SHORT_UNALIGNED, OFF_ROW_ADDR, (short) AF_INET6);
                for (int i = 0; i < address.length; i++) row.set(JAVA_BYTE, OFF_ROW_ADDR + 8 + i, address[i]);
                // UNA LINK-LOCAL SOLO ES UNICA DENTRO DE SU ENLACE: EL sin6_scope_id DICE CUAL
                if (ip.scope() == Ip.Scope.LINK) row.set(JAVA_INT_UNALIGNED, OFF_ROW_ADDR + 24, ifIndex);
            } else {
                row.set(JAVA_SHORT_UNALIGNED, OFF_ROW_ADDR, (short) AF_INET);
                for (int i = 0; i < address.length; i++) row.set(JAVA_BYTE, OFF_ROW_ADDR + 4 + i, address[i]);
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
                return new NeighborResolution(true, null, rc);
            return new NeighborResolution(false, null, rc);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "ResolveIpNetEntry2 failed for ifIndex={} ip={}", ifIndex, ip, e);
            return new NeighborResolution(false, null, -1);
        }
    }

    /** Devuelve todos los adaptadores con GetAdaptersAddresses, cruzados con GetIpInterfaceTable para la MTU y la restricción de rutas predeterminadas por familia. */
    public static List<Adapter> adapters() {
        List<Adapter> out = new ArrayList<>();
        if (GAA == null) return out;
        List<IfRow> rows = interfaces();
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment buf = fill(ar);
            if (buf == null) return out;
            for (long a = buf.address(); a != 0; ) {
                MemorySegment node = MemorySegment.ofAddress(a).reinterpret(ADAPTER_SIZEOF);
                // AUTO-VALIDACION: EL CAMPO Length ES EL sizeof DE WINDOWS; UN DESAJUSTE DELATA OFFSETS MAL CALCULADOS
                int length = node.get(JAVA_INT_UNALIGNED, OFF_LENGTH);
                if (length != ADAPTER_SIZEOF) {
                    LOGGER.warn(IT, "IP_ADAPTER_ADDRESSES Length={} != computed sizeof {}: layout mismatch", length, ADAPTER_SIZEOF);
                }

                List<AssignedIp> uniV4 = new ArrayList<>(), uniV6 = new ArrayList<>();
                collectUnicast(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_UNICAST), uniV4, uniV6);
                List<Ip> dnsV4 = new ArrayList<>(), dnsV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_DNS), dnsV4, dnsV6);
                List<Ip> gwV4 = new ArrayList<>(), gwV6 = new ArrayList<>();
                collectAddrs(node.get(JAVA_LONG_UNALIGNED, OFF_FIRST_GATEWAY), gwV4, gwV6);
                Ip dhcp = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_DHCP_V4));
                String description = WinTools.wstr(node.get(JAVA_LONG_UNALIGNED, OFF_DESCRIPTION));
                int ifIndex = node.get(JAVA_INT_UNALIGNED, OFF_IF_INDEX), ipv6IfIndex = node.get(JAVA_INT_UNALIGNED, OFF_IPV6_IF_INDEX);
                int ifType = node.get(JAVA_INT_UNALIGNED, OFF_IF_TYPE), mtuV4 = node.get(JAVA_INT_UNALIGNED, OFF_MTU), mtuV6 = mtuV4;
                boolean disabledV4 = false, disabledV6 = false;
                for (IfRow row: rows) {
                    boolean v4 = row.family() == AF_INET && row.ifIndex() == ifIndex, v6 = row.family() == AF_INET6 && row.ifIndex() == ipv6IfIndex;
                    // 0xFFFFFFFF ES LA MTU "INFINITA" DEL LOOPBACK; SIN UNA MTU POR FAMILIA QUEDA LA DE GetAdaptersAddresses
                    int mtu = row.mtu() > 0 && row.mtu() < 0xFFFFFFFFL ? (int) row.mtu() : -1;
                    if (v4 && mtu > 0) mtuV4 = mtu;
                    if (v6 && mtu > 0) mtuV6 = mtu;
                    if (v4) disabledV4 = row.defaultRoutesDisabled();
                    if (v6) disabledV6 = row.defaultRoutesDisabled();
                }

                out.add(new Adapter(WinTools.wstr(node.get(JAVA_LONG_UNALIGNED, OFF_FRIENDLY)), description,
                        mac(node, OFF_MAC, node.get(JAVA_INT_UNALIGNED, OFF_MAC_LEN)),
                        WinTools.astr(node.get(JAVA_LONG_UNALIGNED, OFF_ADAPTER_NAME)), Adapter.category(ifType, description),
                        node.get(JAVA_INT_UNALIGNED, OFF_OPER) == 1, ifType, ifIndex, ipv6IfIndex,
                        node.get(JAVA_LONG_UNALIGNED, OFF_TX_SPEED), node.get(JAVA_LONG_UNALIGNED, OFF_RX_SPEED), mtuV4, mtuV6,
                        node.get(JAVA_INT_UNALIGNED, OFF_IPV4_METRIC), node.get(JAVA_INT_UNALIGNED, OFF_IPV6_METRIC),
                        (node.get(JAVA_INT_UNALIGNED, OFF_FLAGS) & IP_ADAPTER_DHCP_ENABLED) != 0, dhcp,
                        WinTools.wstr(node.get(JAVA_LONG_UNALIGNED, OFF_DNS_SUFFIX)), uniV4, uniV6, dnsV4, dnsV6,
                        gwV4.isEmpty() ? null : gwV4.getFirst(), gwV6.isEmpty() ? null : gwV6.getFirst(), disabledV4, disabledV6));

                a = node.get(JAVA_LONG_UNALIGNED, OFF_NEXT);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "adapters() failed", e);
        }
        return out;
    }

    /** Devuelve la tabla de rutas completa (AF_UNSPEC), que delata rutas predeterminadas múltiples y conflictos de métrica. */
    public static List<Route> routes() {
        List<Route> out = new ArrayList<>();
        if (GET_ROUTES == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            long tableAddr = mibTableAddr(GET_ROUTES, ar, "GetIpForwardTable2");
            if (tableAddr == 0) return out;
            int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
            if (num > 0) {
                MemorySegment table = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF + (long) num * ROUTE_ROW_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * ROUTE_ROW_SIZE, ROUTE_ROW_SIZE);
                    Ip dest = sockaddrAt(row, OFF_R_DEST);
                    int prefixLen = row.get(JAVA_BYTE, OFF_R_DEST_PREFIXLEN) & 0xFF;
                    if (dest == null || prefixLen > dest.bits()) continue;
                    long metric = Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_R_METRIC));
                    boolean loopback = row.get(JAVA_BYTE, OFF_R_LOOPBACK) != 0;
                    out.add(new Route(new Prefix(dest, prefixLen), sockaddrAt(row, OFF_R_NEXTHOP),
                            row.get(JAVA_INT_UNALIGNED, OFF_R_IFINDEX), metric, loopback));
                }
            }
            freeMib(tableAddr);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "routes() failed", e);
        }
        return out;
    }

    /** Devuelve la PMTU por destino aprendida por la pila de Windows, sin confundirla con la MTU local. */
    public static PathSnapshot pathSnapshot() {
        List<IpPath> out = new ArrayList<>();
        if (GET_PATHS == null) return new PathSnapshot(false, out);
        long tableAddr = 0;
        try (Arena ar = Arena.ofConfined()) {
            tableAddr = mibTableAddr(GET_PATHS, ar, "GetIpPathTable");
            if (tableAddr == 0) return new PathSnapshot(false, out);
            int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
            if (num > 0) {
                MemorySegment table = MemorySegment.ofAddress(tableAddr)
                        .reinterpret(TABLE_ROWS_OFF + (long) num * PATH_ROW_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * PATH_ROW_SIZE, PATH_ROW_SIZE);
                    Ip source = sockaddrAt(row, OFF_P_SOURCE), destination = sockaddrAt(row, OFF_P_DEST);
                    if (source == null || destination == null) continue;
                    long mtu = Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_P_MTU));
                    if (mtu <= 0 || mtu > 65_535) continue;
                    out.add(new IpPath(row.get(JAVA_INT_UNALIGNED, OFF_P_IFINDEX), source, destination,
                            sockaddrAt(row, OFF_P_NEXTHOP), (int) mtu, row.get(JAVA_BYTE, OFF_P_REACHABLE) != 0));
                }
            }
            freeMib(tableAddr);
            tableAddr = 0;
            return new PathSnapshot(true, out);
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "pathSnapshot() failed", e);
            if (tableAddr != 0) freeMib(tableAddr);
            return new PathSnapshot(false, out);
        }
    }

    /** Devuelve MTU y métrica por familia e interfaz, la MTU v6 puede ser menor que la v4 (túnel o PPPoE). */
    public static List<IfRow> interfaces() {
        List<IfRow> rows = interfaceTable(false);
        return rows == null ? new ArrayList<>() : rows;
    }

    /** Devuelve las interfaces con reenvío IP activo por familia, o {@code null} si la tabla no pudo leerse, solo cubre el compartimento predeterminado. */
    public static List<IfRow> forwarding() {
        return interfaceTable(true);
    }

    // LEE GetIpInterfaceTable(AF_UNSPEC); forwardingOnly DEJA SOLO LAS FILAS QUE REENVIAN. null SI LA LLAMADA FALLA
    private static List<IfRow> interfaceTable(boolean forwardingOnly) {
        if (GET_IFTABLE == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            long tableAddr = mibTableAddr(GET_IFTABLE, ar, "GetIpInterfaceTable");
            if (tableAddr == 0) return null;
            List<IfRow> out = new ArrayList<>();
            try {
                int num = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF).get(JAVA_INT_UNALIGNED, 0);
                MemorySegment table = MemorySegment.ofAddress(tableAddr).reinterpret(TABLE_ROWS_OFF + (long) Math.max(num, 0) * IF_ROW_SIZE);
                for (int i = 0; i < num; i++) {
                    MemorySegment row = table.asSlice(TABLE_ROWS_OFF + (long) i * IF_ROW_SIZE, IF_ROW_SIZE);
                    if (forwardingOnly && row.get(JAVA_BYTE, OFF_IF_FORWARDING) == 0) continue;
                    out.add(new IfRow(row.get(JAVA_SHORT_UNALIGNED, OFF_IF_FAMILY) & 0xFFFF, row.get(JAVA_INT_UNALIGNED, OFF_IF_INDEX_ROW),
                            Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_IF_MTU)),
                            Integer.toUnsignedLong(row.get(JAVA_INT_UNALIGNED, OFF_IF_METRIC)),
                            row.get(JAVA_INT_UNALIGNED, OFF_IF_DAD_TRANSMITS), row.get(JAVA_INT_UNALIGNED, OFF_IF_RETRANSMIT),
                            row.get(JAVA_BYTE, OFF_IF_DISABLE_DEFAULT) != 0, row.get(JAVA_BYTE, OFF_IF_WEAK_HOST_SEND) != 0));
                }
            } finally {
                freeMib(tableAddr);
            }
            return out;
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "GetIpInterfaceTable read failed", e);
            return null;
        }
    }

    /** GUID, alias y descripción de una interfaz concreta. */
    public record Identity(int ifIndex, String guid, String alias, String description) {}

    /** Devuelve la identidad de la interfaz con ese índice (GetIfEntry2 sobre MIB_IF_ROW2), null si ya no existe. */
    public static Identity identity(int ifIndex) {
        if (GET_IF_ENTRY2 == null || ifIndex < 1) return null;
        try (Arena ar = Arena.ofConfined()) {
            // ENTRADA: InterfaceLuid A CERO E InterfaceIndex FIJADO; WINDOWS RELLENA EL RESTO DE LA FILA
            MemorySegment row = ar.allocate(IFROW2_SIZE, 8);
            row.set(JAVA_INT, OFF_I2_INDEX, ifIndex);
            int rc = (int) GET_IF_ENTRY2.invokeExact(row);
            if (rc != 0) return null;
            return new Identity(ifIndex, WinTools.guid(row, OFF_I2_GUID), wstrAt(row, OFF_I2_ALIAS, IF_STR_CHARS),
                    wstrAt(row, OFF_I2_DESC, IF_STR_CHARS));
        } catch (Throwable t) {
            LOGGER.warn(IT, "GetIfEntry2 failed for ifIndex={}", ifIndex, t);
            return null;
        }
    }

    /** Devuelve contadores y estado de medio por interfaz con GetIfTable2. */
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
                            row.get(JAVA_INT_UNALIGNED, OFF_I2_ADMIN), Byte.toUnsignedInt(row.get(JAVA_BYTE, OFF_I2_FLAGS)),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_TXSPEED),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_RXSPEED), row.get(JAVA_LONG_UNALIGNED, OFF_I2_INOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INUCAST), row.get(JAVA_LONG_UNALIGNED, OFF_I2_INNUCAST),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INMCASTOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INBCASTOCTETS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INERRORS), row.get(JAVA_LONG_UNALIGNED, OFF_I2_INDISCARDS),
                            row.get(JAVA_LONG_UNALIGNED, OFF_I2_INUNKNOWN),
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

    /** Devuelve los vecinos ARP y NDP (AF_UNSPEC) con MAC unicast resuelta e IP de un solo equipo. */
    public static List<Neighbor> neighbors() {
        return neighborSnapshot().neighbors();
    }

    // LEE LA TABLA ARP/NDP CONSERVANDO SI LA LLAMADA NATIVA TERMINÓ CORRECTAMENTE.
    /** Lee la tabla ARP y NDP conservando si la llamada nativa terminó correctamente. */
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
                    // LAS ENTRADAS DE GRUPO (FF:FF..., 01:00:5E... DE IPV4 Y 33:33... DE IPV6 MULTICAST) NO SON EQUIPOS
                    Mac m = mac(row, OFF_ROW_MAC, 6);
                    if (m == null || !m.unicast()) continue;
                    Ip neighborIp = sockaddrAt(row, OFF_ROW_ADDR);
                    if (neighborIp == null || neighborIp.scope() == Ip.Scope.UNSPECIFIED || neighborIp.scope() == Ip.Scope.MULTICAST)
                        continue;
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

    /** Devuelve la longitud del primer adaptador según Windows, solo para la autovalidación del layout. */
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
    private static void collectUnicast(long head, List<AssignedIp> v4, List<AssignedIp> v6) {
        for (long n = head; n != 0; ) {
            MemorySegment node = MemorySegment.ofAddress(n).reinterpret(UNICAST_NODE_SIZE);
            Ip ip = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_A_SOCKADDR));
            int prefix = node.get(JAVA_BYTE, OFF_U_ONLINK_PREFIX) & 0xFF;
            List<AssignedIp> family = ip == null ? null : ip.v6() ? v6 : v4;
            if (family != null && prefix <= ip.bits() && family.stream().noneMatch(known -> known.ip().equals(ip)))
                family.add(new AssignedIp(ip, prefix, node.get(JAVA_INT_UNALIGNED, OFF_U_DAD_STATE),
                        node.get(JAVA_INT_UNALIGNED, OFF_U_PREFIX_ORIGIN), node.get(JAVA_INT_UNALIGNED, OFF_U_SUFFIX_ORIGIN)));
            n = node.get(JAVA_LONG_UNALIGNED, OFF_A_NEXT);
        }
    }

    // RECORRE UNA LISTA DE NODOS DNS/GATEWAY Y REPARTE CADA IP EN v4 O v6 (SIN PREFIJO, NO APLICA)
    private static void collectAddrs(long head, List<Ip> v4, List<Ip> v6) {
        for (long n = head; n != 0; ) {
            MemorySegment node = MemorySegment.ofAddress(n).reinterpret(ADDR_NODE_SIZE);
            Ip ip = sockaddr(node.get(JAVA_LONG_UNALIGNED, OFF_A_SOCKADDR));
            List<Ip> family = ip == null ? null : ip.v6() ? v6 : v4;
            if (family != null && !family.contains(ip)) family.add(ip);
            n = node.get(JAVA_LONG_UNALIGNED, OFF_A_NEXT);
        }
    }

    // PARSEA UN sockaddr APUNTADO POR lpSockaddr (v4 O v6), O null SI ES NULL / FAMILIA DESCONOCIDA
    private static Ip sockaddr(long lpSockaddr) {
        return lpSockaddr == 0 ? null : sockaddrAt(MemorySegment.ofAddress(lpSockaddr).reinterpret(28), 0);
    }

    // PARSEA UN sockaddr/SOCKADDR_INET EMBEBIDO EN seg DESDE off: family@0, sin_addr@4 (v4) O sin6_addr@8 (v6).
    // LA ZONA (sin6_scope_id) SE DESCARTA: CADA FILA YA INDICA SU INTERFAZ
    private static Ip sockaddrAt(MemorySegment seg, long off) {
        int fam = seg.get(JAVA_SHORT_UNALIGNED, off) & 0xFFFF;
        if (fam != AF_INET && fam != AF_INET6) return null;
        byte[] b = new byte[fam == AF_INET ? 4 : 16];
        MemorySegment.copy(seg, JAVA_BYTE, off + (fam == AF_INET ? 4 : 8), b, 0, b.length);
        return Ip.of(b);
    }

    // DIRECCION FISICA DE len BYTES DESDE off; null SI NO ES UNA MAC DE 48 BITS (TUNELES, ADAPTADORES SIN MEDIO)
    private static Mac mac(MemorySegment seg, long off, int len) {
        if (len != 6) return null;
        byte[] b = new byte[6];
        MemorySegment.copy(seg, JAVA_BYTE, off, b, 0, 6);
        return Mac.of(b);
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
}
