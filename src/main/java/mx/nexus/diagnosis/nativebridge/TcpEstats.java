package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Estadísticas extendidas por conexión TCP (ESTATS de iphlpapi): enumera las conexiones establecidas con su proceso,
 * habilita la recolección Data, SndCong y Path, lee sus contadores y la desactiva al cerrar la sesión.
 */
@SuppressWarnings("restricted")
public final class TcpEstats {
    private static final Marker IT = MarkerManager.getMarker(TcpEstats.class.getSimpleName());

    // FAMILIAS, TCP_TABLE_OWNER_PID_CONNECTIONS (iprtrmib.h) Y MIB_TCP_STATE_ESTAB
    private static final int AF_INET = 2, AF_INET6 = 23, TABLE_OWNER_PID_CONNECTIONS = 4, STATE_ESTABLISHED = 5;
    private static final int ERROR_ACCESS_DENIED = 5, ERROR_INSUFFICIENT_BUFFER = 122, ERROR_NOT_FOUND = 1168;
    // TCP_ESTATS_TYPE (tcpestats.h): SynOpts 0, Data 1, SndCong 2, Path 3
    static final int TYPE_DATA = 1, TYPE_SND_CONG = 2, TYPE_PATH = 3;
    private static final int[] TYPES = {TYPE_DATA, TYPE_SND_CONG, TYPE_PATH};
    // TABLAS OWNER_PID: dwNumEntries@0 Y FILAS@4. MIB_TCPROW_OWNER_PID (24 B): dwState@0, dwLocalAddr@4, dwLocalPort@8,
    // dwRemoteAddr@12, dwRemotePort@16, dwOwningPid@20
    static final long TABLE_ROWS = 4, ROW4_SIZE = 24;
    // MIB_TCP6ROW_OWNER_PID (56 B): ucLocalAddr@0, dwLocalScopeId@16, dwLocalPort@20, ucRemoteAddr@24, dwRemoteScopeId@40,
    // dwRemotePort@44, dwState@48, dwOwningPid@52. EL ESTADO VA AL FINAL, AL REVES QUE MIB_TCP6ROW
    static final long ROW6_SIZE = 56;
    // FILAS DE ENTRADA DE ESTATS: MIB_TCPROW (20 B, LOS 20 PRIMEROS DE LA FILA OWNER) Y MIB_TCP6ROW (52 B): State@0,
    // LocalAddr@4, dwLocalScopeId@20, dwLocalPort@24, RemoteAddr@28, dwRemoteScopeId@44, dwRemotePort@48
    static final long TCPROW_SIZE = 20, TCP6ROW_SIZE = 52;
    // ROD v0 x64 (tcpestats.h): DATA 96 B, SND_CONG 88 B (SIZE_T ALINEADO A 8), PATH 160 B (40 ULONG)
    static final long DATA_ROD_SIZE = 96, SND_CONG_ROD_SIZE = 88, PATH_ROD_SIZE = 160;
    private static final long OFF_D_BYTES_OUT = 0, OFF_D_SEGS_OUT = 8, OFF_D_BYTES_IN = 16, OFF_D_SEGS_IN = 24, OFF_D_ALL_SEGS_OUT = 32,
            OFF_D_ALL_SEGS_IN = 40, OFF_D_SOFT_ERRORS = 48;
    private static final long OFF_C_TRANS_RWIN = 0, OFF_C_TIME_RWIN = 4, OFF_C_TRANS_CWND = 16, OFF_C_TIME_CWND = 20,
            OFF_C_TRANS_SND = 32, OFF_C_TIME_SND = 36, OFF_C_CUR_CWND = 60;
    private static final long OFF_P_FAST_RETRAN = 0, OFF_P_TIMEOUTS = 4, OFF_P_SUBSEQUENT = 8, OFF_P_CUR_TIMEOUTS = 12,
            OFF_P_ABRUPT = 16, OFF_P_PKTS_RETRANS = 20, OFF_P_BYTES_RETRANS = 24, OFF_P_DUP_ACKS_IN = 28, OFF_P_CONG_SIGNALS = 40,
            OFF_P_SAMPLE_RTT = 104, OFF_P_SMOOTHED_RTT = 108, OFF_P_RTT_VAR = 112, OFF_P_MAX_RTT = 116, OFF_P_MIN_RTT = 120,
            OFF_P_SUM_RTT = 124, OFF_P_COUNT_RTT = 128, OFF_P_CUR_RTO = 132, OFF_P_SPURIOUS_RTO = 156;
    // LA TABLA CRECE ENTRE LA CONSULTA DE TAMAÑO Y LA LECTURA: HOLGURA Y TOPE DE MEMORIA
    private static final int TABLE_ATTEMPTS = 4, TABLE_SLACK_BYTES = 4_096, MAX_TABLE_BYTES = 16 * 1024 * 1024;

    /** Descriptores FFM puros de iphlpapi para ESTATS, separados para que ForeignFeature los registre sin cargar la DLL. */
    public static final class Desc {
        /** GetExtendedTcpTable(pTcpTable, pdwSize, bOrder, ulAf, TableClass, Reserved). */
        public static final FunctionDescriptor TABLE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT);
        /** GetPerTcp[6]ConnectionEStats(Row, Type, Rw, RwVersion, RwSize, Ros, RosVersion, RosSize, Rod, RodVersion, RodSize). */
        public static final FunctionDescriptor GET = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT,
                ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT);
        /** SetPerTcp[6]ConnectionEStats(Row, Type, Rw, RwVersion, RwSize, Offset). */
        public static final FunctionDescriptor SET = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle TABLE, GET4, GET6, SET4, SET6;
    // RECOLECCIONES QUE ALGUNA SESION ABIERTA HABILITO: SI EL PROCESO SALE A MITAD DE UNA MUESTRA, EL GANCHO DE CIERRE LAS
    // APAGA COMO Etw DETIENE SU SESION. UN PROCESO MATADO NO CORRE GANCHOS Y CADA CONEXION LA APAGA AL CERRAR
    private static final Set<Enabled> ACTIVE = ConcurrentHashMap.newKeySet();
    private static volatile boolean reaperArmed;

    static {
        MethodHandle table = null, get4 = null, get6 = null, set4 = null, set6 = null;
        try {
            final SymbolLookup ip = SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global());
            table = LINKER.downcallHandle(ip.findOrThrow("GetExtendedTcpTable"), Desc.TABLE);
            get4 = LINKER.downcallHandle(ip.findOrThrow("GetPerTcpConnectionEStats"), Desc.GET);
            get6 = LINKER.downcallHandle(ip.findOrThrow("GetPerTcp6ConnectionEStats"), Desc.GET);
            set4 = LINKER.downcallHandle(ip.findOrThrow("SetPerTcpConnectionEStats"), Desc.SET);
            set6 = LINKER.downcallHandle(ip.findOrThrow("SetPerTcp6ConnectionEStats"), Desc.SET);
            LOGGER.info(IT, "Native TCP ESTATS bound (GetExtendedTcpTable, Get/SetPerTcp[6]ConnectionEStats)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native TCP ESTATS unavailable", t);
        }
        TABLE = table;
        GET4 = get4;
        GET6 = get6;
        SET4 = set4;
        SET6 = set6;
    }

    /** Conexión TCP establecida: familia, extremos con su ámbito IPv6 (0 en IPv4) y proceso dueño. */
    public record Connection(boolean v6, Ip local, int localPort, int localScope, Ip remote, int remotePort, int remoteScope, int pid) {
        /** Indica si algún extremo es de bucle local. */
        public boolean loopback() {
            return this.local.scope() == Ip.Scope.LOOPBACK || this.remote.scope() == Ip.Scope.LOOPBACK;
        }
    }

    /**
     * Contadores acumulados de una conexión desde que se habilitó su recolección. {@code data}, {@code path} y
     * {@code cong} indican qué bloques se leyeron. Los tiempos van en milisegundos.
     */
    public record Counters(boolean data, boolean path, boolean cong,
                           long dataBytesOut, long dataSegsOut, long dataBytesIn, long dataSegsIn, long segsOut, long segsIn,
                           long softErrors, long fastRetran, long timeouts, long subsequentTimeouts, long curTimeoutCount,
                           long abruptTimeouts, long pktsRetrans, long bytesRetrans, long dupAcksIn, long congSignals,
                           long sampleRtt, long smoothedRtt, long rttVar, long maxRtt, long minRtt, long sumRtt, long countRtt,
                           long curRto, long spuriousRto, long transRwin, long timeRwin, long transCwnd, long timeCwnd,
                           long transSnd, long timeSnd, long curCwnd) {}

    private TcpEstats() {}

    /** Indica si las funciones de tabla y ESTATS quedaron enlazadas. */
    public static boolean available() {
        return TABLE != null && GET4 != null && GET6 != null && SET4 != null && SET6 != null;
    }

    /** Conexiones IPv4 e IPv6 en estado ESTABLISHED con su PID. Vacía si la tabla no pudo leerse. */
    public static List<Connection> established() {
        final List<Connection> out = new ArrayList<>();
        if (TABLE == null) return out;
        for (final int family: new int[]{AF_INET, AF_INET6}) {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment size = arena.allocate(JAVA_INT);
                MemorySegment table = MemorySegment.NULL;
                int rc = ERROR_INSUFFICIENT_BUFFER;
                // LA PRIMERA LLAMADA SIN BUFFER DEVUELVE EL TAMAÑO Y LA TABLA PUEDE CRECER ANTES DE LA SIGUIENTE
                for (int attempt = 0; attempt < TABLE_ATTEMPTS; attempt++) {
                    rc = (int) TABLE.invokeExact(table, size, 0, family, TABLE_OWNER_PID_CONNECTIONS, 0);
                    if (rc != ERROR_INSUFFICIENT_BUFFER) break;
                    final long bytes = Integer.toUnsignedLong(size.get(JAVA_INT, 0)) + TABLE_SLACK_BYTES;
                    if (bytes > MAX_TABLE_BYTES) break;
                    table = arena.allocate(bytes, 8);
                    size.set(JAVA_INT, 0, (int) bytes);
                }
                if (rc != 0 || table.address() == 0) {
                    LOGGER.warn(IT, "GetExtendedTcpTable family={} rc={}", family, rc);
                    continue;
                }
                out.addAll(rows(table, family == AF_INET6));
            } catch (Throwable t) {
                LOGGER.warn(IT, "GetExtendedTcpTable failed for family={}", family, t);
            }
        }
        return out;
    }

    /**
     * Habilita la recolección Data, SndCong y Path en cada conexión que aún no la tenía. Requiere elevación: sin ella la
     * sesión vuelve con {@link Session#denied()}. Usar con try-with-resources desde un solo hilo.
     */
    public static Session enable(final List<Connection> connections) {
        final Session session = new Session();
        if (!available() || connections == null) return session;
        try {
            final MemorySegment rw = session.arena.allocate(1);
            for (final Connection connection: connections) {
                final MemorySegment row = row(session.arena, connection);
                boolean alive = true;
                for (final int type: TYPES) {
                    // UNA RECOLECCION QUE OTRA HERRAMIENTA YA HABILITO SE LEE PERO NUNCA SE APAGA
                    rw.set(JAVA_BYTE, 0, (byte) 0);
                    final int read = connection.v6()
                            ? (int) GET6.invokeExact(row, type, rw, 0, 1, MemorySegment.NULL, 0, 0, MemorySegment.NULL, 0, 0)
                            : (int) GET4.invokeExact(row, type, rw, 0, 1, MemorySegment.NULL, 0, 0, MemorySegment.NULL, 0, 0);
                    if (read == ERROR_NOT_FOUND) {
                        alive = false;
                        break;
                    }
                    if (read == 0 && rw.get(JAVA_BYTE, 0) != 0) continue;
                    rw.set(JAVA_BYTE, 0, (byte) 1);
                    final int rc = connection.v6() ? (int) SET6.invokeExact(row, type, rw, 0, 1, 0)
                            : (int) SET4.invokeExact(row, type, rw, 0, 1, 0);
                    if (rc == ERROR_ACCESS_DENIED) {
                        session.denied = true;
                        return session;
                    }
                    if (rc == ERROR_NOT_FOUND) {
                        alive = false;
                        break;
                    }
                    if (rc != 0) {
                        LOGGER.debug(IT, "SetPerTcpConnectionEStats type={} rc={}", type, rc);
                        alive = false;
                        break;
                    }
                    final Enabled item = new Enabled(connection, row, type);
                    session.enabled.add(item);
                    ACTIVE.add(item);
                    armReaper();
                }
                if (alive) session.rows.put(connection, row);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "ESTATS enable failed", t);
        }
        return session;
    }

    /**
     * Recolección ESTATS activa. {@link #close()} la desactiva en cada conexión y tipo que esta sesión habilitó, aun tras un
     * fallo o una cancelación. Confinada al hilo que la creó.
     */
    public static final class Session implements AutoCloseable {
        private final Arena arena = Arena.ofConfined();
        private final Map<Connection, MemorySegment> rows = new LinkedHashMap<>();
        private final List<Enabled> enabled = new ArrayList<>();
        private boolean denied, closed;

        private Session() {}

        /** Indica si Windows negó la habilitación por falta de elevación. */
        public boolean denied() {
            return this.denied;
        }

        /** Devuelve las conexiones con recolección activa. */
        public List<Connection> connections() {
            return List.copyOf(this.rows.keySet());
        }

        /** Lee los contadores actuales de cada conexión. Omite las que ya cerraron. */
        public Map<Connection, Counters> read() {
            if (this.closed) throw new IllegalStateException("Sesión ESTATS cerrada.");
            final Map<Connection, Counters> out = new LinkedHashMap<>();
            final MemorySegment rw = this.arena.allocate(1), data = this.arena.allocate(DATA_ROD_SIZE, 8),
                    cong = this.arena.allocate(SND_CONG_ROD_SIZE, 8), path = this.arena.allocate(PATH_ROD_SIZE, 8);
            for (final Map.Entry<Connection, MemorySegment> item: this.rows.entrySet()) {
                final boolean v6 = item.getKey().v6();
                final boolean hasData = rod(item.getValue(), v6, TYPE_DATA, rw, data);
                final boolean hasCong = rod(item.getValue(), v6, TYPE_SND_CONG, rw, cong);
                final boolean hasPath = rod(item.getValue(), v6, TYPE_PATH, rw, path);
                if (hasData || hasPath) out.put(item.getKey(), counters(hasData ? data : null, hasCong ? cong : null, hasPath ? path : null));
            }
            return out;
        }

        @Override
        public void close() {
            if (this.closed) return;
            this.closed = true;
            try {
                final MemorySegment rw = this.arena.allocate(1);
                for (final Enabled item: this.enabled) {
                    disable(item.connection().v6(), item.row(), item.type(), rw);
                    ACTIVE.remove(item);
                }
            } finally {
                this.arena.close();
            }
        }
    }

    // APAGA UNA RECOLECCION. UNA CONEXION YA CERRADA DEVUELVE ERROR_NOT_FOUND: SU RECOLECCION MURIO CON ELLA
    private static void disable(final boolean v6, final MemorySegment row, final int type, final MemorySegment rw) {
        rw.set(JAVA_BYTE, 0, (byte) 0);
        try {
            final int rc = v6 ? (int) SET6.invokeExact(row, type, rw, 0, 1, 0) : (int) SET4.invokeExact(row, type, rw, 0, 1, 0);
            if (rc != 0 && rc != ERROR_NOT_FOUND) LOGGER.debug(IT, "ESTATS disable type={} rc={}", type, rc);
        } catch (Throwable t) {
            LOGGER.warn(IT, "ESTATS disable failed", t);
        }
    }

    // GANCHO DE CIERRE UNICO: LAS FILAS DE LAS SESIONES SON DE ARENAS CONFINADAS A SU HILO, ASI QUE SE REHACEN AQUI
    private static synchronized void armReaper() {
        if (reaperArmed) return;
        reaperArmed = true;
        try {
            Runtime.getRuntime().addShutdownHook(Threads.factory("nexus-estats-reaper").newThread(() -> {
                if (ACTIVE.isEmpty()) return;
                try (Arena arena = Arena.ofConfined()) {
                    final MemorySegment rw = arena.allocate(1);
                    for (final Enabled item: List.copyOf(ACTIVE)) disable(item.connection().v6(), row(arena, item.connection()), item.type(), rw);
                }
            }));
        } catch (Throwable t) {
            LOGGER.debug(IT, "Could not arm the ESTATS shutdown hook", t);
        }
    }

    // RECOLECCIONES QUE QUEDAN ENCENDIDAS POR ALGUNA SESION ABIERTA (PRUEBA DEL GANCHO DE CIERRE)
    static int active() {
        return ACTIVE.size();
    }

    // CONEXIONES ESTABLECIDAS DE UNA TABLA OWNER_PID YA LEIDA. LOS PUERTOS VIAJAN EN ORDEN DE RED EN LOS DOS PRIMEROS BYTES
    static List<Connection> rows(final MemorySegment table, final boolean v6) {
        final long stride = v6 ? ROW6_SIZE : ROW4_SIZE;
        final long count = Math.min(Integer.toUnsignedLong(table.get(JAVA_INT, 0)), (table.byteSize() - TABLE_ROWS) / stride);
        final List<Connection> out = new ArrayList<>();
        for (long i = 0; i < count; i++) {
            final long at = TABLE_ROWS + i * stride;
            if (v6) {
                if (table.get(JAVA_INT, at + 48) != STATE_ESTABLISHED) continue;
                out.add(new Connection(true, address(table, at, 16), port(table, at + 20), table.get(JAVA_INT, at + 16),
                        address(table, at + 24, 16), port(table, at + 44), table.get(JAVA_INT, at + 40), table.get(JAVA_INT, at + 52)));
            } else {
                if (table.get(JAVA_INT, at) != STATE_ESTABLISHED) continue;
                out.add(new Connection(false, address(table, at + 4, 4), port(table, at + 8), 0,
                        address(table, at + 12, 4), port(table, at + 16), 0, table.get(JAVA_INT, at + 20)));
            }
        }
        return out;
    }

    // FILA DE ENTRADA PARA Get/SetPerTcp[6]ConnectionEStats: MIB_TCPROW EN IPV4 Y MIB_TCP6ROW (ESTADO PRIMERO) EN IPV6
    static MemorySegment row(final Arena arena, final Connection connection) {
        if (connection.v6()) {
            final MemorySegment row = arena.allocate(TCP6ROW_SIZE, 4);
            row.set(JAVA_INT, 0, STATE_ESTABLISHED);
            MemorySegment.copy(connection.local().bytes(), 0, row, JAVA_BYTE, 4, 16);
            row.set(JAVA_INT, 20, connection.localScope());
            portAt(row, 24, connection.localPort());
            MemorySegment.copy(connection.remote().bytes(), 0, row, JAVA_BYTE, 28, 16);
            row.set(JAVA_INT, 44, connection.remoteScope());
            portAt(row, 48, connection.remotePort());
            return row;
        }
        final MemorySegment row = arena.allocate(TCPROW_SIZE, 4);
        row.set(JAVA_INT, 0, STATE_ESTABLISHED);
        MemorySegment.copy(connection.local().bytes(), 0, row, JAVA_BYTE, 4, 4);
        portAt(row, 8, connection.localPort());
        MemorySegment.copy(connection.remote().bytes(), 0, row, JAVA_BYTE, 12, 4);
        portAt(row, 16, connection.remotePort());
        return row;
    }

    // CONTADORES DESDE LOS TRES ROD. UN BLOQUE null NO SE LEYO. LOS ULONG SE LEEN SIN SIGNO
    static Counters counters(final MemorySegment data, final MemorySegment cong, final MemorySegment path) {
        return new Counters(data != null, path != null, cong != null,
                data == null ? 0 : data.get(JAVA_LONG, OFF_D_BYTES_OUT), data == null ? 0 : data.get(JAVA_LONG, OFF_D_SEGS_OUT),
                data == null ? 0 : data.get(JAVA_LONG, OFF_D_BYTES_IN), data == null ? 0 : data.get(JAVA_LONG, OFF_D_SEGS_IN),
                data == null ? 0 : data.get(JAVA_LONG, OFF_D_ALL_SEGS_OUT), data == null ? 0 : data.get(JAVA_LONG, OFF_D_ALL_SEGS_IN),
                unsigned(data, OFF_D_SOFT_ERRORS), unsigned(path, OFF_P_FAST_RETRAN), unsigned(path, OFF_P_TIMEOUTS),
                unsigned(path, OFF_P_SUBSEQUENT), unsigned(path, OFF_P_CUR_TIMEOUTS), unsigned(path, OFF_P_ABRUPT),
                unsigned(path, OFF_P_PKTS_RETRANS), unsigned(path, OFF_P_BYTES_RETRANS), unsigned(path, OFF_P_DUP_ACKS_IN),
                unsigned(path, OFF_P_CONG_SIGNALS), unsigned(path, OFF_P_SAMPLE_RTT), unsigned(path, OFF_P_SMOOTHED_RTT),
                unsigned(path, OFF_P_RTT_VAR), unsigned(path, OFF_P_MAX_RTT), unsigned(path, OFF_P_MIN_RTT), unsigned(path, OFF_P_SUM_RTT),
                unsigned(path, OFF_P_COUNT_RTT), unsigned(path, OFF_P_CUR_RTO), unsigned(path, OFF_P_SPURIOUS_RTO),
                unsigned(cong, OFF_C_TRANS_RWIN), unsigned(cong, OFF_C_TIME_RWIN), unsigned(cong, OFF_C_TRANS_CWND),
                unsigned(cong, OFF_C_TIME_CWND), unsigned(cong, OFF_C_TRANS_SND), unsigned(cong, OFF_C_TIME_SND),
                unsigned(cong, OFF_C_CUR_CWND));
    }

    // CODIGOS DE GetPerTcp[6]ConnectionEStats PARA DATA, SNDCONG Y PATH CON LOS TAMAÑOS ROD CALCULADOS. SOLO LECTURA Y SIN
    // HABILITAR NADA. 0 CONFIRMA QUE WINDOWS ACEPTA EL TAMAÑO DE CADA ESTRUCTURA
    static int[] probe(final Connection connection) {
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment row = row(arena, connection), rw = arena.allocate(1);
            final long[] sizes = {DATA_ROD_SIZE, SND_CONG_ROD_SIZE, PATH_ROD_SIZE};
            final int[] codes = new int[TYPES.length];
            for (int i = 0; i < TYPES.length; i++) {
                final MemorySegment rod = arena.allocate(sizes[i], 8);
                codes[i] = connection.v6()
                        ? (int) GET6.invokeExact(row, TYPES[i], rw, 0, 1, MemorySegment.NULL, 0, 0, rod, 0, (int) sizes[i])
                        : (int) GET4.invokeExact(row, TYPES[i], rw, 0, 1, MemorySegment.NULL, 0, 0, rod, 0, (int) sizes[i]);
            }
            return codes;
        } catch (Throwable t) {
            throw new IllegalStateException("GetPerTcpConnectionEStats failed", t);
        }
    }

    // INDICA SI ALGUNO DE LOS TRES TIPOS TIENE LA RECOLECCION ENCENDIDA EN ESA CONEXION (PRUEBA DEL APAGADO AL CERRAR)
    static boolean collecting(final Connection connection) {
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment row = row(arena, connection), rw = arena.allocate(1), rod = arena.allocate(PATH_ROD_SIZE, 8);
            return rod(row, connection.v6(), TYPE_DATA, rw, rod.asSlice(0, DATA_ROD_SIZE))
                    || rod(row, connection.v6(), TYPE_SND_CONG, rw, rod.asSlice(0, SND_CONG_ROD_SIZE))
                    || rod(row, connection.v6(), TYPE_PATH, rw, rod);
        }
    }

    // UN ROD SOLO VALE SI SU Rw CONFIRMA LA RECOLECCION ACTIVA: SIN ELLA WINDOWS DEVUELVE DATOS SIN SENTIDO
    private static boolean rod(final MemorySegment row, final boolean v6, final int type, final MemorySegment rw, final MemorySegment rod) {
        rw.set(JAVA_BYTE, 0, (byte) 0);
        rod.fill((byte) 0);
        try {
            final int rc = v6 ? (int) GET6.invokeExact(row, type, rw, 0, 1, MemorySegment.NULL, 0, 0, rod, 0, (int) rod.byteSize())
                    : (int) GET4.invokeExact(row, type, rw, 0, 1, MemorySegment.NULL, 0, 0, rod, 0, (int) rod.byteSize());
            return rc == 0 && rw.get(JAVA_BYTE, 0) != 0;
        } catch (Throwable t) {
            LOGGER.debug(IT, "GetPerTcpConnectionEStats type={} failed", type, t);
            return false;
        }
    }

    private static long unsigned(final MemorySegment segment, final long offset) {
        return segment == null ? 0 : Integer.toUnsignedLong(segment.get(JAVA_INT, offset));
    }

    private static Ip address(final MemorySegment table, final long offset, final int length) {
        final byte[] bytes = new byte[length];
        MemorySegment.copy(table, JAVA_BYTE, offset, bytes, 0, length);
        return Ip.of(bytes);
    }

    private static int port(final MemorySegment table, final long offset) {
        return (table.get(JAVA_BYTE, offset) & 0xFF) << 8 | table.get(JAVA_BYTE, offset + 1) & 0xFF;
    }

    private static void portAt(final MemorySegment row, final long offset, final int port) {
        row.set(JAVA_INT, offset, 0);
        row.set(JAVA_BYTE, offset, (byte) (port >>> 8));
        row.set(JAVA_BYTE, offset + 1, (byte) port);
    }

    // CONEXION, SU FILA EN LA ARENA DE LA SESION Y TIPO QUE ESTA SESION HABILITO. SOLO ESTOS SE APAGAN AL CERRAR
    private record Enabled(Connection connection, MemorySegment row, int type) {}
}
