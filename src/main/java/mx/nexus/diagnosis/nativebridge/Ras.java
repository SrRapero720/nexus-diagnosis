package mx.nexus.diagnosis.nativebridge;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import mx.nexus.diagnosis.data.Ip;
import java.util.ArrayList;
import java.util.List;
import static java.lang.foreign.ValueLayout.*;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// EXTREMOS REALES DE LOS TUNELES RAS ACTIVOS; EL ENDPOINT LOCAL IDENTIFICA LA INTERFAZ QUE TRANSPORTA LA VPN.
@SuppressWarnings("restricted")
public final class Ras {
    // RAS.H USA PACK(4), TAMBIEN EN X64: HRASCONN QUEDA EN OFFSET 4.
    private static final int CONNECTION_SIZE = 1388, STATUS_SIZE = 608, CONNECTED = 0x2000;
    public static final class Desc {
        public static final FunctionDescriptor ENUM = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor STATUS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor PROJECTION = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        private Desc() {}
    }
    private static final MethodHandle ENUM, STATUS, PROJECTION;
    static {
        MethodHandle enumerate = null, status = null, projection = null;
        try {
            SymbolLookup dll = SymbolLookup.libraryLookup("rasapi32.dll", Arena.global());
            enumerate = Linker.nativeLinker().downcallHandle(dll.findOrThrow("RasEnumConnectionsW"), Desc.ENUM);
            status = Linker.nativeLinker().downcallHandle(dll.findOrThrow("RasGetConnectStatusW"), Desc.STATUS);
            projection = Linker.nativeLinker().downcallHandle(dll.findOrThrow("RasGetProjectionInfoW"), Desc.PROJECTION);
        } catch (Throwable error) { LOGGER.debug("RAS inventory unavailable", error); }
        ENUM = enumerate;
        STATUS = status;
        PROJECTION = projection;
    }
    private Ras() {}

    // TUNEL RAS ACTIVO: EXTREMOS EXTERIORES (EQUIPO Y SERVIDOR VPN) E IPS NEGOCIADAS POR IPCP; NULL SI WINDOWS NO LAS DA
    public record Connection(String name, Ip localEndpoint, Ip remoteEndpoint, Ip localIp, Ip peerIp) {}

    public static List<Connection> connections() {
        if (ENUM == null || STATUS == null) return List.of();
        List<Connection> connections = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment bytes = arena.allocate(JAVA_INT), count = arena.allocate(JAVA_INT);
            MemorySegment rows = arena.allocate(CONNECTION_SIZE, 8);
            rows.set(JAVA_INT, 0, CONNECTION_SIZE);
            bytes.set(JAVA_INT, 0, CONNECTION_SIZE);
            int result = (int) ENUM.invokeExact(rows, bytes, count);
            if (result == 603) {
                int size = bytes.get(JAVA_INT, 0);
                if (size < CONNECTION_SIZE || size > CONNECTION_SIZE * 64) return List.of();
                rows = arena.allocate(size, 8);
                rows.set(JAVA_INT, 0, CONNECTION_SIZE);
                result = (int) ENUM.invokeExact(rows, bytes, count);
            }
            if (result != 0) { LOGGER.debug("RasEnumConnections failed: {}", result); return List.of(); }
            int size = count.get(JAVA_INT, 0);
            if (size < 0 || (long) size * CONNECTION_SIZE > rows.byteSize()) return List.of();
            for (int index = 0; index < size; index++) {
                MemorySegment row = rows.asSlice((long) index * CONNECTION_SIZE, CONNECTION_SIZE);
                MemorySegment state = arena.allocate(STATUS_SIZE, 8);
                state.set(JAVA_INT, 0, STATUS_SIZE);
                result = (int) STATUS.invokeExact(MemorySegment.ofAddress(row.get(JAVA_LONG_UNALIGNED, 4)), state);
                if (result != 0 || state.get(JAVA_INT, 4) != CONNECTED) continue;
                Ip localIp = null, peerIp = null;
                if (PROJECTION != null) {
                    // RASPPPIPW CONTIENE LAS IP NEGOCIADAS POR IPCP, DISTINTAS DE LOS EXTREMOS EXTERIORES DEL TUNEL.
                    MemorySegment ip = arena.allocate(80, 4), ipSize = arena.allocate(JAVA_INT);
                    ip.set(JAVA_INT, 0, 80);
                    ipSize.set(JAVA_INT, 0, 80);
                    int projected = (int) PROJECTION.invokeExact(MemorySegment.ofAddress(row.get(JAVA_LONG_UNALIGNED, 4)), 0x8021, ip, ipSize);
                    if (projected == 0 && ip.get(JAVA_INT, 4) == 0) {
                        localIp = Ip.parse(WinTools.wstr(ip.asSlice(8, 32)));
                        peerIp = Ip.parse(WinTools.wstr(ip.asSlice(40, 32)));
                    }
                }
                connections.add(new Connection(WinTools.wstr(row.asSlice(12)), endpoint(state, 564), endpoint(state, 584), localIp, peerIp));
            }
        } catch (Throwable error) { LOGGER.debug("RAS connection capture failed", error); }
        return List.copyOf(connections);
    }

    private static Ip endpoint(MemorySegment state, long offset) {
        int type = state.get(JAVA_INT, offset);
        if (type != 1 && type != 2) return null;
        return Ip.of(state.asSlice(offset + 4, type == 1 ? 4 : 16).toArray(JAVA_BYTE));
    }
}
