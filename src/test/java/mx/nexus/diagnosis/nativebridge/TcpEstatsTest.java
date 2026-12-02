package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.Map;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica las filas OWNER_PID, la fila de entrada de ESTATS por familia, los ROD y el ciclo habilitar y apagar. */
@DisplayName("Estadísticas TCP extendidas (ESTATS)")
public class TcpEstatsTest {

    @Nested
    @DisplayName("Estructuras nativas")
    class Layouts {
        @Test
        @DisplayName("Una tabla IPv4 OWNER_PID conserva solo las conexiones establecidas con puertos en orden de red")
        void parsesIpv4OwnerRows() {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment table = arena.allocate(TcpEstats.TABLE_ROWS + 2 * TcpEstats.ROW4_SIZE, 8);
                table.set(JAVA_INT, 0, 2);
                row4(table, TcpEstats.TABLE_ROWS, 5, new byte[]{(byte) 192, (byte) 168, 1, 20}, 50_000,
                        new byte[]{93, (byte) 184, (byte) 216, 34}, 443, 4_321);
                row4(table, TcpEstats.TABLE_ROWS + TcpEstats.ROW4_SIZE, 11, new byte[]{10, 0, 0, 1}, 1, new byte[]{10, 0, 0, 2}, 2, 1);

                final List<TcpEstats.Connection> rows = TcpEstats.rows(table, false);
                assertEquals(1, rows.size(), "TIME_WAIT (11) is not established");
                final TcpEstats.Connection connection = rows.getFirst();
                assertFalse(connection.v6());
                assertEquals(Ip.parse("192.168.1.20"), connection.local());
                assertEquals(50_000, connection.localPort());
                assertEquals(Ip.parse("93.184.216.34"), connection.remote());
                assertEquals(443, connection.remotePort());
                assertEquals(4_321, connection.pid());
                assertFalse(connection.loopback());
            }
        }

        @Test
        @DisplayName("Una tabla IPv6 OWNER_PID lee el estado al final de la fila")
        void parsesIpv6OwnerRowsWithStateLast() {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment table = arena.allocate(TcpEstats.TABLE_ROWS + TcpEstats.ROW6_SIZE, 8);
                table.set(JAVA_INT, 0, 1);
                final long at = TcpEstats.TABLE_ROWS;
                MemorySegment.copy(Ip.parse("fe80::1").bytes(), 0, table, JAVA_BYTE, at, 16);
                table.set(JAVA_INT, at + 16, 12);
                port(table, at + 20, 49_152);
                MemorySegment.copy(Ip.parse("2001:db8::2").bytes(), 0, table, JAVA_BYTE, at + 24, 16);
                table.set(JAVA_INT, at + 40, 0);
                port(table, at + 44, 8_443);
                table.set(JAVA_INT, at + 48, 5);
                table.set(JAVA_INT, at + 52, 777);

                final TcpEstats.Connection connection = TcpEstats.rows(table, true).getFirst();
                assertTrue(connection.v6());
                assertEquals(Ip.parse("fe80::1"), connection.local());
                assertEquals(12, connection.localScope());
                assertEquals(49_152, connection.localPort());
                assertEquals(Ip.parse("2001:db8::2"), connection.remote());
                assertEquals(8_443, connection.remotePort());
                assertEquals(777, connection.pid());
            }
        }

        @Test
        @DisplayName("La fila MIB_TCP6ROW de ESTATS pone el estado primero y no reutiliza la fila OWNER_PID")
        void buildsIpv6EstatsRowWithStateFirst() {
            try (Arena arena = Arena.ofConfined()) {
                final TcpEstats.Connection connection = new TcpEstats.Connection(true, Ip.parse("2001:db8::1"), 50_000, 3,
                        Ip.parse("2001:db8::2"), 443, 4, 1);
                final MemorySegment row = TcpEstats.row(arena, connection);
                assertEquals(TcpEstats.TCP6ROW_SIZE, row.byteSize());
                assertEquals(5, row.get(JAVA_INT, 0), "MIB_TCP6ROW.State is the first field");
                assertArrayEquals(Ip.parse("2001:db8::1").bytes(), row.asSlice(4, 16).toArray(JAVA_BYTE));
                assertEquals(3, row.get(JAVA_INT, 20));
                assertEquals((byte) 0xC3, row.get(JAVA_BYTE, 24));
                assertEquals((byte) 0x50, row.get(JAVA_BYTE, 25));
                assertArrayEquals(Ip.parse("2001:db8::2").bytes(), row.asSlice(28, 16).toArray(JAVA_BYTE));
                assertEquals(4, row.get(JAVA_INT, 44));
                assertEquals(1, row.get(JAVA_BYTE, 48), "443 is 0x01BB in network order");
                assertEquals((byte) 443, row.get(JAVA_BYTE, 49));
            }
        }

        @Test
        @DisplayName("La fila MIB_TCPROW de ESTATS coincide con los 20 primeros bytes de la fila OWNER_PID")
        void buildsIpv4EstatsRowLikeTheOwnerRow() {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment owner = arena.allocate(TcpEstats.TABLE_ROWS + TcpEstats.ROW4_SIZE, 8);
                owner.set(JAVA_INT, 0, 1);
                row4(owner, TcpEstats.TABLE_ROWS, 5, new byte[]{(byte) 192, (byte) 168, 1, 20}, 50_000, new byte[]{1, 1, 1, 1}, 443, 9);
                final MemorySegment row = TcpEstats.row(arena, TcpEstats.rows(owner, false).getFirst());
                assertEquals(TcpEstats.TCPROW_SIZE, row.byteSize());
                assertArrayEquals(owner.asSlice(TcpEstats.TABLE_ROWS, TcpEstats.TCPROW_SIZE).toArray(JAVA_BYTE), row.toArray(JAVA_BYTE));
            }
        }

        @Test
        @DisplayName("Los ROD Data, SndCong y Path se leen en sus desplazamientos de tcpestats.h")
        void readsRodOffsets() {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment data = arena.allocate(TcpEstats.DATA_ROD_SIZE, 8), cong = arena.allocate(TcpEstats.SND_CONG_ROD_SIZE, 8),
                        path = arena.allocate(TcpEstats.PATH_ROD_SIZE, 8);
                data.set(JAVA_LONG, 0, 10_000);
                data.set(JAVA_LONG, 8, 100);
                data.set(JAVA_LONG, 16, 20_000);
                data.set(JAVA_LONG, 24, 150);
                data.set(JAVA_INT, 48, 2);
                cong.set(JAVA_INT, 4, 1_200);
                cong.set(JAVA_INT, 20, 300);
                cong.set(JAVA_INT, 36, 40);
                cong.set(JAVA_INT, 60, 65_535);
                path.set(JAVA_INT, 0, 3);
                path.set(JAVA_INT, 4, 1);
                path.set(JAVA_INT, 8, 2);
                path.set(JAVA_INT, 20, 7);
                path.set(JAVA_INT, 108, 25);
                path.set(JAVA_INT, 112, 5);
                path.set(JAVA_INT, 116, 90);
                path.set(JAVA_INT, 120, 12);
                path.set(JAVA_INT, 128, 44);
                path.set(JAVA_INT, 132, -1);

                final TcpEstats.Counters counters = TcpEstats.counters(data, cong, path);
                assertTrue(counters.data() && counters.cong() && counters.path());
                assertEquals(10_000, counters.dataBytesOut());
                assertEquals(100, counters.dataSegsOut());
                assertEquals(20_000, counters.dataBytesIn());
                assertEquals(150, counters.dataSegsIn());
                assertEquals(2, counters.softErrors());
                assertEquals(1_200, counters.timeRwin());
                assertEquals(300, counters.timeCwnd());
                assertEquals(40, counters.timeSnd());
                assertEquals(65_535, counters.curCwnd());
                assertEquals(3, counters.fastRetran());
                assertEquals(1, counters.timeouts());
                assertEquals(2, counters.subsequentTimeouts());
                assertEquals(7, counters.pktsRetrans());
                assertEquals(25, counters.smoothedRtt());
                assertEquals(5, counters.rttVar());
                assertEquals(90, counters.maxRtt());
                assertEquals(12, counters.minRtt());
                assertEquals(44, counters.countRtt());
                assertEquals(0xFFFF_FFFFL, counters.curRto(), "ULONG fields are unsigned");
                assertFalse(TcpEstats.counters(null, null, path).data());
            }
        }

        private static void row4(final MemorySegment table, final long at, final int state, final byte[] local, final int localPort,
                                 final byte[] remote, final int remotePort, final int pid) {
            table.set(JAVA_INT, at, state);
            MemorySegment.copy(local, 0, table, JAVA_BYTE, at + 4, 4);
            port(table, at + 8, localPort);
            MemorySegment.copy(remote, 0, table, JAVA_BYTE, at + 12, 4);
            port(table, at + 16, remotePort);
            table.set(JAVA_INT, at + 20, pid);
        }

        private static void port(final MemorySegment table, final long at, final int port) {
            table.set(JAVA_INT, at, 0);
            table.set(JAVA_BYTE, at, (byte) (port >>> 8));
            table.set(JAVA_BYTE, at + 1, (byte) port);
        }
    }

    @Nested
    @DisplayName("Conexiones reales")
    class Live {
        @Test
        @DisplayName("Una conexión local propia aparece establecida con el PID de este proceso")
        void ownLoopbackConnectionIsListed() throws Exception {
            assumeTrue(TcpEstats.available(), "iphlpapi ESTATS unavailable");
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                 Socket client = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort());
                 Socket accepted = server.accept()) {
                final TcpEstats.Connection own = find(client);
                assertNotNull(own, "the client side of the loopback connection must be listed");
                assertEquals(ProcessHandle.current().pid(), own.pid());
                assertTrue(own.loopback());
                assertEquals(server.getLocalPort(), own.remotePort());
                assertTrue(accepted.isConnected());
            }
        }

        @Test
        @DisplayName("Windows acepta los tamaños ROD calculados para Data, SndCong y Path")
        void windowsAcceptsTheComputedRodSizes() throws Exception {
            assumeTrue(TcpEstats.available(), "iphlpapi ESTATS unavailable");
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                 Socket client = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort());
                 Socket ignored = server.accept()) {
                final TcpEstats.Connection own = find(client);
                assumeTrue(own != null, "own connection not listed");
                final int[] codes = TcpEstats.probe(own);
                assumeTrue(codes[0] != 5, "ESTATS reads are denied without elevation");
                assertArrayEquals(new int[]{0, 0, 0}, codes, "ERROR_INVALID_PARAMETER or ERROR_INSUFFICIENT_BUFFER means a wrong size");
            }
        }

        @Test
        @DisplayName("Habilitar mide los bytes enviados y cerrar apaga la recolección")
        void enableMeasuresAndCloseDisables() throws Exception {
            assumeTrue(TcpEstats.available() && Privilege.elevated(), "ESTATS collection requires elevation");
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                 Socket client = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort());
                 Socket accepted = server.accept()) {
                final TcpEstats.Connection own = find(client);
                assumeTrue(own != null, "own connection not listed");
                try (TcpEstats.Session session = TcpEstats.enable(List.of(own))) {
                    assertFalse(session.denied());
                    assertEquals(List.of(own), session.connections());
                    assertTrue(TcpEstats.active() > 0, "the shutdown hook knows what this session enabled");
                    final OutputStream out = client.getOutputStream();
                    final InputStream in = accepted.getInputStream();
                    final byte[] payload = new byte[64 * 1024];
                    out.write(payload);
                    out.flush();
                    assertEquals(payload.length, in.readNBytes(payload.length).length);
                    final Map<TcpEstats.Connection, TcpEstats.Counters> read = session.read();
                    final TcpEstats.Counters counters = read.get(own);
                    assertNotNull(counters);
                    assertTrue(counters.data() && counters.path());
                    assertTrue(counters.dataBytesOut() >= payload.length, "data bytes out " + counters.dataBytesOut());
                }
                // TRAS CERRAR, EL Rw DE LOS TRES TIPOS DEBE QUEDAR APAGADO
                assertFalse(TcpEstats.collecting(own), "close() must disable every collection it enabled");
                assertEquals(0, TcpEstats.active(), "a closed session leaves nothing for the shutdown hook");
            }
        }

        private static TcpEstats.Connection find(final Socket client) {
            for (final TcpEstats.Connection connection: TcpEstats.established())
                if (!connection.v6() && connection.localPort() == client.getLocalPort() && connection.remotePort() == client.getPort())
                    return connection;
            return null;
        }
    }
}
