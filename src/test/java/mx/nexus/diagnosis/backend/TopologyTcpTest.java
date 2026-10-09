package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.CancellationException;
import static org.junit.jupiter.api.Assertions.*;

class TopologyTcpTest {
    @Test
    void concurrentServiceProbeBindsItsSourceAndClosesUnneededConnections() throws Exception {
        InetAddress loopback = InetAddress.ofLiteral("127.0.0.1");
        try (ServerSocket server = new ServerSocket(0, 4, loopback)) {
            server.setSoTimeout(2000);
            assertTrue(Topology.tcpConnect(loopback, loopback, new int[]{1, server.getLocalPort()}, 1000));
            try (var accepted = server.accept()) {
                assertEquals(loopback, accepted.getInetAddress());
                accepted.setSoTimeout(2000);
                assertEquals(-1, accepted.getInputStream().read());
            }
            Thread.currentThread().interrupt();
            try { assertThrows(CancellationException.class, () -> Topology.tcpConnect(loopback, loopback, new int[]{server.getLocalPort()}, 1000)); }
            finally { Thread.interrupted(); }
            assertTrue(Topology.tcpConnect(loopback, loopback, new int[]{server.getLocalPort()}, 1000));
        }
    }
}
