package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.Test;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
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

    @Test
    void routerBodyTimeoutRecoversWithTheNewTimeout() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            // EL PRIMER ROUTER RETIENE EL CUERPO MAS ALLA DEL TIMEOUT; EL SEGUNDO RESPONDE Y DEBE LEERSE COMPLETO
            Thread worker = Threads.factory("router-http-test").newThread(() -> {
                try (Socket first = server.accept(); OutputStream out = first.getOutputStream()) {
                    headers(first);
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    Thread.sleep(400);
                } catch (Exception ignored) {}
                try (Socket second = server.accept(); OutputStream out = second.getOutputStream()) {
                    headers(second);
                    byte[] body = "<title>Recovered router</title>".getBytes(StandardCharsets.US_ASCII);
                    out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    out.write(body);
                    out.flush();
                } catch (Exception ignored) {}
            });
            worker.start();
            long start = System.nanoTime();
            assertEquals("", Topology.routerLandingName(Ip.LOOPBACK, server.getLocalPort(), Ip.LOOPBACK, 100));
            assertTrue((System.nanoTime() - start) / 1_000_000L < 700);
            assertEquals("Recovered router", Topology.routerLandingName(Ip.LOOPBACK, server.getLocalPort(), Ip.LOOPBACK, 1000));
            worker.join(1500);
        }
    }

    private static void headers(Socket peer) throws IOException {
        peer.setSoTimeout(1500);
        BufferedReader input = new BufferedReader(new InputStreamReader(peer.getInputStream(), StandardCharsets.US_ASCII));
        String line;
        while ((line = input.readLine()) != null && !line.isEmpty()) {}
    }
}
