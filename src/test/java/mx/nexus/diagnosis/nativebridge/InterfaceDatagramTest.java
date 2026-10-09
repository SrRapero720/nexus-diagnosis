package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class InterfaceDatagramTest {
    @Test
    void emptyQueuesKeepWouldBlockAcrossNativeAndVirtualThreadTransitions() throws Exception {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"));
        InetAddress loopback = InetAddress.ofLiteral("127.0.0.1");
        int index = Iphlp.adapters().stream().filter(adapter -> adapter.ifType() == 24).findFirst().orElseThrow().ifIndex();
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var work = new ArrayList<Future<?>>();
            for (int task = 0; task < 16; task++) work.add(workers.submit(() -> {
                try (var socket = new InterfaceDatagram(index, loopback, new InetSocketAddress(loopback, 9))) {
                    for (int attempt = 0; attempt < 100; attempt++) {
                        assertNull(socket.receive());
                        Thread.yield();
                    }
                } catch (Exception failure) { throw new AssertionError(failure); }
            }));
            for (Future<?> task: work) task.get();
        }
    }

    @Test
    void bindFailureReportsTheCapturedWinsockCode() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"));
        int index = Iphlp.adapters().stream().filter(adapter -> adapter.ifType() == 24).findFirst().orElseThrow().ifIndex();
        var failure = assertThrows(InterfaceDatagram.Failure.class, () -> new InterfaceDatagram(index,
                InetAddress.ofLiteral("192.0.2.254"), new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 9)));
        assertEquals(10049, failure.code());
    }
}
