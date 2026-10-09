package mx.nexus.diagnosis.nativebridge;

import java.net.InetAddress;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

class IcmpEchoTest {
    @Test
    void routeErrorsAreNotCountedAsSentPackets() {
        assertFalse(new IcmpEcho.Reply(10051, null, 0).sent());
        assertFalse(new IcmpEcho.Reply(11050, null, 0).sent());
        assertTrue(new IcmpEcho.Reply(IcmpEcho.IP_REQ_TIMED_OUT, null, 1000).sent());
        assertTrue(new IcmpEcho.Reply(0, InetAddress.ofLiteral("127.0.0.1"), 1).sent());
    }
    @Test
    void rejectsInvalidPayloadAndTimeoutBeforeAllocatingNativeMemory() throws Exception {
        for (String host: List.of("127.0.0.1", "::1")) {
            InetAddress address = InetAddress.getByName(host);
            for (int payload: new int[]{Integer.MIN_VALUE, -1, 0, 65508, Integer.MAX_VALUE})
                assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probeDf(address, payload, 1000));
            for (int timeout: new int[]{-1, 0, 60001, Integer.MAX_VALUE}) {
                assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(address, 64, timeout));
            }
        }
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(null, 64, 1000));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void sourceBoundLoopbackUsesNativeEcho() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        IcmpEcho.Reply reply = IcmpEcho.probe(loopback, loopback, 1, 1000);
        assertEquals(IcmpEcho.IP_SUCCESS, reply.status());
        assertEquals(loopback, reply.from());
        assertTrue(reply.ms() >= 0);
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void sourceBoundIpv6LoopbackUsesNativeEcho() throws Exception {
        InetAddress loopback = InetAddress.getByName("::1");
        IcmpEcho.Reply reply = IcmpEcho.probe(loopback, loopback, 1, 1000);
        assertEquals(IcmpEcho.IP_SUCCESS, reply.status());
        assertEquals(loopback, reply.from());
        assertTrue(reply.ms() >= 0);
    }

    @Test
    void sourceBoundProbeRejectsOtherFamiliesAndUnspecifiedSource() throws Exception {
        InetAddress v4 = InetAddress.getByName("127.0.0.1");
        InetAddress v6 = InetAddress.getByName("::1");
        InetAddress any = InetAddress.getByName("0.0.0.0");
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v6, v4, 1, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v4, v6, 1, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(any, v4, 1, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(null, v4, 1, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v4, null, 1, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probeDf(v6, v4, 32, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probeDf(v4, v6, 32, 1000));
    }

    @Test
    void sourceBoundProbeRejectsInvalidTtlAndTimeout() throws Exception {
        InetAddress v4 = InetAddress.getByName("127.0.0.1");
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v4, v4, 0, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v4, v4, 256, 1000));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v4, v4, 1, 0));
        assertThrows(IllegalArgumentException.class, () -> IcmpEcho.probe(v4, v4, 1, -1));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void existingIpv4ProbesStillReachLoopback() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        assertEquals(loopback, IcmpEcho.probe(loopback, 1, 1000).from());
        assertEquals(loopback, IcmpEcho.route(loopback, loopback, 1000).reply().from());
        assertTrue(IcmpEcho.probeDf(loopback, 32, 1000).reached());
        assertTrue(IcmpEcho.probeDf(loopback, loopback, 32, 1000).reached());
    }

    @Test
    void parsesNative64RecordRouteReply() throws Exception {
        byte[] reply = new byte[96];
        long base = 0x1_0000_0000L;
        int route = 48;
        reply[27] = 39;
        long pointer = base + route;
        for (int i = 0; i < Long.BYTES; i++) reply[32 + i] = (byte) (pointer >>> (i * 8));
        reply[route] = 7;
        reply[route + 1] = 39;
        reply[route + 2] = 12;
        byte[] first = InetAddress.getByName("192.168.0.2").getAddress();
        byte[] second = InetAddress.getByName("192.168.0.1").getAddress();
        System.arraycopy(first, 0, reply, route + 3, first.length);
        System.arraycopy(second, 0, reply, route + 7, second.length);

        assertEquals(List.of(InetAddress.getByName("192.168.0.2"), InetAddress.getByName("192.168.0.1")),
                IcmpEcho.parseRoute(reply, base));
        reply[route] = 1;
        assertTrue(IcmpEcho.parseRoute(reply, base).isEmpty());
        assertTrue(IcmpEcho.parseRoute(new byte[20], base).isEmpty());
    }
}
