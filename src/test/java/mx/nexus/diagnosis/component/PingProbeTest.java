package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class PingProbeTest {
    @Test
    void unresolvedHostDoesNotSendIcmpAndAChangedTargetRecovers() {
        PingProbe.Result failed = PingProbe.measure("missing.test", false, 100,
                (host, ipv6) -> { throw new UnknownHostException(host); }, (address, timeout) -> 1);
        assertEquals(-1, failed.rtt());
        assertFalse(failed.sent());
        assertNull(failed.address());
        PingProbe.Result healthy = PingProbe.measure("new.test", true, 200,
                (host, ipv6) -> {
                    assertEquals("new.test", host);
                    assertTrue(ipv6);
                    return InetAddress.getLoopbackAddress();
                }, (address, timeout) -> {
                    assertTrue(timeout > 0 && timeout <= 200);
                    return 12.5;
                });
        assertEquals(12.5, healthy.rtt());
        assertTrue(healthy.sent());
        assertEquals(Ip.of(InetAddress.getLoopbackAddress()), healthy.address());
    }

    @Test
    void dnsIgnoringInterruptionCannotBlockTheNextTarget() {
        CountDownLatch release = new CountDownLatch(1);
        try {
            long start = System.nanoTime();
            PingProbe.Result timedOut = PingProbe.measure("stalled.test", false, 100, (host, ipv6) -> {
                while (release.getCount() != 0) {
                    try {
                        release.await(1, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {}
                }
                return InetAddress.getLoopbackAddress();
            }, (address, timeout) -> { fail("expired DNS must not start an echo"); return 0; });
            assertEquals(-1, timedOut.rtt());
            assertFalse(timedOut.sent());
            assertTrue((System.nanoTime() - start) / 1_000_000L < 700);
            assertEquals(4, PingProbe.measure("healthy.test", false, 300,
                    (host, ipv6) -> InetAddress.getLoopbackAddress(), (address, timeout) -> 4).rtt());
        } finally {
            release.countDown();
        }
    }
}
