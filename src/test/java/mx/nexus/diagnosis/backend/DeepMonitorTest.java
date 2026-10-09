package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static mx.nexus.diagnosis.config.Timing.DEEP_INTERVAL;

// VERIFICA EL CICLO DEL MONITOR SIN ELEVAR NI EJECUTAR SONDAS EXTERNAS.
class DeepMonitorTest {
    @Test
    void heartbeatKeepsAnUnreadySessionAliveWithoutStartingARound() throws Exception {
        FakeChannel channel = new FakeChannel(response(HelperProtocol.Status.OK));
        AtomicInteger progress = new AtomicInteger(), results = new AtomicInteger();
        Thread monitor = new Thread(() -> DeepDiagnosis.repeat(channel, Settings::get, () -> false,
                () -> progress.incrementAndGet(), ignored -> results.incrementAndGet()));
        monitor.start();
        try {
            assertTrue(channel.written.await(2, TimeUnit.SECONDS));
        } finally {
            monitor.interrupt();
            monitor.join(2_000);
        }
        assertFalse(monitor.isAlive());
        assertEquals(0, progress.get());
        assertEquals(0, results.get());
        assertEquals(1, channel.requests());
    }

    @Test
    void brokenHeartbeatFinishesOnceAndDoesNotRepeat() throws Exception {
        FakeChannel channel = new FakeChannel(null);
        AtomicInteger results = new AtomicInteger();
        Thread monitor = new Thread(() -> DeepDiagnosis.repeat(channel, Settings::get, () -> false,
                () -> fail("unready heartbeat must not start a deep round"), result -> {
                    assertEquals(DeepDiagnosis.State.FAILED, result.state());
                    results.incrementAndGet();
                }));
        monitor.start();
        try {
            monitor.join(2_000);
        } finally {
            monitor.interrupt();
            monitor.join(2_000);
        }
        assertFalse(monitor.isAlive());
        assertEquals(1, results.get());
        assertEquals(1, channel.requests());
    }

    @Test
    void interruptionTerminatesHeartbeatLoop() throws Exception {
        FakeChannel channel = new FakeChannel(response(HelperProtocol.Status.OK));
        Thread monitor = new Thread(() -> DeepDiagnosis.repeat(channel, Settings::get, () -> false,
                () -> fail("interrupted heartbeat must not start a round"), ignored -> fail("no result expected")));
        monitor.start();
        try {
            assertTrue(channel.written.await(2, TimeUnit.SECONDS));
        } finally {
            monitor.interrupt();
            monitor.join(2_000);
        }
        assertFalse(monitor.isAlive());
    }

    @Test
    void idleWatchdogExpiresOnlyAtTheConfiguredBoundary() {
        Helper.SessionActivity activity = new Helper.SessionActivity();
        long cap = 180_000_000_000L;
        activity.lastRequest = 10_000L;
        assertFalse(activity.expired(10_000L + cap - 1));
        assertTrue(activity.expired(10_000L + cap));
        activity.lastRequest = 20_000L;
        assertFalse(activity.expired(20_000L + cap - 1));
    }

    @Test
    void sameAuthenticatedChannelRunsTwoPeriodicRounds() throws Exception {
        Settings settings = Settings.get().copy();
        settings.timing(DEEP_INTERVAL, 30);
        ScriptedChannel channel = new ScriptedChannel();
        CountDownLatch rounds = new CountDownLatch(2);
        AtomicInteger progress = new AtomicInteger(), results = new AtomicInteger();
        Thread monitor = new Thread(() -> DeepDiagnosis.repeat(channel, () -> settings, () -> true,
                progress::incrementAndGet, result -> {
                    assertNotNull(result);
                    results.incrementAndGet();
                    rounds.countDown();
                }));
        monitor.start();
        try {
            assertTrue(rounds.await(45, TimeUnit.SECONDS), "two periodic rounds must complete");
        } finally {
            monitor.interrupt();
            monitor.join(2_000);
        }
        assertFalse(monitor.isAlive());
        assertEquals(2, progress.get());
        assertEquals(2, results.get());
        assertEquals(2, channel.wfpProbes.get());
    }

    private static byte[] response(HelperProtocol.Status status) {
        FrameWriter writer = new FrameWriter();
        try {
            HelperProtocol.writeResponse(writer, status, null);
        } catch (IOException e) {
            throw new AssertionError(e);
        }
        return writer.bytes();
    }

    private static final class FrameWriter implements HelperProtocol.Channel {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        @Override
        public void writeAll(byte[] src, int off, int len) {
            bytes.write(src, off, len);
        }

        @Override
        public boolean readFully(byte[] dst, int off, int len) {
            throw new UnsupportedOperationException();
        }

        private byte[] bytes() {
            return bytes.toByteArray();
        }
    }

    private static final class FakeChannel implements HelperProtocol.Channel {
        private final byte[] response;
        private final ByteArrayOutputStream writes = new ByteArrayOutputStream();
        private final CountDownLatch written = new CountDownLatch(1);

        private FakeChannel(byte[] response) {
            this.response = response;
        }

        @Override
        public synchronized void writeAll(byte[] src, int off, int len) {
            writes.write(src, off, len);
            written.countDown();
        }

        @Override
        public synchronized boolean readFully(byte[] dst, int off, int len) throws IOException {
            if (response == null) throw new IOException("synthetic broken channel");
            if (len != response.length) throw new IOException("unexpected read size");
            System.arraycopy(response, 0, dst, off, len);
            return true;
        }

        private synchronized int requests() {
            return writes.size() / 5;
        }
    }

    private static final class ScriptedChannel implements HelperProtocol.Channel {
        private final AtomicInteger wfpProbes = new AtomicInteger();
        private byte[] pending;
        private int offset;

        @Override
        public synchronized void writeAll(byte[] src, int off, int len) throws IOException {
            if (len < 5 || (src[off] & 0xFF) != 0x4e) throw new IOException("invalid request frame");
            int kind = src[off + 2] & 0xFF;
            if (kind == HelperProtocol.Op.WFP_ENGINE_PROBE.code()) wfpProbes.incrementAndGet();
            HelperProtocol.Status status = kind == HelperProtocol.Op.DHCP_AUDIT.code()
                    ? HelperProtocol.Status.BAD_REQUEST : HelperProtocol.Status.OK;
            byte[] payload;
            if (kind == HelperProtocol.Op.WFP_ENGINE_PROBE.code()) {
                payload = new byte[]{1, 0, 0, 0, 0};
            } else if (kind == HelperProtocol.Op.BRIDGE_AUDIT.code()) {
                payload = BridgeAudit.encode(new BridgeAudit.Audit(BridgeAudit.Verdict.CLEAN,
                        true, false, false, true, false, true, false, true, false,
                        List.of("Ethernet"), List.of(), List.of(), List.of(), List.of(), "Sin puente"));
            } else {
                payload = new byte[0];
            }
            FrameWriter writer = new FrameWriter();
            HelperProtocol.writeResponse(writer, status, payload);
            pending = writer.bytes();
            offset = 0;
        }

        @Override
        public synchronized boolean readFully(byte[] dst, int off, int len) throws IOException {
            if (pending == null || offset + len > pending.length) throw new IOException("missing scripted response");
            System.arraycopy(pending, offset, dst, off, len);
            offset += len;
            if (offset == pending.length) pending = null;
            return true;
        }
    }
}
