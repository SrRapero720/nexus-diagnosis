package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.config.Settings;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class WanProbeTest {
    @Test
    void ttlTagsChangeChecksumWithoutChangingUdpPortsOrStunValidity() {
        var source = InetAddress.ofLiteral("192.168.1.20");
        var endpoint = new InetSocketAddress(InetAddress.ofLiteral("1.1.1.1"), 3478);
        byte[] previous = null;
        for (int tag = 0x6200; tag < 0x6240; tag++) {
            byte[] packet = WanProbe.packet(source, endpoint, 45000, tag);
            assertEquals(tag, ~WanProbe.udpSum(source, endpoint, 45000, packet) & 65535);
            assertEquals(28, packet.length);
            assertEquals(0x2112A442, ByteBuffer.wrap(packet).getInt(4));
            assertEquals(8, ByteBuffer.wrap(packet).getShort(2));
            if (previous != null) assertFalse(Arrays.equals(Arrays.copyOfRange(previous, 8, 20), Arrays.copyOfRange(packet, 8, 20)));
            previous = packet;
        }
    }

    @Test
    void parsesTheQuotedUdpTupleAndRejectsTruncationOtherProtocolsAndFragments() {
        byte[] packet = quote();
        var quote = WanProbe.quote(packet);
        assertNotNull(quote);
        assertEquals("192.168.100.1", quote.router());
        assertEquals("192.168.1.20", quote.source());
        assertEquals("1.1.1.1", quote.destination());
        assertEquals(45000, quote.sourcePort());
        assertEquals(3478, quote.destinationPort());
        assertEquals(0x6211, quote.checksum());
        assertNull(WanProbe.quote(Arrays.copyOf(packet, 55)));
        packet[37] = 6;
        assertNull(WanProbe.quote(packet));
        packet = quote(); packet[35] = 1;
        assertNull(WanProbe.quote(packet));
        packet = quote(); packet[20] = 3;
        assertNull(WanProbe.quote(packet));
    }

    @Test
    void helperCodecRetainsEvidenceAndRejectsInsufficientPasses() {
        var candidate = new MultiWan.Candidate("Ethernet", "nic", 4, "192.168.1.20", "192.168.1.1");
        var observed = new WanProbe.Observation(candidate, "8.8.8.8", List.of("192.168.1.1", "192.168.100.1"), "1.1.1.1:3478", 45000, 10000, 2);
        assertEquals(List.of(observed), WanProbe.decode(WanProbe.encode(List.of(observed))));
        var insufficient = new WanProbe.Observation(candidate, "8.8.8.8", List.of("192.168.100.1"), "1.1.1.1:3478", 45000, 10000, 1);
        assertTrue(WanProbe.decode(WanProbe.encode(List.of(insufficient))).isEmpty());
        var multicast = new WanProbe.Observation(candidate, "224.0.0.1", List.of("192.168.100.1"), "1.1.1.1:3478", 45000, 10000, 2);
        assertTrue(WanProbe.decode(WanProbe.encode(List.of(multicast))).isEmpty());
    }

    @Test
    void requestsShareWorkWithinASessionAndClosingDoesNotPoisonAnotherSession() {
        var candidate = new MultiWan.Candidate("Ethernet", "nic", 4, "192.168.1.20", "192.168.1.1");
        Object first = new Object(), second = new Object();
        var one = WanProbe.request(first, candidate, Settings.get(), () -> true);
        var shared = WanProbe.request(first, candidate, Settings.get(), () -> true);
        var isolated = WanProbe.request(second, candidate, Settings.get(), () -> true);
        WanProbe.cancel(first);
        assertTrue(one.isDone());
        assertTrue(shared.isDone());
        assertFalse(isolated.isDone());
        assertTrue(one.join().isEmpty());
        WanProbe.cancel(second);
        assertTrue(isolated.join().isEmpty());
    }

    private static byte[] quote() {
        byte[] bytes = new byte[56];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);
        b.put(0, (byte) 0x45).putShort(2, (short) bytes.length).put(9, (byte) 1);
        b.position(12); b.put(InetAddress.ofLiteral("192.168.100.1").getAddress());
        b.put(20, (byte) 11).put(28, (byte) 0x45).putShort(30, (short) 56).put(37, (byte) 17);
        b.position(40); b.put(InetAddress.ofLiteral("192.168.1.20").getAddress()); b.put(InetAddress.ofLiteral("1.1.1.1").getAddress());
        b.putShort(48, (short) 45000).putShort(50, (short) 3478).putShort(52, (short) 36).putShort(54, (short) 0x6211);
        return bytes;
    }
}

