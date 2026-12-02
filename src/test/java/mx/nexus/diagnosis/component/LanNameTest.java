package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Mac;
import org.junit.jupiter.api.Test;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class LanNameTest {
    @Test
    void nodeStatusKeepsRemoteUnitIdAndRejectsTruncationOrForeignTransaction() {
        ByteBuffer packet = ByteBuffer.allocate(12 + 34 + 10 + 1 + 18 + 46);
        packet.putShort((short) 0x4E42).putShort((short) 0x8400).putShort((short) 0).putShort((short) 1).putInt(0);
        packet.put((byte) 32).put("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        packet.putShort((short) 0x21).putShort((short) 1).putInt(0).putShort((short) 65);
        packet.put((byte) 1).put("VPN-PC         ".getBytes(StandardCharsets.US_ASCII)).put((byte) 0).putShort((short) 0x0400);
        packet.put(new byte[]{0x78, 0x20, 0x51, 0x11, 0x22, 0x33});
        byte[] bytes = packet.array();
        var identity = LanName.parseNbns(bytes);
        assertEquals("VPN-PC", identity.name());
        assertEquals(Mac.parse("78:20:51:11:22:33"), identity.mac());
        for (int length = 0; length < bytes.length; length++) assertEquals(LanName.Identity.NONE, LanName.parseNbns(Arrays.copyOf(bytes, length)));
        bytes[1]++;
        assertEquals(LanName.Identity.NONE, LanName.parseNbns(bytes));
        assertFalse(identity.server());
    }

    @Test
    void nodeStatusFlagsTheUniqueServerNameButNotAGroupOne() {
        ByteBuffer packet = ByteBuffer.allocate(12 + 34 + 10 + 1 + 3 * 18 + 6);
        packet.putShort((short) 0x4E42).putShort((short) 0x8400).putShort((short) 0).putShort((short) 1).putInt(0);
        packet.put((byte) 32).put("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        packet.putShort((short) 0x21).putShort((short) 1).putInt(0).putShort((short) (1 + 3 * 18 + 6));
        packet.put((byte) 3).put("NAS-CASA       ".getBytes(StandardCharsets.US_ASCII)).put((byte) 0).putShort((short) 0x0400);
        packet.put("WORKGROUP      ".getBytes(StandardCharsets.US_ASCII)).put((byte) 0x20).putShort((short) 0x8400);
        packet.put("NAS-CASA       ".getBytes(StandardCharsets.US_ASCII)).put((byte) 0x20).putShort((short) 0x0400);
        packet.put(new byte[]{0x02, 0x11, 0x32, 0x00, 0x00, 0x01});
        var identity = LanName.parseNbns(packet.array());
        assertEquals("NAS-CASA", identity.name());
        assertTrue(identity.server(), "a unique 0x20 name is the SMB server service");
        byte[] group = packet.array().clone();
        group[12 + 34 + 10 + 1 + 2 * 18 + 16] = (byte) 0x84;
        assertFalse(LanName.parseNbns(group).server(), "a group 0x20 name is not a server");
    }
}
