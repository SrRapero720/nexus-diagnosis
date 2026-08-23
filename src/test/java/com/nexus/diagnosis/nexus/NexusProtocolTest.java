package com.nexus.diagnosis.nexus;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.UUID;
import java.util.zip.CRC32;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.nexus.NexusProtocol.Frame;
import com.nexus.diagnosis.nexus.NexusProtocol.Type;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Pruebas puras y hostiles del codec UDP v2 de Nexus. */
class NexusProtocolTest {
    private static final int VERSION_OFFSET = 4;
    private static final int TYPE_OFFSET = 5;
    private static final int FLAGS_OFFSET = 6;
    private static final int SID_OFFSET = 8;
    private static final int SEQ_OFFSET = 16;
    private static final int ACK_OFFSET = 24;
    private static final int PAYLOAD_LENGTH_OFFSET = 48;
    private static final int PAYLOAD_OFFSET = 50;
    private static final UUID APPLY_ID = UUID.fromString("4dc6f03e-907b-4fb2-889f-3ad749055895");

    @Test
    void everyTypeRoundTrips() {
        for (Type type: Type.values()) {
            byte[] payload = {(byte) type.ordinal(), 0x21, (byte) 0xFE};
            Frame decoded = roundTrip(new Frame(type, 7, 11, 5, APPLY_ID, payload));
            assertEquals(type, decoded.type(), "type round-trips");
            assertEquals(7, decoded.sid(), "sid round-trips");
            assertEquals(11, decoded.seq(), "seq round-trips");
            assertEquals(5, decoded.ack(), "ack round-trips");
            assertEquals(APPLY_ID, decoded.applyId(), "apply id round-trips");
            assertArrayEquals(payload, decoded.payload(), "payload round-trips");
        }
    }

    @Test
    void nullEmptyAndMaximumPayloadRoundTrip() {
        assertEquals(0, roundTrip(new Frame(Type.HELLO, 0, 0, 0, null, null)).payload().length,
                "null payload becomes empty");
        assertEquals(0, roundTrip(new Frame(Type.OFFER, 0, 0, 0, null, new byte[0])).payload().length,
                "empty payload stays empty");

        byte[] maximum = new byte[NexusProtocol.MAX_PAYLOAD_BYTES];
        for (int i = 0; i < maximum.length; i++) maximum[i] = (byte) i;
        byte[] encoded = NexusProtocol.encode(new Frame(Type.STATE, 1, 2, 3, null, maximum));
        assertEquals(NexusProtocol.MAX_DATAGRAM_BYTES, encoded.length, "maximum frame fits the datagram cap");
        assertArrayEquals(maximum, NexusProtocol.decode(encoded, 0, encoded.length).payload());

        Frame oversized = new Frame(Type.STATE, 1, 2, 3, null,
                new byte[NexusProtocol.MAX_PAYLOAD_BYTES + 1]);
        assertThrows(IllegalArgumentException.class, () -> NexusProtocol.encode(oversized),
                "payload over the Ethernet-safe cap is rejected");
    }

    @Test
    void crcRejectsAnyBitFlip() {
        byte[] encoded = encodedSample();
        encoded[PAYLOAD_OFFSET] ^= 0x01;
        assertNull(NexusProtocol.decode(encoded, 0, encoded.length), "payload corruption fails CRC validation");
    }

    @Test
    void invalidHeaderAndLengthFieldsAreRejectedWithValidCrc() {
        assertNull(NexusProtocol.decode(changed(encodedSample(), 0, 'X'), 0, encodedSample().length),
                "bad magic is rejected independently of CRC");
        assertRejected(changed(encodedSample(), VERSION_OFFSET, NexusProtocol.VERSION + 1), "bad version");
        assertRejected(changed(encodedSample(), TYPE_OFFSET, 0x7F), "unknown type");
        assertRejected(changed(encodedSample(), FLAGS_OFFSET, 0x01), "nonzero flags");

        byte[] wrongLength = encodedSample();
        putUnsignedShort(wrongLength, PAYLOAD_LENGTH_OFFSET, 0);
        rewriteCrc(wrongLength);
        assertRejected(wrongLength, "declared length with trailing payload bytes");

        byte[] excessiveLength = encodedSample();
        putUnsignedShort(excessiveLength, PAYLOAD_LENGTH_OFFSET, NexusProtocol.MAX_PAYLOAD_BYTES + 1);
        rewriteCrc(excessiveLength);
        assertRejected(excessiveLength, "declared payload over the cap");
    }

    @Test
    void truncationTrailingBytesAndInvalidRegionsAreRejected() {
        byte[] encoded = encodedSample();
        assertNull(NexusProtocol.decode(Arrays.copyOf(encoded, encoded.length - 1), 0, encoded.length - 1),
                "truncated CRC is rejected");
        assertNull(NexusProtocol.decode(Arrays.copyOf(encoded, encoded.length + 1), 0, encoded.length + 1),
                "an included trailing byte is rejected");
        assertNull(NexusProtocol.decode(null, 0, 0));
        assertNull(NexusProtocol.decode(encoded, -1, encoded.length));
        assertNull(NexusProtocol.decode(encoded, 0, -1));
        assertNull(NexusProtocol.decode(encoded, 1, encoded.length));

        byte[] region = new byte[encoded.length + 4];
        System.arraycopy(encoded, 0, region, 2, encoded.length);
        Frame decoded = NexusProtocol.decode(region, 2, encoded.length);
        assertNotNull(decoded, "bytes outside the selected region do not belong to the datagram");
        assertArrayEquals(new byte[]{10, 20, 30, 40}, decoded.payload());
    }

    @Test
    void nullableAndPresentUuidRoundTrip() {
        assertNull(roundTrip(new Frame(Type.ASSIGN, 1, 2, 0, null, null)).applyId(),
                "sixteen zero bytes decode as a null apply id");
        assertEquals(APPLY_ID, roundTrip(new Frame(Type.APPLY, 1, 2, 0, APPLY_ID, null)).applyId(),
                "a present apply id round-trips");
    }

    @Test
    void payloadIsDefensivelyCopiedAtEveryBoundary() {
        byte[] source = {1, 2, 3};
        Frame frame = new Frame(Type.STATE, 1, 2, 0, null, source);
        source[0] = 99;
        assertArrayEquals(new byte[]{1, 2, 3}, frame.payload(), "constructor copies the caller array");

        byte[] exposed = frame.payload();
        exposed[1] = 99;
        assertArrayEquals(new byte[]{1, 2, 3}, frame.payload(), "accessor returns a copy");

        byte[] encoded = NexusProtocol.encode(frame);
        Frame decoded = NexusProtocol.decode(encoded, 0, encoded.length);
        encoded[PAYLOAD_OFFSET] = 99;
        assertArrayEquals(new byte[]{1, 2, 3}, decoded.payload(), "decoded frame does not retain the datagram");

        byte[] decodedPayload = decoded.payload();
        decodedPayload[2] = 99;
        assertArrayEquals(new byte[]{1, 2, 3}, decoded.payload(), "decoded accessor remains defensive");
    }

    @Test
    void negativeCountersAndNullTypeAreRejectedOnEncodeAndDecode() {
        assertThrows(IllegalArgumentException.class,
                () -> NexusProtocol.encode(new Frame(Type.HELLO, -1, 0, 0, null, null)));
        assertThrows(IllegalArgumentException.class,
                () -> NexusProtocol.encode(new Frame(Type.HELLO, 0, -1, 0, null, null)));
        assertThrows(IllegalArgumentException.class,
                () -> NexusProtocol.encode(new Frame(Type.HELLO, 0, 0, -1, null, null)));
        assertThrows(IllegalArgumentException.class,
                () -> NexusProtocol.encode(new Frame(null, 0, 0, 0, null, null)));

        assertRejected(negativeLong(encodedSample(), SID_OFFSET), "negative sid");
        assertRejected(negativeLong(encodedSample(), SEQ_OFFSET), "negative seq");
        assertRejected(negativeLong(encodedSample(), ACK_OFFSET), "negative ack");
    }

    private static Frame roundTrip(Frame frame) {
        byte[] encoded = NexusProtocol.encode(frame);
        Frame decoded = NexusProtocol.decode(encoded, 0, encoded.length);
        assertNotNull(decoded, "an encoded frame must decode");
        return decoded;
    }

    private static byte[] encodedSample() {
        return NexusProtocol.encode(new Frame(Type.ASSIGN, 9, 10, 8, APPLY_ID, new byte[]{10, 20, 30, 40}));
    }

    private static byte[] changed(byte[] frame, int offset, int value) {
        frame[offset] = (byte) value;
        rewriteCrc(frame);
        return frame;
    }

    private static byte[] negativeLong(byte[] frame, int offset) {
        frame[offset] |= (byte) 0x80;
        rewriteCrc(frame);
        return frame;
    }

    private static void putUnsignedShort(byte[] frame, int offset, int value) {
        frame[offset] = (byte) (value >>> 8);
        frame[offset + 1] = (byte) value;
    }

    // RECALCULA EL CRC PARA QUE CADA PRUEBA HOSTIL EJERCITE LA VALIDACION DEL CAMPO ALTERADO, NO SOLO EL CHECKSUM
    private static void rewriteCrc(byte[] frame) {
        CRC32 crc = new CRC32();
        crc.update(frame, 0, frame.length - Integer.BYTES);
        ByteBuffer.wrap(frame, frame.length - Integer.BYTES, Integer.BYTES)
                .order(ByteOrder.BIG_ENDIAN).putInt((int) crc.getValue());
    }

    private static void assertRejected(byte[] frame, String reason) {
        assertNull(NexusProtocol.decode(frame, 0, frame.length), reason + " is rejected");
    }
}
