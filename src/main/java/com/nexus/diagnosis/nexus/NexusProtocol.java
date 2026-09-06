package com.nexus.diagnosis.nexus;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.UUID;
import java.util.zip.CRC32;

/**
 * Codec binario acotado para el transporte UDP v2 del modo Nexus.
 */
public final class NexusProtocol {
    /**
     * Version de la trama Nexus UDP.
     */
    public static final int VERSION = 2;
    /**
     * Tamano maximo de un datagrama, seguro para una MTU Ethernet normal.
     */
    public static final int MAX_DATAGRAM_BYTES = 1400;
    /**
     * Tamano maximo del payload de una trama.
     */
    public static final int MAX_PAYLOAD_BYTES = 1346;

    private static final byte[] MAGIC = {'N', 'X', 'S', '2'};
    private static final int FLAGS = 0;
    private static final int PREFIX_BYTES = 50;
    private static final int CRC_BYTES = 4;
    private static final int MIN_FRAME_BYTES = PREFIX_BYTES + CRC_BYTES;
    private static final byte[] EMPTY = new byte[0];

    private NexusProtocol() {
    }

    /**
     * Tipos cerrados de mensaje del plano UDP Nexus.
     */
    public enum Type {
        HELLO(1), OFFER(2), HEARTBEAT(3), STATE(4), ASSIGN(5), ASSIGN_ACK(6), APPLY(7), APPLY_ACK(8),
        REVERT(9), REVERT_ACK(10), BYE(11);

        private final int code;

        Type(int code) {
            this.code = code;
        }

        private static Type from(int code) {
            for (Type type: values()) if (type.code == code) return type;
            return null;
        }
    }

    /**
     * Trama Nexus decodificada; el payload siempre entra y sale mediante copia defensiva.
     */
    public record Frame(Type type, long sid, long seq, long ack, UUID applyId, byte[] payload) {
        public Frame {
            payload = payload == null ? EMPTY : payload.clone();
        }

        /**
         * Devuelve una copia independiente del payload.
         */
        @Override
        public byte[] payload() {
            return payload.clone();
        }
    }

    /**
     * Codifica una trama completa en orden big-endian.
     */
    public static byte[] encode(Frame frame) {
        if (frame == null) throw new IllegalArgumentException("frame is null");
        if (frame.type() == null) throw new IllegalArgumentException("type is null");
        if (frame.sid() < 0 || frame.seq() < 0 || frame.ack() < 0) {
            throw new IllegalArgumentException("sid, seq and ack must be non-negative");
        }

        byte[] payload = frame.payload();
        if (payload.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("payload too large: " + payload.length);
        }

        ByteBuffer out = ByteBuffer.allocate(MIN_FRAME_BYTES + payload.length).order(ByteOrder.BIG_ENDIAN);
        out.put(MAGIC);
        out.put((byte) VERSION);
        out.put((byte) frame.type().code);
        out.putShort((short) FLAGS);
        out.putLong(frame.sid());
        out.putLong(frame.seq());
        out.putLong(frame.ack());
        UUID applyId = frame.applyId();
        out.putLong(applyId == null ? 0 : applyId.getMostSignificantBits());
        out.putLong(applyId == null ? 0 : applyId.getLeastSignificantBits());
        out.putShort((short) payload.length);
        out.put(payload);

        // EL CRC CUBRE CABECERA Y PAYLOAD; SUS CUATRO BYTES SE ANEXAN AL FINAL EN BIG-ENDIAN
        out.putInt((int) crc32(out.array(), 0, out.position()));
        return out.array();
    }

    /**
     * Decodifica una region exacta; devuelve null ante cualquier trama invalida.
     */
    public static Frame decode(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < MIN_FRAME_BYTES || length > MAX_DATAGRAM_BYTES) return null;
        if (offset > data.length || length > data.length - offset) return null;

        ByteBuffer in = ByteBuffer.wrap(data, offset, length).order(ByteOrder.BIG_ENDIAN);
        for (byte expected: MAGIC) if (in.get() != expected) return null;
        if ((in.get() & 0xFF) != VERSION) return null;
        Type type = Type.from(in.get() & 0xFF);
        if (type == null || (in.getShort() & 0xFFFF) != FLAGS) return null;

        long sid = in.getLong();
        long seq = in.getLong();
        long ack = in.getLong();
        if (sid < 0 || seq < 0 || ack < 0) return null;

        long applyHigh = in.getLong();
        long applyLow = in.getLong();
        UUID applyId = applyHigh == 0 && applyLow == 0 ? null : new UUID(applyHigh, applyLow);
        int payloadLength = in.getShort() & 0xFFFF;

        // LA LONGITUD DECLARADA DEBE CONSUMIR LA REGION COMPLETA: NO SE ACEPTAN TRUNCADOS NI BYTES EXTRA
        if (payloadLength > MAX_PAYLOAD_BYTES || MIN_FRAME_BYTES + payloadLength != length) return null;
        byte[] payload = new byte[payloadLength];
        in.get(payload);
        long transmittedCrc = Integer.toUnsignedLong(in.getInt());
        if (in.hasRemaining() || transmittedCrc != crc32(data, offset, length - CRC_BYTES)) return null;
        return new Frame(type, sid, seq, ack, applyId, payload);
    }

    private static long crc32(byte[] data, int offset, int length) {
        CRC32 crc = new CRC32();
        crc.update(data, offset, length);
        return crc.getValue();
    }
}
