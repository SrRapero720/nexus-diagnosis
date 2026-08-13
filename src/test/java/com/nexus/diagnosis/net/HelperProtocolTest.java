package com.nexus.diagnosis.net;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Request;
import com.nexus.diagnosis.net.HelperProtocol.Response;
import com.nexus.diagnosis.net.HelperProtocol.Status;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas puras del framing parent-helper: ida y vuelta de toda peticion/respuesta, rechazo de payload
 * sobredimensionado en ambos lados, opcode desconocido que produce respuesta de error (no accion) y trama
 * truncada que ni cuelga ni sobre-asigna. Sin nativo: un canal en memoria basta.
 */
class HelperProtocolTest {

    // CANAL EN MEMORIA: writeAll ACUMULA, readFully CONSUME DESDE EL FRENTE (MODELA UNA TUBERIA)
    private static final class Loopback implements HelperProtocol.Channel {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private int readPos;

        @Override
        public void writeAll(byte[] src, int off, int len) {
            out.write(src, off, len);
        }

        @Override
        public boolean readFully(byte[] dst, int off, int len) {
            if (len == 0) return true;
            byte[] cur = out.toByteArray();
            if (cur.length - readPos < len) return false;   // EOF O DATOS INSUFICIENTES
            System.arraycopy(cur, readPos, dst, off, len);
            readPos += len;
            return true;
        }

        void raw(byte[] data) {
            out.write(data, 0, data.length);
        }
    }

    @Test
    void requestRoundTripEveryOp() throws IOException {
        byte[] token = new byte[32];
        for (int i = 0; i < token.length; i++) token[i] = (byte) i;
        byte[][] payloads = {token, new byte[0], new byte[0], new byte[0], new byte[0]};
        Op[] ops = {Op.AUTH, Op.PING, Op.WFP_ENGINE_PROBE, Op.WFP_FILTER_SUMMARY, Op.ETW_SAMPLE};
        for (int i = 0; i < ops.length; i++) {
            Loopback ch = new Loopback();
            HelperProtocol.writeRequest(ch, ops[i], payloads[i]);
            Request r = HelperProtocol.readRequest(ch);
            assertEquals(ops[i], r.op(), "op round-trips");
            assertEquals(ops[i].code(), r.opCode(), "raw opcode round-trips");
            assertArrayEquals(payloads[i], r.payload(), "payload round-trips");
            assertNull(HelperProtocol.readRequest(ch), "clean EOF after the frame yields null");
        }
    }

    @Test
    void responseRoundTripEveryStatus() throws IOException {
        for (Status s: Status.values()) {
            Loopback ch = new Loopback();
            byte[] payload = {1, 2, 3, 4, 5};
            HelperProtocol.writeResponse(ch, s, payload);
            Response r = HelperProtocol.readResponse(ch);
            assertEquals(s, r.status(), "status round-trips");
            assertEquals(s.code(), r.statusCode());
            assertArrayEquals(payload, r.payload());
        }
    }

    @Test
    void oversizedPayloadRejectedOnWrite() {
        Loopback ch = new Loopback();
        assertThrows(IllegalArgumentException.class,
                () -> HelperProtocol.writeRequest(ch, Op.PING, new byte[HelperProtocol.MAX_REQUEST_PAYLOAD + 1]),
                "request payload over the cap is rejected before framing");
        assertThrows(IllegalArgumentException.class,
                () -> HelperProtocol.writeResponse(ch, Status.OK, new byte[HelperProtocol.MAX_RESPONSE_PAYLOAD + 1]),
                "response payload over the cap is rejected before framing");
    }

    @Test
    void oversizedLengthRejectedOnReadBeforeAllocating() {
        // HEADER CON len=0xFFFF (65535) > MAX_REQUEST_PAYLOAD: SE RECHAZA ANTES DE ASIGNAR NINGUN ARRAY
        Loopback ch = new Loopback();
        ch.raw(new byte[]{0x4E, 0x01, (byte) Op.PING.code(), (byte) 0xFF, (byte) 0xFF});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(ch));
    }

    @Test
    void unknownOpcodeDecodesToErrorNotAction() throws IOException {
        // OPCODE 99 DESCONOCIDO: DECODIFICA A op==null CON EL CODIGO CRUDO; EL SERVIDOR RESPONDE UNKNOWN_OP (NO ACTUA)
        Loopback ch = new Loopback();
        ch.raw(new byte[]{0x4E, 0x01, 99, 0x00, 0x00});
        Request r = HelperProtocol.readRequest(ch);
        assertNull(r.op(), "unknown opcode maps to a null enum");
        assertEquals(99, r.opCode());
    }

    @Test
    void truncatedFrameThrowsWithoutHangOrOverAllocation() {
        // HEADER DECLARA len=100 (ACOTADO) PERO SOLO HAY 10 BYTES: EXCEPCION DE TRUNCADO, SIN COLGARSE
        Loopback ch = new Loopback();
        ch.raw(new byte[]{0x4E, 0x01, (byte) Op.PING.code(), 0x00, 0x64});
        ch.raw(new byte[10]);
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(ch));
    }

    @Test
    void badMagicAndVersionRejected() {
        Loopback badMagic = new Loopback();
        badMagic.raw(new byte[]{0x00, 0x01, (byte) Op.PING.code(), 0x00, 0x00});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(badMagic));

        Loopback badVer = new Loopback();
        badVer.raw(new byte[]{0x4E, 0x02, (byte) Op.PING.code(), 0x00, 0x00});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(badVer));
    }

    @Test
    void cleanEofAtFrameBoundaryYieldsNull() throws IOException {
        assertNull(HelperProtocol.readRequest(new Loopback()), "empty channel is a clean EOF, not an error");
        assertTrue(HelperProtocol.MAX_REQUEST_PAYLOAD < HelperProtocol.MAX_RESPONSE_PAYLOAD);
    }
}
