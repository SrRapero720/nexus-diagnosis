package mx.nexus.diagnosis.helper;

import mx.nexus.diagnosis.helper.HelperProtocol.Op;
import mx.nexus.diagnosis.helper.HelperProtocol.Request;
import mx.nexus.diagnosis.helper.HelperProtocol.Response;
import mx.nexus.diagnosis.helper.HelperProtocol.Status;
import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// PRUEBA TRAMAS PADRE/HELPER EN MEMORIA: IDA/VUELTA, LÍMITES DE CARGA Y RESPUESTA A OPERACIONES DESCONOCIDAS.
// LAS TRAMAS TRUNCADAS DEBEN TERMINAR SIN BLOQUEOS NI RESERVAS DE MEMORIA DESMEDIDAS.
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
        for (Op op: Op.values()) {
            Loopback ch = new Loopback();
            byte[] payload = op == Op.AUTH ? token : new byte[]{(byte) op.code()};
            HelperProtocol.writeRequest(ch, op, payload);
            Request r = HelperProtocol.readRequest(ch);
            assertEquals(op, r.op(), "op round-trips");
            assertEquals(op.code(), r.opCode(), "raw opcode round-trips");
            assertArrayEquals(payload, r.payload(), "payload round-trips");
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
                () -> HelperProtocol.writeRequest(ch, Op.COMMIT_CONFIG, new byte[HelperProtocol.MAX_REQUEST_PAYLOAD + 1]),
                "request payload over the cap is rejected before framing");
        assertThrows(IllegalArgumentException.class,
                () -> HelperProtocol.writeResponse(ch, Status.OK, new byte[HelperProtocol.MAX_RESPONSE_PAYLOAD + 1]),
                "response payload over the cap is rejected before framing");
    }

    @Test
    void oversizedLengthRejectedOnReadBeforeAllocating() {
        // HEADER CON len=0xFFFF (65535) > MAX_REQUEST_PAYLOAD: SE RECHAZA ANTES DE ASIGNAR NINGUN ARRAY
        Loopback ch = new Loopback();
        ch.raw(new byte[]{0x4E, 0x01, (byte) Op.COMMIT_CONFIG.code(), (byte) 0xFF, (byte) 0xFF});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(ch));
    }

    @Test
    void adapterBatchesHaveTheirOwnBoundWithoutWideningOtherOperations() throws Exception {
        byte[] batch = new byte[HelperProtocol.MAX_ADAPTER_PAYLOAD];
        Loopback channel = new Loopback();
        HelperProtocol.writeRequest(channel, Op.SET_ADAPTER_SETTINGS, batch);
        Request request = HelperProtocol.readRequest(channel);
        assertEquals(Op.SET_ADAPTER_SETTINGS, request.op());
        assertArrayEquals(batch, request.payload());
        assertThrows(IllegalArgumentException.class, () -> HelperProtocol.writeRequest(new Loopback(),
                Op.SET_ADAPTER_SETTINGS, new byte[HelperProtocol.MAX_ADAPTER_PAYLOAD + 1]));
        for (Op op: Op.values()) {
            if (op == Op.SET_ADAPTER_SETTINGS) continue;
            assertThrows(IllegalArgumentException.class,
                    () -> HelperProtocol.writeRequest(new Loopback(), op, new byte[HelperProtocol.MAX_REQUEST_PAYLOAD + 1]));
            Loopback oversized = new Loopback();
            oversized.raw(new byte[]{0x4e, 1, (byte) op.code(), 0x04, 0x01});
            assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(oversized));
        }
        Loopback oversized = new Loopback();
        oversized.raw(new byte[]{0x4e, 1, (byte) Op.SET_ADAPTER_SETTINGS.code(), (byte) 0x80, 0x01});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(oversized));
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
        ch.raw(new byte[]{0x4E, 0x01, (byte) Op.COMMIT_CONFIG.code(), 0x00, 0x64});
        ch.raw(new byte[10]);
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(ch));
    }

    @Test
    void badMagicAndVersionRejected() {
        Loopback badMagic = new Loopback();
        badMagic.raw(new byte[]{0x00, 0x01, (byte) Op.COMMIT_CONFIG.code(), 0x00, 0x00});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(badMagic));

        Loopback badVer = new Loopback();
        badVer.raw(new byte[]{0x4E, 0x02, (byte) Op.COMMIT_CONFIG.code(), 0x00, 0x00});
        assertThrows(HelperProtocol.ProtocolException.class, () -> HelperProtocol.readRequest(badVer));
    }

    @Test
    void cleanEofAtFrameBoundaryYieldsNull() throws IOException {
        assertNull(HelperProtocol.readRequest(new Loopback()), "empty channel is a clean EOF, not an error");
        assertTrue(HelperProtocol.MAX_REQUEST_PAYLOAD < HelperProtocol.MAX_RESPONSE_PAYLOAD);
    }

    // ===================== SALUDO: EL PADRE PRUEBA EL SECRETO =====================

    private static final String TOKEN_A = "0123456789abcdef0123456789abcdef";
    private static final String TOKEN_B = "fedcba9876543210fedcba9876543210";

    @Test
    void challengeSucceedsWhenBothSidesShareTheSecret() throws IOException {
        // DOS CANALES CRUZADOS MODELAN LA TUBERIA DUPLEX: EL RETO VA POR UNO Y LA PRUEBA VUELVE POR EL OTRO
        Loopback toParent = new Loopback(), toHelper = new Loopback();
        HelperProtocol.Channel helperSide = split(toParent, toHelper);
        HelperProtocol.Channel parentSide = split(toHelper, toParent);

        byte[] challenge = new byte[HelperProtocol.CHALLENGE_BYTES];
        HelperProtocol.writeRequest(helperSide, Op.AUTH, challenge);
        assertTrue(HelperProtocol.answerChallenge(parentSide, TOKEN_A), "the parent answers its own challenge");
        Response proof = HelperProtocol.readResponse(helperSide);
        assertEquals(Status.OK, proof.status());
        assertEquals(HelperProtocol.MAC_BYTES, proof.payload().length, "the proof is a full HMAC-SHA256");
    }

    @Test
    void challengeFailsForAServerThatDoesNotKnowTheSecret() throws IOException {
        // EL IMPOSTOR CONOCE EL NOMBRE DE LA TUBERIA (ES ENUMERABLE) PERO NO EL SECRETO: proveServer LO RECHAZA
        Loopback toParent = new Loopback(), toHelper = new Loopback();
        HelperProtocol.Channel helperSide = split(toParent, toHelper);
        HelperProtocol.Channel impostorSide = split(toHelper, toParent);

        Thread impostor = new Thread(() -> {
            try {
                HelperProtocol.answerChallenge(impostorSide, TOKEN_B);
            } catch (IOException ignored) {
                // EL IMPOSTOR PUEDE FALLAR ESCRIBIENDO; LO QUE IMPORTA ES EL VEREDICTO DEL HELPER
            }
        });
        impostor.start();
        boolean ok = HelperProtocol.proveServer(helperSide, TOKEN_A);
        try {
            impostor.join(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        assertFalse(ok, "a wrong-secret answer must not authenticate the server");
    }

    @Test
    void challengeFailsOnSilentServer() throws IOException {
        // SERVIDOR QUE NO CONTESTA: EOF LIMPIO, NI EXCEPCION NI ACEPTACION
        Loopback toParent = new Loopback(), toHelper = new Loopback();
        assertFalse(HelperProtocol.proveServer(split(toParent, toHelper), TOKEN_A));
    }

    @Test
    void parentRejectsAFrameThatIsNotAChallenge() throws IOException {
        Loopback toParent = new Loopback(), toHelper = new Loopback();
        HelperProtocol.writeRequest(split(toParent, toHelper), Op.COMMIT_CONFIG, null);
        assertFalse(HelperProtocol.answerChallenge(split(toHelper, toParent), TOKEN_A),
                "only an AUTH frame with an exact-size challenge is answered");
    }

    // CANAL QUE ESCRIBE EN UN Loopback Y LEE DEL OTRO (UN EXTREMO DE UNA TUBERIA DUPLEX)
    private static HelperProtocol.Channel split(HelperProtocol.Channel write, HelperProtocol.Channel read) {
        return new HelperProtocol.Channel() {
            @Override
            public void writeAll(byte[] src, int off, int len) throws IOException {
                write.writeAll(src, off, len);
            }

            @Override
            public boolean readFully(byte[] dst, int off, int len) throws IOException {
                return read.readFully(dst, off, len);
            }
        };
    }
}
