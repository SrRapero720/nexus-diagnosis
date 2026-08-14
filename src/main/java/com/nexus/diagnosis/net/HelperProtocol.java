package com.nexus.diagnosis.net;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Framing binario cerrado del canal parent-helper: peticiones y respuestas con prefijo de longitud, sin
 * ninguna serializacion de objetos ni mecanismo reflexivo. Una peticion es un solo opcode mas un payload
 * acotado; una respuesta es un codigo de estado mas un payload acotado. Los tamanos se limitan y se rechazan
 * en ambos lados para que un par hostil o defectuoso no fuerce una asignacion ilimitada. Un opcode desconocido
 * produce una respuesta de error, nunca una accion por defecto. Incluye el saludo de autenticacion mutua:
 * el padre fija el PID del helper y el helper reta al padre a probar el secreto compartido.
 */
public final class HelperProtocol {
    // MAGIC + VERSION DAN UN GUARDA BARATO DE VERSION Y DE DESINCRONIZACION AL INICIO DE CADA TRAMA
    private static final int MAGIC = 0x4E, VERSION = 1, HEADER = 5;
    // COTAS DURAS DE PAYLOAD: LA PETICION SOLO LLEVA EL TOKEN AUTH; LA RESPUESTA DEJA MARGEN PARA X7b
    public static final int MAX_REQUEST_PAYLOAD = 256;
    public static final int MAX_RESPONSE_PAYLOAD = 4096;

    private HelperProtocol() {}

    /** Operaciones del conjunto cerrado; el entero es el que viaja en la trama. AUTH es el reto del saludo inicial. */
    public enum Op {
        AUTH(1), PING(2), WFP_ENGINE_PROBE(3), WFP_FILTER_SUMMARY(4), ETW_SAMPLE(5), ETW_EVENTS(6);

        private final int code;

        Op(int code) {
            this.code = code;
        }

        public int code() {
            return code;
        }

        // OPCODE CRUDO A ENUM, O null SI ES DESCONOCIDO (EL SERVIDOR RESPONDE UNKNOWN_OP, NUNCA ACTUA)
        public static Op from(int code) {
            for (Op o: values()) if (o.code == code) return o;
            return null;
        }
    }

    /** Estados de respuesta del helper. */
    public enum Status {
        OK(0), UNKNOWN_OP(1), BAD_REQUEST(2), UNAUTHORIZED(3), REQUIRES_ELEVATION(4), ERROR(5);

        private final int code;

        Status(int code) {
            this.code = code;
        }

        public int code() {
            return code;
        }

        public static Status from(int code) {
            for (Status s: values()) if (s.code == code) return s;
            return null;
        }
    }

    /** Transporte de bytes abstracto: lo implementa la tuberia nativa y, en pruebas, un buffer en memoria. */
    public interface Channel {
        // ESCRIBE EXACTAMENTE len BYTES O FALLA
        void writeAll(byte[] src, int off, int len) throws IOException;

        // LLENA dst[off..off+len); true SI SE LLENO, false SI HAY EOF LIMPIO ANTES DEL PRIMER BYTE, EXCEPCION SI SE TRUNCA
        boolean readFully(byte[] dst, int off, int len) throws IOException;
    }

    /** Trama de error de protocolo (magic/version/longitud invalidos o trama truncada); el helper se autotermina. */
    public static final class ProtocolException extends IOException {
        public ProtocolException(String message) {
            super(message);
        }
    }

    /** Peticion decodificada: opcode crudo, su enum (null si desconocido) y el payload acotado. */
    public record Request(int opCode, Op op, byte[] payload) {}

    /** Respuesta decodificada: estado crudo, su enum (null si desconocido) y el payload acotado. */
    public record Response(int statusCode, Status status, byte[] payload) {}

    // ===================== ESCRITURA =====================

    public static void writeRequest(Channel ch, Op op, byte[] payload) throws IOException {
        byte[] p = payload == null ? EMPTY : payload;
        if (p.length > MAX_REQUEST_PAYLOAD) throw new IllegalArgumentException("request payload too large: " + p.length);
        writeFrame(ch, op.code(), p);
    }

    public static void writeResponse(Channel ch, Status status, byte[] payload) throws IOException {
        byte[] p = payload == null ? EMPTY : payload;
        if (p.length > MAX_RESPONSE_PAYLOAD) throw new IllegalArgumentException("response payload too large: " + p.length);
        writeFrame(ch, status.code(), p);
    }

    // ===================== LECTURA =====================

    // LEE UNA PETICION; DEVUELVE null EN EOF LIMPIO (FIN DE SESION). RECHAZA TAMANO ANTES DE ASIGNAR
    public static Request readRequest(Channel ch) throws IOException {
        Frame f = readFrame(ch, MAX_REQUEST_PAYLOAD);
        return f == null ? null : new Request(f.kind, Op.from(f.kind), f.payload);
    }

    // LEE UNA RESPUESTA; DEVUELVE null EN EOF LIMPIO. RECHAZA TAMANO ANTES DE ASIGNAR
    public static Response readResponse(Channel ch) throws IOException {
        Frame f = readFrame(ch, MAX_RESPONSE_PAYLOAD);
        return f == null ? null : new Response(f.kind, Status.from(f.kind), f.payload);
    }

    // ===================== SALUDO: EL PADRE PRUEBA QUE CONOCE EL SECRETO =====================

    // RETO DE 128 BITS Y PRUEBA HMAC-SHA256 DE 256 BITS
    public static final int CHALLENGE_BYTES = 16, MAC_BYTES = 32;
    private static final String HMAC = "HmacSHA256";

    /**
     * Lado del helper: reta al servidor y verifica su prueba. El nombre de la tuberia es enumerable por cualquier
     * proceso ({@code \\.\pipe\}), asi que no autentica a nadie; el secreto compartido viaja SOLO por la linea de
     * comandos del helper elevado y nunca entra en el espacio de nombres de objetos. Devuelve false ante EOF,
     * trama inesperada o MAC que no cuadra: el helper se autotermina sin servir una sola operacion.
     */
    public static boolean proveServer(Channel ch, String token) throws IOException {
        byte[] challenge = new byte[CHALLENGE_BYTES];
        new SecureRandom().nextBytes(challenge);
        writeRequest(ch, Op.AUTH, challenge);
        Response r = readResponse(ch);
        if (r == null || r.status() != Status.OK || r.payload().length != MAC_BYTES) return false;
        byte[] expected = mac(token, challenge);
        // MessageDigest.isEqual COMPARA EN TIEMPO CONSTANTE: NO FILTRA EL PREFIJO CORRECTO POR TIEMPO
        return expected != null && MessageDigest.isEqual(expected, r.payload());
    }

    /**
     * Lado del padre: lee el reto del helper y responde con la prueba derivada del secreto. Devuelve false si la
     * trama no es un AUTH con un reto del tamano exacto; el padre entonces abandona la sesion.
     */
    public static boolean answerChallenge(Channel ch, String token) throws IOException {
        Request q = readRequest(ch);
        if (q == null || q.op() != Op.AUTH || q.payload().length != CHALLENGE_BYTES) {
            if (q != null) writeResponse(ch, Status.UNAUTHORIZED, null);
            return false;
        }
        byte[] proof = mac(token, q.payload());
        if (proof == null) {
            writeResponse(ch, Status.ERROR, null);
            return false;
        }
        writeResponse(ch, Status.OK, proof);
        return true;
    }

    // HMAC-SHA256(token, reto); null SI EL ALGORITMO NO ESTA (NUNCA EN UN JDK ESTANDAR)
    private static byte[] mac(String token, byte[] challenge) {
        try {
            Mac m = Mac.getInstance(HMAC);
            m.init(new SecretKeySpec(token.getBytes(StandardCharsets.US_ASCII), HMAC));
            return m.doFinal(challenge);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    // ===================== INTERNO =====================

    private static final byte[] EMPTY = new byte[0];

    // SEGUNDO BYTE (op O status) MAS PAYLOAD DE UNA TRAMA YA LEIDA
    private record Frame(int kind, byte[] payload) {}

    private static void writeFrame(Channel ch, int kind, byte[] payload) throws IOException {
        int len = payload.length;
        byte[] frame = new byte[HEADER + len];
        frame[0] = (byte) MAGIC;
        frame[1] = (byte) VERSION;
        frame[2] = (byte) kind;
        frame[3] = (byte) ((len >>> 8) & 0xFF);
        frame[4] = (byte) (len & 0xFF);
        System.arraycopy(payload, 0, frame, HEADER, len);
        ch.writeAll(frame, 0, frame.length);
    }

    // LEE UNA TRAMA COMPLETA; null SI EOF LIMPIO AL INICIO. VALIDA MAGIC/VERSION Y ACOTA EL PAYLOAD ANTES DE ASIGNAR
    private static Frame readFrame(Channel ch, int maxPayload) throws IOException {
        byte[] header = new byte[HEADER];
        if (!ch.readFully(header, 0, HEADER)) return null;   // EOF LIMPIO EN LIMITE DE TRAMA
        if ((header[0] & 0xFF) != MAGIC) throw new ProtocolException("bad magic: " + (header[0] & 0xFF));
        if ((header[1] & 0xFF) != VERSION) throw new ProtocolException("bad version: " + (header[1] & 0xFF));
        int kind = header[2] & 0xFF;
        int len = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
        // RECHAZO ANTES DE ASIGNAR: UN len HOSTIL NO PUEDE FORZAR UN ARRAY GIGANTE
        if (len > maxPayload) throw new ProtocolException("payload too large: " + len + " > " + maxPayload);
        byte[] payload = new byte[len];
        if (len > 0 && !ch.readFully(payload, 0, len)) throw new ProtocolException("truncated frame: expected " + len + " payload bytes");
        return new Frame(kind, payload);
    }
}
