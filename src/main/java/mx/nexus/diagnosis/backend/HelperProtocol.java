package mx.nexus.diagnosis.backend;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

// FRAMING BINARIO CERRADO PARENT-HELPER: CADA TRAMA LIMITA OPCODE, LONGITUD Y PAYLOAD; NO USA SERIALIZACION REFLEXIVA.
// OPCODES DESCONOCIDOS FALLAN; EL SALUDO AUTENTICA MUTUAMENTE AL PADRE Y AL HELPER ANTES DE SERVIR OPERACIONES.
public final class HelperProtocol {
    // MAGIC + VERSION DAN UN GUARDA BARATO DE VERSION Y DE DESINCRONIZACION AL INICIO DE CADA TRAMA
    private static final int MAGIC = 0x4E, VERSION = 1, HEADER = 5;
    // COTAS DURAS DE PAYLOAD: LA PETICION LLEVA EL TOKEN AUTH O LA CONFIG SET_* (JSON CON LISTA DE DNS); LA
    // RESPUESTA DEJA MARGEN PARA LOS RESUMENES. AMBAS SIGUEN RECHAZADAS ANTES DE ASIGNAR NINGUN ARRAY
    public static final int MAX_REQUEST_PAYLOAD = 1024;
    public static final int MAX_ADAPTER_PAYLOAD = 32 * 1024;
    public static final int MAX_RESPONSE_PAYLOAD = 32 * 1024;

    private HelperProtocol() {}

    // OPERACIONES DEL CONJUNTO CERRADO; EL ENTERO ES EL QUE VIAJA EN LA TRAMA. DEL 13 AL 16
    // DELIMITAN UNA TRANSACCION ELEVADA CUYO HELPER CONSERVA EL ROLLBACK HASTA COMMIT O EXPIRACION.
    public enum Op {
        AUTH(1), PING(2), WFP_ENGINE_PROBE(3), WFP_FILTER_SUMMARY(4), ETW_SAMPLE(5), ETW_EVENTS(6),
        SET_IPV4(7), SET_IPV6(8), SET_DNS(9), SET_NAME(10), ADAPTER_BOUNCE(11), TO_DHCP(12),
        BEGIN_CONFIG(13), COMMIT_CONFIG(14), REVERT_CONFIG(15), RESTORE_CONFIG(16), DHCP_AUDIT(17),
        SET_IPV6_PRIVACY(18), SET_IPV6_GATEWAY(19), SET_ADAPTER_SETTINGS(20), BRIDGE_AUDIT(21), WAN_ROUTE(22);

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

    // ESTADOS DE RESPUESTA DEL HELPER.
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

    // TRANSPORTE DE BYTES ABSTRACTO: LO IMPLEMENTA LA TUBERIA NATIVA Y, EN PRUEBAS, UN BUFFER EN MEMORIA.
    public interface Channel {
        // ESCRIBE EXACTAMENTE len BYTES O FALLA
        void writeAll(byte[] src, int off, int len) throws IOException;

        // LLENA dst[off..off+len); true SI SE LLENO, false SI HAY EOF LIMPIO ANTES DEL PRIMER BYTE, EXCEPCION SI SE TRUNCA
        boolean readFully(byte[] dst, int off, int len) throws IOException;
    }

    // TRAMA DE ERROR DE PROTOCOLO (MAGIC/VERSION/LONGITUD INVALIDOS O TRAMA TRUNCADA); EL HELPER SE AUTOTERMINA.
    public static final class ProtocolException extends IOException {
        public ProtocolException(String message) {
            super(message);
        }
    }

    // PETICION DECODIFICADA: OPCODE CRUDO, SU ENUM (NULL SI DESCONOCIDO) Y EL PAYLOAD ACOTADO.
    public record Request(int opCode, Op op, byte[] payload) {}

    // RESPUESTA DECODIFICADA: ESTADO CRUDO, SU ENUM (NULL SI DESCONOCIDO) Y EL PAYLOAD ACOTADO.
    public record Response(int statusCode, Status status, byte[] payload) {}

    // ===================== ESCRITURA =====================

    public static void writeRequest(Channel ch, Op op, byte[] payload) throws IOException {
        byte[] p = payload == null ? EMPTY : payload;
        if (p.length > (op == Op.SET_ADAPTER_SETTINGS ? MAX_ADAPTER_PAYLOAD : MAX_REQUEST_PAYLOAD))
            throw new IllegalArgumentException("request payload too large: " + p.length);
        writeFrame(ch, op.code(), p);
    }

    public static void writeResponse(Channel ch, Status status, byte[] payload) throws IOException {
        byte[] p = payload == null ? EMPTY : payload;
        if (p.length > MAX_RESPONSE_PAYLOAD)
            throw new IllegalArgumentException("response payload too large: " + p.length);
        writeFrame(ch, status.code(), p);
    }

    // ===================== LECTURA =====================

    // LEE UNA PETICION; DEVUELVE null EN EOF LIMPIO (FIN DE SESION). RECHAZA TAMANO ANTES DE ASIGNAR
    public static Request readRequest(Channel ch) throws IOException {
        Frame f = readFrame(ch, true);
        return f == null ? null : new Request(f.kind, Op.from(f.kind), f.payload);
    }

    // LEE UNA RESPUESTA; DEVUELVE null EN EOF LIMPIO. RECHAZA TAMANO ANTES DE ASIGNAR
    public static Response readResponse(Channel ch) throws IOException {
        Frame f = readFrame(ch, false);
        return f == null ? null : new Response(f.kind, Status.from(f.kind), f.payload);
    }

    // ===================== SALUDO: EL PADRE PRUEBA QUE CONOCE EL SECRETO =====================

    // RETO DE 128 BITS Y PRUEBA HMAC-SHA256 DE 256 BITS
    public static final int CHALLENGE_BYTES = 16, MAC_BYTES = 32;

    // LADO DEL HELPER: RETA AL SERVIDOR Y VERIFICA SU PRUEBA. DEVUELVE FALSE ANTE EOF, TRAMA
    // INESPERADA O MAC QUE NO CUADRA: EL HELPER SE AUTOTERMINA SIN SERVIR UNA SOLA OPERACION.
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

    // LADO DEL PADRE: LEE EL RETO DEL HELPER Y RESPONDE CON LA PRUEBA DERIVADA DEL SECRETO. DEVUELVE
    // FALSE SI LA TRAMA NO ES UN AUTH CON UN RETO DEL TAMANO EXACTO; EL PADRE ENTONCES ABANDONA LA SESION.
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

    // HMAC-SHA256(token, reto) VIA LA RUTINA COMPARTIDA; null SI EL ALGORITMO NO ESTA (NUNCA EN UN JDK ESTANDAR)
    private static byte[] mac(String token, byte[] challenge) {
        return Hmac.sha256(token.getBytes(StandardCharsets.US_ASCII), challenge);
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
    private static Frame readFrame(Channel ch, boolean request) throws IOException {
        byte[] header = new byte[HEADER];
        if (!ch.readFully(header, 0, HEADER)) return null;   // EOF LIMPIO EN LIMITE DE TRAMA
        if ((header[0] & 0xFF) != MAGIC) throw new ProtocolException("bad magic: " + (header[0] & 0xFF));
        if ((header[1] & 0xFF) != VERSION) throw new ProtocolException("bad version: " + (header[1] & 0xFF));
        int kind = header[2] & 0xFF;
        int len = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
        int maxPayload = !request ? MAX_RESPONSE_PAYLOAD
                : kind == Op.SET_ADAPTER_SETTINGS.code() ? MAX_ADAPTER_PAYLOAD : MAX_REQUEST_PAYLOAD;
        // RECHAZO ANTES DE ASIGNAR: UN len HOSTIL NO PUEDE FORZAR UN ARRAY GIGANTE
        if (len > maxPayload) throw new ProtocolException("payload too large: " + len + " > " + maxPayload);
        byte[] payload = new byte[len];
        if (len > 0 && !ch.readFully(payload, 0, len))
            throw new ProtocolException("truncated frame: expected " + len + " payload bytes");
        return new Frame(kind, payload);
    }
}
