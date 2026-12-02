package mx.nexus.diagnosis.support;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * Rutina HMAC-SHA256 compartida por el reto autenticado del canal parent-helper y por cualquier contrato binario que
 * requiera una firma consistente.
 */
public final class Hmac {
    private static final String ALG = "HmacSHA256";
    // BYTES DE UN DIGEST SHA-256: LONGITUD EXACTA DE UNA PRUEBA O FIRMA
    public static final int LEN = 32;

    private Hmac() {}

    /** Devuelve el HMAC-SHA256 de los datos con la clave, null si el algoritmo no existe. */
    public static byte[] sha256(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance(ALG);
            m.init(new SecretKeySpec(key, ALG));
            return m.doFinal(data);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }
}
