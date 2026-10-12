package mx.nexus.diagnosis.support;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

// RUTINA HMAC-SHA256 COMPARTIDA POR EL RETO AUTENTICADO DEL CANAL
// PARENT-HELPER Y CUALQUIER CONTRATO BINARIO QUE REQUIERA UNA FIRMA SHA-256 CONSISTENTE.
public final class Hmac {
    private static final String ALG = "HmacSHA256";
    // BYTES DE UN DIGEST SHA-256: LONGITUD EXACTA DE UNA PRUEBA O FIRMA
    public static final int LEN = 32;

    private Hmac() {}

    // HMAC-SHA256 DE data CON key; null SI EL ALGORITMO NO ESTA (NUNCA EN UN JDK ESTANDAR)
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
