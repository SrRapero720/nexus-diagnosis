package com.nexus.diagnosis.net;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * Rutina HMAC-SHA256 compartida por el reto autenticado del canal parent-helper y cualquier contrato binario
 * que requiera una firma SHA-256 consistente.
 */
public final class Hmac {
    private static final String ALG = "HmacSHA256";
    // BYTES DE UN DIGEST SHA-256: LONGITUD EXACTA DE UNA PRUEBA O FIRMA
    public static final int LEN = 32;

    private Hmac() {
    }

    // HMAC-SHA256(clave, datos); null SI EL ALGORITMO NO ESTA (NUNCA EN UN JDK ESTANDAR)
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
