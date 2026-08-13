package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas de la frontera de entrada del helper (T0): el interruptor es la unica entrada de un proceso a punto
 * de tener derechos de administrador, asi que se prueba fuerte que solo un hex de 32 caracteres pasa, y que
 * todo lo demas (malformado, sobredimensionado, no-hex, tipo ruta) se rechaza.
 */
class HelperTest {

    private static String hex32() {
        return "0123456789abcdef0123456789ABCDEF";   // 32 HEX, MEZCLA DE MAYUS/MINUS
    }

    @Test
    void validIdsAccepted() {
        assertTrue(Helper.validHex(hex32()));
        assertTrue(Helper.validHex("00000000000000000000000000000000"));
        assertTrue(Helper.validHex("ffffffffffffffffffffffffffffffff"));
    }

    @Test
    void malformedIdsRejected() {
        assertFalse(Helper.validHex(null));
        assertFalse(Helper.validHex(""));
        assertFalse(Helper.validHex("0123456789abcdef0123456789abcde"), "31 chars is too short");
        assertFalse(Helper.validHex("0123456789abcdef0123456789abcdef0"), "33 chars is too long");
        assertFalse(Helper.validHex("0123456789abcdef0123456789abcdeg"), "non-hex char g");
        assertFalse(Helper.validHex("0123456789abcdef 123456789abcdef"), "embedded space");
        assertFalse(Helper.validHex("C:\\Windows\\System32\\evil.exe   "), "path-like input");
        assertFalse(Helper.validHex("../../../../etc/passwd0123456789"), "traversal-like input");
    }

    @Test
    void helperIdExtractionAndValidation() {
        assertEquals(hex32(), Helper.helperId(new String[]{"--helper=" + hex32()}));
        assertEquals(hex32(), Helper.helperId(new String[]{"--helper=" + hex32(), "--token=" + hex32()}));
        assertNull(Helper.helperId(new String[]{}), "absent switch yields null (GUI path)");
        assertNull(Helper.helperId(new String[]{"--helper=nope"}), "malformed id");
        assertNull(Helper.helperId(new String[]{"--helper=" + hex32() + "extra"}), "oversized id");
        assertNull(Helper.helperId(new String[]{"--helper=C:\\evil.dll0123456789abcdef00"}), "path-like id");
        assertNull(Helper.helperId(new String[]{"--helper=" + hex32(), "--token=bad"}), "valid id but malformed token is rejected");
    }

    @Test
    void switchPresenceIsDistinctFromValidity() {
        // PRESENTE-PERO-INVALIDO DEBE PODER DISTINGUIRSE DE AUSENTE: EL PRIMERO SALE, EL SEGUNDO ARRANCA LA GUI
        assertTrue(Helper.hasHelperSwitch(new String[]{"--helper=nope"}));
        assertTrue(Helper.hasHelperSwitch(new String[]{"--token=" + hex32()}));
        assertFalse(Helper.hasHelperSwitch(new String[]{"--other=1"}));
        assertFalse(Helper.hasHelperSwitch(new String[]{}));
    }
}
