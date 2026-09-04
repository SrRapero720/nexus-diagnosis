package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import java.util.Map;
import static com.nexus.diagnosis.config.Timing.ETW_SAMPLE;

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
    @Test
    void elevatedAnalysisRejectsUnboundedOrMalformedDurations() {
        assertEquals(2500, Helper.analysisTime(Map.of(ETW_SAMPLE.key(), 2500L), ETW_SAMPLE));
        assertEquals(-1, Helper.analysisTime(null, ETW_SAMPLE));
        for (Object value: new Object[]{0L, -1L, Long.MAX_VALUE, 2500.5, "2500", Double.NaN})
            assertEquals(-1, Helper.analysisTime(Map.of(ETW_SAMPLE.key(), value), ETW_SAMPLE));
    }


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

    private static String[] full() {
        return new String[]{"--helper=" + hex32(), "--token=" + hex32(), "--parent=4321"};
    }

    @Test
    void completeSwitchSetIsAccepted() {
        Helper.Switches sw = Helper.switches(full());
        assertEquals(hex32(), sw.id());
        assertEquals(hex32(), sw.token());
        assertEquals(4321L, sw.parentPid());
    }

    @Test
    void everySwitchIsMandatoryAndStrict() {
        // NO EXISTE RUTA DEGRADADA: SIN SECRETO NO SE PUEDE DISTINGUIR AL PADRE DE UN SERVIDOR IMPOSTOR
        assertNull(Helper.switches(new String[]{}), "absent switches yield null (GUI path)");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32()}), "id alone is not enough anymore");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32(), "--token=" + hex32()}), "parent pid is mandatory");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32(), "--parent=4321"}), "token is mandatory");
        assertNull(Helper.switches(new String[]{"--helper=nope", "--token=" + hex32(), "--parent=4321"}), "malformed id");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32(), "--token=bad", "--parent=4321"}), "malformed token");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32() + "extra", "--token=" + hex32(), "--parent=4321"}), "oversized id");
        assertNull(Helper.switches(new String[]{"--helper=C:\\evil.dll0123456789abcdef00", "--token=" + hex32(), "--parent=4321"}), "path-like id");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32(), "--token=" + hex32(), "--parent=abc"}), "non-numeric parent pid");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32(), "--token=" + hex32(), "--parent=0"}), "parent pid 0 is not a process");
        assertNull(Helper.switches(new String[]{"--helper=" + hex32(), "--token=" + hex32(), "--parent=-1"}), "negative parent pid");
    }

    @Test
    void switchPresenceIsDistinctFromValidity() {
        // PRESENTE-PERO-INVALIDO DEBE PODER DISTINGUIRSE DE AUSENTE: EL PRIMERO SALE, EL SEGUNDO ARRANCA LA GUI
        assertTrue(Helper.hasHelperSwitch(new String[]{"--helper=nope"}));
        assertTrue(Helper.hasHelperSwitch(new String[]{"--token=" + hex32()}));
        assertTrue(Helper.hasHelperSwitch(new String[]{"--parent=4321"}));
        assertFalse(Helper.hasHelperSwitch(new String[]{"--other=1"}));
        assertFalse(Helper.hasHelperSwitch(new String[]{}));
    }
}
