package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MacTest {
    @Test
    void everyCommonNotationParsesToTheCanonicalText() {
        for (String text: new String[]{"00:11:22:aa:bb:cc", "00-11-22-AA-BB-CC", "0011.22aa.bbcc", "001122AABBCC", " 00:11:22:AA:BB:CC "})
            assertEquals("00:11:22:AA:BB:CC", Mac.parse(text).text(), text);
        for (String invalid: new String[]{null, "", "00:11:22:33:44", "00:11:22-33:44:55", "0011.2233.445", "zz:11:22:33:44:55",
                "0:1:2:3:4:5", "00:11:22:33:44:55:66", "0011.2233-4455", "00112233445"})
            assertNull(Mac.parse(invalid), String.valueOf(invalid));
    }

    @Test
    void onlyNonZeroIndividualAddressesAreUnicast() {
        assertTrue(Mac.parse("00:11:22:33:44:55").unicast());
        assertTrue(Mac.parse("02:11:22:33:44:55").unicast(), "a locally administered address is still one station");
        assertFalse(Mac.parse("00:00:00:00:00:00").unicast());
        assertFalse(Mac.parse("FF:FF:FF:FF:FF:FF").unicast());
        assertFalse(Mac.parse("01:00:5E:00:00:FB").unicast());
        assertFalse(Mac.parse("33:33:00:00:00:01").unicast());
    }

    @Test
    void bytesOuiAndEui64FollowTheIeeeLayout() {
        Mac mac = Mac.parse("00:11:22:33:44:55");
        assertArrayEquals(new byte[]{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, mac.bytes());
        assertEquals(mac, Mac.of(mac.bytes()));
        assertNull(Mac.of(new byte[8]));
        assertEquals(0x001122, mac.oui());
        assertEquals(0x0211_22FF_FE33_4455L, mac.eui64());
        assertEquals(0x0011_22FF_FE33_4455L, Mac.parse("02:11:22:33:44:55").eui64());
    }
}
