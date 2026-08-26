package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;

class LanActionsTest {
    @Test
    void pingRejectsNonPrivateOrNonLiteralTargets() {
        LanActions.PingResult publicTarget = LanActions.ping("8.8.8.8", 100);
        LanActions.PingResult hostname = LanActions.ping("router.local", 100);

        assertFalse(publicTarget.reachable());
        assertEquals("solo se permiten literales IPv4 privadas", publicTarget.reason());
        assertFalse(hostname.reachable());
        assertEquals("solo se permiten literales IPv4 privadas", hostname.reason());
    }

    @Test
    void wakeOnLanRejectsInvalidMacAndUnsafeNetwork() {
        LanActions.WakeResult badMac = LanActions.wakeOnLan("not-a-mac", "192.168.1.20", 24);
        LanActions.WakeResult publicNetwork = LanActions.wakeOnLan("AA:BB:CC:DD:EE:FF", "8.8.8.8", 24);

        assertFalse(badMac.sent());
        assertEquals("MAC inválida", badMac.reason());
        assertFalse(publicNetwork.sent());
        assertEquals("red IPv4 privada o prefijo inválido", publicNetwork.reason());
    }

    @Test
    void normalizeMacProducesCanonicalUppercase() {
        assertEquals("AA:BB:CC:DD:EE:FF", LanActions.normalizeMac("aa:bb:cc:dd:ee:ff"));
    }
}
