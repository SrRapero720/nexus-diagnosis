package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import com.nexus.diagnosis.config.Settings;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.IcmpEcho;

/**
 * Prueba de humo del descubrimiento de Path MTU contra 1.1.1.1: el veredicto nunca es nulo y, cuando el
 * destino responde, la MTU cae en [1200,1500]. Se salta con mensaje si no hay ICMP nativo o si esta offline.
 */
class PmtuTest {

    @Test
    void pathMtuIsSaneOrSkips() {
        assumeTrue(IcmpEcho.available(), "native ICMP (iphlpapi) unavailable");
        Pmtu.PathMtu pm = Pmtu.discover("1.1.1.1", Settings.get());
        assertNotNull(pm.verdict(), "verdict must never be null");
        assumeTrue(!Pmtu.UNKNOWN.equals(pm.verdict()), "PMTU target unreachable (offline?) — skipped");
        assertTrue(pm.mtu() >= 1200 && pm.mtu() <= 1500,
                "measured PMTU " + pm.mtu() + " (" + pm.verdict() + ") must be in [1200,1500]");
    }
}
