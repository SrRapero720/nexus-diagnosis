package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import com.nexus.diagnosis.config.Settings;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.IcmpEcho;

// PRUEBA DE HUMO DEL DESCUBRIMIENTO DE PATH MTU CONTRA 1.1.1.1: EL VEREDICTO NUNCA ES NULO Y, CUANDO EL DESTINO
// RESPONDE, LA MTU CAE EN [1200,1500]. SE SALTA CON MENSAJE SI NO HAY ICMP NATIVO O SI ESTA OFFLINE.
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
