package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Comprueba que la señal de puerta de enlace IPv6 de la evaluacion de doble pila coincide con la que
 * reporta Get-NetIPConfiguration para el adaptador activo. Se salta si el binding no esta disponible.
 */
class DualStackTest {

    @Test
    void v6GatewayCoherentWithGetNetIPConfiguration() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null, "no active adapter");
        // LOS EGRESOS NO INFLUYEN EN hasV6Gateway; SE FIJAN A UN VALOR CUALQUIERA
        DualStack.Assessment a = DualStack.assess(primary, true, false);
        String ps = Shell.ps("(Get-NetIPConfiguration -InterfaceAlias '" + primary.friendly() + "').IPv6DefaultGateway.NextHop").trim();
        boolean psHasV6Gw = ps.contains(":");
        assertEquals(psHasV6Gw, a.hasV6Gateway(),
                "hasV6Gateway must match Get-NetIPConfiguration IPv6DefaultGateway (ps='" + ps + "')");
    }

    @Test
    void verdictAndSignalsAreConsistent() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null, "no active adapter");
        // v4 CON EGRESO, SIN v6 GLOBAL → SOLO v4; CON v6 GLOBAL PERO SIN EGRESO v6 → v6 ROTA
        DualStack.Assessment v4only = DualStack.assess(primary, true, false);
        assertNotNull(v4only.verdict());
        if (!primary.hasGlobalV6()) {
            assertEquals(DualStack.Verdict.V4_ONLY, v4only.verdict(), "no global v6 + v4 egress must read V4_ONLY");
        } else {
            assertEquals(DualStack.Verdict.V6_BROKEN, v4only.verdict(), "global v6 without v6 egress must read V6_BROKEN");
        }
    }
}
