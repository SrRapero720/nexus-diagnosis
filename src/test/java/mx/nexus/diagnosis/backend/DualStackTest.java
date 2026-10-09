package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.TestShell;
import java.util.List;

import mx.nexus.diagnosis.backend.result.Assessment;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.Iphlp;

// COMPRUEBA QUE LA SEÑAL DE PUERTA DE ENLACE IPV6 DE LA EVALUACION DE DOBLE PILA COINCIDE CON LA QUE REPORTA
// GET-NETIPCONFIGURATION PARA EL ADAPTADOR ACTIVO. SE SALTA SI EL BINDING NO ESTA DISPONIBLE.
class DualStackTest {

    @Test
    void v6GatewayCoherentWithGetNetIPConfiguration() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null, "no active adapter");
        // LOS EGRESOS NO INFLUYEN EN hasV6Gateway; UN REPORTE CON EGRESO v4 Y SIN v6 BASTA
        Assessment a = DualStack.assess(primary, v4EgressOnly());
        String ps = TestShell.ps("(Get-NetIPConfiguration -InterfaceAlias '" + primary.friendly() + "').IPv6DefaultGateway.NextHop").trim();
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
        Assessment v4only = DualStack.assess(primary, v4EgressOnly());
        assertNotNull(v4only.verdict());
        if (!primary.hasGlobalV6()) {
            assertEquals(DualStack.Verdict.V4_ONLY, v4only.verdict(), "no global v6 + v4 egress must read V4_ONLY");
        } else {
            assertEquals(DualStack.Verdict.V6_BROKEN, v4only.verdict(), "global v6 without v6 egress must read V6_BROKEN");
        }
    }

    // REPORTE Eyeballs CON EGRESO v4 Y SIN EGRESO v6, PARA EL assess(Nic, Report) SIN TOCAR LA RED
    private static Eyeballs.Report v4EgressOnly() {
        return new Eyeballs.Report(List.of(), Eyeballs.Verdict.V6_CONNECT_FAIL, 20, -1, 3, 0, 0, false);
    }

    // NIC SINTETICA CON IPv6 GLOBAL (2001:db8::1 CAE EN 2000::/3) PARA PROBAR EL MAPEO SIN RED
    private static AdapterFacts.Nic globalV6Nic() {
        return new AdapterFacts.Nic("test", "test", "00:00:00:00:00:00",
                "{00000000-0000-0000-0000-000000000000}", AdapterFacts.Category.ETHERNET, true, 6,
                10, 10, 0, 0, 1500, 1500, 0, 0, true, "", "",
                List.of(new IphlpUnicast("192.168.1.2", 24, 4, 3, 3)),
                List.of(new IphlpUnicast("2001:db8::1", 64, 4, 4, 5)),
                List.of(), List.of(), "192.168.1.1", "fe80::1", false, false);
    }

    @Test
    void eyeballsEgressDrivesV6Signal() {
        AdapterFacts.Nic nic = globalV6Nic();
        // v6 EGRESA (v6Ok>0) → DUAL_OK Y v6Egress=true; LA SEÑAL SALE DE Eyeballs, NO DEL FETCH api6.ipify
        Eyeballs.Report working = new Eyeballs.Report(List.of(), Eyeballs.Verdict.V6_OK, 20, 25, 3, 3, 3, true);
        Assessment ok = DualStack.assess(nic, working);
        assertTrue(ok.v6Egress(), "v6Egress must come from Eyeballs (v6Ok>0)");
        assertEquals(DualStack.Verdict.DUAL_OK, ok.verdict());
        assertEquals(Eyeballs.Verdict.V6_OK, ok.eye());
    }

    @Test
    void eyeballsNoV6EgressFlipsToBroken() {
        AdapterFacts.Nic nic = globalV6Nic();
        // AAAA RESUELVE PERO NINGUN connect v6 (v6Ok=0) → v6Egress=false Y V6_BROKEN, NO UN FALSO OK
        Eyeballs.Report broken = new Eyeballs.Report(List.of(), Eyeballs.Verdict.V6_CONNECT_FAIL, 20, -1, 3, 0, 3, false);
        Assessment a = DualStack.assess(nic, broken);
        assertFalse(a.v6Egress(), "no v6 connect must read v6Egress=false");
        assertEquals(DualStack.Verdict.V6_BROKEN, a.verdict());
        assertEquals(Eyeballs.Verdict.V6_CONNECT_FAIL, a.eye());
    }
}
