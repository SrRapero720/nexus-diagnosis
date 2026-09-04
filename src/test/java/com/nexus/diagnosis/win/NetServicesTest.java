package com.nexus.diagnosis.win;

import com.nexus.diagnosis.TestShell;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pruebas del estado de servicios via SCM contra la maquina real: el estado de ejecucion de BFE/Dnscache/Dhcp
 * se cruza contra Get-Service y el tipo de arranque contra su StartType. El resumen de "detenido debiendo
 * correr" no debe marcar un servicio en ejecucion. Se saltan si el binding SCM no esta disponible.
 */
class NetServicesTest {

    @Test
    void runningStateMatchesGetService() {
        assumeTrue(NetServices.available(), "SCM binding unavailable");
        List<NetServices.Service> svcs = NetServices.services();
        for (String name: new String[]{"BFE", "Dnscache", "Dhcp"}) {
            NetServices.Service s = find(svcs, name);
            assertNotNull(s, "SCM must report " + name);
            String ps = TestShell.ps("(Get-Service " + name + ").Status").trim();
            assumeTrue(!ps.isBlank(), "Get-Service reported no status for " + name);
            boolean psRunning = ps.equalsIgnoreCase("Running");
            assertEquals(psRunning, s.running(), name + " running state must match Get-Service");
        }
    }

    @Test
    void startTypeMatchesGetService() {
        assumeTrue(NetServices.available(), "SCM binding unavailable");
        List<NetServices.Service> svcs = NetServices.services();
        for (String name: new String[]{"Dnscache", "netprofm"}) {
            NetServices.Service s = find(svcs, name);
            assumeTrue(s != null && s.startType() >= 0, "SCM did not resolve start type for " + name);
            String ps = TestShell.ps("(Get-Service " + name + ").StartType").trim();
            assumeTrue(!ps.isBlank(), "Get-Service reported no StartType for " + name);
            int expected = switch (ps.toLowerCase()) {
                case "automatic" -> 2;
                case "manual" -> 3;
                case "disabled" -> 4;
                default -> -1;
            };
            assumeTrue(expected >= 0, "Get-Service returned an unsupported StartType: " + ps);
            assertEquals(expected, s.startType(), name + " start type must match Get-Service StartType");
        }
    }

    @Test
    void visibleServiceStatesAreInSpanish() {
        assertEquals("Detenido", new NetServices.Service("x", "x", 1, 2).stateText());
        assertEquals("En ejecución", new NetServices.Service("x", "x", 4, 2).stateText());
        assertEquals("Desconocido", new NetServices.Service("x", "x", -1, -1).stateText());
        assertEquals("Automático", new NetServices.Service("x", "x", 4, 2).startTypeText());
        assertEquals("Deshabilitado", new NetServices.Service("x", "x", 1, 4).startTypeText());
    }

    @Test
    void healthSummaryNeverFlagsARunningService() {
        assumeTrue(NetServices.available(), "SCM binding unavailable");
        List<NetServices.Service> svcs = NetServices.services();
        for (NetServices.Service down: NetServices.stoppedButShouldRun(svcs, true)) {
            assertTrue(down.stopped(), "health summary must only carry stopped services: " + down.name());
            assertTrue(down.automatic(), "health summary must only carry automatic-start services: " + down.name());
        }
    }

    private static NetServices.Service find(List<NetServices.Service> svcs, String name) {
        for (NetServices.Service s: svcs) if (name.equals(s.name())) return s;
        return null;
    }
}
