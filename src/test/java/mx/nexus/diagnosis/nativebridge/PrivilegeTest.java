package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// PRUEBAS DEL ESTADO DE PRIVILEGIOS CONTRA LA MAQUINA REAL: LA ELEVACION DEBE COINCIDIR CON LA QUE REPORTA POWERSHELL
// (ISINROLE ADMINISTRATOR) Y EL TIPO DE ELEVACION DEBE SER COHERENTE. SE SALTAN SI EL BINDING FALTA.
class PrivilegeTest {

    @Test
    void elevatedMatchesPowerShell() {
        assumeTrue(Privilege.available(), "advapi32 token binding unavailable");
        String ps = TestShell.ps("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
                + ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)").trim();
        assumeTrue(!ps.isBlank(), "PowerShell reported no elevation state");
        boolean psElevated = ps.equalsIgnoreCase("True");
        assertEquals(psElevated, Privilege.elevated(), "Privilege.elevated() must match PowerShell IsInRole Administrator");
    }

    @Test
    void elevationTypeIsCoherent() {
        assumeTrue(Privilege.available(), "advapi32 token binding unavailable");
        Privilege.Type t = Privilege.type();
        assertNotNull(t, "type must never be null");
        // UN PROCESO ELEVADO TIENE TOKEN COMPLETO, NUNCA LIMITADO
        if (Privilege.elevated()) assertNotEquals(Privilege.Type.LIMITED, t, "an elevated process cannot carry a limited token");
    }
}
