package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import java.util.List;

import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// CONTRASTA DISPOSITIVOS Y CONTROLADOR DEL NIC CON POWERSHELL; VERIFICA BUS PCI/USB Y CÓDIGOS CM_PROB_*.
// LAS PRUEBAS DE HARDWARE SE OMITEN CUANDO NO ESTÁ DISPONIBLE EL DISPOSITIVO.
class NicHardwareTest {

    @Test
    void enumeratesAtLeastOneNetDevice() {
        assumeTrue(NicHardware.available(), "SetupAPI binding unavailable");
        List<NicHardware.NicDevice> devs = NicHardware.devices();
        assertFalse(devs.isEmpty(), "SetupAPI must enumerate at least one present net device");
    }

    @Test
    void activeNicDriverVersionMatchesNetAdapter() {
        assumeTrue(NicHardware.available(), "SetupAPI binding unavailable");
        IphlpAdapter act = activeAdapter();
        assumeTrue(act != null, "no active adapter with an IPv4 gateway");
        NicHardware.NicDevice d = NicHardware.forName(act.description());
        assumeTrue(d != null, "no SetupAPI device correlates to " + act.description());
        String psVer = TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + ").DriverVersion").trim();
        assumeTrue(!psVer.isBlank(), "PowerShell reported no driver version");
        assertEquals(psVer, d.driverVersion(), "SetupAPI driver version must match Get-NetAdapter DriverVersion");
    }

    @Test
    void busTypeReflectsPhysicalBus() {
        assumeTrue(NicHardware.available(), "SetupAPI binding unavailable");
        List<NicHardware.NicDevice> devs = NicHardware.devices();
        NicHardware.NicDevice marvell = find(devs, "AQtion");
        NicHardware.NicDevice tplink = find(devs, "TP-Link");
        assumeTrue(marvell != null || tplink != null, "neither known adapter present (skipped)");
        if (marvell != null) {
            assertTrue(marvell.busType().contains("PCI"), "Marvell AQtion must be on the PCI bus: " + marvell.busType());
        }
        if (tplink != null) {
            assertTrue(tplink.busType().contains("USB"), "TP-Link USB must be on the USB bus: " + tplink.busType());
        }
    }

    @Test
    void problemTextDecodesKnownCodes() {
        assertEquals("Correcto", NicHardware.problemText(0));
        assertEquals("Sin controlador instalado", NicHardware.problemText(28));
        assertEquals("El dispositivo informó un problema (error 43)", NicHardware.problemText(43));
        assertEquals("Deshabilitado", NicHardware.problemText(22));
        assertTrue(NicHardware.problemText(99).contains("99"), "unknown codes keep the numeric code");
    }

    private static IphlpAdapter activeAdapter() {
        for (IphlpAdapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null && !a.gatewayV4().isBlank() && !a.unicastV4().isEmpty()) return a;
        }
        return null;
    }

    private static NicHardware.NicDevice find(List<NicHardware.NicDevice> devs, String needle) {
        for (NicHardware.NicDevice d: devs) if (d.friendly().toLowerCase().contains(needle.toLowerCase())) return d;
        return null;
    }
}
