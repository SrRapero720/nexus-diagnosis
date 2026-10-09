package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.Iphlp;

// PRUEBAS DE LA BASE OUI OFFLINE: COMPRUEBA QUE EL RECURSO GZ CARGA Y QUE RESUELVE PREFIJOS CONOCIDOS, INCLUIDO EL DEL
// ADAPTADOR DE ESTA MAQUINA (VIA IPHLP) CUANDO EL BINDING ESTA DISPONIBLE.
class OuiTest {

    @Test
    void gzLoadsAndResolvesKnownPrefix() {
        // B8:27:EB ES UN PREFIJO MA-L ESTABLE (RASPBERRY PI); SU RESOLUCION PRUEBA QUE EL gz CARGA
        assertNotNull(Oui.vendor("B8:27:EB:AA:BB:CC"), "bundled OUI gz must resolve a known MA-L prefix");
        assertNull(Oui.vendor("zz"), "a too-short MAC must resolve to null");
        assertNull(Oui.vendor(null), "a null MAC must resolve to null");
    }

    @Test
    void resolvesLocalAdapterVendor() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        String mac = null;
        for (IphlpAdapter a: Iphlp.adapters()) {
            if (a.up() && a.mac() != null && a.mac().length() >= 8) {
                mac = a.mac();
                break;
            }
        }
        assumeTrue(mac != null, "no up adapter with a MAC");
        assertNotNull(Oui.vendor(mac), "the local adapter's OUI must resolve from the bundled database: " + mac);
    }
}
