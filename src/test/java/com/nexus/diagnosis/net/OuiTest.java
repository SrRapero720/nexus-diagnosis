package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpAdapter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.Iphlp;

/**
 * Pruebas de la base OUI offline: comprueba que el recurso gz carga y que resuelve prefijos conocidos,
 * incluido el del adaptador de esta maquina (via Iphlp) cuando el binding esta disponible.
 */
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
