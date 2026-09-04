package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import com.nexus.diagnosis.config.Settings;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica la identidad externa end-to-end: la IP publica (DNS primero, HTTP de respaldo) es un literal valido
 * y, cuando hay ASN, la etiqueta tiene forma AS&lt;n&gt;. Se salta con mensaje cuando no hay salida a internet.
 */
class IdentityProbeTest {

    @Test
    void publicIpIsSyntacticallyValidOrSkips() {
        IdentityProbe.Identity id = IdentityProbe.identity(Settings.get());
        assumeFalse(id.publicV4().isBlank() && id.publicV6().isBlank(), "no public IP resolved (offline?) — skipped");
        if (!id.publicV4().isBlank()) {
            assertTrue(IpTools.isV4Literal(id.publicV4()), "public v4 must be a dotted literal (got '" + id.publicV4() + "')");
        }
        if (!id.publicV6().isBlank()) {
            assertTrue(id.publicV6().contains(":"), "public v6 must be an IPv6 literal (got '" + id.publicV6() + "')");
        }
    }

    @Test
    void asnLabelIsWellFormedWhenPresent() {
        IdentityProbe.Identity id = IdentityProbe.identity(Settings.get());
        assumeTrue(id.asnV4() != null, "no ASN resolved (offline?) — skipped");
        assertTrue(id.asnLabel().matches("AS\\d+"), "ASN label must be AS<number> (got '" + id.asnLabel() + "')");
        assertTrue(id.asnV4().number() > 0, "resolved ASN number must be positive");
    }
}
