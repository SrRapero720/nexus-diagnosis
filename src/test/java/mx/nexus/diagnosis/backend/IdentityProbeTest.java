package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.config.Settings;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// VERIFICA IP PÚBLICA LITERAL MEDIANTE DNS/HTTP Y ETIQUETA ASN CON NÚMERO; SE OMITE SIN SALIDA A INTERNET.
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
