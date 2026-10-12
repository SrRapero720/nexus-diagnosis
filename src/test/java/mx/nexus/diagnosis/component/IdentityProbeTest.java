package mx.nexus.diagnosis.component;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.data.PublicIdentity;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// VERIFICA IP PÚBLICA LITERAL MEDIANTE DNS/HTTP Y ETIQUETA ASN CON NÚMERO; SE OMITE SIN SALIDA A INTERNET.
class IdentityProbeTest {

    @Test
    void publicIpIsSyntacticallyValidOrSkips() {
        PublicIdentity id = IdentityProbe.identity();
        assumeFalse(id.publicV4() == null && id.publicV6() == null, "no public IP resolved (offline?) — skipped");
        if (id.publicV4() != null) assertFalse(id.publicV4().v6(), "public v4 must be IPv4 (got '" + id.publicV4() + "')");
        if (id.publicV6() != null) assertTrue(id.publicV6().v6(), "public v6 must be IPv6 (got '" + id.publicV6() + "')");
    }

    @Test
    void asnLabelIsWellFormedWhenPresent() {
        PublicIdentity id = IdentityProbe.identity();
        assumeTrue(id.asnV4() != null, "no ASN resolved (offline?) — skipped");
        assertTrue(id.asnV4().label().matches("AS\\d+"), "ASN label must be AS<number> (got '" + id.asnV4().label() + "')");
        assertTrue(id.asnV4().number() > 0, "resolved ASN number must be positive");
    }
}
