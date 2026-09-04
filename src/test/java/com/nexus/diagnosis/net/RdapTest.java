package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import com.nexus.diagnosis.config.Settings;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica el parseo RDAP sin dependencia JSON contra un cuerpo LACNIC de referencia: nombre de red, pais y
 * organizacion titular (fn de la entidad registrant, no la de abuso). La llamada en vivo se salta offline.
 */
class RdapTest {
    // CUERPO RDAP DE UNA RED MEXICANA (LACNIC): DOS ENTIDADES, registrant Y abuse
    private static final String LACNIC = """
            {
              "objectClassName":"ip network",
              "handle":"189.128.0.0/12",
              "startAddress":"189.128.0.0",
              "endAddress":"189.143.255.255",
              "name":"UNINET",
              "type":"ALLOCATION",
              "country":"MX",
              "entities":[
                {
                  "objectClassName":"entity",
                  "handle":"MEX",
                  "roles":["registrant"],
                  "vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Uninet S.A. de C.V."]]]
                },
                {
                  "objectClassName":"entity",
                  "handle":"ABUSE-CONTACT",
                  "roles":["abuse"],
                  "vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Departamento de Abuso"]]]
                }
              ]
            }""";

    // SIN registrant NI administrative: SOLO UNA ENTIDAD tecnica CON fn (RESPALDO AL PRIMER fn)
    private static final String NO_ROLE = """
            {
              "objectClassName":"ip network",
              "name":"EXAMPLE-NET",
              "country":"US",
              "entities":[
                {"objectClassName":"entity","roles":["technical"],
                 "vcardArray":["vcard",[["fn",{},"text","Example Org LLC"]]]}
              ]
            }""";

    @Test
    void parsePicksRegistrantOrg() {
        Rdap.Info i = Rdap.parse(LACNIC);
        assertNotNull(i, "LACNIC body must parse");
        assertEquals("UNINET", i.name(), "network name");
        assertEquals("MX", i.country(), "country");
        assertEquals("Uninet S.A. de C.V.", i.org(), "registrant org, not the abuse contact");
        assertEquals("Uninet S.A. de C.V.", i.best(), "best() prefers the org");
    }

    @Test
    void parseFallsBackToFirstFn() {
        Rdap.Info i = Rdap.parse(NO_ROLE);
        assertNotNull(i);
        assertEquals("EXAMPLE-NET", i.name());
        assertEquals("Example Org LLC", i.org(), "no registrant/admin: falls back to the first entity fn");
    }

    @Test
    void liveLookupResolvesOrgOrSkips() {
        Rdap.Info i = Rdap.of("1.1.1.1", Settings.get());
        assumeTrue(i != null, "RDAP unreachable (offline?) — skipped");
        assertNotNull(i.best(), "a live RDAP lookup must yield a network name or org");
    }
}
