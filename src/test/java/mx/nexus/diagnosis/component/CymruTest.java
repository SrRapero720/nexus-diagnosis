package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// VERIFICA CONSULTAS CYMRU CON OCTETOS IPV4 Y DÍGITOS HEXADECIMALES IPV6 INVERTIDOS; 1.1.1.1 DEBE DAR AS13335.
// LA COMPROBACIÓN REAL SE OMITE SI NO HAY SALIDA A LA RED.
class CymruTest {

    @Test
    void originNameV4IsOctetReversed() {
        assertEquals("4.4.8.8.origin.asn.cymru.com", Cymru.originName(Ip.parse("8.8.4.4")));
        assertEquals("1.1.1.1.origin.asn.cymru.com", Cymru.originName(Ip.parse("1.1.1.1")));
    }

    @Test
    void originNameV6IsNibbleReversed() {
        // FORMA CANONICA DE NIBBLES INVERTIDOS (LA MISMA QUE ip6.arpa) PARA 2001:db8::1, CON EL SUFIJO DE CYMRU
        String expected = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com";
        assertEquals(expected, Cymru.originName(Ip.parse("2001:db8::1")));
    }

    @Test
    void privateAndInvalidYieldNull() {
        assertNull(Cymru.lookup(Ip.parse("192.168.1.1")));
        assertNull(Cymru.lookup(Ip.parse("10.0.0.1")));
        assertNull(Cymru.lookup(Ip.parse("100.64.0.1")));
        assertNull(Cymru.lookup(Ip.parse("198.51.100.7")), "documentation ranges are never routed");
        assertNull(Cymru.lookup(null));
    }

    @Test
    void lookupCloudflareResolvesAsn() {
        Asn a = Cymru.lookup(Ip.parse("1.1.1.1"));
        assumeTrue(a != null, "Cymru unreachable (offline?) — skipped");
        assertEquals(13335, a.number(), "1.1.1.1 must map to AS13335");
        assumeTrue(a.name() != null, "AS name lookup did not resolve (offline?) — number checked, name skipped");
        assertTrue(a.name().toUpperCase().contains("CLOUDFLARE"),
                "AS13335 name must contain CLOUDFLARE (got '" + a.name() + "')");
    }
}
