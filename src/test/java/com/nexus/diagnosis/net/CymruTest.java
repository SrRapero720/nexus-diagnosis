package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.Asn;
import com.nexus.diagnosis.config.Settings;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica el mapeo IP→ASN de Team Cymru: la construccion del nombre de consulta (octetos v4 e invertidos y
 * nibbles v6, matematica pura y determinista) y, contra la red, que 1.1.1.1 resuelve a AS13335 CLOUDFLARENET.
 * La prueba de red se salta con mensaje cuando no hay salida.
 */
class CymruTest {

    @Test
    void originNameV4IsOctetReversed() {
        assertEquals("4.4.8.8.origin.asn.cymru.com", Cymru.originName("8.8.4.4"));
        assertEquals("1.1.1.1.origin.asn.cymru.com", Cymru.originName("1.1.1.1"));
    }

    @Test
    void originNameV6IsNibbleReversed() {
        // FORMA CANONICA DE NIBBLES INVERTIDOS (LA MISMA QUE ip6.arpa) PARA 2001:db8::1, CON EL SUFIJO DE CYMRU
        String expected = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com";
        assertEquals(expected, Cymru.originName("2001:db8::1"));
    }

    @Test
    void privateAndInvalidYieldNull() {
        assertNull(Cymru.lookup("192.168.1.1", Settings.get()));
        assertNull(Cymru.lookup("10.0.0.1", Settings.get()));
        assertNull(Cymru.lookup("100.64.0.1", Settings.get()));
    }

    @Test
    void lookupCloudflareResolvesAsn() {
        Asn a = Cymru.lookup("1.1.1.1", Settings.get());
        assumeTrue(a != null, "Cymru unreachable (offline?) — skipped");
        assertEquals(13335, a.number(), "1.1.1.1 must map to AS13335");
        assumeTrue(a.name() != null, "AS name lookup did not resolve (offline?) — number checked, name skipped");
        assertTrue(a.name().toUpperCase().contains("CLOUDFLARE"),
                "AS13335 name must contain CLOUDFLARE (got '" + a.name() + "')");
    }
}
