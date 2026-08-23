package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.Asn;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifica el criterio (c) de CGNAT afinado con ASN ({@link Topology#cgnatByAsn}) con cadenas y ASN sinteticos:
 * hay CGNAT solo cuando existe una capa privada por encima del gateway y el primer salto publico comparte AS
 * con la IP publica.
 */
class TopologyCgnatTest {
    private static final Asn UNINET = new Asn(8151, "UNINET", "189.128.0.0/12", "MX");
    private static final Asn UNINET2 = new Asn(8151, "Uninet S.A. de C.V.", "201.144.0.0/13", "MX");
    private static final Asn CLOUDFLARE = new Asn(13335, "CLOUDFLARENET", "1.1.1.0/24", "US");

    @Test
    void cgnatWhenFirstPublicSharesAsnWithPublicIp() {
        // MISMO AS (8151) AUNQUE EL NOMBRE/PREFIJO DIFIERAN, Y HAY UNA CAPA PRIVADA ARRIBA
        assertTrue(Topology.cgnatByAsn(1, UNINET, UNINET2));
        assertTrue(Topology.cgnatByAsn(2, UNINET, UNINET));
    }

    @Test
    void noCgnatWhenDifferentAsn() {
        assertFalse(Topology.cgnatByAsn(1, CLOUDFLARE, UNINET));
    }

    @Test
    void noCgnatWithoutPrivateLayer() {
        assertFalse(Topology.cgnatByAsn(0, UNINET, UNINET2));
    }

    @Test
    void noCgnatWhenAsnMissingOrZero() {
        assertFalse(Topology.cgnatByAsn(1, null, UNINET));
        assertFalse(Topology.cgnatByAsn(1, UNINET, null));
        assertFalse(Topology.cgnatByAsn(1, new Asn(0, null, null, null), new Asn(0, null, null, null)));
    }
}
