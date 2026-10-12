package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AssignedIpTest {
    @Test
    void classifiesWindowsPrefixAndSuffixOrigins() {
        assertEquals(AssignedIp.Origin.SLAAC, new AssignedIp(Ip.parse("2001:db8::1"), 64, 4, 4, 4).origin());
        assertEquals(AssignedIp.Origin.TEMPORARY, new AssignedIp(Ip.parse("2001:db8::1"), 64, 4, 4, 5).origin());
        assertEquals(AssignedIp.Origin.DHCP, new AssignedIp(Ip.parse("2001:db8::2"), 64, 4, 3, 3).origin());
        assertEquals(AssignedIp.Origin.DHCP, new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3).origin());
        assertEquals(AssignedIp.Origin.FIXED, new AssignedIp(Ip.parse("2001:db8::3"), 72, 4, 1, 1).origin());
        assertEquals(AssignedIp.Origin.UNKNOWN, new AssignedIp(Ip.parse("fe80::1"), 64, 4, 2, 2).origin());
    }

    @Test
    void keepsPrefixAndSuffixEvidenceSeparate() {
        assertEquals("Prefijo: anuncio del router · Sufijo: aleatorio/temporal",
                new AssignedIp(Ip.parse("2001:db8::1"), 64, 4, 4, 5).originDetail());
        assertEquals("Prefijo: DHCP · Sufijo: DHCP", new AssignedIp(Ip.parse("10.0.0.2"), 8, 4, 3, 3).originDetail());
    }

    @Test
    void dadStateAndOnLinkNetworkComeFromTheSameRow() {
        AssignedIp address = new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3);
        assertTrue(address.preferred());
        assertFalse(address.duplicate() || address.tentative());
        assertEquals(Prefix.parse("192.168.1.0/24"), address.network());
        assertTrue(new AssignedIp(Ip.parse("192.168.1.20"), 24, 2, 1, 1).duplicate());
        assertTrue(new AssignedIp(Ip.parse("fe80::1%4"), 64, 1, 4, 4).tentative());
        assertThrows(IllegalArgumentException.class, () -> new AssignedIp(Ip.parse("10.0.0.1"), 33, 4, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new AssignedIp(null, 24, 4, 1, 1));
    }

    @Test
    void textKeepsHostBitsAndParsesBackWithoutDadOrOrigin() {
        AssignedIp parsed = AssignedIp.parse(" 192.168.1.20/24 ");
        assertEquals(AssignedIp.of(Ip.parse("192.168.1.20"), 24), parsed);
        assertEquals("192.168.1.20/24", parsed.text());
        assertEquals("fe80::14%12/64", AssignedIp.parse("FE80:0::14%12/64").text());
        // LA FORMA PEDIDA SE COMPARA CON equals AUNQUE WINDOWS REPORTE DAD Y ORIGEN DISTINTOS
        assertEquals(AssignedIp.of(Ip.parse("10.0.0.2"), 8), AssignedIp.parse(new AssignedIp(Ip.parse("10.0.0.2"), 8, 4, 3, 3).text()));
        for (String invalid: new String[]{null, "", "192.168.1.20", "192.168.1.20/", "/24", "192.168.1.20/33", "2001:db8::1/129",
                "999.1.1.1/24", "10.0.0.1/-1", "10.0.0.1/2x"})
            assertNull(AssignedIp.parse(invalid), String.valueOf(invalid));
    }
}
