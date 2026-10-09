package mx.nexus.diagnosis.backend.result;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class IphlpUnicastTest {

    @Test
    void classifiesWindowsPrefixAndSuffixOrigins() {
        assertEquals(IphlpUnicast.Assignment.SLAAC,
                new IphlpUnicast("2001:db8::1", 64, 4, 4, 5).assignment());
        assertEquals(IphlpUnicast.Assignment.DHCPV6,
                new IphlpUnicast("2001:db8::2", 64, 4, 3, 3).assignment());
        assertEquals(IphlpUnicast.Assignment.FIXED,
                new IphlpUnicast("2001:db8::3", 72, 4, 1, 1).assignment());
        assertEquals(IphlpUnicast.Assignment.UNKNOWN,
                new IphlpUnicast("fe80::1", 64, 4, 2, 2).assignment());
    }

    @Test
    void keepsPrefixAndSuffixEvidenceSeparate() {
        assertEquals("Prefijo: anuncio del router · Sufijo: aleatorio/temporal",
                new IphlpUnicast("2001:db8::1", 64, 4, 4, 5).assignmentDetail());
    }
}
