package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EndpointTest {
    @Test
    void hostsAreLiteralsOrDnsNamesWithoutSurroundingSpace() {
        for (String valid: new String[]{"1.1.1.1", "2606:4700::1111", "fe80::1%12", "example.com", "example.com.", "a-b.c", "localhost"})
            assertTrue(Endpoint.validHost(valid), valid);
        for (String invalid: new String[]{null, "", " example.com", "999.1.1.1", "1.2.3", "-bad.com", "bad-.com", "a..b",
                "bad_name.com", "x".repeat(64) + ".com", "[::1]", "http://example.com"})
            assertFalse(Endpoint.validHost(invalid), String.valueOf(invalid));
        assertTrue(Endpoint.validName("wikipedia.org"));
        assertFalse(Endpoint.validName("1.1.1.1 "));
    }

    @Test
    void presetsAreValidAndIperfServersAreFoundByHostAndPort() {
        assertSame(Endpoint.IPERF_DALLAS, Endpoint.iperf("89.187.164.1", Endpoint.IPERF_PORT));
        assertSame(Endpoint.IPERF_QRO, Endpoint.iperf(Endpoint.IPERF_QRO.host(), 5201));
        assertNull(Endpoint.iperf("89.187.164.1", 5202));
        assertNull(Endpoint.iperf("speed.example", 5201));
        assertEquals(Ip.parse("224.0.0.251"), Endpoint.MDNS_V4.ip());
        assertNull(Endpoint.RDAP.ip());
        assertThrows(IllegalArgumentException.class, () -> new Endpoint("Roto", "999.1.1.1", 1));
        assertThrows(IllegalArgumentException.class, () -> new Endpoint("Puerto", "example.com", 65_536));
    }
}
