package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PrefixTest {
    @Test
    void prefixKeepsItsFamilyAndSupportsHostRoutesAndBoundaryLengths() {
        Prefix prefix = new Prefix(Ip.parse("192.168.1.99"), 24);
        assertEquals("192.168.1.0/24", prefix.text());
        assertTrue(prefix.contains(Ip.parse("192.168.1.255")));
        assertFalse(prefix.contains(Ip.parse("192.168.2.1")));
        assertFalse(prefix.contains(Ip.parse("2001:db8::1")));
        assertFalse(prefix.contains(Ip.parse("::ffff:192.168.1.1")), "an IPv4-mapped IPv6 keeps its family");
        assertFalse(prefix.contains(null));
        assertTrue(new Prefix(Ip.ANY_V4, 0).contains(Ip.parse("8.8.8.8")));
        assertFalse(new Prefix(Ip.parse("192.168.1.1"), 32).contains(Ip.parse("192.168.1.2")));
        assertTrue(new Prefix(Ip.parse("2001:db8:1234::a"), 64).contains(Ip.parse("2001:db8:1234::ffff")));
        assertFalse(new Prefix(Ip.parse("2001:db8:1234::a"), 64).contains(Ip.parse("2001:db8:1235::1")));
        assertTrue(new Prefix(Ip.parse("2001:db8::"), 127).contains(Ip.parse("2001:db8::1")));
        assertEquals(0, new Prefix(Ip.parse("fe80::1%3"), 64).network().zone());
        assertThrows(IllegalArgumentException.class, () -> new Prefix(Ip.parse("192.168.1.1"), 33));
        assertThrows(IllegalArgumentException.class, () -> new Prefix(null, 8));
    }

    @Test
    void parsesCidrTextStrictly() {
        assertEquals(new Prefix(Ip.parse("10.0.0.0"), 8), Prefix.parse("10.20.30.40/8"));
        assertEquals("2806:2f0::/32", Prefix.parse("2806:2f0:0:0::1/32").text());
        for (String invalid: new String[]{null, "10.0.0.1", "10.0.0.0/33", "x/8", "10.0.0.0/", "10.0.0.0/8/8", "10.0.0.0/-1",
                "::/129", "10.0.0.0/1000"})
            assertNull(Prefix.parse(invalid), String.valueOf(invalid));
    }

    @Test
    void masksBroadcastAndMaskLengthsAreExact() {
        assertEquals("255.255.255.0", new Prefix(Ip.parse("10.1.2.3"), 24).mask().text());
        assertEquals("0.0.0.0", new Prefix(Ip.parse("10.1.2.3"), 0).mask().text());
        assertEquals("255.255.255.255", new Prefix(Ip.parse("10.1.2.3"), 32).mask().text());
        assertEquals("ffff:ffff:ffff:ffff::", new Prefix(Ip.parse("2001:db8::1"), 64).mask().text());
        assertEquals("192.168.1.255", new Prefix(Ip.parse("192.168.1.7"), 24).last().text());
        assertEquals("10.255.255.255", new Prefix(Ip.parse("10.1.2.3"), 8).last().text());
        assertEquals("10.1.2.3", new Prefix(Ip.parse("10.1.2.3"), 32).last().text());
        assertEquals("2001:db8::ffff:ffff:ffff:ffff", new Prefix(Ip.parse("2001:db8::1"), 64).last().text());
        assertEquals(24, Prefix.length(Ip.parse("255.255.255.0")));
        assertEquals(0, Prefix.length(Ip.parse("0.0.0.0")));
        assertEquals(32, Prefix.length(Ip.parse("255.255.255.255")));
        assertEquals(25, Prefix.length(Ip.parse("255.255.255.128")));
        assertEquals(-1, Prefix.length(Ip.parse("255.0.255.0")));
        assertEquals(64, Prefix.length(Ip.parse("ffff:ffff:ffff:ffff::")));
        assertEquals(-1, Prefix.length(null));
    }
}
