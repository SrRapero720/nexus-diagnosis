package mx.nexus.diagnosis.data;

import mx.nexus.diagnosis.data.Ip.Scope;
import org.junit.jupiter.api.Test;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpTest {
    @Test
    void parsesOnlyStrictLiteralsWithoutDns() {
        assertEquals("192.168.1.1", Ip.parse(" 192.168.1.1 ").text());
        assertEquals("10.0.0.0", Ip.parse("10.0.0.0").text());
        // UN CERO A LA IZQUIERDA ES OCTAL PARA WINDOWS: 010.1.1.1 SERIA 8.1.1.1, ASI QUE NO ES UN LITERAL VALIDO
        for (String invalid: new String[]{null, "", "256.1.1.1", "1.2.3", "1.2.3.4.5", "1.2.3.4%3", "a.b.c.d", "example.com",
                "1..2.3", "1:2:3:4:5:6:7:8:9", "1::2::3", ":1::", "1:", "12345::", "g::1", "fe80::1%eth0", "fe80::1%0",
                "::1.2.3", "1:2:3:4:5:6:7:1.2.3.4", "[::1]", "１.2.3.4", "001.002.003.004", "010.1.1.1", "1.2.3.04",
                "::ffff:192.168.01.1"})
            assertNull(Ip.parse(invalid), String.valueOf(invalid));
        assertEquals("2001:db8::1", Ip.canonical(" 2001:0DB8::0001 "));
        assertEquals("010.1.1.1", Ip.canonical(" 010.1.1.1 "));
        assertNull(Ip.canonical(null));
        assertEquals(9, Ip.parse("fe80::14%9").zone());
        assertTrue(Ip.parse("2001:db8::1").v6());
        assertEquals(Ip.parse("fe80::14"), Ip.parse("fe80:0:0:0:0:0:0:14"));
        assertFalse(Ip.parse("fe80::14").equals(Ip.parse("fe80::15")));
    }

    @Test
    void textIsCanonicalRfc5952() {
        Map<String, String> canonical = Map.of(
                "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1",
                "2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1",
                "2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1",
                "0:0:0:0:0:0:0:0", "::",
                "0:0:0:0:0:0:0:1", "::1",
                "1:0:0:0:0:0:0:0", "1::",
                "fe80:0:0:0:0:0:0:14%7", "fe80::14%7",
                "::ffff:c0a8:101", "::ffff:192.168.1.1",
                "1:0:0:2:0:0:0:3", "1:0:0:2::3");
        canonical.forEach((input, text) -> assertEquals(text, Ip.parse(input).text(), input));
        assertEquals("10.0.0.255", Ip.v4(0x0A00_00FFL).toString());
    }

    @Test
    void bytesAndSocketAddressesKeepFamilyAndZone() throws Exception {
        Ip mapped = Ip.parse("::ffff:192.168.1.1");
        assertInstanceOf(Inet6Address.class, mapped.inet());
        assertEquals(mapped, Ip.of(mapped.bytes()));
        Ip zoned = Ip.parse("fe80::1%12");
        assertEquals(12, ((Inet6Address) zoned.inet()).getScopeId());
        assertEquals(zoned, Ip.of(zoned.inet()));
        assertInstanceOf(Inet4Address.class, Ip.parse("10.1.2.3").inet());
        assertArrayEquals(new byte[]{10, 1, 2, 3}, Ip.parse("10.1.2.3").bytes());
        assertEquals(Ip.parse("2606:4700::1111"), Ip.of(InetAddress.getByName("2606:4700::1111")));
        assertNull(Ip.of(new byte[5]));
        assertEquals(Ip.parse("::ffff:10.1.2.3"), Ip.parse("10.1.2.3").mapped());
        assertEquals(Ip.parse("fe80::1"), zoned.unzoned());
        assertEquals(zoned, Ip.parse("fe80::1").zoned(12));
        assertEquals(Ip.parse("10.1.2.3"), Ip.parse("10.1.2.3").zoned(4));
    }

    @Test
    void mappedAddressHasTheIdentityOfItsIpv4() {
        Ip mapped = Ip.parse("::ffff:192.168.1.1"), plain = Ip.parse("192.168.1.1");
        assertTrue(mapped.v4Mapped());
        assertFalse(plain.v4Mapped() || Ip.parse("::c0a8:101").v4Mapped());
        assertEquals(plain, mapped.identity());
        assertTrue(mapped.same(plain) && plain.same(mapped));
        assertTrue(Ip.same("::ffff:8.8.8.8", "8.8.8.8"));
        assertTrue(Ip.parse("fe80::1%3").same(Ip.parse("fe80::1")));
        assertEquals(Ip.parse("fe80::1"), Ip.parse("fe80::1%3").identity());
        assertFalse(mapped.same(Ip.parse("192.168.1.2")));
    }

    @Test
    void onlyInterfaceAddressesAreAssignable() {
        // TUN 198.18/15 Y CLAT 192.0.0/24 SON RESERVADAS PERO SE ASIGNAN A ADAPTADORES REALES
        for (String ip: List.of("192.168.1.10", "100.64.0.1", "169.254.1.1", "8.8.8.8", "198.18.0.1", "192.0.0.4", "203.0.113.5",
                "fe80::1", "fd00::1", "2001:db8::1", "2606:4700::1111"))
            assertTrue(Ip.parse(ip).assignable(), ip);
        for (String ip: List.of("0.0.0.0", "0.1.2.3", "127.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1",
                "ff02::1", "::ffff:192.168.1.10"))
            assertFalse(Ip.parse(ip).assignable(), ip);
    }

    @Test
    void everyRangeHasOneScope() {
        Map<String, Scope> scopes = new LinkedHashMap<>();
        for (String ip: List.of("0.0.0.0", "::")) scopes.put(ip, Scope.UNSPECIFIED);
        for (String ip: List.of("127.0.0.1", "127.255.0.9", "::1")) scopes.put(ip, Scope.LOOPBACK);
        for (String ip: List.of("224.0.0.251", "239.255.255.250", "ff02::1", "ff05::fb")) scopes.put(ip, Scope.MULTICAST);
        for (String ip: List.of("169.254.10.1", "fe80::1", "febf::1")) scopes.put(ip, Scope.LINK);
        for (String ip: List.of("100.64.0.1", "100.127.255.255")) scopes.put(ip, Scope.SHARED);
        for (String ip: List.of("10.1.1.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "fd00::1", "fc00::1", "fec0::1",
                "::ffff:192.168.1.1")) scopes.put(ip, Scope.PRIVATE);
        // REGISTRO IANA DE USO ESPECIAL: 192.0.0.9/10 (PCP/TURN ANYCAST) Y NAT64 64:ff9b::/96 SON ALCANZABLES; 2001:2::/48
        // (BENCHMARK) Y EL NAT64 LOCAL 64:ff9b:1::/48 NO
        for (String ip: List.of("0.1.2.3", "192.0.0.8", "192.0.0.11", "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1",
                "198.19.255.255", "240.0.0.1", "255.255.255.255", "2001:db8::1", "3fff::1", "2001:2::1", "2001:2:0:ffff::1",
                "64:ff9b:1::808:808", "64:ff9b::1:0:0", "100::1"))
            scopes.put(ip, Scope.RESERVED);
        for (String ip: List.of("8.8.8.8", "100.128.0.1", "100.63.255.255", "172.32.0.1", "198.20.0.1", "223.255.255.255",
                "192.0.0.9", "192.0.0.10", "2606:4700::1111", "2001:4860:4860::8888", "2a10:50c0::ad1:ff", "3ffe::1",
                "2001:3::1", "64:ff9b::808:808", "::ffff:8.8.8.8")) scopes.put(ip, Scope.GLOBAL);
        scopes.forEach((ip, scope) -> assertEquals(scope, Ip.parse(ip).scope(), ip));
        assertTrue(Ip.parse("8.8.8.8").global());
        assertFalse(Ip.parse("203.0.113.1").global());
    }

    @Test
    void ordersIpv4NumericallyBeforeIpv6() {
        List<Ip> addresses = new ArrayList<>(List.of(Ip.parse("2001:db8::1"), Ip.parse("192.168.1.100"), Ip.parse("192.168.1.9"),
                Ip.parse("192.168.1.254"), Ip.parse("::1"), Ip.parse("192.168.1.10"), Ip.parse("10.0.0.1")));
        addresses.sort(null);
        assertEquals(List.of("10.0.0.1", "192.168.1.9", "192.168.1.10", "192.168.1.100", "192.168.1.254", "::1", "2001:db8::1"),
                addresses.stream().map(Ip::text).toList());
        assertNotNull(Ip.BROADCAST);
        assertEquals("255.255.255.255", Ip.BROADCAST.text());
    }
}
