package mx.nexus.diagnosis.backend;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpToolsTest {
    @Test
    void automaticFamilyResolutionPreservesLiteralFamily() throws Exception {
        assertEquals(4, IpTools.resolve("192.0.2.1").getAddress().length);
        assertEquals(16, IpTools.resolve("2001:db8::1").getAddress().length);
    }

    @Test
    void ipv4ComparatorUsesNumericAddressOrder() {
        List<String> addresses = new ArrayList<>(List.of(
                "192.168.1.100", "unknown", "192.168.1.9", "192.168.1.254",
                "192.168.1.2", "192.168.1.20", "192.168.1.10", "192.168.1.1"));

        addresses.sort(IpTools::compareV4);

        assertEquals(List.of("192.168.1.1", "192.168.1.2", "192.168.1.9", "192.168.1.10",
                "192.168.1.20", "192.168.1.100", "192.168.1.254", "unknown"), addresses);
    }

    @Test
    void equivalentIpv6SpellingsCompareByAddress() {
        assertTrue(IpTools.sameIp("fe80::14", "fe80:0:0:0:0:0:0:14"));
        assertTrue(IpTools.sameIp("2806:2f0:71c0::14", "2806:2f0:71c0:0:0:0:0:14"));
        assertFalse(IpTools.sameIp("fe80::14", "fe80::15"));
        assertFalse(IpTools.sameIp("not-an-ip", "fe80::14"));
    }

    @Test
    void hostnameEditRejectsIllegalInputBeforeSubmission() {
        assertTrue(IpTools.validHostNameEdit("NEXUS-PC1"));
        assertTrue(IpTools.validHostNameEdit("host-"), "el guion final permite seguir escribiendo");
        assertFalse(IpTools.validHostNameEdit("-host"));
        assertFalse(IpTools.validHostNameEdit("mal nombre"));
        assertFalse(IpTools.validHostNameEdit("mal.nombre"));
        assertFalse(IpTools.validHostNameEdit("mal_nombre"));
        assertFalse(IpTools.validHostNameEdit("0123456789abcdef"));
    }
}
