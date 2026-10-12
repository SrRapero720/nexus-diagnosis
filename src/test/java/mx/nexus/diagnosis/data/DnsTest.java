package mx.nexus.diagnosis.data;

import mx.nexus.diagnosis.config.NexusConfig.Lookup;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DnsTest {
    @Test
    void everyPresetHasTwoServersPerFamilyAndIsImmutable() {
        for (Dns preset: Dns.PRESETS) {
            assertEquals(2, preset.v4().size(), preset.name());
            assertEquals(2, preset.v6().size(), preset.name());
            assertTrue(preset.servers().stream().allMatch(Ip::global), preset.name());
            assertThrows(UnsupportedOperationException.class, () -> preset.servers().clear());
        }
        assertEquals(List.of("Cloudflare", "Google", "Quad9", "AdGuard", "OpenDNS", "Verisign"),
                Dns.PRESETS.stream().map(Dns::name).toList());
    }

    @Test
    void presetLookupAndUserResolversShareTheEncryptedName() {
        assertSame(Dns.QUAD9, Dns.preset(Ip.parse("149.112.112.112")));
        assertSame(Dns.CLOUDFLARE, Dns.preset(Ip.parse("2606:4700:4700::1111")));
        assertNull(Dns.preset(Ip.parse("187.189.126.246")));
        assertEquals("dns.google", Dns.of("Mi Google", List.of(Ip.parse("8.8.4.4"))).tls());
        assertEquals("", Dns.of("ISP", List.of(Ip.parse("187.189.126.246"))).tls());
        assertEquals("", Dns.of("Mixto", List.of(Ip.parse("1.1.1.1"), Ip.parse("8.8.8.8"))).tls());
        assertThrows(IllegalArgumentException.class, () -> Dns.of(" ", List.of(Ip.parse("1.1.1.1"))));
        assertThrows(IllegalArgumentException.class, () -> Dns.of("Vacío", List.of()));
    }

    @Test
    void defaultChecksUseTheAnchorPrimaries() {
        assertEquals(List.of(Dns.of("Cloudflare", List.of(Ip.parse("1.1.1.1"))), Dns.of("Google", List.of(Ip.parse("8.8.8.8"))),
                Dns.of("Quad9", List.of(Ip.parse("9.9.9.9")))), new Lookup().resolvers);
        assertEquals(Ip.parse("2620:fe::fe"), Dns.QUAD9.primary(true));
    }
}
