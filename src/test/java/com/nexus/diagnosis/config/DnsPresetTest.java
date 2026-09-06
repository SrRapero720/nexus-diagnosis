package com.nexus.diagnosis.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

// VERIFICA QUE LOS PREAJUSTES COMPARTIDOS CONSERVEN SUS DIRECCIONES Y SEAN INMUTABLES.
class DnsPresetTest {
    @Test
    void everyPresetHasTwoCompleteAddressPairs() {
        for (DnsPreset preset: DnsPreset.values()) {
            assertEquals(2, preset.ipv4().size(), preset.label());
            assertEquals(2, preset.ipv6().size(), preset.label());
            assertThrows(UnsupportedOperationException.class, () -> preset.ipv4().clear());
            assertThrows(UnsupportedOperationException.class, () -> preset.ipv6().clear());
        }
    }

    @Test
    void defaultsKeepTheirOriginalResolverValues() {
        assertEquals("Cloudflare", Settings.DEFAULT_RESOLVERS.get(0).name());
        assertEquals("1.1.1.1", Settings.DEFAULT_RESOLVERS.get(0).ip());
        assertEquals("Google", Settings.DEFAULT_RESOLVERS.get(1).name());
        assertEquals("8.8.8.8", Settings.DEFAULT_RESOLVERS.get(1).ip());
        assertEquals("Quad9", Settings.DEFAULT_RESOLVERS.get(2).name());
        assertEquals("9.9.9.9", Settings.DEFAULT_RESOLVERS.get(2).ip());
    }
}
