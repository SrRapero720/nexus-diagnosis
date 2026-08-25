package com.nexus.diagnosis.net;

import java.util.List;
import java.util.Map;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.DnsHealth;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica el guardia DNS: handshake DoT a 1.1.1.1:853, sonda DoH a 1.1.1.1, el analizador del fichero hosts y
 * la logica de divergencia frente a baselines. Las pruebas de red se saltan con mensaje cuando no hay salida.
 */
class DnsGuardTest {
    private static final String CF = "1.1.1.1";

    @Test
    void dotHandshakeSucceeds() {
        DnsHealth.Probe p = DnsGuard.probeDot(CF, 4000);
        assumeFalse(p == DnsHealth.Probe.TIMEOUT, "1.1.1.1:853 unreachable (offline?)");
        assertEquals(DnsHealth.Probe.SUPPORTED, p, "1.1.1.1 must speak DoT on :853");
    }

    @Test
    void dohReturnsValidAnswer() {
        DnsHealth.Probe p = DnsGuard.probeDoh(CF, 5000);
        assumeFalse(p == DnsHealth.Probe.TIMEOUT || p == DnsHealth.Probe.UNKNOWN, "DoH to 1.1.1.1 unreachable (offline?)");
        assertEquals(DnsHealth.Probe.SUPPORTED, p, "1.1.1.1 DoH must return a valid DNS answer");
    }

    @Test
    void hostsParserHandlesCommentsTabsAndMultipleNames() {
        List<String> lines = List.of(
                "# full-line comment",
                "127.0.0.1   localhost",
                "10.0.0.5\tfoo.example\tbar.example   # inline comment",
                "   ",
                "203.0.113.9 shadowed.test");
        Map<String, String> m = DnsGuard.parseHosts(lines);
        assertEquals("127.0.0.1", m.get("localhost"));
        assertEquals("10.0.0.5", m.get("foo.example"), "tab-separated name must map");
        assertEquals("10.0.0.5", m.get("bar.example"), "second name on the line must map");
        assertEquals("203.0.113.9", m.get("shadowed.test"));
        assertNull(m.get("comment"), "comment tokens must not be parsed as names");
        assertFalse(m.containsKey("#"));
    }

    @Test
    void divergenceIsConservative() {
        // DISJUNTO DE AMBAS BASELINES (NI IP NI /24) => DIVERGENTE
        assertTrue(DnsGuard.divergent(List.of("5.5.5.5"), List.of("1.2.3.4"), List.of("9.9.9.1")));
        // IP EXACTA COMPARTIDA => LIMPIO
        assertFalse(DnsGuard.divergent(List.of("1.2.3.4"), List.of("1.2.3.4"), List.of()));
        // MISMO /24 => LIMPIO (VARIACION DE CDN)
        assertFalse(DnsGuard.divergent(List.of("1.2.3.9"), List.of("1.2.3.4"), List.of()));
        // SIN BASELINE CON DATOS => NO SE PUEDE AFIRMAR DIVERGENCIA
        assertFalse(DnsGuard.divergent(List.of("5.5.5.5"), List.of(), List.of()));
        // SIN RESPUESTA (NXDOMAIN/SERVFAIL) => NO ES DIVERGENCIA DE CONTENIDO
        assertFalse(DnsGuard.divergent(List.of(), List.of("1.2.3.4"), List.of("9.9.9.9")));
    }

    @Test
    void knownPublicResolversUseAuthenticatedDohEndpoints() {
        assertEquals("https://cloudflare-dns.com/dns-query", DnsGuard.dohEndpoint("1.1.1.1"));
        assertEquals("https://dns.google/dns-query", DnsGuard.dohEndpoint("8.8.8.8"));
        assertEquals("https://dns.adguard-dns.com/dns-query", DnsGuard.dohEndpoint("94.140.14.14"));
        assertNull(DnsGuard.dohEndpoint("187.189.126.246"), "ISP resolver must not inherit public DNSSEC evidence");
    }

    @Test
    void encryptedPublicDnssecEvidenceIsIndependentFromDns53() {
        for (String endpoint: List.of(DnsGuard.dohEndpoint("1.1.1.1"), DnsGuard.dohEndpoint("8.8.8.8"),
                DnsGuard.dohEndpoint("9.9.9.9"), DnsGuard.dohEndpoint("94.140.14.14"))) {
            DnsCheck.Result signed = DnsGuard.queryDoh(endpoint, "cloudflare.com", org.xbill.DNS.Type.A, true, 5000);
            DnsCheck.Result bogus = DnsGuard.queryDoh(endpoint, "dnssec-failed.org", org.xbill.DNS.Type.A, false, 5000);
            assumeFalse(signed.status() == DnsCheck.Status.TIMEOUT || signed.status() == DnsCheck.Status.ERROR
                    || bogus.status() == DnsCheck.Status.TIMEOUT || bogus.status() == DnsCheck.Status.ERROR,
                    "authenticated DoH endpoint unavailable: " + endpoint);
            assertTrue(signed.ad() && signed.rrsig(), endpoint + " must validate a signed zone");
            assertEquals(DnsCheck.Status.SERVFAIL, bogus.status(), endpoint + " must enforce DNSSEC failures");
        }
    }

    @Test
    void interceptedDns53LeavesTotalplayDnssecInconclusive() {
        assumeTrue(DnsGuard.queryDoh(DnsGuard.dohEndpoint("1.1.1.1"), "cloudflare.com", org.xbill.DNS.Type.A, true, 5000).ok(),
                "authenticated Cloudflare DoH unavailable");
        DnsHealth h = DnsGuard.sweep(List.of(new Settings.Resolver("Totalplay", "187.189.126.246")),
                "example.com", true, 5000).getFirst();
        assumeTrue(h.dns53Untrusted(), "DNS/53 is not altered on this machine");
        assertFalse(h.dns53Intercepted(), "without authenticated ISP evidence the resolver itself is not blamed");
        assertFalse(h.dnssecProbed(), "the ISP resolver must not inherit DNSSEC capability across an intercepted DNS/53 path");
    }
}
