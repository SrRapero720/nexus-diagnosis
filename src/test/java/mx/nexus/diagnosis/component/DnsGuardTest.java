package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.DnsHealth;
import java.util.List;
import java.util.Map;

import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.Type;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// VERIFICA DOT EN 1.1.1.1:853, DOH EN 1.1.1.1, HOSTS Y DIVERGENCIA FRENTE A REFERENCIAS.
// LAS PRUEBAS DE RED SE OMITEN CUANDO NO HAY SALIDA.
class DnsGuardTest {
    private static final Ip CF = Dns.CLOUDFLARE.primary(false);

    @Test
    void dotHandshakeSucceeds() {
        DnsHealth.Probe p = DnsGuard.probeDot(CF, 4000);
        assumeFalse(p == DnsHealth.Probe.TIMEOUT, "1.1.1.1:853 unreachable (offline?)");
        assertEquals(DnsHealth.Probe.SUPPORTED, p, "1.1.1.1 must speak DoT on :853");
    }

    @Test
    void dohReturnsValidAnswer() {
        DnsHealth.Probe p = DnsGuard.probeDoh(CF, DnsGuard.dohEndpoint(Dns.CLOUDFLARE), 5000);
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
        assertEquals("https://cloudflare-dns.com/dns-query", DnsGuard.dohEndpoint(Dns.CLOUDFLARE));
        assertEquals("https://dns.google/dns-query", DnsGuard.dohEndpoint(Dns.GOOGLE));
        assertEquals("https://dns.adguard-dns.com/dns-query", DnsGuard.dohEndpoint(Dns.ADGUARD));
        assertNull(DnsGuard.dohEndpoint(Dns.of("Totalplay", List.of(Ip.parse("187.189.126.246")))),
                "ISP resolver must not inherit public DNSSEC evidence");
        // EL NOMBRE TLS VIENE DEL RESOLUTOR: UNO DEL USUARIO CON SERVIDORES DE UN SOLO PROVEEDOR LO HEREDA
        assertEquals("https://dns.quad9.net/dns-query", DnsGuard.dohEndpoint(Dns.of("Quad9 v6", List.of(Ip.parse("2620:fe::9")))));
        assertEquals("https://doh.opendns.com/dns-query", DnsGuard.dohEndpoint(Dns.of("OpenDNS", List.of(Ip.parse("208.67.220.220")))));
        assertNull(DnsGuard.dohEndpoint(Dns.VERISIGN), "Verisign has no encrypted service");
        assertNull(DnsGuard.dohEndpoint(Dns.of("Mixed", List.of(Ip.parse("1.1.1.1"), Ip.parse("8.8.8.8")))),
                "a resolver mixing providers has no single TLS name");
    }

    @Test
    void encryptedPublicDnssecEvidenceIsIndependentFromDns53() {
        for (String endpoint: List.of(DnsGuard.dohEndpoint(Dns.CLOUDFLARE), DnsGuard.dohEndpoint(Dns.GOOGLE),
                DnsGuard.dohEndpoint(Dns.QUAD9), DnsGuard.dohEndpoint(Dns.ADGUARD))) {
            DnsCheck.Result signed = DnsGuard.queryDoh(endpoint, "cloudflare.com", Type.A, true, 5000);
            DnsCheck.Result bogus = DnsGuard.queryDoh(endpoint, "dnssec-failed.org", Type.A, false, 5000);
            assumeFalse(signed.status() == DnsCheck.Status.TIMEOUT || signed.status() == DnsCheck.Status.ERROR
                    || bogus.status() == DnsCheck.Status.TIMEOUT || bogus.status() == DnsCheck.Status.ERROR,
                    "authenticated DoH endpoint unavailable: " + endpoint);
            assertTrue(signed.ad() && signed.rrsig(), endpoint + " must validate a signed zone");
            assertEquals(DnsCheck.Status.SERVFAIL, bogus.status(), endpoint + " must enforce DNSSEC failures");
        }
    }

    @Test
    void interceptedDns53LeavesTotalplayDnssecInconclusive() {
        assumeTrue(DnsGuard.queryDoh(DnsGuard.dohEndpoint(Dns.CLOUDFLARE), "cloudflare.com", Type.A, true, 5000).ok(),
                "authenticated Cloudflare DoH unavailable");
        DnsHealth h = DnsGuard.sweep(List.of(Dns.of("Totalplay", List.of(Ip.parse("187.189.126.246")))),
                "example.com", true, 5000).getFirst();
        assumeTrue(h.dns53Untrusted(), "DNS/53 is not altered on this machine");
        assertFalse(h.dns53Intercepted(), "without authenticated ISP evidence the resolver itself is not blamed");
        assertFalse(h.dnssecProbed(), "the ISP resolver must not inherit DNSSEC capability across an intercepted DNS/53 path");
    }
}
