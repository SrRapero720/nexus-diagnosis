package com.nexus.diagnosis.net;

import java.util.List;
import java.util.Map;

import com.nexus.diagnosis.data.DnsHealth;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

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
}
