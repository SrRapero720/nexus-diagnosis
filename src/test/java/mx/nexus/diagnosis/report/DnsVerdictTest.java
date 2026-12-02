package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.data.DnsHealth.Probe;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Text;
import java.util.List;

import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.assertEquals;

// PRUEBA PURA (SIN GUI) DEL MAPEO SALUD->PILDORA: CADA ESTADO DE PROBE, LA ESCALA DNSSEC INCLUYENDO LA VENTANA "SIN
// SONDEAR", LAS SEÑALES DE MANIPULACION (HIJACK/DIVERGENT/HOSTSSHADOWED) Y EL AGREGADO DE PEOR CASO.
class DnsVerdictTest {

    private static DnsHealth h(Probe dot, Probe doh, boolean validates, boolean enforces, boolean probed,
                               boolean hijack, boolean divergent, boolean hosts) {
        return new DnsHealth("r", Ip.parse("1.1.1.1"), hijack, divergent, false, false,
                validates, enforces, probed, dot, doh, hosts, 0L);
    }

    // DoH O DoT QUE EL SERVIDOR NO OFRECE ES INFORMATIVO: NUNCA AMBAR NI AVISO
    @Test
    void probeMapsEveryState() {
        assertEquals(State.GOOD, DnsVerdict.fromProbe(DnsHealth.Probe.SUPPORTED));
        assertEquals(State.NEUTRAL, DnsVerdict.fromProbe(DnsHealth.Probe.REFUSED));
        assertEquals(State.NEUTRAL, DnsVerdict.fromProbe(DnsHealth.Probe.UNSUPPORTED));
        assertEquals(State.NEUTRAL, DnsVerdict.fromProbe(DnsHealth.Probe.TIMEOUT));
        assertEquals(State.NEUTRAL, DnsVerdict.fromProbe(DnsHealth.Probe.UNKNOWN));
    }

    @Test
    void dnssecScaleCoversNotProbedAndNeither() {
        // AMBAS CIFRADAS EN UNKNOWN = EXPENSIVE NO CORRIO => NEUTRAL AUNQUE LOS BOOLEANOS SEAN false
        assertEquals(State.NEUTRAL, DnsVerdict.dnssec(h(DnsHealth.Probe.UNKNOWN, DnsHealth.Probe.UNKNOWN, false, false, false, false, false, false)));
        // SONDEADO (DoT CONOCIDO): VALIDA + EXIGE => VERDE
        assertEquals(State.GOOD, DnsVerdict.dnssec(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.UNKNOWN, true, true, true, false, false, false)));
        // SOLO UNA O NINGUNA => INFORMATIVO, EL RESOLVER FUNCIONA SIN PROTECCION DNSSEC COMPLETA
        assertEquals(State.NEUTRAL, DnsVerdict.dnssec(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, false, true, false, false, false)));
        assertEquals(State.NEUTRAL, DnsVerdict.dnssec(h(DnsHealth.Probe.REFUSED, DnsHealth.Probe.REFUSED, false, true, true, false, false, false)));
        assertEquals(State.NEUTRAL, DnsVerdict.dnssec(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, false, false, true, false, false, false)));
    }

    @Test
    void untrustedDns53KeepsDnssecInconclusiveWithoutBlamingTheResolver() {
        DnsHealth h = new DnsHealth("ISP", Ip.parse("187.189.126.246"), false, false, false, true,
                false, false, false, DnsHealth.Probe.UNSUPPORTED, DnsHealth.Probe.UNSUPPORTED, false, 0L);
        assertEquals(State.NEUTRAL, DnsVerdict.dnssec(h));
        assertEquals(State.NEUTRAL, DnsVerdict.leaks(h));

        DnsHealth redirected = new DnsHealth("Public", Ip.parse("1.1.1.1"), false, false, true, true,
                true, true, true, DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, false, 0L);
        assertEquals(State.NEUTRAL, DnsVerdict.leaks(redirected));
    }

    @Test
    void leaksSurfacesEveryFinding() {
        assertEquals(State.GOOD, DnsVerdict.leaks(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, true, true, false, false, false)));
        assertEquals(State.BAD, DnsVerdict.leaks(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, true, true, true, false, false)));
        assertEquals(State.BAD, DnsVerdict.leaks(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, true, true, false, true, false)));
        assertEquals(State.AMBER, DnsVerdict.leaks(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, true, true, false, false, true)));
        // UNA MANIPULACION ACTIVA DOMINA AL SOMBREADO LOCAL
        assertEquals(State.BAD, DnsVerdict.leaks(h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, true, true, true, false, true)));
    }

    @Test
    void aggregateIsWeakestLink() {
        DnsHealth good = h(DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, true, true, true, false, false, false);
        DnsHealth refused = h(DnsHealth.Probe.REFUSED, DnsHealth.Probe.REFUSED, false, false, false, false, false, false);
        DnsHealth unknown = h(DnsHealth.Probe.UNKNOWN, DnsHealth.Probe.UNKNOWN, false, false, false, false, false, false);
        assertEquals(State.NEUTRAL, DnsVerdict.aggregate(List.of(), DnsVerdict::doh));
        assertEquals(State.GOOD, DnsVerdict.aggregate(List.of(good, good), DnsVerdict::doh));
        // UN SERVIDOR SIN DoH DEJA EL AGREGADO INFORMATIVO, NUNCA EN AVISO
        assertEquals(State.NEUTRAL, DnsVerdict.aggregate(List.of(good, refused), DnsVerdict::doh));
        // CONFIRMADO BUENO + DESCONOCIDO => NEUTRAL (DESCONOCIDO ES MAS DEBIL QUE CONFIRMADO)
        assertEquals(State.NEUTRAL, DnsVerdict.aggregate(List.of(good, unknown), DnsVerdict::doh));
    }

    @Test
    void stampFormatsAsClock() {
        String s = Text.hms(0L);
        assertEquals(8, s.length());
        assertEquals(':', s.charAt(2));
        assertEquals(':', s.charAt(5));
    }
}
