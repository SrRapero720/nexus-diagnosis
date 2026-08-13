package com.nexus.diagnosis.ui;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.net.DnsGuard.Health;
import com.nexus.diagnosis.net.DnsGuard.Probe;
import com.nexus.diagnosis.ui.DnsPills.State;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Prueba pura (sin GUI) del mapeo salud->pildora: cada estado de Probe, la escala DNSSEC incluyendo la ventana
 * "sin sondear", las señales de manipulacion (hijack/divergent/hostsShadowed) y el agregado de peor caso.
 */
class DnsPillsTest {

    private static Health h(Probe dot, Probe doh, boolean validates, boolean enforces,
                            boolean hijack, boolean divergent, boolean hosts) {
        return new Health("r", "1.1.1.1", hijack, divergent, validates, enforces, dot, doh, hosts, 0L);
    }

    @Test
    void probeMapsEveryState() {
        assertEquals(State.GOOD, DnsPills.fromProbe(Probe.SUPPORTED));
        assertEquals(State.BAD, DnsPills.fromProbe(Probe.REFUSED));
        assertEquals(State.BAD, DnsPills.fromProbe(Probe.UNSUPPORTED));
        assertEquals(State.AMBER, DnsPills.fromProbe(Probe.TIMEOUT));
        assertEquals(State.NEUTRAL, DnsPills.fromProbe(Probe.UNKNOWN));
    }

    @Test
    void dnssecScaleCoversNotProbedAndNeither() {
        // AMBAS CIFRADAS EN UNKNOWN = EXPENSIVE NO CORRIO => NEUTRAL AUNQUE LOS BOOLEANOS SEAN false
        assertEquals(State.NEUTRAL, DnsPills.dnssec(h(Probe.UNKNOWN, Probe.UNKNOWN, false, false, false, false, false)));
        // SONDEADO (dot conocido): VALIDA + EXIGE => VERDE
        assertEquals(State.GOOD, DnsPills.dnssec(h(Probe.SUPPORTED, Probe.UNKNOWN, true, true, false, false, false)));
        // SOLO UNA => AMBAR
        assertEquals(State.AMBER, DnsPills.dnssec(h(Probe.SUPPORTED, Probe.SUPPORTED, true, false, false, false, false)));
        assertEquals(State.AMBER, DnsPills.dnssec(h(Probe.REFUSED, Probe.REFUSED, false, true, false, false, false)));
        // NINGUNA PERO SONDEADO => ROJO (SIN PROTECCION DNSSEC)
        assertEquals(State.BAD, DnsPills.dnssec(h(Probe.SUPPORTED, Probe.SUPPORTED, false, false, false, false, false)));
    }

    @Test
    void leaksSurfacesEveryFinding() {
        assertEquals(State.GOOD, DnsPills.leaks(h(Probe.SUPPORTED, Probe.SUPPORTED, true, true, false, false, false)));
        assertEquals(State.BAD, DnsPills.leaks(h(Probe.SUPPORTED, Probe.SUPPORTED, true, true, true, false, false)));
        assertEquals(State.BAD, DnsPills.leaks(h(Probe.SUPPORTED, Probe.SUPPORTED, true, true, false, true, false)));
        assertEquals(State.AMBER, DnsPills.leaks(h(Probe.SUPPORTED, Probe.SUPPORTED, true, true, false, false, true)));
        // UNA MANIPULACION ACTIVA DOMINA AL SOMBREADO LOCAL
        assertEquals(State.BAD, DnsPills.leaks(h(Probe.SUPPORTED, Probe.SUPPORTED, true, true, true, false, true)));
    }

    @Test
    void aggregateIsWeakestLink() {
        Health good = h(Probe.SUPPORTED, Probe.SUPPORTED, true, true, false, false, false);
        Health refused = h(Probe.REFUSED, Probe.REFUSED, false, false, false, false, false);
        Health unknown = h(Probe.UNKNOWN, Probe.UNKNOWN, false, false, false, false, false);
        assertEquals(State.NEUTRAL, DnsPills.aggregate(List.of(), DnsPills::doh));
        assertEquals(State.GOOD, DnsPills.aggregate(List.of(good, good), DnsPills::doh));
        assertEquals(State.BAD, DnsPills.aggregate(List.of(good, refused), DnsPills::doh));
        // CONFIRMADO BUENO + DESCONOCIDO => NEUTRAL (DESCONOCIDO ES MAS DEBIL QUE CONFIRMADO)
        assertEquals(State.NEUTRAL, DnsPills.aggregate(List.of(good, unknown), DnsPills::doh));
    }

    @Test
    void stampFormatsAsClock() {
        String s = DnsPills.stampTime(0L);
        assertEquals(8, s.length());
        assertEquals(':', s.charAt(2));
        assertEquals(':', s.charAt(5));
    }
}
