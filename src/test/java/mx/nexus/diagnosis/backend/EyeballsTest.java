package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.config.Settings;
import java.net.InetAddress;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import static mx.nexus.diagnosis.config.Timing.EYE_BUDGET;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// VERIFICA LOS VEREDICTOS HAPPY EYEBALLS, INCLUIDO NO_V6 SIN AAAA, Y UNA CARRERA REAL DE DOBLE PILA.
// LA PRUEBA DE RED SE OMITE CUANDO NO HAY SALIDA IPV4.
class EyeballsTest {
    @Test
    void configuredDestinationsParticipateAlongsideEveryDefault() {
        Settings settings = Settings.get().copy();
        settings.ipv6Hosts.clear();
        settings.ipv6Hosts.addAll(List.of("first.example", "second.example"));
        Set<String> resolved = ConcurrentHashMap.newKeySet();
        Eyeballs.Report report = Eyeballs.run(true, settings, (host, ipv6) -> {
            resolved.add(host);
            return new InetAddress[0];
        });
        assertEquals(settings.ipv6Targets(), report.races().stream().map(Eyeballs.Race::host).toList());
        assertEquals(Set.copyOf(settings.ipv6Targets()), resolved);
        assertEquals(5, report.races().size());
        assertEquals(Eyeballs.Verdict.NO_V6, report.verdict());
    }

    @Test
    void blockedDnsIsIncludedInTheRoundBudget() {
        Settings settings = Settings.get();
        int previous = settings.timing(EYE_BUDGET);
        try {
            settings.timing(EYE_BUDGET, 500);
            long start = System.nanoTime();
            Eyeballs.Report report = Eyeballs.run(false, (host, ipv6) -> {
                try {
                    Thread.sleep(4000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return new InetAddress[0];
            });
            assertTrue((System.nanoTime() - start) / 1000000 < 2000, "DNS must not outlive the configured round budget");
            assertEquals(0, report.v4Ok());
            assertEquals(0, report.v6Resolved());
        } finally {
            settings.timing(EYE_BUDGET, previous);
        }
    }

    @Test
    void blockedRoundDoesNotQueueTheFollowingRound() {
        Settings settings = Settings.get();
        int previous = settings.timing(EYE_BUDGET);
        try {
            settings.timing(EYE_BUDGET, 500);
            Eyeballs.run(false, (host, ipv6) -> {
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException ignored) {}
                return new InetAddress[0];
            });
            long start = System.nanoTime();
            Eyeballs.run(false, (host, ipv6) -> new InetAddress[0]);
            assertTrue((System.nanoTime() - start) / 1_000_000 < 1000,
                    "a DNS task from an expired round must not occupy the next round's executor");
        } finally {
            settings.timing(EYE_BUDGET, previous);
        }
    }


    @Test
    void noAaaaOrNoGlobalV6YieldsNoV6() {
        // v4-ONLY: AAAA NO RESUELVE (v6Resolved=0) O NO HAY v6 GLOBAL → NO_V6, SIN IMPORTAR EL RESTO
        assertEquals(Eyeballs.Verdict.NO_V6, Eyeballs.verdict(true, 3, 0, 0, false, 20, -1));
        assertEquals(Eyeballs.Verdict.NO_V6, Eyeballs.verdict(false, 3, 2, 2, false, 20, 25));
    }

    @Test
    void verdictBranchesAreExhaustive() {
        // SIN EGRESO v4 (Y v6 INTENTADO) = v4 ROTA (PROBLEMA DE ENTORNO)
        assertEquals(Eyeballs.Verdict.V4_FAIL, Eyeballs.verdict(true, 0, 3, 0, false, -1, -1));
        // AAAA RESUELVE PERO NINGUN connect v6 = "ALGUNAS PAGINAS CUELGAN"
        assertEquals(Eyeballs.Verdict.V6_CONNECT_FAIL, Eyeballs.verdict(true, 3, 3, 0, false, 20, -1));
        // v6 CONECTA PERO EL TLS SE ATASCA = AGUJERO NEGRO PMTU
        assertEquals(Eyeballs.Verdict.V6_TLS_STALL, Eyeballs.verdict(true, 3, 3, 2, true, 20, 30));
        // v6 SANA Y RAPIDA
        assertEquals(Eyeballs.Verdict.V6_OK, Eyeballs.verdict(true, 3, 3, 3, false, 20, 25));
    }

    @Test
    void slowV6ByMarginOrRatio() {
        // MARGEN FIJO: v6 SUPERA A v4 POR >=100ms
        assertEquals(Eyeballs.Verdict.V6_SLOW, Eyeballs.verdict(true, 3, 3, 3, false, 20, 120));
        // RATIO: v6 DUPLICA A v4 (60 >= 2*25=50) AUNQUE EL MARGEN SEA <100ms
        assertEquals(Eyeballs.Verdict.V6_SLOW, Eyeballs.verdict(true, 3, 3, 3, false, 25, 60));
        // JUSTO POR DEBAJO DE AMBOS UMBRALES SIGUE SIENDO OK (v4=60, v6=110: margen 50, ratio 1.83)
        assertEquals(Eyeballs.Verdict.V6_OK, Eyeballs.verdict(true, 3, 3, 3, false, 60, 110));
    }

    @Test
    void liveRaceIsCoherentOrSkips() {
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        boolean hasGlobalV6 = primary != null && primary.hasGlobalV6();
        Eyeballs.Report r = Eyeballs.run(hasGlobalV6);
        assertNotNull(r.verdict(), "verdict must never be null");
        assumeTrue(r.v4Ok() > 0, "no IPv4 egress to anchors (offline?) — skipped");
        // COHERENCIA INTERNA: EL EGRESO v6 ES EXACTAMENTE "HUBO ALGUN connect v6 OK"
        assertEquals(r.v6Ok() > 0, r.v6Egress(), "v6Egress must mirror v6Ok>0");
        assertTrue(r.v6Ok() <= r.v6Resolved(), "v6 connects cannot exceed v6 resolutions");
        // SIN v6 GLOBAL NO SE INTENTA AAAA → NO_V6
        if (!hasGlobalV6) assertEquals(Eyeballs.Verdict.NO_V6, r.verdict());
    }
}
