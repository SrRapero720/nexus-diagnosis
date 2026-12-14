package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifica que el barrido local no inunde la red con ARP: lo conocido y las pistas se sondean en cada ronda, las
 * direcciones mudas con cupo y espera creciente, y un equipo nuevo sigue apareciendo.
 */
@DisplayName("Ritmo del barrido de dispositivos locales")
public class SweepScheduleTest {
    private static final String WINDOW = "lan:20:192.168.0.0/24";
    private static final List<Ip> ADDRESSES = Topology.scanIps(new Prefix(Ip.parse("192.168.0.0"), 24));
    // RONDA DE monitor.devicesSec Y ORIGEN NEGATIVO COMO EL DE System.nanoTime
    private static final long ROUND_MS = 5_000L, START = -3_600_000L;
    // ONCE EQUIPOS VIVOS COMO EN LA RED DONDE SE MIDIO LA INUNDACION (243 DIRECCIONES MUDAS)
    private static final Set<Ip> ALIVE = Set.of(ip(1), ip(72), ip(102), ip(106), ip(112), ip(117), ip(118), ip(122), ip(125),
            ip(126), ip(129));
    private static final int FIRST_PASS_BUDGET = (int) (SweepSchedule.FIRST_PASS_PER_SEC * SweepSchedule.BURST_SEC),
            STEADY_BUDGET = (int) (SweepSchedule.STEADY_PER_SEC * SweepSchedule.BURST_SEC);

    @Nested
    @DisplayName("Primera pasada")
    class FirstPass {
        @Test
        @DisplayName("Cubre la ventana completa una vez con un cupo por ronda, desde la dirección más baja")
        void coversTheWindowAtALimitedRate() {
            final List<SweepSchedule.Round> rounds = simulate(new SweepSchedule(), ADDRESSES, Set.of(), 13, (now, ip) -> false);
            assertEquals(ADDRESSES.subList(0, FIRST_PASS_BUDGET), rounds.getFirst().all(), "the first round probes the lowest addresses only");
            final Set<Ip> covered = new HashSet<>();
            for (final SweepSchedule.Round round: rounds) {
                assertTrue(round.all().size() <= FIRST_PASS_BUDGET, "a round never exceeds the first pass budget: " + round.all().size());
                covered.addAll(round.all());
            }
            assertEquals(Set.copyOf(ADDRESSES), covered, "254 addresses at 20 per round take 13 rounds");
        }

        @Test
        @DisplayName("Otra red reinicia la primera pasada y el mismo contexto no")
        void contextChangeRestartsTheFirstPass() {
            final SweepSchedule schedule = new SweepSchedule();
            schedule.context("A");
            simulate(schedule, ADDRESSES, Set.of(), 15, (now, ip) -> false);
            schedule.context("A");
            assertTrue(schedule.plan(WINDOW, ADDRESSES, Set.of(), START + 15 * ROUND_MS).silent().size() <= STEADY_BUDGET);
            schedule.context("B");
            assertEquals(ADDRESSES.subList(0, FIRST_PASS_BUDGET), schedule.plan(WINDOW, ADDRESSES, Set.of(), START + 16 * ROUND_MS).silent());
        }
    }

    @Nested
    @DisplayName("Régimen estable")
    class Steady {
        @Test
        @DisplayName("Una hora con 243 direcciones mudas queda en unas pocas difusiones ARP por segundo")
        void silentNetworkStaysBelowAFewArpPerSecond() {
            final List<SweepSchedule.Round> rounds = simulate(new SweepSchedule(), ADDRESSES, Set.of(), 720, (now, ip) -> ALIVE.contains(ip));
            int silentProbes = 0;
            for (int round = 13; round < rounds.size(); round++) {
                final List<Ip> silent = rounds.get(round).silent();
                assertTrue(silent.size() <= STEADY_BUDGET, "round " + round + " probed " + silent.size() + " silent addresses");
                assertEquals(ALIVE, Set.copyOf(rounds.get(round).known()), "known devices are probed every round");
                if (round >= 240) silentProbes += silent.size();
            }
            // HASTA TRES DIFUSIONES ARP POR DIRECCION MUDA: 243 CADA 10 MIN SON ~1.2 ARP/S CONTRA LAS ~146 DE ANTES
            final double perSecond = silentProbes / ((720 - 240) * ROUND_MS / 1_000.0);
            assertTrue(perSecond * 3 <= 1.5, "steady ARP broadcasts per second: " + perSecond * 3);
        }

        @Test
        @DisplayName("Una dirección muda espera 1, 2, 4 y 8 minutos y luego 10 como tope")
        void silentAddressBacksOffUpToTheCap() {
            final List<SweepSchedule.Round> rounds = simulate(new SweepSchedule(), List.of(ip(200)), Set.of(), 600, (now, ip) -> false);
            final List<Long> probedAt = IntStream.range(0, rounds.size()).filter(round -> !rounds.get(round).all().isEmpty())
                    .mapToObj(round -> round * ROUND_MS).toList();
            final List<Long> gaps = new ArrayList<>();
            for (int i = 1; i < probedAt.size(); i++) gaps.add(probedAt.get(i) - probedAt.get(i - 1));
            assertEquals(List.of(60_000L, 120_000L, 240_000L, 480_000L, 600_000L, 600_000L, 600_000L), gaps);
        }

        @Test
        @DisplayName("Un conocido que deja de responder vuelve a la espera tras tres rondas y regresa al responder")
        void knownDeviceFallsBackAndReturns() {
            final long back = START + 20 * ROUND_MS;
            final List<SweepSchedule.Round> rounds = simulate(new SweepSchedule(), List.of(ip(7)), Set.of(), 31,
                    (now, ip) -> now < START + 10 * ROUND_MS || now >= back);
            final List<Integer> probed = IntStream.range(0, rounds.size()).filter(round -> !rounds.get(round).all().isEmpty()).boxed().toList();
            // RONDAS 10 A 12 SON LOS TRES FALLOS, LA ESPERA DE UN MINUTO LLEVA A LA RONDA 24 Y DESDE AHI VUELVE A CADA RONDA
            final List<Integer> expected = new ArrayList<>(IntStream.rangeClosed(0, 12).boxed().toList());
            expected.addAll(IntStream.rangeClosed(24, 30).boxed().toList());
            assertEquals(expected, probed);
            assertEquals(List.of(ip(7)), rounds.get(12).known(), "a known device keeps its second chance until the third miss");
            assertEquals(List.of(ip(7)), rounds.get(24).silent(), "after the backoff it is probed as a silent address");
        }
    }

    @Nested
    @DisplayName("Descubrimiento")
    class Discovery {
        @Test
        @DisplayName("Una pista se sondea de inmediato como conocida aunque su dirección esté en espera")
        void hintBypassesBackoffAndBudget() {
            final SweepSchedule hinted = new SweepSchedule(), plain = new SweepSchedule();
            simulate(hinted, ADDRESSES, Set.of(), 16, (now, ip) -> false);
            simulate(plain, ADDRESSES, Set.of(), 16, (now, ip) -> false);
            final long now = START + 16 * ROUND_MS;
            assertFalse(plain.plan(WINDOW, ADDRESSES, Set.of(), now).all().contains(ip(200)), ".200 waits until 105 s");
            assertEquals(List.of(ip(200)), hinted.plan(WINDOW, ADDRESSES, Set.of(ip(200), Ip.parse("10.0.0.1")), now).known(),
                    "a hint outside the window is ignored");
        }

        @Test
        @DisplayName("Un equipo nuevo en una dirección muda aparece antes del tope de espera y luego se sondea en cada ronda")
        void newDeviceIsFoundWithinTheCap() {
            final long joins = START + 360 * ROUND_MS;
            final List<SweepSchedule.Round> rounds = simulate(new SweepSchedule(), ADDRESSES, Set.of(), 500,
                    (now, ip) -> ALIVE.contains(ip) || ip.equals(ip(123)) && now >= joins);
            final int found = IntStream.range(360, rounds.size()).filter(round -> rounds.get(round).all().contains(ip(123))).findFirst().orElseThrow();
            assertTrue((found - 360) * ROUND_MS <= SweepSchedule.MAX_RETRY_MS + ROUND_MS, "found after " + (found - 360) * ROUND_MS + " ms");
            for (int round = found + 1; round < rounds.size(); round++)
                assertTrue(rounds.get(round).known().contains(ip(123)), "round " + round + " skipped the new device");
        }
    }

    // RONDAS CADA ROUND_MS DESDE START: alive DECIDE SI UNA DIRECCION SONDEADA RESPONDE. DEVUELVE EL PLAN DE CADA RONDA
    private static List<SweepSchedule.Round> simulate(final SweepSchedule schedule, final List<Ip> addresses, final Set<Ip> hints,
                                                      final int rounds, final BiPredicate<Long, Ip> alive) {
        final List<SweepSchedule.Round> plans = new ArrayList<>();
        for (int round = 0; round < rounds; round++) {
            final long now = START + round * ROUND_MS;
            final SweepSchedule.Round plan = schedule.plan(WINDOW, addresses, hints, now);
            schedule.observe(WINDOW, plan.all(), plan.all().stream().filter(ip -> alive.test(now, ip)).toList(), now);
            plans.add(plan);
        }
        return plans;
    }

    private static Ip ip(final int last) {
        return Ip.parse("192.168.0." + last);
    }
}
