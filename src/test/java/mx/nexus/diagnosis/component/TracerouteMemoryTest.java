package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la memoria de rutas del traceroute: el último salto conocido de un TTL mudo y cuándo se olvida. */
@DisplayName("Memoria del traceroute")
public class TracerouteMemoryTest {
    private static final Ip SOURCE = Ip.parse("192.168.1.10"), TARGET = Ip.parse("1.1.1.1");
    private static final long FIRST = 1_000_000L, SECOND = 2_000_000L, THIRD = 3_000_000L;

    @Nested
    @DisplayName("Ruta igual")
    class SameRoute {
        @Test
        @DisplayName("Un TTL mudo entre saltos que coinciden muestra su último router sin contar como respuesta")
        void silentHopBetweenMatchingHopsRecallsItsRouter() {
            Traceroute.Memory memory = new Traceroute.Memory(4);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "100.64.0.1", "1.1.1.1"), FIRST);
            List<Hop> traced = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "100.64.0.1", "1.1.1.1"), SECOND);

            Hop known = traced.get(1);
            assertFalse(known.ok(), "the remembered router never becomes a reply: Hot Visor and the topology skip it");
            assertTrue(known.remembered());
            assertEquals(Ip.parse("10.0.0.1"), known.known());
            assertEquals(FIRST, known.knownAt());
            List<Traceroute.Verdict> verdicts = Traceroute.assess(traced);
            assertEquals(new Traceroute.Verdict(State.NEUTRAL, Traceroute.REMEMBERED), verdicts.get(1));
            assertEquals(State.GOOD, verdicts.get(2).state(), "the remembered hop is not loss for the following hops");
        }

        @Test
        @DisplayName("La hora del último salto conocido es la de su última respuesta, no la de la última traza")
        void rememberedTimeIsTheLastReplyAndSurvivesSilentRounds() {
            Traceroute.Memory memory = new Traceroute.Memory(4);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "1.1.1.1"), FIRST);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "1.1.1.1"), SECOND);
            Hop third = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "1.1.1.1"), THIRD).get(1);
            assertEquals(Ip.parse("10.0.0.1"), third.known());
            assertEquals(FIRST, third.knownAt());
        }

        @Test
        @DisplayName("Los mudos del final y una traza toda muda no se rellenan")
        void trailingSilenceAndSilentTracesAreNeverFilled() {
            Traceroute.Memory memory = new Traceroute.Memory(4);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "100.64.0.1", "1.1.1.1"), FIRST);
            List<Hop> tail = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, null, null), SECOND);
            assertFalse(tail.get(1).remembered(), "silence after the last reply can be a real outage");
            assertFalse(tail.get(3).remembered());
            List<Hop> silent = memory.remember(7, SOURCE, TARGET, route(null, null, null, null), THIRD);
            assertTrue(silent.stream().noneMatch(Hop::remembered), "a silent trace proves nothing about the route");
            // LA RUTA RECORDADA SOBREVIVE A LA TRAZA MUDA Y VUELVE A SERVIR CUANDO LOS VECINOS RESPONDEN
            List<Hop> back = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "100.64.0.1", "1.1.1.1"), THIRD);
            assertEquals(Ip.parse("10.0.0.1"), back.get(1).known());
        }

        @Test
        @DisplayName("Un salto que aún mide no se rellena")
        void incompleteHopsAreNotFilled() {
            Traceroute.Memory memory = new Traceroute.Memory(4);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "1.1.1.1"), FIRST);
            List<Hop> live = new ArrayList<>(route("192.168.1.1", null, "1.1.1.1"));
            live.set(1, new Hop(2, null, "", List.of(-1.0)));
            assertFalse(memory.remember(7, SOURCE, TARGET, live, SECOND).get(1).remembered());
        }
    }

    @Nested
    @DisplayName("Ruta distinta")
    class ChangedRoute {
        @Test
        @DisplayName("Un salto que responde desde otra IP borra la ruta recordada de ese destino")
        void aDifferentRouterClearsTheMemory() {
            Traceroute.Memory memory = new Traceroute.Memory(4);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "100.64.0.1", "1.1.1.1"), FIRST);
            List<Hop> moved = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "100.64.9.9", "1.1.1.1"), SECOND);
            assertFalse(moved.get(1).remembered(), "a changed neighbour means the silent router may be another one");
            List<Hop> after = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "100.64.9.9", "1.1.1.1"), THIRD);
            assertFalse(after.get(1).remembered(), "the router of the old route is forgotten");
        }

        @Test
        @DisplayName("El destino alcanzado en otro TTL es otra ruta")
        void aShorterRouteIsAnotherRoute() {
            Traceroute.Memory memory = new Traceroute.Memory(4);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "100.64.0.1", "1.1.1.1"), FIRST);
            List<Hop> shorter = memory.remember(7, SOURCE, TARGET, route("192.168.1.1", null, "1.1.1.1"), SECOND);
            assertFalse(shorter.get(1).remembered());
        }

        @Test
        @DisplayName("Otra interfaz, otro origen u otro destino no comparten memoria y la memoria está acotada")
        void keysAreIndependentAndBounded() {
            Traceroute.Memory memory = new Traceroute.Memory(2);
            memory.remember(7, SOURCE, TARGET, route("192.168.1.1", "10.0.0.1", "1.1.1.1"), FIRST);
            List<Hop> silent = route("192.168.1.1", null, "1.1.1.1");
            assertFalse(memory.remember(8, SOURCE, TARGET, silent, SECOND).get(1).remembered(), "another interface");
            assertFalse(memory.remember(7, Ip.parse("192.168.1.11"), TARGET, silent, SECOND).get(1).remembered(), "another source");
            // TRES CLAVES EN UNA MEMORIA DE DOS: LA PRIMERA RUTA YA SE OLVIDO
            assertFalse(memory.remember(7, SOURCE, TARGET, silent, THIRD).get(1).remembered());
            assertTrue(memory.remember(7, SOURCE, null, List.of(), THIRD).isEmpty(), "nothing to remember without a target");
            assertNull(new Hop(1).known(), "a fresh hop has no memory");
        }
    }

    // RUTA DE PRUEBA: UNA IP POR TTL O null PARA UN SALTO MUDO, CADA UNO CON SUS TRES SONDAS
    private static List<Hop> route(String... ips) {
        List<Hop> hops = new ArrayList<>();
        for (int i = 0; i < ips.length; i++)
            hops.add(ips[i] == null ? new Hop(i + 1, null, "", List.of(-1.0, -1.0, -1.0))
                    : new Hop(i + 1, Ip.parse(ips[i]), "", List.of(1.0 + i, 1.0 + i, 1.0 + i)));
        return hops;
    }
}
