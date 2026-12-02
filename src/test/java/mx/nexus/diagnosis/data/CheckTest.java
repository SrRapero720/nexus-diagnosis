package mx.nexus.diagnosis.data;

import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la forma del árbol de pruebas y la propagación del estado deshabilitado. */
@DisplayName("Árbol de pruebas")
public class CheckTest {
    @Nested
    @DisplayName("Forma")
    class Shape {
        @Test
        @DisplayName("Los ids son únicos y cada uno vuelve a su prueba")
        void idsAreUniqueAndResolvable() {
            final Set<String> ids = new HashSet<>();
            for (final Check check: Check.values()) {
                assertTrue(ids.add(check.id()), check.id());
                assertSame(check, Check.of(check.id()));
            }
            assertNull(Check.of("no-existe"));
            assertNull(Check.of(null));
        }

        @Test
        @DisplayName("Cada padre y cada prerrequisito extra se declaran antes que la prueba")
        void parentsPrecedeChildren() {
            for (final Check check: Check.values()) {
                if (check.parent() != null) assertTrue(check.parent().ordinal() < check.ordinal(), check.name());
                for (final Check required: check.requires()) {
                    assertTrue(required.ordinal() < check.ordinal(), check.name() + " requires " + required.name());
                    assertFalse(required.group() || required == check.parent(), check.name());
                }
            }
            assertEquals(List.of(Check.INTERNET), Check.EYEBALLS.requires());
            // EL ARBOL SOLO DIBUJA EL PADRE: HAPPY EYEBALLS SIGUE BAJO DOBLE PILA
            assertFalse(Check.INTERNET.children().contains(Check.EYEBALLS));
        }

        @Test
        @DisplayName("Las raíces son el adaptador y el sistema")
        void rootsAreNicAndSystem() {
            assertEquals(List.of(Check.NIC, Check.SYSTEM), Check.roots());
            assertTrue(Check.GATEWAY.children().contains(Check.INTERNET));
            assertTrue(Check.SYSTEM.group());
        }
    }

    @Nested
    @DisplayName("Resolución")
    class Resolution {
        @Test
        @DisplayName("Sin mediciones todo queda pendiente")
        void nothingMeasuredIsPending() {
            final Map<Check, CheckStatus> resolved = Check.resolve(Map.of());
            for (final Check check: Check.values()) {
                assertEquals(State.NEUTRAL, resolved.get(check).state(), check.name());
                assertFalse(resolved.get(check).blocked());
            }
        }

        @Test
        @DisplayName("Un fallo deshabilita a sus descendientes y señala la causa original")
        void failureDisablesDescendantsWithRootCause() {
            final Map<Check, CheckStatus> measured = new EnumMap<>(Check.class);
            measured.put(Check.GATEWAY, CheckStatus.of(Check.GATEWAY, State.BAD, true, "Sin respuesta"));
            measured.put(Check.DNS, CheckStatus.of(Check.DNS, State.BAD, true, "Todos fallan"));
            final Map<Check, CheckStatus> resolved = Check.resolve(measured);
            assertEquals(State.BAD, resolved.get(Check.GATEWAY).state());
            assertEquals(State.DISABLED, resolved.get(Check.INTERNET).state());
            assertSame(Check.GATEWAY, resolved.get(Check.INTERNET).cause());
            // LA CAUSA SIGUE SIENDO LA PUERTA DE ENLACE AUNQUE EL DNS TAMBIEN HAYA FALLADO
            assertEquals(State.DISABLED, resolved.get(Check.DNS_SECURITY).state());
            assertSame(Check.GATEWAY, resolved.get(Check.DNS_SECURITY).cause());
            assertEquals("Requiere Puerta de enlace", resolved.get(Check.TLS).summary());
            assertEquals(State.NEUTRAL, resolved.get(Check.IPV6).state());
        }

        @Test
        @DisplayName("Una prueba que no aplica deshabilita a sus hijas sin ser un error")
        void notApplicableDisablesChildren() {
            final Map<Check, CheckStatus> measured = new EnumMap<>(Check.class);
            measured.put(Check.IPV6, CheckStatus.notApplicable(Check.IPV6, "La red no ofrece IPv6"));
            final Map<Check, CheckStatus> resolved = Check.resolve(measured);
            assertEquals(State.DISABLED, resolved.get(Check.IPV6).state());
            assertFalse(resolved.get(Check.IPV6).blocked());
            assertEquals(State.DISABLED, resolved.get(Check.EYEBALLS).state());
            assertSame(Check.IPV6, resolved.get(Check.EYEBALLS).cause());
        }

        @Test
        @DisplayName("Happy Eyeballs también se deshabilita cuando falla Internet por IPv4 y señala su causa real")
        void eyeballsNeedsInternetToo() {
            final Map<Check, CheckStatus> measured = new EnumMap<>(Check.class);
            measured.put(Check.IPV6, CheckStatus.of(Check.IPV6, State.GOOD, true, "Global"));
            measured.put(Check.DUAL_STACK, CheckStatus.of(Check.DUAL_STACK, State.GOOD, true, "Perfecta"));
            measured.put(Check.INTERNET, CheckStatus.of(Check.INTERNET, State.BAD, true, "Sin salida IPv4"));
            measured.put(Check.EYEBALLS, CheckStatus.of(Check.EYEBALLS, State.BAD, true, "IPv4 sin salida"));
            Map<Check, CheckStatus> resolved = Check.resolve(measured);
            assertEquals(State.DISABLED, resolved.get(Check.EYEBALLS).state());
            assertSame(Check.INTERNET, resolved.get(Check.EYEBALLS).cause());
            assertEquals("Requiere Internet", resolved.get(Check.EYEBALLS).summary());
            // CON LA PUERTA DE ENLACE CAIDA LA CAUSA ES ELLA, NO INTERNET
            measured.put(Check.GATEWAY, CheckStatus.of(Check.GATEWAY, State.BAD, true, "Sin respuesta"));
            resolved = Check.resolve(measured);
            assertSame(Check.GATEWAY, resolved.get(Check.EYEBALLS).cause());
            // EL PADRE DIBUJADO SE MIRA PRIMERO: SIN IPV6 LA CAUSA ES IPV6 AUNQUE INTERNET TAMBIEN FALLE
            measured.put(Check.IPV6, CheckStatus.notApplicable(Check.IPV6, "La red no ofrece IPv6"));
            resolved = Check.resolve(measured);
            assertSame(Check.IPV6, resolved.get(Check.EYEBALLS).cause());
            // CON INTERNET SANA HAPPY EYEBALLS CONSERVA SU PROPIO VEREDICTO
            measured.remove(Check.GATEWAY);
            measured.put(Check.IPV6, CheckStatus.of(Check.IPV6, State.GOOD, true, "Global"));
            measured.put(Check.INTERNET, CheckStatus.of(Check.INTERNET, State.GOOD, true, "Conectado"));
            measured.put(Check.EYEBALLS, CheckStatus.of(Check.EYEBALLS, State.AMBER, true, "IPv6 lenta"));
            assertEquals(State.AMBER, Check.resolve(measured).get(Check.EYEBALLS).state());
        }

        @Test
        @DisplayName("Un aviso ámbar o un grupo nunca bloquean")
        void amberAndGroupsNeverBlock() {
            final Map<Check, CheckStatus> measured = new EnumMap<>(Check.class);
            measured.put(Check.INTERNET, CheckStatus.of(Check.INTERNET, State.AMBER, true, "Lento"));
            measured.put(Check.SYSTEM, CheckStatus.of(Check.SYSTEM, State.BAD, true, ""));
            measured.put(Check.PING, CheckStatus.of(Check.PING, State.GOOD, true, "0 % de pérdida"));
            final Map<Check, CheckStatus> resolved = Check.resolve(measured);
            assertEquals(State.GOOD, resolved.get(Check.PING).state());
            assertEquals(State.NEUTRAL, resolved.get(Check.EVENTS).state());
        }

        @Test
        @DisplayName("DISABLED nunca domina el peor estado")
        void disabledNeverDominates() {
            assertEquals(State.GOOD, State.worst(true, State.DISABLED, State.GOOD));
            assertEquals(State.DISABLED, State.worst(true, State.DISABLED, State.DISABLED));
            assertEquals(State.NEUTRAL, State.worst(true));
        }
    }
}
