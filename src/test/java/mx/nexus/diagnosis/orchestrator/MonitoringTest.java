package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.BackgroundHistory;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Task;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la época de topología y los modos de tareas completo, escáner e inactivo del diagnóstico continuo. */
@DisplayName("Diagnóstico continuo")
public class MonitoringTest {
    // TAREAS DE CADA MODO. scan ES LA TRAZA PERIODICA DEL ESCANER
    private static final List<String> FULL = List.of("adapters", "lan", "systemEvents", "wifi", "hardware", "ping", "gateway", "eye",
            "identity", "wan", "discovery", "pmtu", "interference", "upstream", "dnsGuard", "windowsLog", "router", "nat", "tcp");
    private static final List<String> SCANNER = List.of("adapters", "systemEvents", "ping", "gateway", "scan", "windowsLog");
    private static final List<String> ALL = List.of("adapters", "lan", "systemEvents", "wifi", "hardware", "ping", "gateway", "eye",
            "identity", "wan", "discovery", "pmtu", "interference", "upstream", "dnsGuard", "deep", "scan", "hot", "windowsLog", "router",
            "nat", "tcp");

    @Test
    @DisplayName("Volver a las mismas direcciones no revive un callback anterior")
    void returningToTheSameAddressesCannotReviveAnEarlierCallback() {
        AtomicReference<Monitoring.TopologySource> current = new AtomicReference<>(new Monitoring.TopologySource("adapter A", 1));
        Monitoring.TopologySource captured = current.get();
        BooleanSupplier delayedCallback = () -> current.get() == captured;
        assertTrue(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter A"));
        assertTrue(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter B"));
        assertFalse(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter A"));
        assertEquals("adapter A", current.get().key());
        assertEquals(3, current.get().generation());
        assertFalse(delayedCallback.getAsBoolean());
    }

    @Nested
    @DisplayName("Modos de tareas")
    class Modes {
        private Draft previous;
        private Monitoring monitoring;
        private final AtomicInteger traces = new AtomicInteger();

        @BeforeEach
        void create() {
            this.previous = Draft.current();
            final Draft config = this.previous.copy();
            config.background().scanner = true;
            config.background().pingSec = 7;
            config.apply(false);
            // LA VISTA CORRE EN LINEA Y LA EXCLUSIVIDAD DEJA LAS TAREAS ARMADAS SIN QUE NINGUNA RONDA SALGA A LA RED
            final Monitoring.View view = (Monitoring.View) Proxy.newProxyInstance(Monitoring.View.class.getClassLoader(),
                    new Class<?>[]{Monitoring.View.class}, (proxy, method, args) -> switch (method.getName()) {
                        case "post" -> {
                            ((Runnable) args[0]).run();
                            yield null;
                        }
                        case "onViewThread" -> true;
                        default -> null;
                    });
            this.monitoring = new Monitoring(view, (settings, ipv6, progress) -> {
                this.traces.incrementAndGet();
                return List.of();
            }, new BackgroundHistory(null));
            this.monitoring.orchestrator().exclusive(Exclusive.BANDWIDTH, true);
        }

        @AfterEach
        void close() {
            this.monitoring.close();
            this.previous.apply(false);
        }

        @Test
        @DisplayName("Completo arma todo, el escáner solo lo mínimo e inactivo nada, volver al completo lo rearma")
        void modesArmTheirTasks() throws Exception {
            this.monitoring.start();
            assertArmed(FULL);
            assertFalse(resolvers().isEmpty(), "full mode checks every DNS resolver");
            this.monitoring.mode(Monitoring.Mode.SCANNER);
            assertEquals(Monitoring.Mode.SCANNER, this.monitoring.mode());
            assertArmed(SCANNER);
            assertTrue(resolvers().isEmpty());
            assertEquals(7_000, ((NexusConfig.Ping) field("pingConfig").get(this.monitoring)).intervalMs);
            assertEquals(NexusConfig.PING.host, ((NexusConfig.Ping) field("pingConfig").get(this.monitoring)).host);
            this.monitoring.mode(Monitoring.Mode.IDLE);
            assertArmed(List.of());
            this.monitoring.mode(Monitoring.Mode.FULL);
            assertArmed(FULL);
            assertFalse(resolvers().isEmpty());
            assertEquals(NexusConfig.PING.intervalMs, ((NexusConfig.Ping) field("pingConfig").get(this.monitoring)).intervalMs);
            assertEquals(0, this.traces.get(), "the bandwidth exclusivity keeps every trace pending");
        }

        @Test
        @DisplayName("Fuera del modo completo la vista queda congelada desde que se ocultó y volver al completo la descongela")
        void frozenViewIsDated() {
            assertEquals(0, this.monitoring.frozenAt());
            final long before = System.currentTimeMillis();
            this.monitoring.mode(Monitoring.Mode.SCANNER);
            final long frozen = this.monitoring.frozenAt();
            assertTrue(frozen >= before && frozen <= System.currentTimeMillis(), "frozen when it left the full mode");
            this.monitoring.mode(Monitoring.Mode.IDLE);
            assertEquals(frozen, this.monitoring.frozenAt(), "scanner to idle keeps the original instant");
            this.monitoring.mode(Monitoring.Mode.FULL);
            assertEquals(0, this.monitoring.frozenAt());
        }

        @Test
        @DisplayName("Cambiar de modo sube la generación: las rondas del modo anterior ya no publican")
        void switchingDiscardsStaleRounds() throws Exception {
            this.monitoring.start();
            final long ping = generation("ping"), adapters = generation("adapters");
            this.monitoring.mode(Monitoring.Mode.SCANNER);
            assertNotEquals(ping, generation("ping"));
            assertNotEquals(adapters, generation("adapters"));
            assertTrue(field("tracePending").getBoolean(this.monitoring), "the trace in flight is invalidated");
        }

        @Test
        @DisplayName("El modo elegido antes del arranque decide qué se arma y el historial sigue al ajuste del escáner")
        void modeBeforeStartAndRecording() throws Exception {
            this.monitoring.mode(Monitoring.Mode.SCANNER);
            assertArmed(List.of());
            this.monitoring.start();
            assertArmed(SCANNER);
            assertTrue(this.monitoring.history().recording());
            final Draft off = Draft.current();
            off.background().scanner = false;
            this.monitoring.configure(off, false);
            assertFalse(this.monitoring.history().recording());
            assertArmed(SCANNER);
        }

        @Test
        @DisplayName("El modo inactivo deja la traza pendiente y no arma el diagnóstico profundo")
        void idleKeepsTheTracePending() throws Exception {
            this.monitoring.mode(Monitoring.Mode.IDLE);
            this.monitoring.start();
            this.monitoring.orchestrator().exclusive(Exclusive.BANDWIDTH, false);
            this.monitoring.runTrace();
            assertEquals(0, this.traces.get());
            assertTrue(field("tracePending").getBoolean(this.monitoring));
            assertArmed(List.of());
        }

        @Test
        @DisplayName("Rearmar conserva la fase de las pruebas largas y solo un resultado invalidado mide pronto")
        void longTestsKeepTheirPhaseUntilInvalidated() throws Exception {
            this.monitoring.start();
            final long period = NexusConfig.MONITOR.natSec * 1000L;
            field("lastNatAt").setLong(this.monitoring, System.currentTimeMillis() - 60_000);
            // ABRIR Y CERRAR LA VENTANA DESDE LA BANDEJA REARMA LAS TAREAS SIN REPETIR UN NAT DE HACE UN MINUTO
            this.monitoring.mode(Monitoring.Mode.SCANNER);
            this.monitoring.mode(Monitoring.Mode.FULL);
            final long kept = delay("nat");
            assertTrue(kept > period - 65_000 && kept <= period - 59_000, "the NAT keeps its phase: " + kept);
            assertTrue(delay("router") <= 5_500, "a test never measured runs at its startup stagger");
            // OTRA INTERFAZ DE PRUEBAS INVALIDA ROUTER Y NAT: MIDEN TRAS SU ESCALON
            this.monitoring.select(null);
            assertEquals(0, field("lastNatAt").getLong(this.monitoring));
            assertTrue(delay("nat") <= 6_000, "an invalidated result is measured soon");
        }

        private long delay(final String name) throws Exception {
            final Task task = (Task) field(name).get(this.monitoring);
            final Field timer = Task.class.getDeclaredField("timer");
            timer.setAccessible(true);
            synchronized (task) {
                return ((ScheduledFuture<?>) timer.get(task)).getDelay(TimeUnit.MILLISECONDS);
            }
        }

        private void assertArmed(final List<String> expected) throws Exception {
            for (final String name: ALL)
                assertEquals(expected.contains(name), armed(name), name + " in " + this.monitoring.mode());
        }

        private boolean armed(final String name) throws Exception {
            final Task task = (Task) field(name).get(this.monitoring);
            final Field action = Task.class.getDeclaredField("action");
            action.setAccessible(true);
            synchronized (task) {
                return action.get(task) != null;
            }
        }

        private long generation(final String name) throws Exception {
            final Task task = (Task) field(name).get(this.monitoring);
            final Field generation = Task.class.getDeclaredField("generation");
            generation.setAccessible(true);
            synchronized (task) {
                return generation.getLong(task);
            }
        }

        private Map<?, ?> resolvers() throws Exception {
            return (Map<?, ?>) field("resolvers").get(this.monitoring);
        }
    }

    private static Field field(final String name) throws Exception {
        final Field field = Monitoring.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }
}
