package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.EventReport.Category;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.Wevt;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica la clasificación de eventos de red, el filtro por canal, el veredicto y la lectura real de los canales. */
@DisplayName("Eventos de red de Windows")
public class WindowsEventsTest {
    private static final long NOW = 1_800_000_000_000L, HOUR = 3_600_000L;
    private static final Map<String, Category> DRIVERS = Map.of("aqnic650", Category.LINK, "rtwlane601", Category.WIFI);
    private static final List<EventReport.Channel> READ = List.of(new EventReport.Channel("System", EventReport.Status.READ, 0, 0, false));

    @Nested
    @DisplayName("Clasificación")
    class Classification {
        @Test
        @DisplayName("Los IDs verificados reciben su categoría y explicación")
        void knownIdsAreExplained() {
            final WindowsEvents.Kind conflict = WindowsEvents.classify("Tcpip", 4199, 2, DRIVERS);
            assertEquals(Category.IP_CONFLICT, conflict.category());
            assertFalse(conflict.incident());
            final WindowsEvents.Kind nak = WindowsEvents.classify("Microsoft-Windows-Dhcp-Client", 1002, 2, DRIVERS);
            assertEquals(Category.DHCP, nak.category());
            assertTrue(nak.incident());
            assertEquals(Category.DNS, WindowsEvents.classify("microsoft-windows-dns-client", 1014, 3, DRIVERS).category());
            assertEquals(Category.LINK, WindowsEvents.classify("Microsoft-Windows-NDIS", 10400, 3, DRIVERS).category());
            assertEquals(Category.WIFI, WindowsEvents.classify("Microsoft-Windows-WLAN-AutoConfig", 8002, 2, DRIVERS).category());
            assertEquals(Category.CONNECTIVITY, WindowsEvents.classify("Microsoft-Windows-NCSI", 4042, 4, DRIVERS).category());
            assertEquals(Category.PROFILE, WindowsEvents.classify("Microsoft-Windows-NetworkProfile", 10001, 4, DRIVERS).category());
            assertEquals(Category.IP_CONFLICT, WindowsEvents.classify("Microsoft-Windows-DHCPv6-Client", 1005, 3, DRIVERS).category());
        }

        @Test
        @DisplayName("Los eventos del controlador de red cuentan como incidente solo con aviso o error")
        void driverEventsAreLinkIncidentsWhenWarnings() {
            final WindowsEvents.Kind lost = WindowsEvents.classify("aqnic650", 14, 3, DRIVERS);
            assertEquals(Category.LINK, lost.category());
            assertTrue(lost.incident());
            final WindowsEvents.Kind up = WindowsEvents.classify("AQNIC650", 15, 4, DRIVERS);
            assertEquals(Category.LINK, up.category());
            assertFalse(up.incident());
            assertEquals(Category.WIFI, WindowsEvents.classify("rtwlane601", 5002, 2, DRIVERS).category());
        }

        @Test
        @DisplayName("Lo desconocido cae en la categoría del proveedor o en Otros")
        void unknownEventsFallBackToTheProvider() {
            assertEquals(Category.DNS, WindowsEvents.classify("Microsoft-Windows-DNS-Client", 8015, 3, DRIVERS).category());
            final WindowsEvents.Kind tcp = WindowsEvents.classify("Microsoft-Windows-TCPIP", 1234, 2, DRIVERS);
            assertEquals(Category.TCPIP, tcp.category());
            assertEquals("Error de TCP/IP", tcp.explanation());
            assertEquals(Category.OTHER, WindowsEvents.classify("Some-Provider", 1, 4, DRIVERS).category());
        }
    }

    @Nested
    @DisplayName("Filtro por canal")
    class Filter {
        @Test
        @DisplayName("El filtro Java de la lectura completa y del sondeo conserva proveedores, niveles, IDs y controladores")
        void javaFilterKeepsTheWatchedEvents() {
            final WindowsEvents.Watch system = WindowsEvents.CHANNELS.getFirst();
            assertTrue(WindowsEvents.matches(system, DRIVERS, "Tcpip", 4199, 2));
            assertTrue(WindowsEvents.matches(system, DRIVERS, "Tcpip", 4201, 4), "informational ID kept");
            assertFalse(WindowsEvents.matches(system, DRIVERS, "Tcpip", 4300, 4), "other informational events dropped");
            assertFalse(WindowsEvents.matches(system, DRIVERS, "Service Control Manager", 7034, 2), "foreign provider dropped");
            assertTrue(WindowsEvents.matches(system, DRIVERS, "aqnic650", 15, 4), "every driver event is kept in System");
            final WindowsEvents.Watch wlan = WindowsEvents.CHANNELS.get(1);
            assertTrue(WindowsEvents.matches(wlan, DRIVERS, "Microsoft-Windows-WLAN-AutoConfig", 8003, 4));
            assertFalse(WindowsEvents.matches(wlan, DRIVERS, "Microsoft-Windows-WLAN-AutoConfig", 11000, 4));
            assertFalse(WindowsEvents.matches(wlan, DRIVERS, "aqnic650", 15, 4), "drivers only count in System");
        }

        @Test
        @DisplayName("El mensaje se sanea de controles y se acota")
        void sanitizesMessages() {
            assertEquals("Conflicto en 192.168.1.20 MAC aa-bb", WindowsEvents.sanitize("  Conflicto en\r\n192.168.1.20\t​MAC\u0007 aa-bb  "));
            assertEquals("Red evil", WindowsEvents.sanitize("Red ‮evil󠁁"), "bidi and invisible tag characters are removed");
            final String longest = WindowsEvents.sanitize("x".repeat(2_000));
            assertEquals(501, longest.length());
            assertTrue(longest.endsWith("…"));
            assertEquals("", WindowsEvents.sanitize(null));
        }
    }

    @Nested
    @DisplayName("Veredicto")
    class Verdict {
        @Test
        @DisplayName("Sin eventos relevantes el veredicto es bueno")
        void nothingRelevantIsGood() {
            final EventReport report = WindowsEvents.report(NOW, 24 * HOUR, READ, List.of());
            assertEquals(State.GOOD, report.state());
            assertEquals("Sin eventos de red relevantes", report.verdict());
        }

        @Test
        @DisplayName("Un error en la última hora es ámbar y uno viejo no")
        void errorsInTheLastHourAreAmber() {
            final EventReport recent = WindowsEvents.report(NOW, 24 * HOUR, READ,
                    List.of(event(NOW - 10 * 60_000L, 2, Category.WIFI, false, "No se pudo conectar a la red Wi-Fi")));
            assertEquals(State.AMBER, recent.state());
            assertTrue(recent.verdict().contains("No se pudo conectar a la red Wi-Fi"), recent.verdict());
            final EventReport old = WindowsEvents.report(NOW, 24 * HOUR, READ,
                    List.of(event(NOW - 5 * HOUR, 2, Category.WIFI, false, "No se pudo conectar a la red Wi-Fi")));
            assertEquals(State.GOOD, old.state());
        }

        @Test
        @DisplayName("Caídas de enlace o fallas DHCP repetidas en la última hora son malas")
        void repeatedIncidentsAreBad() {
            final List<EventReport.Event> link = new ArrayList<>();
            for (int i = 0; i < 3; i++) link.add(event(NOW - i * 60_000L, 3, Category.LINK, true, "Pérdida de enlace"));
            final EventReport bad = WindowsEvents.report(NOW, 24 * HOUR, READ, link);
            assertEquals(State.BAD, bad.state());
            assertTrue(bad.verdict().startsWith("Caídas o reinicios del enlace repetidos: 3"), bad.verdict());
            final List<EventReport.Event> dhcp = new ArrayList<>();
            for (int i = 0; i < 3; i++) dhcp.add(event(NOW - i * 60_000L, 3, Category.DHCP, true, "No se pudo renovar"));
            assertEquals(State.BAD, WindowsEvents.report(NOW, 24 * HOUR, READ, dhcp).state());
        }

        @Test
        @DisplayName("Muchas caídas de enlace en la ventana son ámbar aunque no sean recientes")
        void frequentIncidentsInTheWindowAreAmber() {
            final List<EventReport.Event> link = new ArrayList<>();
            for (int i = 0; i < 6; i++) link.add(event(NOW - (2 + i) * HOUR, 3, Category.LINK, true, "Pérdida de enlace"));
            final EventReport report = WindowsEvents.report(NOW, 24 * HOUR, READ, link);
            assertEquals(State.AMBER, report.state());
            assertEquals("Caídas del enlace frecuentes: 6 en 24 h", report.verdict());
        }

        @Test
        @DisplayName("El umbral de caídas frecuentes escala con la ventana")
        void frequentThresholdScalesWithTheWindow() {
            final List<EventReport.Event> link = new ArrayList<>();
            for (int i = 0; i < 15; i++) link.add(event(NOW - (2 + i * 40L) * HOUR, 3, Category.LINK, true, "Pérdida de enlace"));
            assertEquals(State.GOOD, WindowsEvents.report(NOW, 30 * 24 * HOUR, READ, link).state(), "15 drops in 30 days is not frequent");
            final List<EventReport.Event> many = new ArrayList<>();
            for (int i = 0; i < 12; i++) many.add(event(NOW - (2 + i * 3L) * HOUR, 3, Category.LINK, true, "Pérdida de enlace"));
            assertEquals("Caídas del enlace frecuentes: 12 en 2 días", WindowsEvents.report(NOW, 48 * HOUR, READ, many).verdict());
        }

        @Test
        @DisplayName("Los conteos separan errores, avisos, última hora e incidentes, y los eventos quedan del más nuevo al más viejo")
        void countsPerCategory() {
            final EventReport report = WindowsEvents.report(NOW, 24 * HOUR, READ, List.of(
                    event(NOW - 3 * HOUR, 3, Category.LINK, true, "a"), event(NOW - 60_000L, 2, Category.LINK, true, "b"),
                    event(NOW - 2 * HOUR, 4, Category.PROFILE, false, "c")));
            final EventReport.Count link = report.counts().stream().filter(count -> count.category() == Category.LINK).findFirst().orElseThrow();
            assertEquals(new EventReport.Count(Category.LINK, 2, 1, 1, 1, 2), link);
            assertEquals(NOW - 60_000L, report.events().getFirst().at());
        }

        @Test
        @DisplayName("Canales deshabilitados o ausentes no son errores y sin canales legibles el veredicto es neutral")
        void unreadableChannelsAreNeutral() {
            final List<EventReport.Channel> channels = List.of(
                    new EventReport.Channel("Microsoft-Windows-DNS-Client/Operational", EventReport.Status.DISABLED, 0, 0, false),
                    new EventReport.Channel("Microsoft-Windows-TCPIP/Operational", EventReport.Status.ABSENT, 0, 0, false));
            final EventReport report = WindowsEvents.report(NOW, 24 * HOUR, channels, List.of());
            assertEquals(State.NEUTRAL, report.state());
            assertEquals("No se pudo leer ningún canal de eventos de red", report.verdict());
        }

        private static EventReport.Event event(final long at, final int level, final Category category, final boolean incident,
                                               final String explanation) {
            return new EventReport.Event("System", at, at, level, "Provider", 1, category, explanation, incident, "");
        }
    }

    @Nested
    @DisplayName("Lectura real")
    class Live {
        @Test
        @DisplayName("Ningún canal falla por consulta inválida y los deshabilitados se informan como tales")
        void fullReadReportsEveryChannel() {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Wevt.available(), "wevtapi is only available on Windows");
            final EventReport report = WindowsEvents.read(WindowsEvents.DEFAULT_WINDOW_MS, 50);
            assertEquals(WindowsEvents.CHANNELS.size(), report.channels().size());
            for (final EventReport.Channel channel: report.channels()) {
                assertNotEquals(EventReport.Status.FAILED, channel.status(), channel.name() + " code " + channel.code());
                assertTrue(channel.events() <= 50);
                if (Wevt.presence(channel.name()) == Wevt.Presence.DISABLED) assertEquals(EventReport.Status.DISABLED, channel.status());
            }
            assertEquals(EventReport.Status.READ, report.channels().getFirst().status(), "System is always readable");
            for (final EventReport.Event event: report.events()) {
                assertTrue(event.at() >= report.at() - WindowsEvents.DEFAULT_WINDOW_MS - 60_000L, "event outside the window");
                assertTrue(event.message().length() <= 501);
            }
            assertTrue(Set.of(State.GOOD, State.AMBER, State.BAD).contains(report.state()), report.verdict());
        }

        @Test
        @DisplayName("El sondeo incremental siembra la ventana y luego solo entrega lo nuevo")
        void pollSeedsThenAddsOnlyNewEvents() {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Wevt.available(), "wevtapi is only available on Windows");
            final long started = System.currentTimeMillis();
            final WindowsEvents events = new WindowsEvents(WindowsEvents.DEFAULT_WINDOW_MS, 50);
            final WindowsEvents.Update first = events.poll();
            assertTrue(first.fresh().stream().allMatch(event -> event.at() >= started), "the first poll never reports history as fresh");
            final WindowsEvents.Update second = events.poll();
            assertTrue(second.fresh().stream().allMatch(event -> event.at() >= started));
            assertTrue(second.report().events().size() >= first.report().events().size() - second.fresh().size());
            assertEquals(WindowsEvents.CHANNELS.size(), second.report().channels().size());
        }

        @Test
        @DisplayName("La lectura de 24 h del canal System termina rápido aunque el canal sea grande")
        void fullReadStopsAtTheWindowBorder() {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Wevt.available(), "wevtapi is only available on Windows");
            final long started = System.nanoTime();
            final EventReport report = WindowsEvents.read(WindowsEvents.DEFAULT_WINDOW_MS, WindowsEvents.DEFAULT_PER_CHANNEL);
            final long elapsedMs = (System.nanoTime() - started) / 1_000_000;
            assertEquals(EventReport.Status.READ, report.channels().getFirst().status());
            // EL XPATH CON timediff EVALUABA CADA REGISTRO DEL CANAL. AHORA SOLO SE VISITA LA VENTANA
            assertTrue(elapsedMs < 10_000, "took " + elapsedMs + " ms");
        }

        @Test
        @DisplayName("Los controladores de red salen del registro con su servicio en minúsculas")
        void driversComeFromTheRegistry() {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows"), "registry only exists on Windows");
            for (final Map.Entry<String, Category> driver: WindowsEvents.drivers().entrySet()) {
                assertEquals(driver.getKey().toLowerCase(Locale.ROOT), driver.getKey());
                assertTrue(driver.getValue() == Category.LINK || driver.getValue() == Category.WIFI);
            }
        }
    }
}
