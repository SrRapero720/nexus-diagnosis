package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica el lector genérico de wevtapi: cabeceras EVT_VARIANT, la frontera incremental y lecturas reales. */
@DisplayName("Lector del registro de eventos (wevtapi)")
public class WevtTest {
    private static final long FILETIME_EPOCH = 116_444_736_000_000_000L;
    private static final Predicate<Wevt.Entry> CONFLICT = entry -> entry.id() == 4199;

    @Nested
    @DisplayName("Cabecera del contexto de sistema")
    class Header {
        @Test
        @DisplayName("Lee proveedor, ID, nivel, hora, número y canal de un arreglo EVT_VARIANT")
        void readsTypedSystemValues() {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment values = arena.allocate(512, 8);
                text(values, Wevt.SYS_PROVIDER, 320, "Tcpip");
                values.set(JAVA_SHORT, Wevt.SYS_EVENT_ID * Wevt.VARIANT_SIZE, (short) 4199);
                values.set(JAVA_INT, Wevt.SYS_EVENT_ID * Wevt.VARIANT_SIZE + Wevt.OFF_TYPE, Wevt.TYPE_UINT16);
                values.set(JAVA_BYTE, Wevt.SYS_LEVEL * Wevt.VARIANT_SIZE, (byte) 2);
                values.set(JAVA_INT, Wevt.SYS_LEVEL * Wevt.VARIANT_SIZE + Wevt.OFF_TYPE, Wevt.TYPE_BYTE);
                values.set(JAVA_LONG, Wevt.SYS_TIME * Wevt.VARIANT_SIZE, FILETIME_EPOCH + 1_700_000_000_000L * 10_000);
                values.set(JAVA_INT, Wevt.SYS_TIME * Wevt.VARIANT_SIZE + Wevt.OFF_TYPE, Wevt.TYPE_FILETIME);
                values.set(JAVA_LONG, Wevt.SYS_RECORD * Wevt.VARIANT_SIZE, 481_516L);
                values.set(JAVA_INT, Wevt.SYS_RECORD * Wevt.VARIANT_SIZE + Wevt.OFF_TYPE, Wevt.TYPE_UINT64);
                text(values, Wevt.SYS_CHANNEL, 400, "System");

                final Wevt.Entry entry = Wevt.header(values, 18, "Fallback");
                assertEquals("Tcpip", entry.provider());
                assertEquals(4199, entry.id());
                assertEquals(2, entry.level());
                assertEquals(1_700_000_000_000L, entry.atMillis());
                assertEquals(481_516L, entry.recordId());
                assertEquals("System", entry.channel());
            }
        }

        @Test
        @DisplayName("Rechaza punteros fuera del buffer y propiedades nulas sin fallar")
        void ignoresPointersOutsideTheBufferAndNullTypes() {
            try (Arena arena = Arena.ofConfined(); Arena other = Arena.ofConfined()) {
                final MemorySegment values = arena.allocate(512, 8);
                final MemorySegment outside = other.allocate(16);
                values.set(ADDRESS, Wevt.SYS_PROVIDER * Wevt.VARIANT_SIZE, outside);
                values.set(JAVA_INT, Wevt.SYS_PROVIDER * Wevt.VARIANT_SIZE + Wevt.OFF_TYPE, Wevt.TYPE_STRING);

                final Wevt.Entry entry = Wevt.header(values, 18, "Fallback");
                assertEquals("", entry.provider());
                assertEquals("Fallback", entry.channel());
                assertEquals(-1, entry.id());
                assertEquals(-1, entry.recordId());
                assertEquals(0, entry.level());
            }
        }

        // CADENA UTF-16 DENTRO DEL MISMO BUFFER Y SU EVT_VARIANT DE TIPO String APUNTANDO A ELLA
        private static void text(final MemorySegment values, final int index, final long offset, final String text) {
            for (int i = 0; i < text.length(); i++) values.set(JAVA_SHORT, offset + i * 2L, (short) text.charAt(i));
            values.set(JAVA_SHORT, offset + text.length() * 2L, (short) 0);
            values.set(ADDRESS, index * Wevt.VARIANT_SIZE, values.asSlice(offset));
            values.set(JAVA_INT, index * Wevt.VARIANT_SIZE + Wevt.OFF_TYPE, Wevt.TYPE_STRING);
        }
    }

    @Nested
    @DisplayName("Frontera de la lectura incremental")
    class Frontier {
        @Test
        @DisplayName("La primera lectura nunca importa historial anterior al cursor")
        void firstReadRejectsHistory() {
            final Wevt.Entry historical = entry(40, 500, 4199);
            assertTrue(scan(Wevt.frontier(false, 0, 1_000, CONFLICT), List.of(historical)).isEmpty());

            final Wevt.Entry during = entry(41, 1_001, 4199), other = entry(42, 1_001, 7036), latest = entry(43, 1_002, 4199);
            final List<Wevt.Entry> kept = scan(Wevt.frontier(false, 0, 1_000, CONFLICT), List.of(latest, other, during, historical));
            assertEquals(List.of(latest, during), kept, "only fresh events that pass the filter are kept, newest first");
        }

        @Test
        @DisplayName("Las siguientes lecturas se detienen en la marca de agua")
        void laterReadsStopAtTheWatermark() {
            final Wevt.Entry old = entry(43, 1_002, 4199), quiet = entry(50, 1_050, 7036), newer = entry(51, 1_100, 4199);
            assertTrue(scan(Wevt.frontier(true, 43, 1_000, CONFLICT), List.of(quiet, old)).isEmpty(),
                    "an unrelated newer event moves nothing into the result");
            assertEquals(List.of(newer), scan(Wevt.frontier(true, 50, 1_000, CONFLICT), List.of(newer, quiet)));
        }

        @Test
        @DisplayName("Un registro borrado vuelve a la regla de la hora de inicio")
        void clearedLogFallsBackToTheStartTime() {
            final Wevt.Entry afterClear = entry(2, 1_200, 4199), beforeStart = entry(1, 900, 4199);
            assertEquals(List.of(afterClear), scan(Wevt.frontier(true, 51, 1_000, CONFLICT), List.of(afterClear, beforeStart)));
        }

        @Test
        @DisplayName("Sin filtro conserva todo lo nuevo")
        void nullFilterKeepsEverythingFresh() {
            final Wevt.Entry a = entry(10, 2_000, 1), b = entry(9, 2_000, 2), c = entry(8, 2_000, 3);
            assertEquals(List.of(a, b), scan(Wevt.frontier(true, 8, 0, null), List.of(a, b, c)));
        }

        @Test
        @DisplayName("La lectura de una ventana filtra en Java y se detiene en el primer evento más viejo que la ventana")
        void windowStopsAtItsBorder() {
            final Wevt.Entry inside = entry(30, 5_000, 4199), skipped = entry(29, 4_500, 7036), border = entry(28, 4_000, 4199),
                    outside = entry(27, 3_999, 4199), older = entry(26, 100, 4199);
            final List<Wevt.Entry> visited = new ArrayList<>();
            final List<Wevt.Entry> kept = scan(Wevt.since(4_000, entry -> {
                visited.add(entry);
                return CONFLICT.test(entry);
            }), List.of(inside, skipped, border, outside, older));
            assertEquals(List.of(inside, border), kept);
            assertEquals(List.of(inside, skipped, border), visited, "nothing older than the window is ever visited by the filter");
        }

        // EMULA EL RECORRIDO DE Wevt.read SOBRE UNA LISTA YA ORDENADA DEL MAS NUEVO AL MAS VIEJO
        private static List<Wevt.Entry> scan(final Wevt.Visitor visitor, final List<Wevt.Entry> newestFirst) {
            final List<Wevt.Entry> kept = new ArrayList<>();
            for (final Wevt.Entry entry: newestFirst) {
                final Wevt.Action action = visitor.visit(entry);
                if (action == Wevt.Action.STOP) break;
                if (action == Wevt.Action.KEEP) kept.add(entry);
            }
            return kept;
        }

        private static Wevt.Entry entry(final long recordId, final long at, final int id) {
            return new Wevt.Entry("System", recordId, at, "Tcpip", id, 2, null, null);
        }
    }

    @Nested
    @DisplayName("Lecturas reales")
    class Live {
        @Test
        @DisplayName("System se lee del más nuevo al más viejo con cabeceras válidas")
        void readsSystemNewestFirst() {
            assumeWindows();
            final Wevt.Read read = Wevt.read("System", "*", 20, 0, null);
            assertEquals(Wevt.Status.OK, read.status());
            assumeTrue(read.entries().size() >= 2, "the System channel has too few events");
            for (int i = 1; i < read.entries().size(); i++)
                assertTrue(read.entries().get(i - 1).recordId() > read.entries().get(i).recordId(), "reverse direction");
            for (final Wevt.Entry entry: read.entries()) {
                assertFalse(entry.provider().isBlank());
                assertEquals("System", entry.channel());
                assertTrue(entry.atMillis() > 0 && entry.level() >= 0 && entry.level() <= 5);
            }
            assertEquals(read.entries().getFirst().recordId(), read.newestId());
        }

        @Test
        @DisplayName("La cabecera coincide con Get-WinEvent para el mismo EventRecordID")
        void headerMatchesPowerShell() {
            assumeWindows();
            final Wevt.Read read = Wevt.read("System", "*", 1, Wevt.XML, null);
            assumeTrue(read.status() == Wevt.Status.OK && !read.entries().isEmpty(), "System channel unreadable");
            final Wevt.Entry entry = read.entries().getFirst();
            final String shell = TestShell.ps("$e = Get-WinEvent -LogName System -FilterXPath '*[System[EventRecordID="
                    + entry.recordId() + "]]' -MaxEvents 1; [string]$e.Id + '|' + $e.ProviderName + '|' + [string]$e.Level").trim();
            assumeTrue(shell.contains("|"), "PowerShell returned nothing for the record");
            assertEquals(entry.id() + "|" + entry.provider() + "|" + entry.level(), shell);
            assertNotNull(entry.xml());
            assertTrue(entry.xml().contains("<EventRecordID>" + entry.recordId() + "</EventRecordID>"));
        }

        @Test
        @DisplayName("El mensaje formateado del proveedor llega para eventos recientes")
        void formatsProviderMessages() {
            assumeWindows();
            final Wevt.Read read = Wevt.read("System", "*", 20, Wevt.MESSAGE, null);
            assumeTrue(read.status() == Wevt.Status.OK && !read.entries().isEmpty(), "System channel unreadable");
            final long formatted = read.entries().stream().filter(entry -> entry.message() != null && !entry.message().isBlank()).count();
            assertTrue(formatted * 2 >= read.entries().size(), "most System events must have a formatted message");
        }

        @Test
        @DisplayName("El tope de eventos marca la lectura como truncada")
        void limitTruncates() {
            assumeWindows();
            final Wevt.Read read = Wevt.read("System", "*", 3, 0, null);
            assumeTrue(read.status() == Wevt.Status.OK && read.scanned() >= 3, "System channel has fewer than three events");
            assertEquals(3, read.entries().size());
            assertTrue(read.truncated());
        }

        @Test
        @DisplayName("Un canal inexistente se informa como ausente, nunca como fallo")
        void absentChannelIsReportedAsAbsent() {
            assumeWindows();
            assertEquals(Wevt.Presence.ABSENT, Wevt.presence("Nexus-Diagnosis-Missing/Operational"));
            final Wevt.Read read = Wevt.read("Nexus-Diagnosis-Missing/Operational", "*", 1, 0, null);
            assertEquals(Wevt.Status.ABSENT, read.status());
            assertEquals(15_007, read.code());
        }

        @Test
        @DisplayName("Un XPath mal formado se informa como consulta inválida")
        void invalidQueryIsReported() {
            assumeWindows();
            final Wevt.Read read = Wevt.read("System", "*[System[", 1, 0, null);
            assertEquals(Wevt.Status.INVALID_QUERY, read.status());
        }

        @Test
        @DisplayName("El estado habilitado de los canales coincide con Get-WinEvent -ListLog")
        void presenceMatchesPowerShell() {
            assumeWindows();
            assertEquals(Wevt.Presence.ENABLED, Wevt.presence("System"));
            for (final String channel: List.of("Microsoft-Windows-DNS-Client/Operational", "Microsoft-Windows-NCSI/Operational")) {
                final String shell = TestShell.ps("(Get-WinEvent -ListLog '" + channel + "' -ErrorAction SilentlyContinue).IsEnabled").trim();
                if (shell.equalsIgnoreCase("True")) assertEquals(Wevt.Presence.ENABLED, Wevt.presence(channel), channel);
                else if (shell.equalsIgnoreCase("False")) assertEquals(Wevt.Presence.DISABLED, Wevt.presence(channel), channel);
            }
        }

        @Test
        @DisplayName("El primer sondeo del cursor nunca importa historial")
        void cursorFirstPollRejectsHistory() {
            assumeWindows();
            final long before = System.currentTimeMillis();
            final Wevt.Cursor cursor = new Wevt.Cursor("System");
            final Wevt.Read first = cursor.poll(0, null);
            assertEquals(Wevt.Status.OK, first.status());
            assertTrue(cursor.initialized());
            assertTrue(first.entries().stream().allMatch(entry -> entry.atMillis() >= before));
            final Wevt.Read second = cursor.poll(0, null);
            assertEquals(Wevt.Status.OK, second.status());
            for (int i = 1; i < second.entries().size(); i++)
                assertTrue(second.entries().get(i - 1).recordId() < second.entries().get(i).recordId(), "oldest first");
        }

        private static void assumeWindows() {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Wevt.available(), "wevtapi is only available on Windows");
        }
    }
}
