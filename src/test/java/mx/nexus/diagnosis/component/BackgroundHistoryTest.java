package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.History;
import mx.nexus.diagnosis.data.History.Bucket;
import mx.nexus.diagnosis.data.History.Event;
import mx.nexus.diagnosis.data.History.Kind;
import mx.nexus.diagnosis.data.History.Trace;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el historial del escáner persistente: minutos, picos, caídas, rutas, persistencia, líneas dañadas y retención. */
@DisplayName("Historial del escáner persistente")
public class BackgroundHistoryTest {
    private static final String HOST = "example.com";
    private static final long MINUTE_MS = 60_000;
    private static final ZoneId ZONE = ZoneId.systemDefault();
    // MEDIODIA LOCAL DE HOY: TODOS LOS REGISTROS CAEN EN EL ARCHIVO DE HOY Y DENTRO DE LA RETENCION
    private static final long NOON = LocalDate.now(ZONE).atTime(12, 0).atZone(ZONE).toInstant().toEpochMilli();

    @Nested
    @DisplayName("Ping por minuto")
    class Minutes {
        @Test
        @DisplayName("Agrupa los ecos de un minuto y entrega el minuto en curso como provisional")
        void bucketsAggregateEachMinute() {
            final BackgroundHistory history = recording();
            history.ping(HOST, reply(10), NOON + 1_000);
            history.ping(HOST, reply(30), NOON + 2_000);
            history.ping(HOST, lost(), NOON + 3_000);
            final Bucket open = only(history.window(NOON, NOON + MINUTE_MS).buckets());
            assertEquals(3, open.sent());
            assertEquals(1, open.lost());
            assertEquals(10, open.min());
            assertEquals(20, open.avg());
            assertEquals(30, open.max());
            history.ping(HOST, lost(), NOON + MINUTE_MS + 1_000);
            final List<Bucket> buckets = history.window(NOON, NOON + 2 * MINUTE_MS).buckets();
            assertEquals(2, buckets.size());
            assertEquals(NOON + MINUTE_MS, buckets.get(1).minute());
            assertEquals(-1, buckets.get(1).avg(), "a minute without replies has no latency");
            assertEquals(100, buckets.get(1).loss());
        }

        @Test
        @DisplayName("Sin grabación no se guarda nada y un motor ICMP ausente no cuenta como eco")
        void ignoredWhileNotRecording() {
            final BackgroundHistory history = new BackgroundHistory(null);
            history.ping(HOST, reply(10), NOON);
            assertTrue(history.window(0, Long.MAX_VALUE).buckets().isEmpty());
            history.recording(true, NOON);
            history.ping(HOST, new PingProbe.Result(Ip.parse("192.0.2.1"), -1, false, false), NOON + 1_000);
            assertTrue(history.window(0, Long.MAX_VALUE).buckets().isEmpty());
            assertEquals(new History.Span(NOON, NOON), history.span());
        }
    }

    @Nested
    @DisplayName("Eventos")
    class Events {
        @Test
        @DisplayName("Un minuto al doble de la mediana de la hora y 50 ms por encima es un pico; uno menor no")
        void latencySpikes() {
            final BackgroundHistory history = recording();
            for (int minute = 0; minute < 12; minute++) history.ping(HOST, reply(20), NOON + minute * MINUTE_MS);
            history.ping(HOST, reply(45), NOON + 12 * MINUTE_MS);
            history.ping(HOST, reply(120), NOON + 13 * MINUTE_MS);
            history.ping(HOST, reply(130), NOON + 14 * MINUTE_MS);
            history.ping(HOST, reply(20), NOON + 15 * MINUTE_MS);
            final List<Event> spikes = kinds(history, Kind.LATENCY_SPIKE);
            assertEquals(1, spikes.size(), "a streak of spiking minutes logs once");
            assertEquals(NOON + 13 * MINUTE_MS, spikes.getFirst().at());
            assertEquals(State.AMBER, spikes.getFirst().state());
            assertTrue(spikes.getFirst().text().contains("120 ms"), spikes.getFirst().text());
        }

        @Test
        @DisplayName("Una pérdida parcial de 5 % o más es una ráfaga; un minuto sin respuestas lo explica la caída")
        void lossBursts() {
            final BackgroundHistory history = recording();
            for (int second = 0; second < 19; second++) history.ping(HOST, reply(15), NOON + second * 1_000);
            history.ping(HOST, lost(), NOON + 20_000);
            history.ping(HOST, reply(15), NOON + MINUTE_MS);
            assertEquals(1, kinds(history, Kind.PACKET_LOSS).size());
            for (int second = 0; second < 5; second++) history.ping(HOST, lost(), NOON + 2 * MINUTE_MS + second * 1_000);
            history.ping(HOST, reply(15), NOON + 3 * MINUTE_MS);
            assertEquals(1, kinds(history, Kind.PACKET_LOSS).size());
        }

        @Test
        @DisplayName("Tres ecos perdidos son una caída de internet y la respuesta siguiente la cierra con su duración")
        void internetOutage() {
            final BackgroundHistory history = recording();
            history.ping(HOST, reply(15), NOON);
            history.ping(HOST, lost(), NOON + 5_000);
            history.ping(HOST, lost(), NOON + 10_000);
            assertTrue(kinds(history, Kind.INTERNET_LOST).isEmpty());
            history.ping(HOST, lost(), NOON + 15_000);
            history.ping(HOST, reply(15), NOON + 95_000);
            final Event lost = only(kinds(history, Kind.INTERNET_LOST));
            assertEquals(NOON + 5_000, lost.at(), "the outage starts at its first lost echo");
            assertEquals(State.BAD, lost.state());
            final Event restored = only(kinds(history, Kind.INTERNET_RESTORED));
            assertTrue(restored.text().contains("1 min 30 s"), restored.text());
        }

        @Test
        @DisplayName("Un nombre que no resuelve es falla de DNS, no caída de internet")
        void dnsFailure() {
            final BackgroundHistory history = recording();
            for (int attempt = 0; attempt < 4; attempt++)
                history.ping(HOST, new PingProbe.Result(null, -1, false, false), NOON + attempt * 5_000L);
            history.ping(HOST, reply(15), NOON + 30_000);
            assertEquals(1, kinds(history, Kind.DNS_FAILURE).size());
            assertEquals(1, kinds(history, Kind.DNS_RESTORED).size());
            assertTrue(kinds(history, Kind.INTERNET_LOST).isEmpty());
        }

        @Test
        @DisplayName("Dos fallos ARP seguidos dan la puerta de enlace por caída y una respuesta la restablece")
        void gatewayOutage() {
            final BackgroundHistory history = recording();
            final Ip gateway = Ip.parse("192.168.1.1");
            final Mac mac = Mac.parse("00:11:22:33:44:55");
            history.gateways(List.of(new LanMonitor.GatewayCheck(7, gateway, NOON, new Iphlp.NeighborResolution(true, mac, 0))));
            history.gateways(List.of(new LanMonitor.GatewayCheck(7, gateway, NOON + 5_000, new Iphlp.NeighborResolution(true, null, 1168))));
            assertTrue(kinds(history, Kind.GATEWAY_LOST).isEmpty());
            history.gateways(List.of(new LanMonitor.GatewayCheck(7, gateway, NOON + 10_000, new Iphlp.NeighborResolution(true, null, 1168))));
            history.gateways(List.of(new LanMonitor.GatewayCheck(7, gateway, NOON + 15_000, new Iphlp.NeighborResolution(true, mac, 0))));
            final Event lost = only(kinds(history, Kind.GATEWAY_LOST));
            assertTrue(lost.text().contains("192.168.1.1") && lost.text().contains("ARP"), lost.text());
            assertEquals(1, kinds(history, Kind.GATEWAY_RESTORED).size());
        }

        @Test
        @DisplayName("Los errores de Windows se sanean y la grabación deja marcas de inicio y fin")
        void windowsErrorsAndMarkers() {
            final BackgroundHistory history = recording();
            history.windows("Conflicto\u0007 de IP​ 192.168.1.20", NOON + 1_000);
            history.recording(false, NOON + 2_000);
            history.windows("ignorado", NOON + 3_000);
            final List<Event> events = history.window(0, Long.MAX_VALUE).events();
            assertEquals(List.of(Kind.SCANNER_STARTED, Kind.WINDOWS_ERROR, Kind.SCANNER_STOPPED), events.stream().map(Event::kind).toList());
            assertEquals("Conflicto de IP 192.168.1.20", events.get(1).text());
        }
    }

    @Nested
    @DisplayName("Cambios de ruta")
    class Routes {
        @Test
        @DisplayName("Detecta un salto distinto, saltos agregados y un nuevo último salto; los mudos no cuentan")
        void routeChanges() {
            final BackgroundHistory history = recording();
            history.trace("1.1.1.1", hops("192.168.1.1", "10.0.0.1", "100.64.0.1", "1.1.1.1"), NOON);
            history.trace("1.1.1.1", hops("192.168.1.1", null, "100.64.0.1", "1.1.1.1", null), NOON + 300_000);
            history.trace("1.1.1.1", hops("192.168.1.1", "10.0.0.1", "100.64.9.9", "1.1.1.1"), NOON + 600_000);
            history.trace("1.1.1.1", hops("192.168.1.1", "10.0.0.1", "100.64.9.9", "172.16.0.1", "1.1.1.1"), NOON + 900_000);
            history.trace("1.1.1.1", hops("192.168.1.1", "10.0.0.1", "100.64.9.9"), NOON + 1_200_000);
            history.trace("1.1.1.1", hops(null, null), NOON + 1_500_000);
            final List<Trace> traces = history.window(0, Long.MAX_VALUE).traces();
            assertEquals(5, traces.size(), "a trace without any reply is not stored");
            assertEquals("", traces.get(0).change(), "the first trace is the baseline");
            assertEquals("", traces.get(1).change(), "silent and trailing silent hops are not a route change");
            assertEquals(List.of("192.168.1.1", "", "100.64.0.1", "1.1.1.1"), traces.get(1).hops());
            assertEquals("el salto 3 pasó de 100.64.0.1 a 100.64.9.9", traces.get(2).change());
            assertTrue(traces.get(3).change().startsWith("se agregaron saltos (4 → 5)"), traces.get(3).change());
            assertTrue(traces.get(4).change().contains("nuevo último salto que responde: 100.64.9.9 (salto 3)"), traces.get(4).change());
            assertEquals(3, kinds(history, Kind.ROUTE_CHANGED).size());
            history.trace("9.9.9.9", hops("192.168.1.1", "9.9.9.9"), NOON + 1_800_000);
            assertEquals("", history.window(0, Long.MAX_VALUE).traces().getLast().change(), "another target starts a new baseline");
        }
    }

    @Nested
    @DisplayName("Persistencia")
    class Persistence {
        @Test
        @DisplayName("Lo grabado sobrevive a un reinicio con el mismo contenido")
        void roundTrip(@TempDir final Path folder) {
            final BackgroundHistory first = new BackgroundHistory(() -> folder);
            first.recording(true, NOON);
            first.ping(HOST, reply(12.5), NOON + 1_000);
            first.ping(HOST, reply(0.25), NOON + 2_000);
            first.ping(HOST, reply(30), NOON + MINUTE_MS + 1_000);
            first.trace("1.1.1.1", hops("192.168.1.1", null, "1.1.1.1"), NOON + 3_000);
            first.windows("Conflicto de IP", NOON + 4_000);
            final History before = first.window(NOON, NOON + MINUTE_MS);
            first.close();
            assertTrue(Files.isRegularFile(folder.resolve(LocalDate.now(ZONE) + ".jsonl")));
            assertFalse(Files.exists(folder.resolve(LocalDate.now(ZONE) + ".jsonl.new")));
            final BackgroundHistory second = new BackgroundHistory(() -> folder);
            final History after = second.window(NOON, NOON + MINUTE_MS);
            assertEquals(before.buckets(), after.buckets());
            assertEquals(before.traces(), after.traces());
            // LA MARCA DE CIERRE LLEVA LA HORA REAL Y PUEDE CAER EN ESTE MINUTO
            assertEquals(before.events(), after.events().stream().filter(event -> event.kind() != Kind.SCANNER_STOPPED).toList());
            assertEquals(6.375, after.buckets().getFirst().avg());
            assertEquals(2, second.window(NOON, NOON + 2 * MINUTE_MS).buckets().size(), "close stores the minute in progress");
            assertTrue(second.window(0, Long.MAX_VALUE).events().stream().anyMatch(event -> event.kind() == Kind.SCANNER_STOPPED));
            second.close();
        }

        @Test
        @DisplayName("Las líneas dañadas o de otro día se descartan y el archivo se reescribe limpio")
        void corruptLinesAreSkipped(@TempDir final Path folder) throws Exception {
            final Path file = folder.resolve(LocalDate.now(ZONE) + ".jsonl");
            Files.writeString(file, String.join("\n",
                    "{\"b\":" + NOON + ",\"s\":4,\"l\":1,\"mn\":10000,\"av\":12000,\"mx\":15000}",
                    "{\"b\":" + (NOON + 1) + ",\"s\":4,\"l\":1,\"mn\":10000,\"av\":12000,\"mx\":15000}",
                    "{\"b\":" + NOON + ",\"s\":2,\"l\":3,\"mn\":1,\"av\":1,\"mx\":1}",
                    "{\"e\":" + (NOON + 5) + ",\"k\":\"ROUTE_CHANGED\",\"st\":\"AMBER\",\"x\":\"ruta\"}",
                    "{\"e\":" + (NOON + 6) + ",\"k\":\"NOT_A_KIND\",\"st\":\"AMBER\",\"x\":\"x\"}",
                    "{\"e\":" + (NOON - 86_400_000L) + ",\"k\":\"ROUTE_CHANGED\",\"st\":\"AMBER\",\"x\":\"ayer\"}",
                    "{\"r\":" + (NOON + 7) + ",\"h\":\"1.1.1.1\",\"p\":[\"192.168.1.1\",\"\",\"1.1.1.1\"],\"c\":\"\"}",
                    "{\"r\":" + (NOON + 8) + ",\"h\":\"1.1.1.1\",\"p\":[\"not an ip\"],\"c\":\"\"}",
                    "{\"b\":\"text\"}",
                    "not json at all",
                    "{\"truncated\":"), StandardCharsets.UTF_8);
            final BackgroundHistory history = new BackgroundHistory(() -> folder);
            final History loaded = history.window(0, Long.MAX_VALUE);
            assertEquals(1, loaded.buckets().size());
            assertEquals(12, loaded.buckets().getFirst().avg());
            assertEquals(List.of("ruta"), loaded.events().stream().map(Event::text).toList());
            assertEquals(List.of("192.168.1.1", "", "1.1.1.1"), only(loaded.traces()).hops());
            history.recording(true, NOON + 10);
            history.close();
            final List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            assertEquals(5, lines.size(), String.join("\n", lines));
            assertTrue(lines.stream().noneMatch(line -> line.contains("not") || line.contains("truncated") || line.contains("ayer")));
        }

        @Test
        @DisplayName("Un día con tormenta de eventos conserva en memoria solo los más recientes, también al cargar")
        void eachDayIsCappedInMemory(@TempDir final Path folder) throws Exception {
            final BackgroundHistory live = recording();
            for (int i = 0; i < BackgroundHistory.MAX_EVENTS_PER_DAY + 50; i++) live.windows("evento " + i, NOON + i);
            final List<Event> kept = kinds(live, Kind.WINDOWS_ERROR);
            assertEquals(BackgroundHistory.MAX_EVENTS_PER_DAY, kept.size(), "the start mark was the oldest and left first");
            assertEquals("evento " + (BackgroundHistory.MAX_EVENTS_PER_DAY + 49), kept.getLast().text());
            assertTrue(kept.stream().noneMatch(event -> event.text().equals("evento 0")), "the oldest leave first");
            // UN ARCHIVO ESCRITO SIN TOPE SE CARGA CON EL TOPE, Y LAS RUTAS IGUALES COMPARTEN LA MISMA LISTA
            final StringBuilder lines = new StringBuilder();
            for (int i = 0; i < BackgroundHistory.MAX_EVENTS_PER_DAY + 10; i++)
                lines.append("{\"e\":").append(NOON + i).append(",\"k\":\"WINDOWS_ERROR\",\"st\":\"AMBER\",\"x\":\"x").append(i).append("\"}\n");
            for (int i = 0; i < 3; i++)
                lines.append("{\"r\":").append(NOON + 10_000 + i).append(",\"h\":\"1.1.1.1\",\"p\":[\"192.168.1.1\",\"1.1.1.1\"],\"c\":\"\"}\n");
            Files.writeString(folder.resolve(LocalDate.now(ZONE) + ".jsonl"), lines, StandardCharsets.UTF_8);
            final History loaded = new BackgroundHistory(() -> folder).window(0, Long.MAX_VALUE);
            assertEquals(BackgroundHistory.MAX_EVENTS_PER_DAY, loaded.events().size());
            assertEquals("x" + (BackgroundHistory.MAX_EVENTS_PER_DAY + 9), loaded.events().getLast().text());
            assertSame(loaded.traces().get(0).hops(), loaded.traces().get(2).hops(), "equal routes share one list after loading");
        }

        @Test
        @DisplayName("Solo se conservan catorce días en memoria y en disco")
        void retention(@TempDir final Path folder) throws Exception {
            final LocalDate today = LocalDate.now(ZONE);
            final Path old = folder.resolve(today.minusDays(BackgroundHistory.RETENTION_DAYS) + ".jsonl");
            final Path recent = folder.resolve(today.minusDays(BackgroundHistory.RETENTION_DAYS - 1) + ".jsonl");
            final Path stale = folder.resolve(today.minusDays(2) + ".jsonl.new");
            for (final Path file: List.of(old, recent)) {
                final long at = LocalDate.parse(file.getFileName().toString().substring(0, 10)).atTime(9, 0).atZone(ZONE).toInstant().toEpochMilli();
                Files.writeString(file, "{\"e\":" + at + ",\"k\":\"WINDOWS_ERROR\",\"st\":\"AMBER\",\"x\":\"" + file.getFileName() + "\"}\n");
            }
            Files.writeString(stale, "partial");
            final BackgroundHistory history = new BackgroundHistory(() -> folder);
            history.recording(true, NOON);
            final List<String> texts = history.window(0, Long.MAX_VALUE).events().stream().map(Event::text).toList();
            assertTrue(texts.contains(recent.getFileName().toString()));
            assertFalse(texts.contains(old.getFileName().toString()));
            history.close();
            assertFalse(Files.exists(old));
            assertFalse(Files.exists(stale));
            assertTrue(Files.exists(recent));
            assertTrue(Files.exists(folder.resolve(today + ".jsonl")));
        }
    }

    // UTILITY

    private static BackgroundHistory recording() {
        final BackgroundHistory history = new BackgroundHistory(null);
        history.recording(true, NOON - 1);
        return history;
    }

    private static PingProbe.Result reply(final double rtt) {
        return new PingProbe.Result(Ip.parse("93.184.216.34"), rtt, true, true);
    }

    private static PingProbe.Result lost() {
        return new PingProbe.Result(Ip.parse("93.184.216.34"), -1, true, true);
    }

    private static List<Hop> hops(final String... addresses) {
        final List<Hop> hops = new ArrayList<>();
        for (int index = 0; index < addresses.length; index++)
            hops.add(addresses[index] == null ? new Hop(index + 1, null, "", List.of(-1.0, -1.0, -1.0))
                    : new Hop(index + 1, Ip.parse(addresses[index]), "", List.of(1.0, 1.0, 1.0)));
        return hops;
    }

    private static List<Event> kinds(final BackgroundHistory history, final Kind kind) {
        return history.window(0, Long.MAX_VALUE).events().stream().filter(event -> event.kind() == kind).toList();
    }

    private static <T> T only(final List<T> values) {
        assertEquals(1, values.size(), values.toString());
        return values.getFirst();
    }
}
