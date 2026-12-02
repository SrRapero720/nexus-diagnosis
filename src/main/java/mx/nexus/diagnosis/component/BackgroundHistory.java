package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.data.History;
import mx.nexus.diagnosis.data.History.Bucket;
import mx.nexus.diagnosis.data.History.Event;
import mx.nexus.diagnosis.data.History.Kind;
import mx.nexus.diagnosis.data.History.Trace;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.function.ToLongFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.WRITE;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Historial del escáner persistente: agrupa el ping por minuto, detecta caídas, picos, pérdidas y cambios de red o de
 * ruta, y lo guarda como un JSONL por día que conserva catorce días.
 */
public final class BackgroundHistory implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(BackgroundHistory.class.getSimpleName());
    // RETENCION Y TOPES
    /** Días que se conservan en disco y en memoria, el de hoy incluido. */
    public static final int RETENTION_DAYS = 14;
    // UN DIA REAL OCUPA UNOS 300 KB: LO QUE PASE DE ESTE TOPE SE DESCARTA CON UN AVISO
    static final long LIMIT_BYTES = 4L * 1024 * 1024;
    // TOPE EN MEMORIA POR DIA, COMO EL DEL DISCO: UN ENLACE QUE PARPADEA TODO EL DIA NO LLENA EL HEAP. AL PASARLO SALE EL MAS
    // VIEJO DE ESE DIA. LOS MINUTOS YA TIENEN TOPE NATURAL (1440) Y LAS TRAZAS AUTOMATICAS CORREN COMO MUCHO UNA POR MINUTO
    static final int MAX_EVENTS_PER_DAY = 2_000, MAX_TRACES_PER_DAY = 1_500;
    private static final int TEXT_LIMIT = 300, HOP_LIMIT = 255, HOST_LIMIT = 255;
    private static final long MINUTE_MS = 60_000, HOUR_MS = 3_600_000, LOAD_WAIT_MS = 3_000, CLOSE_WAIT_MS = 1_000;
    // REGLAS DE DETECCION: MINUTOS CON RESPUESTA QUE EXIGE LA MEDIANA, PICO (x2 Y +50 ms), PERDIDA (5 %) Y RACHAS
    private static final int BASELINE_MINUTES = 10, INTERNET_FAILURES = 3, DNS_FAILURES = 2, GATEWAY_FAILURES = 2;
    private static final double SPIKE_FACTOR = 2, SPIKE_MIN_MS = 50, LOSS_PCT = 5;
    private static final Pattern FILE = Pattern.compile("(\\d{4}-\\d{2}-\\d{2})\\.jsonl");

    private record Line(long at, String text) {}
    // REGISTROS EN MEMORIA DE UN DIA, COPIADOS BAJO EL CANDADO PARA ESCRIBIRLOS FUERA DE EL
    private record Day(List<Bucket> buckets, List<Event> events, List<Trace> traces) {}

    private final Supplier<Path> directory;
    private final ZoneId zone = ZoneId.systemDefault();
    private final ExecutorService writer;
    private final CountDownLatch loaded = new CountDownLatch(1);
    private final List<Bucket> buckets = new ArrayList<>();
    private final List<Event> events = new ArrayList<>();
    private final List<Trace> traces = new ArrayList<>();
    private final List<Line> pending = new ArrayList<>();
    private boolean recording, closed, loadQueued, flushQueued, capWarned;
    private LocalDate memoryDay;
    // MINUTO EN CURSO
    private long minute = -1;
    private int sent, lost, received;
    private double sum, min, max;
    private boolean spiking, lossy;
    // SEÑALES CON ESTADO: CAIDAS, DNS, PUERTAS DE ENLACE Y CONEXION ACTIVA
    private String pingHost = "";
    private int failures, unresolved;
    private long failingSince;
    private boolean internetDown, dnsDown;
    private final Map<String, Integer> gatewayMisses = new HashMap<>();
    private final Set<String> gatewaysDown = new HashSet<>();
    private boolean networkKnown, networkDown;
    private String networkGuid = "", networkName = "", networkIp = "", networkGateway = "";
    // SOLO EL HILO DE ESCRITURA TOCA EL ARCHIVO ABIERTO DEL DIA
    private FileChannel channel;
    private LocalDate openDay;
    private long written;
    private boolean writeWarned, fullWarned;

    /** Crea el historial. Sin carpeta ({@code null}) solo vive en memoria y la carpeta se resuelve al leer o escribir. */
    public BackgroundHistory(Supplier<Path> directory) {
        this.directory = directory;
        this.writer = directory == null ? null : Threads.pool("nexus-history", 1);
        if (directory == null) this.loaded.countDown();
    }

    /** Inicia o detiene la grabación y deja una marca de cada transición. */
    public synchronized void recording(final boolean on, final long at) {
        if (this.closed || on == this.recording) return;
        if (on) {
            ensureLoad();
            this.recording = true;
            event(at, Kind.SCANNER_STARTED, State.NEUTRAL, "Inició el escáner persistente");
            return;
        }
        finish();
        event(at, Kind.SCANNER_STOPPED, State.NEUTRAL, "Se detuvo el escáner persistente");
        this.recording = false;
        this.pingHost = this.networkGuid = this.networkName = this.networkIp = this.networkGateway = "";
        this.failures = this.unresolved = 0;
        this.internetDown = this.dnsDown = this.networkKnown = this.networkDown = this.spiking = this.lossy = false;
        this.gatewayMisses.clear();
        this.gatewaysDown.clear();
    }

    /** Indica si el historial está grabando. */
    public synchronized boolean recording() {
        return this.recording;
    }

    /** Registra un eco al destino configurado: lo suma a su minuto y sigue las caídas de internet y de DNS. */
    public synchronized void ping(final String host, final PingProbe.Result result, final long at) {
        if (!this.recording || this.closed || host == null || result == null) return;
        // SIN MOTOR ICMP NO HUBO MEDICION
        if (result.address() != null && !result.icmp()) return;
        if (!host.equals(this.pingHost)) {
            this.pingHost = host;
            this.failures = this.unresolved = 0;
            this.internetDown = this.dnsDown = false;
        }
        final long slot = at - Math.floorMod(at, MINUTE_MS);
        if (slot != this.minute) {
            finish();
            this.minute = slot;
            this.sent = this.lost = this.received = 0;
            this.sum = this.max = 0;
            this.min = Double.MAX_VALUE;
        }
        this.sent++;
        // UN NOMBRE QUE NO RESUELVE ES FALLA DE DNS, NO CAIDA DE INTERNET
        if (result.address() == null && Ip.parse(host) == null) {
            this.lost++;
            if (++this.unresolved >= DNS_FAILURES && !this.dnsDown) {
                this.dnsDown = true;
                event(at, Kind.DNS_FAILURE, State.BAD, "No se pudo resolver " + host + " por DNS");
            }
            return;
        }
        this.unresolved = 0;
        if (this.dnsDown) {
            this.dnsDown = false;
            event(at, Kind.DNS_RESTORED, State.GOOD, "El DNS vuelve a resolver " + host);
        }
        final double rtt = result.rtt();
        if (rtt < 0) {
            this.lost++;
            if (this.failures++ == 0) this.failingSince = at;
            if (this.failures >= INTERNET_FAILURES && !this.internetDown) {
                this.internetDown = true;
                event(this.failingSince, Kind.INTERNET_LOST, State.BAD, "Sin respuesta de " + host + ": posible caída de internet");
            }
            return;
        }
        this.received++;
        this.sum += rtt;
        this.min = Math.min(this.min, rtt);
        this.max = Math.max(this.max, rtt);
        if (this.internetDown) {
            this.internetDown = false;
            event(at, Kind.INTERNET_RESTORED, State.GOOD, "Internet restablecido tras " + EventLog.duration(at - this.failingSince));
        }
        this.failures = 0;
    }

    /** Sigue cada puerta de enlace comprobada: dos fallos ARP/NDP seguidos la dan por caída. */
    public synchronized void gateways(final List<LanMonitor.GatewayCheck> checks) {
        if (!this.recording || this.closed || checks == null) return;
        final Set<String> seen = new HashSet<>();
        for (final LanMonitor.GatewayCheck check: checks) {
            final Iphlp.NeighborResolution resolution = check.resolution();
            if (check.gateway() == null || resolution == null || !resolution.checked()) continue;
            final String key = check.gateway().text();
            seen.add(key);
            if (resolution.code() == 0 && resolution.mac() != null) {
                this.gatewayMisses.remove(key);
                if (this.gatewaysDown.remove(key))
                    event(check.at(), Kind.GATEWAY_RESTORED, State.GOOD, "La puerta de enlace " + key + " responde de nuevo");
            } else if (this.gatewayMisses.merge(key, 1, Integer::sum) >= GATEWAY_FAILURES && this.gatewaysDown.add(key))
                event(check.at(), Kind.GATEWAY_LOST, State.BAD, "La puerta de enlace " + key + " no responde por "
                        + (check.gateway().v6() ? "NDP" : "ARP"));
        }
        // UNA PUERTA QUE YA NO SE COMPRUEBA (ADAPTADOR DESCONECTADO) SALE SIN EVENTO: LO EXPLICA EL CAMBIO DE RED
        this.gatewayMisses.keySet().retainAll(seen);
        this.gatewaysDown.retainAll(seen);
    }

    /** Compara la conexión efectiva con la anterior y anota pérdida, cambio de adaptador, de IP o de puerta de enlace. */
    public synchronized void network(final Adapter.Snapshot snapshot, final List<Iphlp.IfStats> stats, final long at) {
        if (!this.recording || this.closed || snapshot == null) return;
        Adapter effective = AdapterFacts.effective(snapshot, stats, false);
        if (effective == null) effective = AdapterFacts.effective(snapshot, stats, true);
        if (effective == null) {
            if (this.networkKnown && !this.networkDown)
                event(at, Kind.NETWORK_LOST, State.BAD, "Sin conexión de red" + (this.networkName.isEmpty() ? "" : " por " + this.networkName));
            this.networkKnown = this.networkDown = true;
            return;
        }
        final String ip = effective.unicastV4().stream().map(AssignedIp::ip).map(Ip::text).sorted().collect(Collectors.joining(", "));
        final String gateway = effective.gatewayV4() != null ? effective.gatewayV4().text()
                : effective.gatewayV6() != null ? effective.gatewayV6().text() : "";
        if (this.networkKnown) {
            if (this.networkDown) event(at, Kind.NETWORK_RESTORED, State.GOOD, "Conexión de red restablecida por " + effective.friendly());
            if (!effective.guid().equalsIgnoreCase(this.networkGuid)) {
                if (!this.networkGuid.isEmpty())
                    event(at, Kind.ADAPTER_CHANGED, State.AMBER, "Cambió la conexión activa: " + this.networkName + " → " + effective.friendly());
            } else {
                if (!ip.equals(this.networkIp))
                    event(at, Kind.IP_CHANGED, State.AMBER, "Cambió la IP de " + effective.friendly() + ": "
                            + Text.dash(this.networkIp) + " → " + Text.dash(ip));
                if (!gateway.equals(this.networkGateway))
                    event(at, Kind.GATEWAY_CHANGED, State.AMBER, "Cambió la puerta de enlace: " + Text.dash(this.networkGateway)
                            + " → " + Text.dash(gateway));
            }
        }
        this.networkKnown = true;
        this.networkDown = false;
        this.networkGuid = effective.guid();
        this.networkName = effective.friendly();
        this.networkIp = ip;
        this.networkGateway = gateway;
    }

    /** Guarda una traza completa y anota un cambio de ruta si difiere de la anterior al mismo destino. */
    public synchronized void trace(final String target, final List<Hop> hops, final long at) {
        if (!this.recording || this.closed || target == null || hops == null) return;
        final List<String> path = new ArrayList<>();
        int last = -1;
        for (final Hop hop: hops) {
            path.add(hop.ok() ? hop.ip().text() : "");
            if (hop.ok()) last = path.size() - 1;
        }
        // SIN NINGUN SALTO QUE RESPONDA NO HAY RUTA QUE COMPARAR NI GUARDAR
        if (last < 0) return;
        List<String> trimmed = List.copyOf(path.subList(0, Math.min(last + 1, HOP_LIMIT)));
        final Trace previous = this.traces.isEmpty() ? null : this.traces.getLast();
        final boolean comparable = previous != null && previous.target().equals(target);
        final String change = comparable ? routeChange(previous.hops(), trimmed) : "";
        // RUTAS IGUALES COMPARTEN LA MISMA LISTA EN MEMORIA
        if (comparable && previous.hops().equals(trimmed)) trimmed = previous.hops();
        final Trace snapshot = new Trace(at, target, trimmed, change);
        insert(this.traces, snapshot, Trace::at, MAX_TRACES_PER_DAY);
        final Map<String, Object> line = new LinkedHashMap<>();
        line.put("r", at);
        line.put("h", target);
        line.put("p", trimmed);
        line.put("c", change);
        queue(at, Json.write(line));
        if (!change.isEmpty()) event(at, Kind.ROUTE_CHANGED, State.AMBER, "Cambió la ruta hacia " + target + ": " + change);
    }

    /** Anota un error de red que Windows registró (por ejemplo un conflicto de IP). */
    public synchronized void windows(final String text, final long at) {
        if (!this.recording || this.closed || text == null || text.isBlank()) return;
        event(at, Kind.WINDOWS_ERROR, State.AMBER, text);
    }

    /**
     * Devuelve los minutos, eventos y trazas desde {@code from} hasta antes de {@code to}, con el minuto en curso como provisional.
     * La primera consulta espera a que termine la carga del disco.
     */
    public History window(final long from, final long to) {
        awaitLoad();
        synchronized (this) {
            final List<Bucket> range = new ArrayList<>();
            for (final Bucket bucket: this.buckets) if (bucket.minute() >= from && bucket.minute() < to) range.add(bucket);
            final Bucket current = current();
            if (current != null && current.minute() >= from && current.minute() < to) range.add(current);
            final List<Event> happened = new ArrayList<>();
            for (final Event event: this.events) if (event.at() >= from && event.at() < to) happened.add(event);
            final List<Trace> traced = new ArrayList<>();
            for (final Trace trace: this.traces) if (trace.at() >= from && trace.at() < to) traced.add(trace);
            return new History(from, to, range, happened, traced);
        }
    }

    /** Devuelve el intervalo con datos guardados, minuto en curso incluido. */
    public History.Span span() {
        awaitLoad();
        synchronized (this) {
            long first = Long.MAX_VALUE, last = Long.MIN_VALUE;
            final Bucket current = current();
            if (!this.buckets.isEmpty()) {
                first = this.buckets.getFirst().minute();
                last = this.buckets.getLast().minute() + MINUTE_MS;
            }
            if (current != null) {
                first = Math.min(first, current.minute());
                last = Math.max(last, current.minute() + MINUTE_MS);
            }
            if (!this.events.isEmpty()) {
                first = Math.min(first, this.events.getFirst().at());
                last = Math.max(last, this.events.getLast().at());
            }
            if (!this.traces.isEmpty()) {
                first = Math.min(first, this.traces.getFirst().at());
                last = Math.max(last, this.traces.getLast().at());
            }
            return first == Long.MAX_VALUE ? new History.Span(0, 0) : new History.Span(first, last);
        }
    }

    /** Cierra el minuto en curso, marca la detención y espera acotado a que se escriba. */
    @Override
    public void close() {
        synchronized (this) {
            if (this.closed) return;
            recording(false, System.currentTimeMillis());
            this.closed = true;
        }
        if (this.writer == null) return;
        try {
            this.writer.execute(this::closeChannel);
            this.writer.shutdown();
            if (!this.writer.awaitTermination(CLOSE_WAIT_MS, TimeUnit.MILLISECONDS))
                LOGGER.warn(IT, "Background history still writing after {} ms", CLOSE_WAIT_MS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException rejected) {
            LOGGER.debug(IT, "Background history writer already stopped", rejected);
        }
    }

    // CIERRA EL MINUTO EN CURSO: LO GUARDA Y JUZGA PICO Y PERDIDA FRENTE A LA MEDIANA DE LA HORA ANTERIOR
    private void finish() {
        final Bucket bucket = current();
        this.minute = -1;
        if (bucket == null) return;
        final List<Double> previous = new ArrayList<>();
        for (int index = this.buckets.size() - 1; index >= 0; index--) {
            final Bucket candidate = this.buckets.get(index);
            if (candidate.minute() < bucket.minute() - HOUR_MS) break;
            if (candidate.minute() < bucket.minute() && candidate.avg() >= 0) previous.add(candidate.avg());
        }
        insert(this.buckets, bucket, Bucket::minute, Integer.MAX_VALUE);
        final Map<String, Object> line = new LinkedHashMap<>();
        line.put("b", bucket.minute());
        line.put("s", bucket.sent());
        line.put("l", bucket.lost());
        line.put("mn", micros(bucket.min()));
        line.put("av", micros(bucket.avg()));
        line.put("mx", micros(bucket.max()));
        queue(bucket.minute(), Json.write(line));
        boolean spike = false;
        if (bucket.avg() >= 0 && previous.size() >= BASELINE_MINUTES) {
            previous.sort(Double::compare);
            final int middle = previous.size() / 2;
            final double median = previous.size() % 2 == 1 ? previous.get(middle) : (previous.get(middle - 1) + previous.get(middle)) / 2;
            spike = bucket.avg() > SPIKE_FACTOR * median && bucket.avg() - median >= SPIKE_MIN_MS;
            if (spike && !this.spiking)
                event(bucket.minute(), Kind.LATENCY_SPIKE, State.AMBER, "Pico de latencia: " + Text.ms(bucket.avg())
                        + " de promedio en un minuto, mediana de la hora previa " + Text.ms(median));
        }
        this.spiking = spike;
        // UN MINUTO PERDIDO POR COMPLETO O DENTRO DE UNA CAIDA YA LO EXPLICA EL EVENTO DE INTERNET
        final boolean burst = bucket.lost() > 0 && bucket.lost() < bucket.sent() && bucket.loss() >= LOSS_PCT && !this.internetDown;
        if (burst && !this.lossy)
            event(bucket.minute(), Kind.PACKET_LOSS, State.AMBER, "Pérdida de paquetes: " + bucket.lost() + " de " + bucket.sent()
                    + " pings (" + Math.round(bucket.loss()) + " %) en un minuto");
        this.lossy = burst;
    }

    // MINUTO EN CURSO COMO CUBETA PROVISIONAL, O null SI AUN NO TIENE ECOS
    private Bucket current() {
        if (this.minute < 0 || this.sent == 0) return null;
        return this.received == 0 ? new Bucket(this.minute, this.sent, this.lost, -1, -1, -1)
                : new Bucket(this.minute, this.sent, this.lost, this.min, this.sum / this.received, this.max);
    }

    private void event(final long at, final Kind kind, final State state, final String text) {
        final Event event = new Event(at, kind, state, Text.clean(text, TEXT_LIMIT));
        insert(this.events, event, Event::at, MAX_EVENTS_PER_DAY);
        final Map<String, Object> line = new LinkedHashMap<>();
        line.put("e", at);
        line.put("k", kind.name());
        line.put("st", state.name());
        line.put("x", event.text());
        queue(at, Json.write(line));
    }

    // INSERTA EN ORDEN DE TIEMPO, CASI SIEMPRE AL FINAL SALVO EVENTOS FECHADOS AL INICIO DE UNA RACHA. MAS DE cap REGISTROS
    // EN EL MISMO DIA SACAN AL MAS VIEJO DE ESE DIA (LA LISTA ESTA ORDENADA: EL DIA ES UN TRAMO CONTIGUO JUNTO A index)
    private <T> void insert(final List<T> list, final T value, final ToLongFunction<T> time, final int cap) {
        int index = list.size();
        while (index > 0 && time.applyAsLong(list.get(index - 1)) > time.applyAsLong(value)) index--;
        list.add(index, value);
        final LocalDate day = day(time.applyAsLong(value));
        if (cap < Integer.MAX_VALUE) {
            final long from = start(day), to = start(day.plusDays(1));
            int first = index, last = index;
            while (first > 0 && last - first < cap && time.applyAsLong(list.get(first - 1)) >= from) first--;
            while (last + 1 < list.size() && last - first < cap && time.applyAsLong(list.get(last + 1)) < to) last++;
            if (last - first >= cap) {
                list.remove(first);
                if (!this.capWarned) LOGGER.warn(IT, "Background history keeps at most {} records of a kind per day, the oldest are dropped", cap);
                this.capWarned = true;
            }
        }
        // AL CAMBIAR DE DIA SE DESCARTA DE MEMORIA LO QUE YA SALIO DE LA RETENCION
        if (day.equals(this.memoryDay)) return;
        this.memoryDay = day;
        final long oldest = start(day.minusDays(RETENTION_DAYS - 1));
        this.buckets.removeIf(bucket -> bucket.minute() < oldest);
        this.events.removeIf(event -> event.at() < oldest);
        this.traces.removeIf(trace -> trace.at() < oldest);
    }

    // ENCOLA LA LINEA Y PROGRAMA UNA SOLA ESCRITURA PENDIENTE EN EL HILO DEL HISTORIAL
    private void queue(final long at, final String text) {
        if (this.writer == null || this.closed) return;
        this.pending.add(new Line(at, text));
        if (this.flushQueued) return;
        this.flushQueued = true;
        try {
            this.writer.execute(this::flush);
        } catch (RuntimeException rejected) {
            this.flushQueued = false;
        }
    }

    private void ensureLoad() {
        if (this.writer == null || this.loadQueued) return;
        this.loadQueued = true;
        this.writer.execute(this::load);
    }

    private void awaitLoad() {
        synchronized (this) {
            ensureLoad();
        }
        try {
            if (!this.loaded.await(LOAD_WAIT_MS, TimeUnit.MILLISECONDS)) LOGGER.warn(IT, "Background history is still loading");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    // HILO DEL HISTORIAL: LEE LOS ARCHIVOS VIGENTES, VALIDA CADA LINEA Y DESCARTA LAS DAÑADAS. CADA LINEA SE DECODIFICA SOLA
    // (NUNCA EL ARCHIVO ENTERO COMO TEXTO), LAS IP Y LAS RUTAS IGUALES SE COMPARTEN Y CADA DIA RESPETA LOS TOPES EN MEMORIA
    private void load() {
        final List<Bucket> loadedBuckets = new ArrayList<>();
        final List<Event> loadedEvents = new ArrayList<>();
        final List<Trace> loadedTraces = new ArrayList<>();
        final Map<Object, Object> shared = new HashMap<>();
        int corrupt = 0;
        try {
            final Path folder = this.directory.get();
            final LocalDate oldest = LocalDate.now(this.zone).minusDays(RETENTION_DAYS - 1);
            try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "*.jsonl")) {
                for (final Path file: files) {
                    final Matcher name = FILE.matcher(file.getFileName().toString());
                    if (!name.matches() || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) continue;
                    final LocalDate day;
                    try {
                        day = LocalDate.parse(name.group(1));
                    } catch (DateTimeParseException invalid) {
                        continue;
                    }
                    if (day.isBefore(oldest)) continue;
                    final long from = start(day), to = start(day.plusDays(1));
                    final byte[] data;
                    try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                        data = in.readNBytes((int) LIMIT_BYTES);
                    }
                    final List<Event> dayEvents = new ArrayList<>();
                    final List<Trace> dayTraces = new ArrayList<>();
                    for (int start = 0, end; start < data.length; start = end + 1) {
                        end = start;
                        while (end < data.length && data[end] != '\n') end++;
                        final String text = new String(data, start, end - start, StandardCharsets.UTF_8).strip();
                        if (!text.isEmpty() && !parse(text, from, to, loadedBuckets, dayEvents, dayTraces, shared)) corrupt++;
                    }
                    // UN ARCHIVO DE UN DIA CON TORMENTA CONSERVA LO MAS RECIENTE, IGUAL QUE EL TOPE AL GRABAR
                    dayEvents.sort(Comparator.comparingLong(Event::at));
                    dayTraces.sort(Comparator.comparingLong(Trace::at));
                    loadedEvents.addAll(dayEvents.subList(Math.max(0, dayEvents.size() - MAX_EVENTS_PER_DAY), dayEvents.size()));
                    loadedTraces.addAll(dayTraces.subList(Math.max(0, dayTraces.size() - MAX_TRACES_PER_DAY), dayTraces.size()));
                }
            }
        } catch (IOException | RuntimeException failure) {
            LOGGER.warn(IT, "Background history could not be read; it starts empty: {}", failure.getMessage());
        }
        synchronized (this) {
            this.buckets.addAll(loadedBuckets);
            this.events.addAll(loadedEvents);
            this.traces.addAll(loadedTraces);
            this.buckets.sort(Comparator.comparingLong(Bucket::minute));
            this.events.sort(Comparator.comparingLong(Event::at));
            this.traces.sort(Comparator.comparingLong(Trace::at));
        }
        this.loaded.countDown();
        if (corrupt > 0) LOGGER.warn(IT, "Background history skipped {} corrupt lines", corrupt);
        LOGGER.info(IT, "Background history loaded: {} minutes, {} events, {} traces", loadedBuckets.size(), loadedEvents.size(),
                loadedTraces.size());
    }

    // UNA LINEA VALIDA DEL DIA VA A SU LISTA Y CUALQUIER CAMPO FUERA DE FORMA LA DESCARTA. shared DEVUELVE LA MISMA INSTANCIA
    // PARA CADA IP Y CADA RUTA REPETIDAS: MILES DE TRAZAS AL MISMO DESTINO OCUPAN LO DE UNA
    @SuppressWarnings("unchecked")
    private static boolean parse(final String text, final long from, final long to, final List<Bucket> buckets, final List<Event> events,
                         final List<Trace> traces, final Map<Object, Object> shared) {
        final Map<String, Object> line = Json.object(text);
        if (line == null) return false;
        if (line.get("b") instanceof Long at && line.get("s") instanceof Long sent && line.get("l") instanceof Long lost
                && line.get("mn") instanceof Long low && line.get("av") instanceof Long average && line.get("mx") instanceof Long high) {
            if (at < from || at >= to || Math.floorMod(at, MINUTE_MS) != 0 || sent < 1 || sent > 100_000 || lost < 0 || lost > sent) return false;
            for (final long value: new long[]{low, average, high}) if (value < -1 || value > 600_000_000L) return false;
            buckets.add(new Bucket(at, (int) (long) sent, (int) (long) lost, millis(low), millis(average), millis(high)));
            return true;
        }
        if (line.get("e") instanceof Long at && line.get("k") instanceof String kind && line.get("st") instanceof String state
                && line.get("x") instanceof String message) {
            if (at < from || at >= to) return false;
            try {
                events.add(new Event(at, Kind.valueOf(kind), State.valueOf(state), Text.clean(message, TEXT_LIMIT)));
                return true;
            } catch (IllegalArgumentException unknown) {
                return false;
            }
        }
        if (line.get("r") instanceof Long at && line.get("h") instanceof String target && line.get("p") instanceof List<?> hops
                && line.get("c") instanceof String change) {
            if (at < from || at >= to || target.isBlank() || target.length() > HOST_LIMIT || hops.isEmpty() || hops.size() > HOP_LIMIT)
                return false;
            final List<String> path = new ArrayList<>(hops.size());
            for (final Object hop: hops) {
                if (!(hop instanceof String address)) return false;
                final Ip ip = address.isEmpty() ? null : Ip.parse(address);
                if (!address.isEmpty() && ip == null) return false;
                path.add((String) shared.computeIfAbsent(ip == null ? "" : ip.text(), same -> same));
            }
            final List<String> route = (List<String>) shared.computeIfAbsent(List.copyOf(path), same -> same);
            traces.add(new Trace(at, Text.clean(target, HOST_LIMIT), route, Text.clean(change, TEXT_LIMIT)));
            return true;
        }
        return false;
    }

    // HILO DEL HISTORIAL: VUELCA LO PENDIENTE. UN DIA NUEVO SE REESCRIBE COMPLETO DESDE MEMORIA EN UN ARCHIVO PROPIO
    private void flush() {
        final List<Line> lines;
        final Map<LocalDate, Day> rewrites = new LinkedHashMap<>();
        synchronized (this) {
            this.flushQueued = false;
            lines = List.copyOf(this.pending);
            this.pending.clear();
            // BAJO EL CANDADO SOLO SE COPIAN LAS REFERENCIAS DEL DIA: EL JSON SE ARMA FUERA, SIN FRENAR AL PING NI A LA RED
            for (final Line line: lines) {
                final LocalDate day = day(line.at());
                if (day.equals(this.openDay) || rewrites.containsKey(day)) continue;
                final long from = start(day), to = start(day.plusDays(1));
                rewrites.put(day, new Day(this.buckets.stream().filter(bucket -> bucket.minute() >= from && bucket.minute() < to).toList(),
                        this.events.stream().filter(event -> event.at() >= from && event.at() < to).toList(),
                        this.traces.stream().filter(trace -> trace.at() >= from && trace.at() < to).toList()));
            }
        }
        // PRIMERO SE AGREGA AL DIA ABIERTO Y DESPUES SE REESCRIBE CADA DIA NUEVO, QUE YA INCLUYE SUS LINEAS
        final LocalDate today = this.openDay;
        for (final Line line: lines) if (today != null && today.equals(day(line.at())) && today.equals(this.openDay)) append(line.text());
        for (final Map.Entry<LocalDate, Day> rewrite: rewrites.entrySet()) open(rewrite.getKey(), content(rewrite.getValue()));
    }

    // LOS REGISTROS DE UN DIA, UNA LINEA JSON POR REGISTRO
    private static String content(final Day day) {
        final StringBuilder text = new StringBuilder();
        for (final Bucket bucket: day.buckets()) {
            final Map<String, Object> line = new LinkedHashMap<>();
            line.put("b", bucket.minute());
            line.put("s", bucket.sent());
            line.put("l", bucket.lost());
            line.put("mn", micros(bucket.min()));
            line.put("av", micros(bucket.avg()));
            line.put("mx", micros(bucket.max()));
            text.append(Json.write(line)).append('\n');
        }
        for (final Event event: day.events()) {
            final Map<String, Object> line = new LinkedHashMap<>();
            line.put("e", event.at());
            line.put("k", event.kind().name());
            line.put("st", event.state().name());
            line.put("x", event.text());
            text.append(Json.write(line)).append('\n');
        }
        for (final Trace trace: day.traces()) {
            final Map<String, Object> line = new LinkedHashMap<>();
            line.put("r", trace.at());
            line.put("h", trace.target());
            line.put("p", trace.hops());
            line.put("c", trace.change());
            text.append(Json.write(line)).append('\n');
        }
        return text.toString();
    }

    // EL DIA SE REESCRIBE EN UN ARCHIVO NUEVO QUE SE MUEVE ENCIMA: UN CORTE NUNCA DEJA EL DIA A MEDIAS. LA CARPETA LA DA
    // CrashReporter (PROTEGIDA SI EL PROCESO ES ELEVADO) Y EL CANAL QUEDA ABIERTO PARA LOS AGREGADOS
    private void open(final LocalDate day, final String content) {
        closeChannel();
        this.fullWarned = false;
        try {
            final Path folder = this.directory.get();
            final Path file = folder.resolve(day + ".jsonl"), fresh = folder.resolve(day + ".jsonl.new");
            Files.deleteIfExists(fresh);
            byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
            // UN CARACTER OCUPA HASTA TRES BYTES: EL CORTE EN LINEA COMPLETA NUNCA PASA EL TOPE
            if (bytes.length > LIMIT_BYTES)
                bytes = content.substring(0, content.lastIndexOf('\n', (int) (LIMIT_BYTES / 3)) + 1).getBytes(StandardCharsets.UTF_8);
            final FileChannel opened = FileChannel.open(fresh, CREATE_NEW, WRITE);
            try {
                final ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) opened.write(buffer);
                Files.move(fresh, file, REPLACE_EXISTING, ATOMIC_MOVE);
            } catch (IOException | RuntimeException failure) {
                try { opened.close(); } catch (IOException ignored) { }
                Files.deleteIfExists(fresh);
                throw failure;
            }
            this.channel = opened;
            this.openDay = day;
            this.written = bytes.length;
            prune(folder, day);
        } catch (IOException | RuntimeException failure) {
            this.openDay = null;
            if (!this.writeWarned) {
                this.writeWarned = true;
                LOGGER.warn(IT, "Background history could not be written; it stays in memory", failure);
            }
        }
    }

    private void append(final String text) {
        if (this.channel == null) return;
        final byte[] bytes = (text + '\n').getBytes(StandardCharsets.UTF_8);
        if (this.written + bytes.length > LIMIT_BYTES) {
            if (!this.fullWarned) {
                this.fullWarned = true;
                LOGGER.warn(IT, "Background history file for {} reached {} bytes; new lines are dropped", this.openDay, LIMIT_BYTES);
            }
            return;
        }
        try {
            final ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) this.channel.write(buffer);
            this.written += bytes.length;
        } catch (IOException failure) {
            closeChannel();
            this.openDay = null;
            if (!this.writeWarned) {
                this.writeWarned = true;
                LOGGER.warn(IT, "Background history append failed; the day file is rewritten on the next record", failure);
            }
        }
    }

    // RETENCION EN DISCO: ARCHIVOS DE DIAS VENCIDOS Y TEMPORALES OLVIDADOS DE OTRA SESION
    private void prune(final Path folder, final LocalDate today) throws IOException {
        final LocalDate oldest = today.minusDays(RETENTION_DAYS - 1);
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder)) {
            for (final Path file: files) {
                final String name = file.getFileName().toString();
                if (name.endsWith(".jsonl.new")) {
                    if (!name.startsWith(today.toString())) Files.deleteIfExists(file);
                    continue;
                }
                final Matcher matcher = FILE.matcher(name);
                if (!matcher.matches()) continue;
                try {
                    if (LocalDate.parse(matcher.group(1)).isBefore(oldest)) Files.deleteIfExists(file);
                } catch (DateTimeParseException ignored) {
                    // NO ES UN ARCHIVO DEL HISTORIAL
                }
            }
        }
    }

    private void closeChannel() {
        if (this.channel == null) return;
        try { this.channel.close(); } catch (IOException ignored) { }
        this.channel = null;
        this.openDay = null;
    }

    // UTILITY

    // DIFERENCIA ENTRE DOS RUTAS RECORTADAS AL ULTIMO SALTO QUE RESPONDE. SOLO SE COMPARAN SALTOS QUE RESPONDIERON EN AMBAS
    private static String routeChange(final List<String> before, final List<String> after) {
        final List<String> parts = new ArrayList<>();
        if (before.size() != after.size())
            parts.add((after.size() > before.size() ? "se agregaron saltos (" : "se quitaron saltos (") + before.size() + " → " + after.size() + ")");
        final List<Integer> moved = new ArrayList<>();
        for (int index = 0; index < Math.min(before.size(), after.size()); index++) {
            final String was = before.get(index), now = after.get(index);
            if (!was.isEmpty() && !now.isEmpty() && !was.equals(now)) moved.add(index + 1);
        }
        if (moved.size() == 1)
            parts.add("el salto " + moved.getFirst() + " pasó de " + before.get(moved.getFirst() - 1) + " a " + after.get(moved.getFirst() - 1));
        else if (!moved.isEmpty())
            parts.add("cambiaron " + moved.size() + " saltos (" + moved.stream().map(String::valueOf).collect(Collectors.joining(", ")) + ")");
        if (!before.getLast().equals(after.getLast()))
            parts.add("nuevo último salto que responde: " + after.getLast() + " (salto " + after.size() + ")");
        return String.join(" · ", parts);
    }

    private static long micros(final double ms) {
        return ms < 0 ? -1 : Math.round(ms * 1000);
    }

    private static double millis(final long micros) {
        return micros < 0 ? -1 : micros / 1000.0;
    }

    private LocalDate day(final long at) {
        return Instant.ofEpochMilli(at).atZone(this.zone).toLocalDate();
    }

    private long start(final LocalDate day) {
        return day.atStartOfDay(this.zone).toInstant().toEpochMilli();
    }
}
