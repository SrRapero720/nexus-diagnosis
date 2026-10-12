package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

// LEE INCREMENTALMENTE EL EVENTO SYSTEM/TCPIP 4199 MEDIANTE EL XML ESTRUCTURADO DE EVTRENDER.
// LA DETECCIÓN NO DEPENDE DEL IDIOMA DE WINDOWS NI DEL TEXTO LOCALIZADO DEL MENSAJE.
@SuppressWarnings("restricted")
public final class Tcpip4199 {
    private static final Marker IT = MarkerManager.getMarker(Tcpip4199.class.getSimpleName());
    private static final int EVT_QUERY_CHANNEL_PATH = 0x1, EVT_QUERY_REVERSE_DIRECTION = 0x200, EVT_RENDER_EVENT_XML = 1;
    // TOPE DE EVENTOS REVISADOS POR LECTURA (~0.1 ms CADA UNO); ENTRE DOS LECTURAS EL CANAL SUELE SUMAR UNOS POCOS
    private static final int SCAN_LIMIT = 512;
    private static final String CHANNEL = "System";
    private static final Pattern RECORD = Pattern.compile("<EventRecordID>(\\d+)</EventRecordID>");
    private static final Pattern CONFLICT = Pattern.compile("(?s)<Provider\\s+Name=['\"]Tcpip['\"].*?<EventID[^>]*>4199</EventID>");
    // EvtRender ESCRIBE LOS ATRIBUTOS CON COMILLA SIMPLE; SE ACEPTAN AMBAS PARA NO PERDER LA HORA NI EL NOMBRE DEL DATO
    private static final Pattern TIME = Pattern.compile("<TimeCreated\\s+[^>]*SystemTime=['\"]([^'\"]+)['\"]");
    private static final Pattern DATA = Pattern.compile("<Data(?:\\s+Name=['\"]([^'\"]*)['\"])?[^>]*>(.*?)</Data>", Pattern.DOTALL);
    private static final Pattern IPV4 = Pattern.compile("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])");
    private static final Pattern MAC = Pattern.compile("(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])");

    // FIRMAS DE CONSULTA, LECTURA, RENDERIZADO XML Y CIERRE DEL REGISTRO DE EVENTOS DE WINDOWS.
    public static final class Desc {
        public static final FunctionDescriptor QUERY = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor NEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor RENDER = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle QUERY, NEXT, RENDER, CLOSE;

    static {
        MethodHandle query = null, next = null, render = null, close = null;
        try {
            SymbolLookup log = SymbolLookup.libraryLookup("wevtapi.dll", Arena.global());
            query = LINKER.downcallHandle(log.findOrThrow("EvtQuery"), Desc.QUERY);
            next = LINKER.downcallHandle(log.findOrThrow("EvtNext"), Desc.NEXT);
            render = LINKER.downcallHandle(log.findOrThrow("EvtRender"), Desc.RENDER);
            close = LINKER.downcallHandle(log.findOrThrow("EvtClose"), Desc.CLOSE);
            LOGGER.info(IT, "Native Windows Event Log bound (wevtapi EvtQuery/EvtNext/EvtRender)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native Windows Event Log unavailable: {}", t.toString());
        }
        QUERY = query;
        NEXT = next;
        RENDER = render;
        CLOSE = close;
    }

    // EVENTO 4199 NORMALIZADO DESDE XML, ANTES DE CORRELACIONARLO CON LAS NIC LOCALES.
    public record Event(long recordId, long atMillis, Ip ip, Mac mac) {}

    // EVENTO YA CONFIRMADO CONTRA UNA IPV4 Y MAC LOCAL ACTUALMENTE ACTIVAS.
    public record Observation(int ifIndex, String adapter, Ip ip, Mac foreignMac, int dadState, long recordId) {}

    // RESULTADO DE UNA LECTURA; LA PRIMERA LLAMADA RECHAZA HISTORIAL ANTERIOR AL INICIO DEL MONITOR.
    public record Poll(boolean available, boolean initialized, int code, List<Event> events) {}

    // UN EVENTO CUALQUIERA DEL CANAL LEIDO DEL MAS NUEVO AL MAS VIEJO; conflict SOLO EXISTE SI ES UN 4199 DE TCPIP
    record Entry(long recordId, long atMillis, Event conflict) {}

    // SIGUIENTE MARCA DE AGUA (EL EVENTO MAS NUEVO DEL CANAL) Y LOS 4199 NUEVOS, CALCULADOS SIN API NATIVA PARA PROBARLOS
    record Watermark(long recordId, List<Event> events) {}

    private boolean initialized;
    private long watermark;
    private final long startedAt = System.currentTimeMillis();

    public static boolean available() {
        return QUERY != null && NEXT != null && RENDER != null && CLOSE != null;
    }

    // LEE EXCLUSIVAMENTE LOS 4199 POSTERIORES AL ARRANQUE O A LA ANTERIOR LLAMADA CORRECTA.
    public synchronized Poll poll() {
        if (!available()) return new Poll(false, initialized, -1, List.of());
        try {
            Watermark next = advance(initialized, watermark, startedAt, read());
            initialized = true;
            watermark = next.recordId();
            return new Poll(true, true, 0, next.events());
        } catch (NativeFailure failure) {
            LOGGER.debug(IT, "Tcpip 4199 Event Log read failed: code={}", failure.code);
            return new Poll(true, initialized, failure.code, List.of());
        } catch (Throwable t) {
            LOGGER.warn(IT, "Tcpip 4199 Event Log read failed", t);
            return new Poll(true, initialized, -1, List.of());
        }
    }

    // CORRELACIONA ÚNICAMENTE IPV4 UNICAST ACTUALMENTE LOCALES CON UNA MAC EXTRANJERA VÁLIDA.
    public static List<Observation> relevant(List<Event> events, Adapter.Snapshot adapters) {
        if (events == null || adapters == null || adapters.nics() == null) return List.of();
        Map<Ip, Local> locals = new HashMap<>();
        for (Adapter nic: adapters.nics()) {
            if (nic == null || !nic.up() || nic.unicastV4() == null) continue;
            Mac localMac = nic.mac();
            if (localMac == null) continue;
            for (AssignedIp address: nic.unicastV4()) {
                if (address == null || !unicastV4(address.ip())) continue;
                locals.put(address.ip(), new Local(nic.ifIndex(), adapter(nic), localMac, address.dadState()));
            }
        }
        List<Observation> out = new ArrayList<>();
        for (Event event: events) {
            if (event == null || !unicastV4(event.ip())) continue;
            Local local = locals.get(event.ip());
            Mac foreign = event.mac();
            if (local == null || !validForeignMac(foreign, local.mac)) continue;
            out.add(new Observation(local.ifIndex, local.adapter, event.ip(), foreign, local.dadState, event.recordId()));
        }
        return List.copyOf(out);
    }

    // CABECERA DE CUALQUIER EVENTO (NUMERO Y HORA) Y, SI ES UN 4199 DE TCPIP, SU CONFLICTO
    static Entry entry(String xml) {
        Event parsed = parse(xml);
        return parsed == null ? null : new Entry(parsed.recordId(), parsed.atMillis(), CONFLICT.matcher(xml).find() ? parsed : null);
    }

    static Event parse(String xml) {
        if (xml == null || xml.isBlank()) return null;
        Matcher record = RECORD.matcher(xml);
        if (!record.find()) return null;
        long recordId;
        try {
            recordId = Long.parseLong(record.group(1));
        } catch (NumberFormatException ignored) {
            return null;
        }
        Ip ip = null;
        Mac mac = null;
        Matcher data = DATA.matcher(xml);
        while (data.find()) {
            String name = data.group(1) == null ? "" : data.group(1).toLowerCase(Locale.ROOT);
            String value = data.group(2).replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                    .replace("&quot;", "\"").replace("&apos;", "'").trim();
            if (ip == null && (name.contains("ip") || name.contains("address"))) ip = ipv4(value);
            if (mac == null && (name.contains("mac") || name.contains("physical"))) mac = mac(value);
            if (ip == null) ip = ipv4(value);
            if (mac == null) mac = mac(value);
        }
        return new Event(recordId, time(xml), ip, mac);
    }

    // IPV4 QUE UNA NIC PUEDE TENER ASIGNADA, APIPA Y RESERVADAS DE TUN/CLAT INCLUIDAS (Ip.assignable): UN CONFLICTO
    // EN CUALQUIERA DE ELLAS DEJA AL ADAPTADOR SIN ESA DIRECCION
    static boolean unicastV4(Ip ip) {
        return ip != null && !ip.v6() && ip.assignable();
    }

    // UNA MAC EXTRANJERA VALIDA IDENTIFICA A OTRO EQUIPO: UNICAST Y DISTINTA DE LA PROPIA
    static boolean validForeignMac(Mac mac, Mac local) {
        return mac != null && mac.unicast() && !mac.equals(local);
    }

    // LOS 4199 NUEVOS DE UNA LECTURA EN ORDEN DE LLEGADA; LA MARCA DE AGUA PASA AL EVENTO MAS NUEVO DEL CANAL, SEA CUAL SEA
    static Watermark advance(boolean initialized, long watermark, long startedAt, List<Entry> newestFirst) {
        if (newestFirst.isEmpty()) return new Watermark(watermark, List.of());
        long newest = newestFirst.getFirst().recordId();
        List<Event> fresh = new ArrayList<>();
        for (Entry entry: newestFirst)
            if (entry.conflict() != null && fresh(entry, newest, initialized, watermark, startedAt)) fresh.add(entry.conflict());
        fresh.sort(Comparator.comparingLong(Event::recordId));
        return new Watermark(newest, List.copyOf(fresh));
    }

    // FRONTERA DE UNA LECTURA: LO POSTERIOR A LA MARCA DE AGUA. EN LA PRIMERA, O SI EL LOG SE BORRO (EventRecordID VUELVE
    // A EMPEZAR), SOLO LO NACIDO DESPUES DEL MONITOR: EL HISTORIAL ANTERIOR NUNCA SE IMPORTA
    private static boolean fresh(Entry entry, long newest, boolean initialized, long watermark, long startedAt) {
        return !initialized || newest < watermark ? entry.atMillis() >= startedAt : entry.recordId() > watermark;
    }

    // UN FILTRO XPATH RECORRE EL CANAL ENTERO (~100 ms CON UN LOG GRANDE) AUNQUE PIDA EventRecordID > N; SIN FILTRO, DEL
    // MAS NUEVO AL MAS VIEJO, CADA LECTURA SOLO RENDERIZA LO LLEGADO DESDE LA ANTERIOR Y SE DETIENE EN SU FRONTERA
    private List<Entry> read() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment handle = (MemorySegment) QUERY.invokeExact(MemorySegment.NULL, WinTools.wide(arena, CHANNEL),
                    WinTools.wide(arena, "*"), EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION);
            if (handle == null || handle.address() == 0) throw new NativeFailure(-1);
            try {
                List<Entry> entries = new ArrayList<>();
                for (int i = 0; i < SCAN_LIMIT; i++) {
                    MemorySegment eventOut = arena.allocate(ADDRESS);
                    MemorySegment returned = arena.allocate(JAVA_INT);
                    int ok = (int) NEXT.invokeExact(handle, 1, eventOut, 0, 0, returned);
                    if (ok == 0) return entries;
                    MemorySegment event = eventOut.get(ADDRESS, 0);
                    Entry entry;
                    try {
                        entry = render(arena, event);
                    } finally {
                        close(event);
                    }
                    if (entry == null) continue;
                    // EL MAS NUEVO SIEMPRE ENTRA: FIJA LA SIGUIENTE MARCA DE AGUA AUNQUE NO SEA NUEVO
                    entries.add(entry);
                    if (!fresh(entry, entries.getFirst().recordId(), initialized, watermark, startedAt)) return entries;
                }
                LOGGER.debug(IT, "System log burst: only the newest {} events were checked for Tcpip 4199", SCAN_LIMIT);
                return entries;
            } finally {
                close(handle);
            }
        } catch (NativeFailure e) {
            throw e;
        } catch (Throwable t) {
            throw new NativeFailure(-1, t);
        }
    }

    private Entry render(Arena arena, MemorySegment event) {
        MemorySegment used = arena.allocate(JAVA_INT), properties = arena.allocate(JAVA_INT);
        try {
            int ok = (int) RENDER.invokeExact(MemorySegment.NULL, event, EVT_RENDER_EVENT_XML, 0,
                    MemorySegment.NULL, used, properties);
            int bytes = used.get(JAVA_INT, 0);
            if (ok != 0 || bytes <= 2) return null;
            MemorySegment xml = arena.allocate(bytes, 2);
            ok = (int) RENDER.invokeExact(MemorySegment.NULL, event, EVT_RENDER_EVENT_XML, bytes, xml, used, properties);
            if (ok == 0) return null;
            return entry(xml.getString(0, StandardCharsets.UTF_16LE));
        } catch (Throwable t) {
            throw new NativeFailure(-1, t);
        }
    }

    // PRIMERA IPV4 ASIGNABLE QUE APARECE EN EL TEXTO DEL EVENTO; null SI NO HAY NINGUNA
    private static Ip ipv4(String value) {
        Matcher found = IPV4.matcher(value == null ? "" : value);
        while (found.find()) {
            Ip ip = Ip.parse(found.group());
            if (unicastV4(ip)) return ip;
        }
        return null;
    }

    // PRIMERA MAC (AA:BB... O AA-BB...) QUE APARECE EN EL TEXTO DEL EVENTO; null SI NO HAY NINGUNA
    private static Mac mac(String value) {
        Matcher found = MAC.matcher(value == null ? "" : value);
        return found.find() ? Mac.parse(found.group()) : null;
    }

    private static long time(String xml) {
        Matcher time = TIME.matcher(xml);
        if (!time.find()) return 0;
        try {
            return Instant.parse(time.group(1)).toEpochMilli();
        } catch (DateTimeParseException ignored) {
            return 0;
        }
    }

    private static String adapter(Adapter nic) {
        if (nic.friendly() != null && !nic.friendly().isBlank()) return nic.friendly();
        if (nic.description() != null && !nic.description().isBlank()) return nic.description();
        return "interfaz " + nic.ifIndex();
    }

    private static void close(MemorySegment handle) {
        if (handle == null || handle.address() == 0) return;
        try {
            int ignored = (int) CLOSE.invokeExact(handle);
        } catch (Throwable ignored) {
            // EL HANDLE SOLO EXISTE DENTRO DE LA LECTURA; EL SIGUIENTE TICK ABRE UNA CONSULTA NUEVA.
        }
    }

    private record Local(int ifIndex, String adapter, Mac mac, int dadState) {}

    private static final class NativeFailure extends RuntimeException {
        private final int code;

        private NativeFailure(int code) {
            this.code = code;
        }

        private NativeFailure(int code, Throwable cause) {
            super(cause);
            this.code = code;
        }
    }
}
