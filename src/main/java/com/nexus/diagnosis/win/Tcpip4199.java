package com.nexus.diagnosis.win;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.net.AdapterFacts;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Lector incremental del evento System/Tcpip 4199. EvtRender entrega XML estructurado, por lo que ni el
 * idioma de Windows ni el texto localizado del mensaje intervienen en la detección.
 */
@SuppressWarnings("restricted")
public final class Tcpip4199 {
    private static final Marker IT = MarkerManager.getMarker(Tcpip4199.class.getSimpleName());
    private static final int EVT_QUERY_CHANNEL_PATH = 0x1, EVT_QUERY_FORWARD_DIRECTION = 0x100,
            EVT_QUERY_REVERSE_DIRECTION = 0x200, EVT_RENDER_EVENT_XML = 1, BATCH = 64;
    private static final String CHANNEL = "System";
    private static final String BASE_QUERY = "*[System[Provider[@Name='Tcpip'] and EventID=4199]]";
    private static final Pattern RECORD = Pattern.compile("<EventRecordID>(\\d+)</EventRecordID>");
    private static final Pattern TIME = Pattern.compile("<TimeCreated\\s+[^>]*SystemTime=\"([^\"]+)\"");
    private static final Pattern DATA = Pattern.compile("<Data(?:\\s+Name=\"([^\"]*)\")?[^>]*>(.*?)</Data>", Pattern.DOTALL);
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

    /** Evento 4199 normalizado desde XML, antes de correlacionarlo con las NIC locales. */
    public record Event(long recordId, long atMillis, String ip, String mac) {}
    /** Evento ya confirmado contra una IPv4 y MAC local actualmente activas. */
    public record Observation(int ifIndex, String adapter, String ip, String foreignMac, int dadState, long recordId) {}
    /** Resultado de una lectura; la primera llamada rechaza historial anterior al inicio del monitor. */
    public record Poll(boolean available, boolean initialized, int code, List<Event> events) {}
    /** Siguiente marca de agua calculada sin API nativa, para conservar la semántica comprobable en pruebas. */
    record Watermark(boolean initialized, long recordId, List<Event> events) {}

    private boolean initialized;
    private long watermark;
    private final long startedAt = System.currentTimeMillis();

    public static boolean available() {
        return QUERY != null && NEXT != null && RENDER != null && CLOSE != null;
    }

    /** Lee exclusivamente los 4199 posteriores al arranque o a la anterior llamada correcta. */
    public synchronized Poll poll() {
        if (!available()) return new Poll(false, initialized, -1, List.of());
        try {
            List<Event> recent = read(BASE_QUERY, EVT_QUERY_REVERSE_DIRECTION, initialized ? 1 : BATCH);
            Event latest = recent.isEmpty() ? null : recent.getFirst();
            List<Event> newer = !initialized ? recent : latest != null && latest.recordId() > watermark
                    ? read("*[System[Provider[@Name='Tcpip'] and EventID=4199 and EventRecordID > "
                    + watermark + "]]", EVT_QUERY_FORWARD_DIRECTION, BATCH) : List.of();
            Watermark next = advance(initialized, watermark, startedAt, latest, newer);
            initialized = next.initialized();
            watermark = next.recordId();
            return new Poll(true, initialized, 0, next.events());
        } catch (NativeFailure failure) {
            LOGGER.debug(IT, "Tcpip 4199 Event Log read failed: code={}", failure.code);
            return new Poll(true, initialized, failure.code, List.of());
        } catch (Throwable t) {
            LOGGER.warn(IT, "Tcpip 4199 Event Log read failed", t);
            return new Poll(true, initialized, -1, List.of());
        }
    }

    /** Correlaciona únicamente IPv4 unicast actualmente locales con una MAC extranjera válida. */
    public static List<Observation> relevant(List<Event> events, AdapterFacts.Snapshot adapters) {
        if (events == null || adapters == null || adapters.nics() == null) return List.of();
        Map<String, Local> locals = new HashMap<>();
        for (AdapterFacts.Nic nic: adapters.nics()) {
            if (nic == null || !nic.up() || nic.unicastV4() == null) continue;
            String localMac = normalizeMac(nic.mac());
            if (localMac.isEmpty()) continue;
            for (IphlpUnicast address: nic.unicastV4()) {
                if (address == null || !unicastV4(address.ip())) continue;
                locals.put(address.ip(), new Local(nic.ifIndex(), adapter(nic), localMac, address.dadState()));
            }
        }
        List<Observation> out = new ArrayList<>();
        for (Event event: events) {
            if (event == null || !unicastV4(event.ip())) continue;
            Local local = locals.get(event.ip());
            String foreign = normalizeMac(event.mac());
            if (local == null || !validForeignMac(foreign, local.mac)) continue;
            out.add(new Observation(local.ifIndex, local.adapter, event.ip(), foreign, local.dadState, event.recordId()));
        }
        return List.copyOf(out);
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
        String ip = "", mac = "";
        Matcher data = DATA.matcher(xml);
        while (data.find()) {
            String name = data.group(1) == null ? "" : data.group(1).toLowerCase(Locale.ROOT);
            String value = unescape(data.group(2)).trim();
            if (ip.isEmpty() && (name.contains("ip") || name.contains("address"))) ip = ipv4(value);
            if (mac.isEmpty() && (name.contains("mac") || name.contains("physical"))) mac = mac(value);
            if (ip.isEmpty()) ip = ipv4(value);
            if (mac.isEmpty()) mac = mac(value);
        }
        return new Event(recordId, time(xml), ip, normalizeMac(mac));
    }

    static boolean unicastV4(String ip) {
        if (ip == null) return false;
        String[] octets = ip.split("\\.", -1);
        if (octets.length != 4) return false;
        int[] value = new int[4];
        try {
            for (int i = 0; i < value.length; i++) {
                value[i] = Integer.parseInt(octets[i]);
                if (value[i] < 0 || value[i] > 255) return false;
            }
        } catch (NumberFormatException ignored) {
            return false;
        }
        return value[0] != 0 && value[0] != 127 && value[0] < 224 && !"255.255.255.255".equals(ip);
    }

    static boolean validForeignMac(String mac, String local) {
        if (mac == null || !mac.matches("(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")) return false;
        if ("00:00:00:00:00:00".equals(mac) || "FF:FF:FF:FF:FF:FF".equals(mac) || mac.equals(local)) return false;
        return (Integer.parseInt(mac.substring(0, 2), 16) & 1) == 0;
    }

    static String normalizeMac(String mac) {
        if (mac == null) return "";
        Matcher found = MAC.matcher(mac);
        if (!found.find()) return "";
        return found.group().replace('-', ':').toUpperCase(Locale.ROOT);
    }

    static Watermark advance(boolean initialized, long watermark, long startedAt, Event latest, List<Event> newer) {
        if (!initialized) {
            List<Event> fresh = new ArrayList<>();
            if (newer != null) for (Event event: newer)
                if (event != null && event.atMillis() >= startedAt) fresh.add(event);
            fresh.sort((first, second) -> Long.compare(first.recordId(), second.recordId()));
            return new Watermark(true, latest == null ? 0 : latest.recordId(), List.copyOf(fresh));
        }
        if (latest == null || latest.recordId() == watermark) return new Watermark(true, watermark, List.of());
        // UN LOG BORRADO REINICIA EventRecordID. SOLO ADMITE EL NUEVO REGISTRO SI NACIÓ DESPUÉS DEL MONITOR.
        if (latest.recordId() < watermark) return latest.atMillis() >= startedAt
                ? new Watermark(true, latest.recordId(), List.of(latest)) : new Watermark(true, latest.recordId(), List.of());
        if (newer == null || newer.isEmpty()) return new Watermark(true, watermark, List.of());
        return new Watermark(true, newer.getLast().recordId(), List.copyOf(newer));
    }

    private List<Event> read(String query, int direction, int limit) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment handle = (MemorySegment) QUERY.invokeExact(MemorySegment.NULL, WinTools.wide(arena, CHANNEL),
                    WinTools.wide(arena, query), EVT_QUERY_CHANNEL_PATH | direction);
            if (handle == null || handle.address() == 0) throw new NativeFailure(-1);
            try {
                List<Event> events = new ArrayList<>();
                for (int i = 0; i < limit; i++) {
                    MemorySegment eventOut = arena.allocate(ADDRESS);
                    MemorySegment returned = arena.allocate(JAVA_INT);
                    int ok = (int) NEXT.invokeExact(handle, 1, eventOut, 0, 0, returned);
                    if (ok == 0) break;
                    MemorySegment event = eventOut.get(ADDRESS, 0);
                    try {
                        Event parsed = render(arena, event);
                        if (parsed != null) events.add(parsed);
                    } finally {
                        close(event);
                    }
                }
                return List.copyOf(events);
            } finally {
                close(handle);
            }
        } catch (NativeFailure e) {
            throw e;
        } catch (Throwable t) {
            throw new NativeFailure(-1, t);
        }
    }

    private Event render(Arena arena, MemorySegment event) {
        MemorySegment used = arena.allocate(JAVA_INT), properties = arena.allocate(JAVA_INT);
        try {
            int ok = (int) RENDER.invokeExact(MemorySegment.NULL, event, EVT_RENDER_EVENT_XML, 0,
                    MemorySegment.NULL, used, properties);
            int bytes = used.get(JAVA_INT, 0);
            if (ok != 0 || bytes <= 2) return null;
            MemorySegment xml = arena.allocate(bytes, 2);
            ok = (int) RENDER.invokeExact(MemorySegment.NULL, event, EVT_RENDER_EVENT_XML, bytes, xml, used, properties);
            if (ok == 0) return null;
            return parse(xml.getString(0, java.nio.charset.StandardCharsets.UTF_16LE));
        } catch (Throwable t) {
            throw new NativeFailure(-1, t);
        }
    }

    private static String ipv4(String value) {
        Matcher found = IPV4.matcher(value == null ? "" : value);
        while (found.find()) if (unicastV4(found.group())) return found.group();
        return "";
    }

    private static String mac(String value) {
        return normalizeMac(value);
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

    private static String unescape(String value) {
        return value.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&apos;", "'");
    }

    private static String adapter(AdapterFacts.Nic nic) {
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

    private record Local(int ifIndex, String adapter, String mac, int dadState) {}

    private static final class NativeFailure extends RuntimeException {
        private final int code;
        private NativeFailure(int code) { this.code = code; }
        private NativeFailure(int code, Throwable cause) { super(cause); this.code = code; }
    }
}
