package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/** Lee incrementalmente el evento System/Tcpip 4199 con el cursor de {@link Wevt} y extrae IP y MAC de su XML, sin depender del idioma de Windows. */
public final class Tcpip4199 {
    private static final Marker IT = MarkerManager.getMarker(Tcpip4199.class.getSimpleName());
    private static final String CHANNEL = "System", PROVIDER = "Tcpip";
    private static final int CONFLICT_ID = 4199;
    private static final Pattern RECORD = Pattern.compile("<EventRecordID>(\\d+)</EventRecordID>");
    // EvtRender ESCRIBE LOS ATRIBUTOS CON COMILLA SIMPLE. SE ACEPTAN AMBAS PARA NO PERDER LA HORA NI EL NOMBRE DEL DATO
    private static final Pattern TIME = Pattern.compile("<TimeCreated\\s+[^>]*SystemTime=['\"]([^'\"]+)['\"]");
    private static final Pattern DATA = Pattern.compile("<Data(?:\\s+Name=['\"]([^'\"]*)['\"])?[^>]*>(.*?)</Data>", Pattern.DOTALL);
    private static final Pattern IPV4 = Pattern.compile("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])");
    private static final Pattern MAC = Pattern.compile("(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])");

    /** Evento 4199 normalizado desde XML, antes de correlacionarlo con las NIC locales. */
    public record Event(long recordId, long atMillis, Ip ip, Mac mac) {}

    /** Evento ya confirmado contra una IPv4 y MAC local actualmente activas. */
    public record Observation(int ifIndex, String adapter, Ip ip, Mac foreignMac, int dadState, long recordId) {}

    /** Resultado de una lectura. La primera llamada rechaza historial anterior al inicio del monitor. */
    public record Poll(boolean available, boolean initialized, int code, List<Event> events) {}

    // LA MARCA DE AGUA Y LA REGLA DE "NUNCA IMPORTAR HISTORIAL" VIVEN EN EL CURSOR GENERICO DEL CANAL
    private final Wevt.Cursor cursor = new Wevt.Cursor(CHANNEL);

    /** Indica si el canal de eventos está disponible. */
    public static boolean available() {
        return Wevt.available();
    }

    /** Lee solo los 4199 posteriores al arranque o a la anterior llamada correcta. */
    public synchronized Poll poll() {
        if (!available()) return new Poll(false, this.cursor.initialized(), -1, List.of());
        final Wevt.Read read = this.cursor.poll(Wevt.XML, Tcpip4199::conflict);
        if (read.status() != Wevt.Status.OK) {
            LOGGER.debug(IT, "Tcpip 4199 Event Log read failed: status={} code={}", read.status(), read.code());
            return new Poll(true, this.cursor.initialized(), read.code() == 0 ? -1 : read.code(), List.of());
        }
        final List<Event> events = new ArrayList<>();
        for (final Wevt.Entry entry: read.entries()) {
            final Event parsed = parse(entry.xml());
            if (parsed != null) events.add(parsed);
        }
        events.sort(Comparator.comparingLong(Event::recordId));
        return new Poll(true, true, 0, List.copyOf(events));
    }

    /** Correlaciona solo IPv4 unicast actualmente locales con una MAC extranjera válida. */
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

    // SOLO UN 4199 DEL PROVEEDOR CLASICO Tcpip ES UN CONFLICTO. EL RESTO DEL CANAL SOLO MUEVE LA MARCA DE AGUA
    static boolean conflict(final Wevt.Entry header) {
        return header.id() == CONFLICT_ID && PROVIDER.equalsIgnoreCase(header.provider());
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

    // PRIMERA IPV4 ASIGNABLE QUE APARECE EN EL TEXTO DEL EVENTO. Null SI NO HAY NINGUNA
    private static Ip ipv4(String value) {
        Matcher found = IPV4.matcher(value == null ? "" : value);
        while (found.find()) {
            Ip ip = Ip.parse(found.group());
            if (unicastV4(ip)) return ip;
        }
        return null;
    }

    // PRIMERA MAC (AA:BB... O AA-BB...) QUE APARECE EN EL TEXTO DEL EVENTO. Null SI NO HAY NINGUNA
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

    private record Local(int ifIndex, String adapter, Mac mac, int dadState) {}
}
