package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Lector genérico del registro de eventos de Windows (wevtapi): consulta un canal del más nuevo al más viejo con un
 * filtro XPath, lee la cabecera tipada de cada evento y, si se pide, su XML y su mensaje formateado.
 */
@SuppressWarnings("restricted")
public final class Wevt {
    private static final Marker IT = MarkerManager.getMarker(Wevt.class.getSimpleName());

    // BANDERAS DE winevt.h: CONSULTA POR CANAL EN ORDEN INVERSO, VALORES O XML, CONTEXTO DE SISTEMA Y MENSAJE DEL EVENTO
    private static final int QUERY_CHANNEL_PATH = 0x1, QUERY_REVERSE_DIRECTION = 0x200;
    private static final int RENDER_VALUES = 0, RENDER_XML = 1, CONTEXT_SYSTEM = 1, FORMAT_EVENT = 1, CONFIG_ENABLED = 0;
    // GetLastError QUE SEPARAN EL FIN NORMAL DE UN CANAL AUSENTE, DENEGADO O UNA CONSULTA MAL FORMADA
    private static final int ERROR_ACCESS_DENIED = 5, ERROR_INSUFFICIENT_BUFFER = 122, ERROR_NO_MORE_ITEMS = 259,
            ERROR_EVT_INVALID_QUERY = 15001, ERROR_EVT_CHANNEL_NOT_FOUND = 15007,
            ERROR_EVT_UNRESOLVED_VALUE_INSERT = 15029, ERROR_EVT_UNRESOLVED_PARAMETER_INSERT = 15030;
    // EVT_VARIANT x64 (16 BYTES): UNION@0, Count@8, Type@12. INDICES DE EVT_SYSTEM_PROPERTY_ID Y TIPOS EVT_VARIANT_TYPE
    static final long VARIANT_SIZE = 16, OFF_TYPE = 12;
    static final int SYS_PROVIDER = 0, SYS_EVENT_ID = 2, SYS_LEVEL = 4, SYS_TIME = 8, SYS_RECORD = 9, SYS_CHANNEL = 14;
    static final int TYPE_STRING = 1, TYPE_BYTE = 4, TYPE_UINT16 = 6, TYPE_UINT64 = 10, TYPE_BOOLEAN = 13, TYPE_FILETIME = 17;
    // FILETIME CUENTA INTERVALOS DE 100 ns DESDE 1601-01-01
    private static final long FILETIME_EPOCH = 116_444_736_000_000_000L;
    // LOTES DE EvtNext, PLAZO POR LOTE, TOPE DE EVENTOS VISITADOS Y TAMAÑOS MAXIMOS DE CADA RENDERIZADO. UN CURSOR SUELE
    // ENCONTRAR 0 O 1 EVENTO NUEVO: SU LOTE ES CHICO. LA LECTURA DE UNA VENTANA VISITA MAS PORQUE SE DETIENE SOLA EN SU BORDE
    private static final int BATCH_SIZE = 32, CURSOR_BATCH = 4, NEXT_TIMEOUT_MS = 5_000, SCAN_LIMIT = 4_096, WINDOW_SCAN = 65_536;
    private static final int VALUES_BYTES = 2_048, MAX_VALUES_BYTES = 64 * 1024, MAX_XML_BYTES = 256 * 1024,
            MAX_MESSAGE_CHARS = 16 * 1024;

    /** Pide el XML del evento además de su cabecera. */
    public static final int XML = 1;
    /** Pide el mensaje formateado por el proveedor además de su cabecera. */
    public static final int MESSAGE = 2;

    /** Descriptores FFM puros de wevtapi, separados para que ForeignFeature los registre sin cargar la DLL. */
    public static final class Desc {
        /** EvtQuery(Session, Path, Query, Flags) devuelve EVT_HANDLE. */
        public static final FunctionDescriptor QUERY = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        /** EvtNext(ResultSet, EventArraySize, EventArray, Timeout, Flags, Returned). */
        public static final FunctionDescriptor NEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        /** EvtRender(Context, Fragment, Flags, BufferSize, Buffer, BufferUsed, PropertyCount). */
        public static final FunctionDescriptor RENDER = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        /** EvtClose(Object). */
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        /** EvtCreateRenderContext(ValuePathsCount, ValuePaths, Flags). */
        public static final FunctionDescriptor CONTEXT = FunctionDescriptor.of(ADDRESS, JAVA_INT, ADDRESS, JAVA_INT);
        /** EvtOpenPublisherMetadata(Session, PublisherIdentity, LogFilePath, Locale, Flags). */
        public static final FunctionDescriptor PUBLISHER = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        /** EvtFormatMessage(PublisherMetadata, Event, MessageId, ValueCount, Values, Flags, BufferSize, Buffer, BufferUsed). */
        public static final FunctionDescriptor FORMAT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        /** EvtOpenChannelConfig(Session, ChannelPath, Flags). */
        public static final FunctionDescriptor CHANNEL = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        /** EvtGetChannelConfigProperty(ChannelConfig, PropertyId, Flags, BufferSize, Buffer, BufferUsed). */
        public static final FunctionDescriptor CHANNEL_PROPERTY = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT,
                ADDRESS, ADDRESS);
        /** Captura de GetLastError: wevtapi devuelve NULL o FALSE y deja el motivo ahí. */
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MethodHandle QUERY, NEXT, RENDER, CLOSE, CONTEXT, PUBLISHER, FORMAT, CHANNEL, CHANNEL_PROPERTY;

    static {
        MethodHandle query = null, next = null, render = null, close = null, context = null, publisher = null, format = null,
                channel = null, property = null;
        try {
            final SymbolLookup log = SymbolLookup.libraryLookup("wevtapi.dll", Arena.global());
            query = LINKER.downcallHandle(log.findOrThrow("EvtQuery"), Desc.QUERY, Desc.CAPTURE);
            next = LINKER.downcallHandle(log.findOrThrow("EvtNext"), Desc.NEXT, Desc.CAPTURE);
            render = LINKER.downcallHandle(log.findOrThrow("EvtRender"), Desc.RENDER, Desc.CAPTURE);
            close = LINKER.downcallHandle(log.findOrThrow("EvtClose"), Desc.CLOSE);
            context = LINKER.downcallHandle(log.findOrThrow("EvtCreateRenderContext"), Desc.CONTEXT, Desc.CAPTURE);
            publisher = LINKER.downcallHandle(log.findOrThrow("EvtOpenPublisherMetadata"), Desc.PUBLISHER, Desc.CAPTURE);
            format = LINKER.downcallHandle(log.findOrThrow("EvtFormatMessage"), Desc.FORMAT, Desc.CAPTURE);
            channel = LINKER.downcallHandle(log.findOrThrow("EvtOpenChannelConfig"), Desc.CHANNEL, Desc.CAPTURE);
            property = LINKER.downcallHandle(log.findOrThrow("EvtGetChannelConfigProperty"), Desc.CHANNEL_PROPERTY, Desc.CAPTURE);
            LOGGER.info(IT, "Native Windows Event Log bound (wevtapi query, render, format and channel config)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native Windows Event Log unavailable", t);
        }
        QUERY = query;
        NEXT = next;
        RENDER = render;
        CLOSE = close;
        CONTEXT = context;
        PUBLISHER = publisher;
        FORMAT = format;
        CHANNEL = channel;
        CHANNEL_PROPERTY = property;
    }

    /**
     * Evento leído: canal, EventRecordID, hora en milisegundos, proveedor, identificador y nivel (1 crítico, 2 error,
     * 3 advertencia, 4 información). El XML y el mensaje son null si no se pidieron o Windows no los entregó.
     */
    public record Entry(String channel, long recordId, long atMillis, String provider, int id, int level, String xml, String message) {}

    /** Resultado de una lectura: estado, código de Windows, EventRecordID más nuevo visto (-1 sin eventos) y eventos conservados. */
    public record Read(String channel, Status status, int code, long newestId, int scanned, boolean truncated, List<Entry> entries) {
        /** Copia la lista de eventos para que el registro sea inmutable. */
        public Read {
            entries = List.copyOf(entries);
        }
    }

    /** Estado de una lectura: correcta, canal inexistente, acceso denegado, consulta inválida, fallo o API ausente. */
    public enum Status {OK, ABSENT, DENIED, INVALID_QUERY, FAILED, UNAVAILABLE}

    /** Configuración de un canal: habilitado, deshabilitado, inexistente, sin permiso de lectura o desconocida. */
    public enum Presence {ENABLED, DISABLED, ABSENT, DENIED, UNKNOWN}

    /** Decisión sobre cada evento visitado (solo con su cabecera): omitirlo, conservarlo o terminar la lectura sin él. */
    public enum Action {SKIP, KEEP, STOP}

    /** Recibe la cabecera de cada evento en orden del más nuevo al más viejo y decide qué hacer con él. */
    @FunctionalInterface
    public interface Visitor {
        /** Decide qué hacer con el evento de esa cabecera. */
        Action visit(Entry header);
    }

    private Wevt() {}

    /** Indica si wevtapi quedó enlazado. */
    public static boolean available() {
        return QUERY != null && NEXT != null && RENDER != null && CLOSE != null && CONTEXT != null;
    }

    /**
     * Lee un canal del más nuevo al más viejo. El XPath filtra en Windows (null o "*" trae todo), el visitante decide
     * por cabecera y solo los conservados se renderizan con {@code render} ({@link #XML}, {@link #MESSAGE}). La lectura
     * termina al conservar {@code limit} eventos, al visitar el tope interno o cuando el visitante pide STOP.
     */
    public static Read read(final String channel, final String xpath, final int limit, final int render, final Visitor visitor) {
        return read(channel, xpath, limit, SCAN_LIMIT, BATCH_SIZE, render, visitor);
    }

    /**
     * Lee del más nuevo al más viejo los eventos nacidos desde {@code sinceMillis} que cumplen {@code keep}, sin XPath:
     * un XPath con tiempo obliga al servicio a evaluar el canal entero, esta lectura se detiene en el primer evento más
     * viejo que la ventana. Conserva hasta {@code limit} eventos.
     */
    public static Read window(final String channel, final long sinceMillis, final int limit, final int render, final Predicate<Entry> keep) {
        return read(channel, "*", limit, WINDOW_SCAN, BATCH_SIZE, render, since(sinceMillis, keep));
    }

    // FRONTERA DE UNA VENTANA: LO NACIDO DESDE sinceMillis. EL CANAL VA EN ORDEN DE RECORD ID, QUE SIGUE AL TIEMPO
    static Visitor since(final long sinceMillis, final Predicate<Entry> keep) {
        return entry -> entry.atMillis() < sinceMillis ? Action.STOP : keep == null || keep.test(entry) ? Action.KEEP : Action.SKIP;
    }

    // NUCLEO DE LAS LECTURAS: scan ACOTA LOS EVENTOS VISITADOS Y batch LOS HANDLES QUE PIDE CADA EvtNext
    private static Read read(final String channel, final String xpath, final int limit, final int scan, final int batch, final int render,
                             final Visitor visitor) {
        if (channel == null || channel.isBlank()) throw new IllegalArgumentException("Canal vacío.");
        if (limit < 1 || limit > SCAN_LIMIT) throw new IllegalArgumentException("Límite fuera de rango.");
        if (!available()) return new Read(channel, Status.UNAVAILABLE, -1, -1, 0, false, List.of());
        final List<Entry> kept = new ArrayList<>();
        // LOS METADATOS DE CADA PROVEEDOR SE ABREN UNA SOLA VEZ POR LECTURA Y SE CIERRAN AL TERMINAR
        final Map<String, MemorySegment> publishers = new HashMap<>();
        long newest = -1;
        int scanned = 0;
        boolean truncated = false;
        MemorySegment context = MemorySegment.NULL, query = MemorySegment.NULL;
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment cap = arena.allocate(CAP_LAYOUT);
            context = (MemorySegment) CONTEXT.invokeExact(cap, 0, MemorySegment.NULL, CONTEXT_SYSTEM);
            if (context.address() == 0) return new Read(channel, Status.FAILED, (int) LAST_ERROR.get(cap, 0L), -1, 0, false, List.of());
            query = (MemorySegment) QUERY.invokeExact(cap, MemorySegment.NULL, WinTools.wide(arena, channel),
                    WinTools.wide(arena, xpath == null || xpath.isBlank() ? "*" : xpath), QUERY_CHANNEL_PATH | QUERY_REVERSE_DIRECTION);
            if (query.address() == 0) {
                final int code = (int) LAST_ERROR.get(cap, 0L);
                final Status status = switch (code) {
                    case ERROR_EVT_CHANNEL_NOT_FOUND -> Status.ABSENT;
                    case ERROR_ACCESS_DENIED -> Status.DENIED;
                    case ERROR_EVT_INVALID_QUERY -> Status.INVALID_QUERY;
                    default -> Status.FAILED;
                };
                return new Read(channel, status, code, -1, 0, false, List.of());
            }
            final MemorySegment handles = arena.allocate(ADDRESS, batch), returned = arena.allocate(JAVA_INT);
            final MemorySegment used = arena.allocate(JAVA_INT), count = arena.allocate(JAVA_INT);
            MemorySegment values = arena.allocate(VALUES_BYTES, 8);
            boolean stop = false;
            while (!stop) {
                if ((int) NEXT.invokeExact(cap, query, batch, handles, NEXT_TIMEOUT_MS, 0, returned) == 0) {
                    final int code = (int) LAST_ERROR.get(cap, 0L);
                    if (code == ERROR_NO_MORE_ITEMS) break;
                    return new Read(channel, Status.FAILED, code, newest, scanned, truncated, kept);
                }
                final int n = Math.min(returned.get(JAVA_INT, 0), batch);
                try {
                    for (int i = 0; i < n && !stop; i++) {
                        final MemorySegment event = handles.getAtIndex(ADDRESS, i);
                        int ok = (int) RENDER.invokeExact(cap, context, event, RENDER_VALUES, (int) values.byteSize(), values, used, count);
                        if (ok == 0 && (int) LAST_ERROR.get(cap, 0L) == ERROR_INSUFFICIENT_BUFFER && used.get(JAVA_INT, 0) <= MAX_VALUES_BYTES) {
                            values = arena.allocate(used.get(JAVA_INT, 0), 8);
                            ok = (int) RENDER.invokeExact(cap, context, event, RENDER_VALUES, (int) values.byteSize(), values, used, count);
                        }
                        scanned++;
                        if (ok == 0) continue;
                        final Entry header = header(values, count.get(JAVA_INT, 0), channel);
                        if (newest < 0) newest = header.recordId();
                        final Action action = visitor == null ? Action.KEEP : visitor.visit(header);
                        if (action == Action.STOP) {
                            stop = true;
                            continue;
                        }
                        // XML Y MENSAJE VIVEN EN UNA ARENA POR EVENTO: LA MEMORIA NATIVA NUNCA CRECE CON LOS EVENTOS CONSERVADOS
                        if (action == Action.KEEP) try (Arena scratch = Arena.ofConfined()) {
                            final String xml = (render & XML) != 0 ? xml(scratch, cap, event, used, count) : null;
                            final String message = (render & MESSAGE) != 0 ? message(scratch, cap, event, header.provider(), publishers, used) : null;
                            kept.add(new Entry(header.channel(), header.recordId(), header.atMillis(), header.provider(), header.id(),
                                    header.level(), xml, message));
                        }
                        if (kept.size() >= limit || scanned >= scan) {
                            stop = true;
                            truncated = true;
                        }
                    }
                } finally {
                    // CADA HANDLE DEL LOTE SE CIERRA UNA VEZ, TAMBIEN TRAS UN STOP O UN FALLO A MITAD DEL LOTE
                    for (int i = 0; i < n; i++) close(handles.getAtIndex(ADDRESS, i));
                }
            }
            return new Read(channel, Status.OK, 0, newest, scanned, truncated, kept);
        } catch (Throwable t) {
            LOGGER.warn(IT, "Event Log read failed for channel {}", channel, t);
            return new Read(channel, Status.FAILED, -1, newest, scanned, truncated, kept);
        } finally {
            close(query);
            close(context);
            for (final MemorySegment publisher: publishers.values()) close(publisher);
        }
    }

    /** Estado de configuración de un canal con EvtOpenChannelConfig. Un canal inexistente nunca es un error. */
    public static Presence presence(final String channel) {
        if (CHANNEL == null || CHANNEL_PROPERTY == null || channel == null || channel.isBlank()) return Presence.UNKNOWN;
        MemorySegment config = MemorySegment.NULL;
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment cap = arena.allocate(CAP_LAYOUT);
            config = (MemorySegment) CHANNEL.invokeExact(cap, MemorySegment.NULL, WinTools.wide(arena, channel), 0);
            if (config.address() == 0) return switch ((int) LAST_ERROR.get(cap, 0L)) {
                case ERROR_EVT_CHANNEL_NOT_FOUND -> Presence.ABSENT;
                case ERROR_ACCESS_DENIED -> Presence.DENIED;
                default -> Presence.UNKNOWN;
            };
            final MemorySegment value = arena.allocate(64, 8), used = arena.allocate(JAVA_INT);
            if ((int) CHANNEL_PROPERTY.invokeExact(cap, config, CONFIG_ENABLED, 0, (int) value.byteSize(), value, used) == 0)
                return Presence.UNKNOWN;
            if (value.get(JAVA_INT, OFF_TYPE) != TYPE_BOOLEAN) return Presence.UNKNOWN;
            return value.get(JAVA_INT, 0) != 0 ? Presence.ENABLED : Presence.DISABLED;
        } catch (Throwable t) {
            LOGGER.warn(IT, "EvtOpenChannelConfig failed for channel {}", channel, t);
            return Presence.UNKNOWN;
        } finally {
            close(config);
        }
    }

    /**
     * Lectura incremental de un canal por EventRecordID. La primera lectura solo acepta eventos nacidos después de
     * crear el cursor y nunca importa historial. Si el registro se borra (el número vuelve a empezar) se reaplica esa regla.
     */
    public static final class Cursor {
        private final String channel;
        private final long startedAt = System.currentTimeMillis();
        private boolean initialized;
        private long watermark;

        /** Crea el cursor de un canal. Su hora de creación es la frontera de la primera lectura. */
        public Cursor(final String channel) {
            if (channel == null || channel.isBlank()) throw new IllegalArgumentException("Canal vacío.");
            this.channel = channel;
        }

        /** Devuelve el canal del cursor. */
        public String channel() {
            return this.channel;
        }

        /** Indica si ya hubo una lectura correcta. */
        public synchronized boolean initialized() {
            return this.initialized;
        }

        /**
         * Devuelve los eventos nuevos desde la lectura correcta anterior que cumplen {@code keep}, del más viejo al más
         * nuevo. La marca de agua solo avanza con una lectura correcta y pasa al evento más nuevo del canal, sea cual sea.
         */
        public synchronized Read poll(final int render, final Predicate<Entry> keep) {
            final Read read = read(this.channel, "*", SCAN_LIMIT, SCAN_LIMIT, CURSOR_BATCH, render,
                    frontier(this.initialized, this.watermark, this.startedAt, keep));
            if (read.status() != Status.OK) return read;
            if (read.truncated()) LOGGER.debug(IT, "Event Log burst on {}: only the newest {} events were checked", this.channel, read.scanned());
            this.initialized = true;
            if (read.newestId() >= 0) this.watermark = read.newestId();
            return new Read(read.channel(), read.status(), read.code(), read.newestId(), read.scanned(), read.truncated(),
                    read.entries().reversed());
        }
    }

    // FRONTERA DE UNA LECTURA INCREMENTAL: LO POSTERIOR A LA MARCA DE AGUA. EN LA PRIMERA, O SI EL LOG SE BORRO (EL MAS
    // NUEVO QUEDA POR DEBAJO DE LA MARCA), SOLO LO NACIDO DESDE startedAt. SIN FILTRO XPATH: UN XPath RECORRE EL CANAL ENTERO
    static Visitor frontier(final boolean initialized, final long watermark, final long startedAt, final Predicate<Entry> keep) {
        final long[] newest = {-1};
        return entry -> {
            if (newest[0] < 0) newest[0] = entry.recordId();
            final boolean fresh = !initialized || newest[0] < watermark ? entry.atMillis() >= startedAt : entry.recordId() > watermark;
            if (!fresh) return Action.STOP;
            return keep == null || keep.test(entry) ? Action.KEEP : Action.SKIP;
        };
    }

    // CABECERA DESDE EL ARREGLO EVT_VARIANT DEL CONTEXTO DE SISTEMA. LAS CADENAS APUNTAN DENTRO DEL MISMO BUFFER
    static Entry header(final MemorySegment values, final int count, final String fallbackChannel) {
        final int properties = Math.min(count, (int) (values.byteSize() / VARIANT_SIZE));
        final String provider = properties > SYS_PROVIDER ? string(values, SYS_PROVIDER) : null;
        final String channel = properties > SYS_CHANNEL ? string(values, SYS_CHANNEL) : null;
        final int id = properties > SYS_EVENT_ID && type(values, SYS_EVENT_ID) == TYPE_UINT16
                ? values.get(JAVA_SHORT, SYS_EVENT_ID * VARIANT_SIZE) & 0xFFFF : -1;
        final int level = properties > SYS_LEVEL && type(values, SYS_LEVEL) == TYPE_BYTE
                ? values.get(JAVA_BYTE, SYS_LEVEL * VARIANT_SIZE) & 0xFF : 0;
        final long at = properties > SYS_TIME && type(values, SYS_TIME) == TYPE_FILETIME
                ? (values.get(JAVA_LONG, SYS_TIME * VARIANT_SIZE) - FILETIME_EPOCH) / 10_000 : 0;
        final long record = properties > SYS_RECORD && type(values, SYS_RECORD) == TYPE_UINT64
                ? values.get(JAVA_LONG, SYS_RECORD * VARIANT_SIZE) : -1;
        return new Entry(channel == null ? fallbackChannel : channel, record, at, provider == null ? "" : provider, id, level, null, null);
    }

    private static int type(final MemorySegment values, final int index) {
        return values.get(JAVA_INT, index * VARIANT_SIZE + OFF_TYPE);
    }

    // CADENA DE UN EVT_VARIANT DE TIPO String: SOLO SE ACEPTA UN PUNTERO DENTRO DEL BUFFER RENDERIZADO
    private static String string(final MemorySegment values, final int index) {
        if (type(values, index) != TYPE_STRING) return null;
        return utf16(values, values.get(ADDRESS, index * VARIANT_SIZE).address() - values.address());
    }

    // UTF-16 TERMINADA EN NULO DENTRO DE LOS LIMITES DEL BUFFER. SIN TERMINADOR NO HAY CADENA
    private static String utf16(final MemorySegment buffer, final long offset) {
        if (offset < 0 || offset >= buffer.byteSize()) return null;
        final StringBuilder text = new StringBuilder(64);
        for (long at = offset; at + 1 < buffer.byteSize(); at += 2) {
            final char c = (char) (buffer.get(JAVA_SHORT_UNALIGNED, at) & 0xFFFF);
            if (c == 0) return text.toString();
            text.append(c);
        }
        return null;
    }

    // XML DEL EVENTO EN DOS PASOS: LA PRIMERA LLAMADA SOLO PIDE EL TAMAÑO EN BYTES
    private static String xml(final Arena arena, final MemorySegment cap, final MemorySegment event, final MemorySegment used,
                              final MemorySegment count) throws Throwable {
        int ok = (int) RENDER.invokeExact(cap, MemorySegment.NULL, event, RENDER_XML, 0, MemorySegment.NULL, used, count);
        final int bytes = used.get(JAVA_INT, 0);
        if (ok != 0 || (int) LAST_ERROR.get(cap, 0L) != ERROR_INSUFFICIENT_BUFFER || bytes <= 2 || bytes > MAX_XML_BYTES) return null;
        final MemorySegment buffer = arena.allocate(bytes, 2);
        ok = (int) RENDER.invokeExact(cap, MemorySegment.NULL, event, RENDER_XML, bytes, buffer, used, count);
        return ok == 0 ? null : utf16(buffer, 0);
    }

    // MENSAJE LOCALIZADO DEL PROVEEDOR. SIN METADATOS O SIN TEXTO PARA ESE ID QUEDA null
    private static String message(final Arena arena, final MemorySegment cap, final MemorySegment event, final String provider,
                                  final Map<String, MemorySegment> publishers, final MemorySegment used) throws Throwable {
        if (PUBLISHER == null || FORMAT == null || provider == null || provider.isBlank()) return null;
        final String key = provider.toLowerCase(Locale.ROOT);
        MemorySegment publisher = publishers.get(key);
        if (publisher == null) {
            publisher = (MemorySegment) PUBLISHER.invokeExact(cap, MemorySegment.NULL, WinTools.wide(arena, provider), MemorySegment.NULL, 0, 0);
            publishers.put(key, publisher);
        }
        if (publisher.address() == 0) return null;
        int ok = (int) FORMAT.invokeExact(cap, publisher, event, 0, 0, MemorySegment.NULL, FORMAT_EVENT, 0, MemorySegment.NULL, used);
        final int chars = used.get(JAVA_INT, 0);
        if (ok != 0 || (int) LAST_ERROR.get(cap, 0L) != ERROR_INSUFFICIENT_BUFFER || chars <= 1 || chars > MAX_MESSAGE_CHARS) return null;
        final MemorySegment buffer = arena.allocate((long) chars * 2, 2);
        ok = (int) FORMAT.invokeExact(cap, publisher, event, 0, 0, MemorySegment.NULL, FORMAT_EVENT, chars, buffer, used);
        // UN INSERTO SIN RESOLVER TAMBIEN DEJA EL TEXTO EN EL BUFFER: SE CONSERVA TAL CUAL
        final int code = ok == 0 ? (int) LAST_ERROR.get(cap, 0L) : 0;
        if (ok == 0 && code != ERROR_EVT_UNRESOLVED_VALUE_INSERT && code != ERROR_EVT_UNRESOLVED_PARAMETER_INSERT) return null;
        return utf16(buffer, 0);
    }

    private static void close(final MemorySegment handle) {
        if (handle == null || handle.address() == 0 || CLOSE == null) return;
        try { final int ignored = (int) CLOSE.invokeExact(handle); } catch (Throwable ignored) { }
    }
}
