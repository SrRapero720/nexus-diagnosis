package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.VarHandle;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * ETW (§11): la sonda de capacidad {@link #probe()} responde si el proceso PODRIA consumir ETW (por estar
 * elevado o por pertenecer a Performance Log Users) sin arrancar nada. La muestra {@link #sample()} —que solo
 * tiene sentido en el helper elevado— levanta una sesion de traza en tiempo real acotada contra
 * Microsoft-Windows-TCPIP con {@code StartTraceW}/{@code EnableTraceEx2}, la deja correr unos segundos, lee los
 * contadores de la sesion con {@code ControlTraceW(QUERY)} y la para con {@code ControlTraceW(STOP)}. Es una
 * prueba honesta del ciclo de vida de la sesion mas los contadores propios (buffers escritos, eventos perdidos);
 * NO consume eventos uno a uno ni deriva metricas de retransmision/reset (eso exigiria un upcall consumidor y
 * TDH, superficie que no se puede validar sin imagen nativa ni UAC). La sesion se PARA siempre, incluso ante
 * fallo: una sesion de traza huerfana sobrevive al proceso.
 */
@SuppressWarnings("restricted")
public final class Etw {
    private static final Marker IT = MarkerManager.getMarker(Etw.class.getSimpleName());
    // GRUPO INTEGRADO "Performance Log Users": PERMITE CREAR SESIONES DE TRAZA SIN SER ADMINISTRADOR
    private static final String PERF_LOG_USERS = "S-1-5-32-559";

    // NOMBRE FIJO DE LA SESION: UNA CORRIDA PREVIA COLGADA SE PARA POR NOMBRE ANTES DE ARRANCAR
    private static final String SESSION = "NexusDiagnosis-ETW";
    // VENTANA ACOTADA DE MUESTREO; CABE HOLGADAMENTE EN EL TOPE DE VIDA DE ~180s DEL HELPER
    private static final int SAMPLE_MS = 2500;
    // CONSUMIDOR POR EVENTO: VENTANA DE CONSUMO (<=5s) Y ESPERA ACOTADA A QUE ProcessTrace RETORNE TRAS EL STOP
    private static final int EVENTS_MS = 3000;
    private static final long CONSUMER_JOIN_MS = 4000;
    // FRENO POR VOLUMEN EN BufferCallback ANTE UNA TORMENTA DE EVENTOS
    private static final long EVENTS_CAP = 2_000_000;
    // TOP-N DE IDS QUE VIAJAN EN EL PAYLOAD: CABE EN 1 BYTE (<=255) Y HOLGADAMENTE EN LA COTA DE RESPUESTA
    public static final int MAX_HISTOGRAM_IDS = 64;

    // IDS DE EVENTO Microsoft-Windows-TCPIP MAPEADOS DEL MANIFIESTO DE ESTA MAQUINA (docs/X8.md, FASE 2); NIVEL<=4 (INFO)
    // RETRANSMISION: 1186 REINTENTO DE CONEXION (SYN), 1187 REINTENTO DE DATOS
    private static final int EV_RETRANS_CONNECT = 1186, EV_RETRANS_DATA = 1187;
    // RST SALIENTE (1479) Y RST ENTRANTE QUE TERMINA UNA CONEXION ESTABLECIDA (1184)
    private static final int EV_RST_SEND = 1479, EV_RST_RECV = 1184;
    // FALLO DE CONEXION: 1045 TIMEOUT DEL SYN, 1183 RECHAZADA POR RST RECIBIDO
    private static final int EV_CONNECT_TIMEOUT = 1045, EV_CONNECT_RST = 1183;

    // EVENT_TRACE_PROPERTIES x64 (120) + BUFFER PARA LOS NOMBRES AL FINAL. ControlTraceW ESCRIBE DE VUELTA EL NOMBRE
    // DE SESION Y EL DE FICHERO, ASI QUE SE RESERVA MAX_PATH WCHAR PARA CADA UNO COMO MANDA LA DOCUMENTACION
    private static final long PROPS_SIZE = 120, NAME_BYTES = 2 * 260 * 2, ALLOC = PROPS_SIZE + NAME_BYTES;
    // WNODE_HEADER: BufferSize@0 (TAMANO TOTAL EN BYTES), ClientContext@40, Flags@44
    private static final long OFF_WNODE_SIZE = 0, OFF_CLIENT_CTX = 40, OFF_WNODE_FLAGS = 44;
    // EVENT_TRACE_PROPERTIES: BufferSize(KB)@48, MinBuffers@52, MaxBuffers@56, LogFileMode@64, FlushTimer@68,
    // NumberOfBuffers@80, EventsLost@88, BuffersWritten@92, RealTimeBuffersLost@100, LogFileNameOffset@112, LoggerNameOffset@116
    private static final long OFF_BUFSIZE = 48, OFF_MIN_BUF = 52, OFF_MAX_BUF = 56, OFF_LOGMODE = 64,
            OFF_FLUSH = 68, OFF_NUM_BUF = 80, OFF_EVENTS_LOST = 88, OFF_BUF_WRITTEN = 92, OFF_RT_LOST = 100,
            OFF_LOGFILE_NAME = 112, OFF_LOGGER_NAME = 116;

    private static final int WNODE_FLAG_TRACED_GUID = 0x00020000, REAL_TIME_MODE = 0x00000100, CLIENT_QPC = 1;
    private static final int CTRL_QUERY = 0, CTRL_STOP = 1, ENABLE_PROVIDER = 1, LEVEL_INFO = 4;
    private static final int ERROR_ALREADY_EXISTS = 183;

    // Microsoft-Windows-TCPIP {2F07E2EE-15DB-40F1-90EF-9D7BA282188A}
    private static final byte[] TCPIP_GUID = guid(0x2F07E2EE, 0x15DB, 0x40F1, 0x90, 0xEF, 0x9D, 0x7B, 0xA2, 0x82, 0x18, 0x8A);

    // EVENT_TRACE_LOGFILEW x64 (448): SOLO SE ESCRIBEN LOS CAMPOS DE ENTRADA DEL CONSUMIDOR EN TIEMPO REAL.
    // OFFSETS DERIVADOS DE LOS HEADERS DEL SDK LOCAL (evntrace.h) Y VALIDADOS EMPIRICAMENTE, NUNCA RECORDADOS
    private static final long LOGFILE_SIZE = 448, OFF_LOGFILE_NAME_PTR = 0, OFF_LOGGER_NAME_PTR = 8,
            OFF_PROCESS_MODE = 28, OFF_BUFFER_CB = 400, OFF_EVENT_CB = 424, OFF_CONTEXT = 440;
    // EVENT_RECORD x64 (112): EventDescriptor.Id (USHORT) EN EL OFFSET ABSOLUTO 40 (evntcons.h + evntprov.h)
    private static final long EVENT_RECORD_SIZE = 112, OFF_EVENT_ID = 40;
    // ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME(0x100) | PROCESS_TRACE_MODE_EVENT_RECORD(0x10000000)
    private static final int PROCESS_TRACE_MODE = 0x00000100 | 0x10000000;
    // OpenTraceW DEVUELVE INVALID_PROCESSTRACE_HANDLE (x64: 0xFFFFFFFFFFFFFFFF = -1) Y DEJA EL MOTIVO EN GetLastError
    private static final long INVALID_TRACE_HANDLE = -1L;

    // GUARDA DE CARGA: OFFSETS COHERENTES DENTRO DE SUS ESTRUCTURAS; UNA ERRATA REVIENTA AQUI, NO EN CODIGO NATIVO
    static {
        if (OFF_EVENT_ID + Short.BYTES > EVENT_RECORD_SIZE || OFF_EVENT_CB + 8 > LOGFILE_SIZE
                || OFF_CONTEXT + 8 > LOGFILE_SIZE || OFF_PROCESS_MODE + Integer.BYTES > LOGFILE_SIZE) {
            throw new AssertionError("ETW consumer layout constants are inconsistent");
        }
    }

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        // StartTraceW(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES)
        public static final FunctionDescriptor START_TRACE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        // ControlTraceW(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG)
        public static final FunctionDescriptor CONTROL_TRACE = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, ADDRESS, JAVA_INT);
        // EnableTraceEx2(TRACEHANDLE, LPCGUID, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, PENABLE_TRACE_PARAMETERS)
        public static final FunctionDescriptor ENABLE_TRACE = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT, JAVA_BYTE, JAVA_LONG, JAVA_LONG, JAVA_INT, ADDRESS);
        // OpenTraceW(PEVENT_TRACE_LOGFILEW) -> TRACEHANDLE
        public static final FunctionDescriptor OPEN_TRACE = FunctionDescriptor.of(JAVA_LONG, ADDRESS);
        // ProcessTrace(PTRACEHANDLE, ULONG count, LPFILETIME start, LPFILETIME end) -> ULONG
        public static final FunctionDescriptor PROCESS_TRACE = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        // CloseTrace(TRACEHANDLE) -> ULONG
        public static final FunctionDescriptor CLOSE_TRACE = FunctionDescriptor.of(JAVA_INT, JAVA_LONG);
        // EventRecordCallback: void (EVENT_RECORD*) — UPCALL DEL CONSUMIDOR
        public static final FunctionDescriptor EVENT_RECORD_CB = FunctionDescriptor.ofVoid(ADDRESS);
        // BufferCallback: ULONG (EVENT_TRACE_LOGFILEW*) — UPCALL DE FRENO (FALSE ABORTA ProcessTrace)
        public static final FunctionDescriptor BUFFER_CB = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        // CAPTURA GetLastError DE OpenTraceW (DEVUELVE INVALID_PROCESSTRACE_HANDLE Y EL MOTIVO VIVE AHI)
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle START_TRACE, CONTROL_TRACE, ENABLE_TRACE, OPEN_TRACE, PROCESS_TRACE, CLOSE_TRACE;
    // CAPTURA DE GetLastError PARA OpenTraceW: MISMO MECANISMO QUE IcmpEcho/HelperPipe
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));

    static {
        MethodHandle start = null, control = null, enable = null, open = null, process = null, close = null;
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            start = LINKER.downcallHandle(adv.findOrThrow("StartTraceW"), Desc.START_TRACE);
            control = LINKER.downcallHandle(adv.findOrThrow("ControlTraceW"), Desc.CONTROL_TRACE);
            enable = LINKER.downcallHandle(adv.findOrThrow("EnableTraceEx2"), Desc.ENABLE_TRACE);
            LOGGER.info(IT, "Native ETW bound (advapi32 StartTraceW/ControlTraceW/EnableTraceEx2)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native ETW unavailable: {}", t.toString());
        }
        // EL TRIO DEL CONSUMIDOR EN SU PROPIO try: SU AUSENCIA NO DEBE DESACTIVAR LA MUESTRA sample()
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            open = LINKER.downcallHandle(adv.findOrThrow("OpenTraceW"), Desc.OPEN_TRACE, Desc.CAPTURE);
            process = LINKER.downcallHandle(adv.findOrThrow("ProcessTrace"), Desc.PROCESS_TRACE);
            close = LINKER.downcallHandle(adv.findOrThrow("CloseTrace"), Desc.CLOSE_TRACE);
            LOGGER.info(IT, "Native ETW consumer bound (advapi32 OpenTraceW/ProcessTrace/CloseTrace)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native ETW consumer unavailable: {}", t.toString());
        }
        START_TRACE = start;
        CONTROL_TRACE = control;
        ENABLE_TRACE = enable;
        OPEN_TRACE = open;
        PROCESS_TRACE = process;
        CLOSE_TRACE = close;
    }

    private Etw() {}

    /** Capacidad de consumir ETW: si es posible y por que (elevado, grupo Performance Log Users, o ninguno). */
    public record EtwCapability(boolean available, String reason) {}

    /**
     * Muestra acotada de una sesion ETW en tiempo real: si arranco la sesion y si se enlazo el proveedor, el
     * codigo Win32 del primer paso que fallo (0 si todo bien), los ms realmente transcurridos y los contadores
     * propios de la sesion leidos con QUERY. Sin consumo evento-a-evento: {@code buffersWritten} es la senal de
     * actividad y {@code eventsLost}/{@code realtimeLost} el descarte esperado al no haber un consumidor.
     */
    public record Sample(boolean started, boolean providerEnabled, int code, int elapsedMs, long numberOfBuffers,
                         long buffersWritten, long eventsLost, long realtimeLost) {}

    /** Una entrada del histograma: el id crudo de EventDescriptor.Id y su cuenta observada, sin interpretacion. */
    public record IdCount(int id, long count) {}

    /**
     * Resumen del consumidor ETW por evento: si el consumidor corrio de punta a punta ({@code started}), el codigo
     * Win32 del fallo (0 si todo bien), los ms transcurridos, el total de eventos vistos y un histograma top-N de
     * EventDescriptor.Id CRUDOS. Cuando el consumidor arranca, {@code mapped} queda true (se aplico la tabla del
     * manifiesto de docs/X8.md) y los contadores derivados —retransmisiones, RST entrante/saliente y fallos de
     * conexion— son la suma exacta de sus ids sobre el histograma completo; sin elevacion nada arranca, mapped
     * queda false y los contadores en 0. Los ids no mapeados siguen sin etiqueta en el histograma.
     */
    public record Events(boolean started, int code, int elapsedMs, long eventsSeen, List<IdCount> histogram,
                         boolean mapped, long retrans, long rstIn, long rstOut, long connFail) {}

    /** Indica si el binding contra las APIs de control de traza quedo enlazado. */
    public static boolean available() {
        return START_TRACE != null && CONTROL_TRACE != null && ENABLE_TRACE != null;
    }

    /** Indica si el binding del consumidor (OpenTraceW/ProcessTrace/CloseTrace) quedo enlazado ademas del control. */
    public static boolean eventsAvailable() {
        return available() && OPEN_TRACE != null && PROCESS_TRACE != null && CLOSE_TRACE != null;
    }

    // RESPONDE LA CAPACIDAD SEGUN EL TOKEN ACTUAL; NUNCA ARRANCA UNA SESION DE TRAZA
    public static EtwCapability probe() {
        EtwCapability cap;
        if (Privilege.elevated()) {
            cap = new EtwCapability(true, "process is elevated");
        } else if (Privilege.memberOf(PERF_LOG_USERS)) {
            cap = new EtwCapability(true, "member of Performance Log Users (S-1-5-32-559)");
        } else {
            cap = new EtwCapability(false, "not elevated and not in Performance Log Users; real-time ETW consumption runs only in the elevated helper");
        }
        LOGGER.info(IT, "ETW capability: available={} ({})", cap.available(), cap.reason());
        return cap;
    }

    /**
     * Levanta una sesion de traza en tiempo real acotada contra Microsoft-Windows-TCPIP, la deja correr unos
     * segundos y devuelve sus contadores. Sin elevacion ni pertenencia a Performance Log Users, {@code StartTraceW}
     * devuelve {@code ERROR_ACCESS_DENIED} y la muestra sale honesta (started=false con el codigo). La sesion se
     * para siempre, incluso ante fallo.
     */
    public static Sample sample() {
        if (!available()) return new Sample(false, false, -1, 0, 0, 0, 0, 0);
        armReaper();
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment name = wide(ar, SESSION);
            // PARA UNA SESION COLGADA CON ESTE NOMBRE ANTES DE ARRANCAR (UNA CORRIDA PREVIA PUDO DEJARLA VIVA)
            controlByName(ar, name, CTRL_STOP);

            MemorySegment handleOut = ar.allocate(JAVA_LONG);
            int rc = startTrace(ar, name, handleOut);
            if (rc == ERROR_ALREADY_EXISTS) {
                controlByName(ar, name, CTRL_STOP);
                rc = startTrace(ar, name, handleOut);
            }
            if (rc != 0) {
                LOGGER.info(IT, "ETW session start denied rc={} (elevated={})", rc, Privilege.elevated());
                return new Sample(false, false, rc, 0, 0, 0, 0, 0);
            }
            long handle = handleOut.get(JAVA_LONG, 0);
            sessionUp = true;
            boolean providerEnabled = false;
            int elapsed = 0;
            long numBuf = 0, bufWritten = 0, eventsLost = 0, rtLost = 0;
            try {
                int re;
                try {
                    re = (int) ENABLE_TRACE.invokeExact(handle, seg(ar, TCPIP_GUID), ENABLE_PROVIDER,
                            (byte) LEVEL_INFO, 0L, 0L, 0, MemorySegment.NULL);
                } catch (Throwable t) {
                    throw new IllegalStateException("EnableTraceEx2 threw", t);
                }
                providerEnabled = re == 0;
                if (!providerEnabled) LOGGER.debug(IT, "EnableTraceEx2 rc={}", re);

                long t0 = System.nanoTime();
                sleepBounded(SAMPLE_MS);
                elapsed = (int) ((System.nanoTime() - t0) / 1_000_000L);

                MemorySegment q = freshProps(ar);
                int rq;
                try {
                    rq = (int) CONTROL_TRACE.invokeExact(handle, MemorySegment.NULL, q, CTRL_QUERY);
                } catch (Throwable t) {
                    throw new IllegalStateException("ControlTraceW(QUERY) threw", t);
                }
                if (rq == 0) {
                    numBuf = u32(q, OFF_NUM_BUF);
                    bufWritten = u32(q, OFF_BUF_WRITTEN);
                    eventsLost = u32(q, OFF_EVENTS_LOST);
                    rtLost = u32(q, OFF_RT_LOST);
                } else {
                    LOGGER.debug(IT, "ControlTraceW(QUERY) rc={}", rq);
                }
                LOGGER.info(IT, "ETW sample: started providerEnabled={} elapsed={}ms buffers={} written={} lost={} rtLost={}",
                        providerEnabled, elapsed, numBuf, bufWritten, eventsLost, rtLost);
                return new Sample(true, providerEnabled, 0, elapsed, numBuf, bufWritten, eventsLost, rtLost);
            } finally {
                // PARA LA SESION SIEMPRE; UNA SESION DE TRAZA HUERFANA SOBREVIVE AL PROCESO
                MemorySegment stop = freshProps(ar);
                try {
                    int ignored = (int) CONTROL_TRACE.invokeExact(handle, MemorySegment.NULL, stop, CTRL_STOP);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "ControlTraceW(STOP) threw", t);
                }
                sessionUp = false;
            }
        }
    }

    /**
     * Levanta la misma sesion en tiempo real contra Microsoft-Windows-TCPIP y le ADJUNTA un consumidor por evento:
     * {@code OpenTraceW} + {@code ProcessTrace} en un hilo dedicado (que bloquea), con dos upcall —el de evento
     * cuenta por EventDescriptor.Id en un histograma acotado, el de buffer es el freno que aborta ProcessTrace—. El
     * hilo principal para la sesion tras una ventana acotada (lo que hace retornar ProcessTrace) y espera al hilo.
     * Sin elevacion ni pertenencia a Performance Log Users la sesion no arranca y el resumen sale honesto
     * (started=false con el codigo). La sesion se para siempre, incluso ante fallo.
     */
    public static Events events() {
        if (!eventsAvailable()) return new Events(false, -1, 0, 0, List.of(), false, 0, 0, 0, 0);
        armReaper();
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment name = wide(ar, SESSION);
            // PARA UNA SESION COLGADA CON ESTE NOMBRE ANTES DE ARRANCAR (UNA CORRIDA PREVIA PUDO DEJARLA VIVA)
            controlByName(ar, name, CTRL_STOP);

            MemorySegment handleOut = ar.allocate(JAVA_LONG);
            int rc = startTrace(ar, name, handleOut);
            if (rc == ERROR_ALREADY_EXISTS) {
                controlByName(ar, name, CTRL_STOP);
                rc = startTrace(ar, name, handleOut);
            }
            if (rc != 0) {
                LOGGER.info(IT, "ETW events session start denied rc={} (elevated={})", rc, Privilege.elevated());
                return new Events(false, rc, 0, 0, List.of(), false, 0, 0, 0, 0);
            }
            long sessionHandle = handleOut.get(JAVA_LONG, 0);
            sessionUp = true;
            long t0 = System.nanoTime();
            try {
                // HABILITA EL PROVEEDOR EN LA SESION; LOS EVENTOS SE BUFFERIZAN HASTA QUE EL CONSUMIDOR CORRA
                int re;
                try {
                    re = (int) ENABLE_TRACE.invokeExact(sessionHandle, seg(ar, TCPIP_GUID), ENABLE_PROVIDER,
                            (byte) LEVEL_INFO, 0L, 0L, 0, MemorySegment.NULL);
                } catch (Throwable t) {
                    throw new IllegalStateException("EnableTraceEx2 threw", t);
                }
                if (re != 0) LOGGER.debug(IT, "EnableTraceEx2 rc={}", re);

                // EL CONSUMIDOR CORRE EN SU PROPIO HILO: ProcessTrace BLOQUEA HASTA EL STOP O EL FRENO POR BUFFER
                Consumer consumer = new Consumer();
                Thread ct = ThreadTool.daemon("nexus-etw-consumer").newThread(consumer);
                ct.start();

                sleepBounded(EVENTS_MS);   // VENTANA ACOTADA DE CONSUMO

                // FRENO 1: STOP DE LA SESION HACE QUE ProcessTrace RETORNE. FRENO 2: BufferCallback DEVUELVE FALSE
                consumer.stop = true;
                MemorySegment stopProps = freshProps(ar);
                try {
                    int ignored = (int) CONTROL_TRACE.invokeExact(sessionHandle, MemorySegment.NULL, stopProps, CTRL_STOP);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "ControlTraceW(STOP) threw", t);
                }
                sessionUp = false;

                try {
                    ct.join(CONSUMER_JOIN_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                int elapsed = (int) ((System.nanoTime() - t0) / 1_000_000L);
                if (ct.isAlive()) LOGGER.warn(IT, "ETW consumer thread still running after join timeout ({}ms)", CONSUMER_JOIN_MS);

                // started=true SOLO SI EL CONSUMIDOR SE ADJUNTO Y ProcessTrace CORRIO; SI NO, CODIGO HONESTO DEL FALLO
                if (!consumer.opened) {
                    LOGGER.info(IT, "ETW consumer did not attach: OpenTraceW err={}", consumer.openErr);
                    return new Events(false, consumer.openErr, elapsed, 0, List.of(), false, 0, 0, 0, 0);
                }
                List<IdCount> hist = consumer.topHistogram();
                // FASE 2: APLICA LA TABLA DEL MANIFIESTO (docs/X8.md) SOBRE EL HISTOGRAMA COMPLETO; mapped=true = TABLA APLICADA
                Mapped m = mapCounters(consumer.histogram);
                LOGGER.info(IT, "ETW events: consumed eventsSeen={} distinctIds={} top={} retrans={} rstIn={} rstOut={} connFail={} elapsed={}ms",
                        consumer.eventsSeen, hist.size(), hist.isEmpty() ? "-" : hist.get(0),
                        m.retrans(), m.rstIn(), m.rstOut(), m.connFail(), elapsed);
                return new Events(true, 0, elapsed, consumer.eventsSeen, hist, true, m.retrans(), m.rstIn(), m.rstOut(), m.connFail());
            } finally {
                // PARA LA SESION SIEMPRE (IDEMPOTENTE); UNA SESION DE TRAZA HUERFANA SOBREVIVE AL PROCESO
                if (sessionUp) {
                    MemorySegment stop = freshProps(ar);
                    try {
                        int ignored = (int) CONTROL_TRACE.invokeExact(sessionHandle, MemorySegment.NULL, stop, CTRL_STOP);
                    } catch (Throwable t) {
                        LOGGER.debug(IT, "ControlTraceW(STOP) threw", t);
                    }
                    sessionUp = false;
                }
            }
        }
    }

    // LEE EventDescriptor.Id (USHORT) DE UN EVENT_RECORD. MISMO LECTOR QUE USA EL CALLBACK Y LA PRUEBA DE FIXTURE.
    // EL SEGMENTO DE UN UPCALL LLEGA SIN TAMANO: HAY QUE REINTERPRETARLO A EVENT_RECORD_SIZE ANTES DE LEER
    static int readEventId(MemorySegment record) {
        return record.reinterpret(EVENT_RECORD_SIZE).get(JAVA_SHORT, OFF_EVENT_ID) & 0xFFFF;
    }

    // CUENTAS DERIVADAS DEL MAPEO FASE 2: SUMA POR CATEGORIA DE LOS IDS DEL MANIFIESTO DE ESTA MAQUINA
    record Mapped(long retrans, long rstIn, long rstOut, long connFail) {}

    // SUMA DEL HISTOGRAMA COMPLETO (NO DEL TOP-N) POR CATEGORIA: UN ID DE CUENTA BAJA NO SE PIERDE EN EL TOP-N.
    // CORRE EN EL PRINCIPAL TRAS join(); LEE EL ARRAY DEL CONSUMIDOR POR INDICE EXACTO (LOS IDS SON USHORT)
    static Mapped mapCounters(int[] histogram) {
        return new Mapped(
                bucket(histogram, EV_RETRANS_CONNECT) + bucket(histogram, EV_RETRANS_DATA),
                bucket(histogram, EV_RST_RECV),
                bucket(histogram, EV_RST_SEND),
                bucket(histogram, EV_CONNECT_TIMEOUT) + bucket(histogram, EV_CONNECT_RST));
    }

    private static long bucket(int[] h, int id) {
        return h[id] & 0xFFFFFFFFL;
    }

    // ESTADO POR EJECUCION DEL CONSUMIDOR: DOS UPCALL EN ARENA CONFINADA A SU HILO, TRAZA EN TIEMPO REAL Y PROCESO.
    // HISTOGRAMA FIJO INDEXADO POR EL ID; EL PRINCIPAL LO LEE TRAS join(). LOS CUERPOS DE CALLBACK SON TOTALES
    private static final class Consumer implements Runnable {
        // ID USHORT -> CUENTA: TAMANO FIJO (256KB), INCREMENTO SIN ASIGNAR NI RAMIFICAR EN EL CAMINO CALIENTE
        private final int[] histogram = new int[1 << 16];
        // ESCRITO SOLO POR ESTE HILO; LEIDO POR EL PRINCIPAL TRAS join()
        private long eventsSeen;
        private volatile boolean opened;   // ¿OpenTraceW DIO UN HANDLE VALIDO Y ProcessTrace CORRIO?
        private volatile int openErr;      // GetLastError DE OpenTraceW SI FALLO
        private volatile boolean stop;     // FRENO: EL PRINCIPAL LO PONE PARA QUE BufferCallback ABORTE ProcessTrace

        @Override
        public void run() {
            // ARENA CONFINADA A ESTE HILO: LOS STUBS Y EL EVENT_TRACE_LOGFILEW VIVEN LO QUE DURA ProcessTrace
            try (Arena ar = Arena.ofConfined()) {
                MethodHandles.Lookup lk = MethodHandles.lookup();
                // CALLBACK DE INSTANCIA: findVirtual + bindTo(this) ES LA FORMA QUE registerForUpcall ENLAZA EN LA IMAGEN NATIVA
                MemorySegment onEvent = LINKER.upcallStub(
                        lk.findVirtual(Consumer.class, "onEvent", MethodType.methodType(void.class, MemorySegment.class)).bindTo(this),
                        Desc.EVENT_RECORD_CB, ar);
                MemorySegment onBuffer = LINKER.upcallStub(
                        lk.findVirtual(Consumer.class, "onBuffer", MethodType.methodType(int.class, MemorySegment.class)).bindTo(this),
                        Desc.BUFFER_CB, ar);

                MemorySegment logfile = ar.allocate(LOGFILE_SIZE, 8);   // ARENA ZEROA; ALINEADO A 8 PARA LOS PUNTEROS
                logfile.set(ADDRESS, OFF_LOGFILE_NAME_PTR, MemorySegment.NULL);   // SIN FICHERO: TIEMPO REAL
                logfile.set(ADDRESS, OFF_LOGGER_NAME_PTR, wide(ar, SESSION));
                logfile.set(JAVA_INT, OFF_PROCESS_MODE, PROCESS_TRACE_MODE);
                logfile.set(ADDRESS, OFF_BUFFER_CB, onBuffer);
                logfile.set(ADDRESS, OFF_EVENT_CB, onEvent);
                logfile.set(ADDRESS, OFF_CONTEXT, MemorySegment.NULL);

                MemorySegment cap = ar.allocate(CAP_LAYOUT);
                long handle;
                try {
                    handle = (long) OPEN_TRACE.invokeExact(cap, logfile);
                } catch (Throwable t) {
                    throw new IllegalStateException("OpenTraceW threw", t);
                }
                if (handle == INVALID_TRACE_HANDLE) {
                    openErr = (int) LAST_ERROR.get(cap, 0L);
                    LOGGER.debug(IT, "OpenTraceW failed err={}", openErr);
                    return;
                }
                opened = true;
                try {
                    MemorySegment handles = ar.allocate(JAVA_LONG);
                    handles.set(JAVA_LONG, 0, handle);
                    int pr;
                    try {
                        pr = (int) PROCESS_TRACE.invokeExact(handles, 1, MemorySegment.NULL, MemorySegment.NULL);
                    } catch (Throwable t) {
                        throw new IllegalStateException("ProcessTrace threw", t);
                    }
                    if (pr != 0) LOGGER.debug(IT, "ProcessTrace rc={}", pr);
                } finally {
                    try {
                        int ignored = (int) CLOSE_TRACE.invokeExact(handle);
                    } catch (Throwable t) {
                        LOGGER.debug(IT, "CloseTrace threw", t);
                    }
                }
            } catch (Throwable t) {
                LOGGER.warn(IT, "ETW consumer thread failed", t);
            }
        }

        // CALLBACK DE EVENTO (UPCALL). CUERPO TOTAL: SOLO INCREMENTA; NUNCA DEJA ESCAPAR UNA EXCEPCION AL NATIVO
        void onEvent(MemorySegment rec) {
            try {
                histogram[readEventId(rec)]++;
                eventsSeen++;
            } catch (Throwable t) {
                // UNA EXCEPCION QUE ESCAPA UN UPCALL MATA EL PROCESO: SE TRAGA SIEMPRE
            }
        }

        // CALLBACK DE BUFFER (UPCALL). TRUE(1) SIGUE; FALSE(0) ABORTA ProcessTrace (FRENO POR VENTANA/VOLUMEN)
        // CUERPO TOTAL: ANTE CUALQUIER FALLO ABORTA (0) EN VEZ DE DEJAR ESCAPAR LA EXCEPCION AL NATIVO
        int onBuffer(MemorySegment logfile) {
            try {
                return stop || eventsSeen >= EVENTS_CAP ? 0 : 1;
            } catch (Throwable t) {
                return 0;
            }
        }

        // TOP-N DEL HISTOGRAMA POR CUENTA DESCENDENTE, ACOTADO A MAX_HISTOGRAM_IDS. CORRE EN EL PRINCIPAL TRAS join()
        List<IdCount> topHistogram() {
            List<IdCount> all = new ArrayList<>();
            for (int id = 0; id < histogram.length; id++) {
                if (histogram[id] != 0) all.add(new IdCount(id, histogram[id] & 0xFFFFFFFFL));
            }
            all.sort((a, b) -> Long.compare(b.count(), a.count()));
            return all.size() > MAX_HISTOGRAM_IDS ? new ArrayList<>(all.subList(0, MAX_HISTOGRAM_IDS)) : all;
        }
    }

    // ===================== INTERNO =====================

    // EL TOPE DE VIDA DEL HELPER SALE POR System.exit Y SE SALTARIA EL finally DE ARRIBA; EL GANCHO DE CIERRE SI CORRE
    private static volatile boolean sessionUp;
    private static volatile boolean reaperArmed;

    private static synchronized void armReaper() {
        if (reaperArmed) return;
        reaperArmed = true;
        try {
            Runtime.getRuntime().addShutdownHook(ThreadTool.daemon("nexus-etw-reaper").newThread(() -> {
                if (!sessionUp) return;
                try (Arena ar = Arena.ofConfined()) {
                    controlByName(ar, wide(ar, SESSION), CTRL_STOP);
                }
            }));
        } catch (Throwable t) {
            LOGGER.debug(IT, "could not arm the ETW shutdown hook", t);
        }
    }

    private static int startTrace(Arena ar, MemorySegment name, MemorySegment handleOut) {
        MemorySegment props = freshProps(ar);
        handleOut.set(JAVA_LONG, 0, 0L);
        try {
            return (int) START_TRACE.invokeExact(handleOut, name, props);
        } catch (Throwable t) {
            throw new IllegalStateException("StartTraceW threw", t);
        }
    }

    // PARA/CONSULTA POR NOMBRE (handle=0): USADO PARA MATAR UNA SESION COLGADA ANTES DE ARRANCAR
    private static void controlByName(Arena ar, MemorySegment name, int code) {
        MemorySegment props = freshProps(ar);
        try {
            int ignored = (int) CONTROL_TRACE.invokeExact(0L, name, props, code);
        } catch (Throwable t) {
            LOGGER.debug(IT, "ControlTraceW by name threw", t);
        }
    }

    // BUFFER EVENT_TRACE_PROPERTIES LIMPIO Y CONFIGURADO PARA UNA SESION EN TIEMPO REAL (SIN FICHERO)
    private static MemorySegment freshProps(Arena ar) {
        MemorySegment p = ar.allocate(ALLOC);   // ARENA ZEROA LA MEMORIA
        p.set(JAVA_INT, OFF_WNODE_SIZE, (int) ALLOC);
        p.set(JAVA_INT, OFF_CLIENT_CTX, CLIENT_QPC);
        p.set(JAVA_INT, OFF_WNODE_FLAGS, WNODE_FLAG_TRACED_GUID);
        p.set(JAVA_INT, OFF_BUFSIZE, 64);   // KB POR BUFFER
        p.set(JAVA_INT, OFF_MIN_BUF, 4);
        p.set(JAVA_INT, OFF_MAX_BUF, 16);
        p.set(JAVA_INT, OFF_LOGMODE, REAL_TIME_MODE);
        p.set(JAVA_INT, OFF_FLUSH, 1);   // FLUSH CADA SEGUNDO
        p.set(JAVA_INT, OFF_LOGFILE_NAME, 0);   // SIN FICHERO DE SALIDA
        p.set(JAVA_INT, OFF_LOGGER_NAME, (int) PROPS_SIZE);   // EL NOMBRE VA JUSTO TRAS LA ESTRUCTURA
        return p;
    }

    private static long u32(MemorySegment s, long off) {
        return s.get(JAVA_INT, off) & 0xFFFFFFFFL;
    }

    private static void sleepBounded(int ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // GUID EN LAYOUT BINARIO x64: Data1(UINT32 LE), Data2/Data3(UINT16 LE), Data4[8] TAL CUAL
    private static byte[] guid(int d1, int d2, int d3, int... d4) {
        byte[] b = new byte[16];
        b[0] = (byte) d1;
        b[1] = (byte) (d1 >>> 8);
        b[2] = (byte) (d1 >>> 16);
        b[3] = (byte) (d1 >>> 24);
        b[4] = (byte) d2;
        b[5] = (byte) (d2 >>> 8);
        b[6] = (byte) d3;
        b[7] = (byte) (d3 >>> 8);
        for (int i = 0; i < 8; i++) b[8 + i] = (byte) d4[i];
        return b;
    }

    private static MemorySegment seg(Arena ar, byte[] bytes) {
        MemorySegment s = ar.allocate(bytes.length);
        MemorySegment.copy(bytes, 0, s, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return s;
    }

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA LPCWSTR DE ENTRADA)
    private static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }
}
