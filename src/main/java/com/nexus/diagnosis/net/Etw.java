package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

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

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        // StartTraceW(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES)
        public static final FunctionDescriptor START_TRACE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        // ControlTraceW(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG)
        public static final FunctionDescriptor CONTROL_TRACE = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, ADDRESS, JAVA_INT);
        // EnableTraceEx2(TRACEHANDLE, LPCGUID, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, PENABLE_TRACE_PARAMETERS)
        public static final FunctionDescriptor ENABLE_TRACE = FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT, JAVA_BYTE, JAVA_LONG, JAVA_LONG, JAVA_INT, ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle START_TRACE, CONTROL_TRACE, ENABLE_TRACE;

    static {
        MethodHandle start = null, control = null, enable = null;
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            start = LINKER.downcallHandle(adv.findOrThrow("StartTraceW"), Desc.START_TRACE);
            control = LINKER.downcallHandle(adv.findOrThrow("ControlTraceW"), Desc.CONTROL_TRACE);
            enable = LINKER.downcallHandle(adv.findOrThrow("EnableTraceEx2"), Desc.ENABLE_TRACE);
            LOGGER.info(IT, "Native ETW bound (advapi32 StartTraceW/ControlTraceW/EnableTraceEx2)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native ETW unavailable: {}", t.toString());
        }
        START_TRACE = start;
        CONTROL_TRACE = control;
        ENABLE_TRACE = enable;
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

    /** Indica si el binding contra las APIs de control de traza quedo enlazado. */
    public static boolean available() {
        return START_TRACE != null && CONTROL_TRACE != null && ENABLE_TRACE != null;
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
