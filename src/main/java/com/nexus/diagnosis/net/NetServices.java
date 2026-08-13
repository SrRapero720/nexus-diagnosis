package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Estado de los servicios de red de Windows (§10) via el SCM de advapi32, sin privilegios de administrador.
 * Consulta los servicios cuya caida produce sintomas de red confusos (BFE, Dnscache, Dhcp, NlaSvc...) y de
 * cada uno saca estado de ejecucion (QueryServiceStatusEx), tipo de arranque y nombre visible
 * (QueryServiceConfigW). El resumen de salud marca los que estan detenidos debiendo correr. No lanza procesos.
 */
@SuppressWarnings("restricted")
public final class NetServices {
    private static final Marker IT = MarkerManager.getMarker(NetServices.class.getSimpleName());

    private static final int SC_MANAGER_CONNECT = 0x0001;
    private static final int SERVICE_QUERY_CONFIG = 0x0001, SERVICE_QUERY_STATUS = 0x0004;
    private static final int SC_STATUS_PROCESS_INFO = 0;
    // SERVICE_STATUS_PROCESS x64 (36): dwCurrentState@4. QUERY_SERVICE_CONFIGW: dwStartType@4, lpDisplayName@56 (PTR)
    private static final int STATUS_SIZE = 36, OFF_CURRENT_STATE = 4;
    private static final long OFF_START_TYPE = 4, OFF_DISPLAY_NAME = 56;
    private static final int SERVICE_RUNNING = 4, SERVICE_STOPPED = 1, START_AUTO = 2;
    private static final int ERROR_INSUFFICIENT_BUFFER = 122;
    // SERVICIOS CUYO FALLO DA SINTOMAS DE RED CONFUSOS; BFE PRIMERO (SIN EL, WFP MUERE Y LA RED SE ROMPE RARO)
    public static final String[] WATCHED = {"BFE", "Dnscache", "Dhcp", "NlaSvc", "netprofm", "iphlpsvc",
            "WinHttpAutoProxySvc", "WlanSvc", "nsi", "Winmgmt"};

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        // OpenSCManagerW, OpenServiceW
        public static final FunctionDescriptor OPEN_SC = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor QUERY_STATUS = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor QUERY_CONFIG = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor CLOSE_SC = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle OPEN_SCM, OPEN_SVC, QUERY_STATUS, QUERY_CONFIG, CLOSE_SVC;

    static {
        MethodHandle scm = null, svc = null, status = null, config = null, close = null;
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            scm = LINKER.downcallHandle(adv.findOrThrow("OpenSCManagerW"), Desc.OPEN_SC);
            svc = LINKER.downcallHandle(adv.findOrThrow("OpenServiceW"), Desc.OPEN_SC);
            status = LINKER.downcallHandle(adv.findOrThrow("QueryServiceStatusEx"), Desc.QUERY_STATUS);
            config = LINKER.downcallHandle(adv.findOrThrow("QueryServiceConfigW"), Desc.QUERY_CONFIG);
            close = LINKER.downcallHandle(adv.findOrThrow("CloseServiceHandle"), Desc.CLOSE_SC);
            LOGGER.info(IT, "Native SCM bound (advapi32 OpenSCManagerW/QueryServiceStatusEx/QueryServiceConfigW)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native SCM unavailable: {}", t.toString());
        }
        OPEN_SCM = scm;
        OPEN_SVC = svc;
        QUERY_STATUS = status;
        QUERY_CONFIG = config;
        CLOSE_SVC = close;
    }

    private NetServices() {}

    /**
     * Estado de un servicio: nombre corto, nombre visible, estado (SERVICE_STATUS.dwCurrentState) y tipo de
     * arranque (2 automatico, 3 manual, 4 deshabilitado); estado -1 si no se pudo abrir/consultar.
     */
    public record Service(String name, String display, int state, int startType) {
        public boolean running() {
            return state == SERVICE_RUNNING;
        }

        public boolean stopped() {
            return state == SERVICE_STOPPED;
        }

        public boolean automatic() {
            return startType == START_AUTO;
        }

        public String stateText() {
            return switch (state) {
                case 1 -> "Stopped";
                case 2 -> "Start pending";
                case 3 -> "Stop pending";
                case 4 -> "Running";
                case 5 -> "Continue pending";
                case 6 -> "Pause pending";
                case 7 -> "Paused";
                default -> "Unknown";
            };
        }

        public String startTypeText() {
            return switch (startType) {
                case 0 -> "Boot";
                case 1 -> "System";
                case 2 -> "Automatic";
                case 3 -> "Manual";
                case 4 -> "Disabled";
                default -> "Unknown";
            };
        }
    }

    /** Indica si el binding contra el SCM quedo enlazado y las consultas son invocables. */
    public static boolean available() {
        return OPEN_SCM != null && QUERY_STATUS != null && QUERY_CONFIG != null;
    }

    // ABRE EL SCM Y CONSULTA CADA SERVICIO VIGILADO; ESTADO Y ARRANQUE + NOMBRE VISIBLE. STANDARD USER PUEDE CONSULTAR
    public static List<Service> services() {
        List<Service> out = new ArrayList<>();
        if (OPEN_SCM == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment scm;
            try {
                scm = (MemorySegment) OPEN_SCM.invokeExact(MemorySegment.NULL, MemorySegment.NULL, SC_MANAGER_CONNECT);
            } catch (Throwable t) {
                throw new IllegalStateException("OpenSCManagerW failed", t);
            }
            if (scm.address() == 0) {
                LOGGER.warn(IT, "OpenSCManagerW returned NULL");
                return out;
            }
            try {
                for (String name: WATCHED) out.add(query(ar, scm, name));
            } finally {
                closeHandle(scm);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "services() failed", e);
        }
        return out;
    }

    // RESUMEN DE SALUD: SERVICIOS DETENIDOS QUE DEBERIAN CORRER (AUTOMATICOS); WlanSvc SOLO SI HAY WIFI PRESENTE
    public static List<Service> stoppedButShouldRun(List<Service> services, boolean wifiPresent) {
        List<Service> bad = new ArrayList<>();
        for (Service s: services) {
            if (s.stopped() && s.automatic() && (!"WlanSvc".equals(s.name()) || wifiPresent)) bad.add(s);
        }
        return bad;
    }

    // ===================== HELPERS NATIVOS =====================

    // ABRE UN SERVICIO Y LEE ESTADO (QueryServiceStatusEx) + ARRANQUE/NOMBRE (QueryServiceConfigW, DOS LLAMADAS)
    private static Service query(Arena ar, MemorySegment scm, String name) {
        MemorySegment svc;
        try {
            svc = (MemorySegment) OPEN_SVC.invokeExact(scm, wide(ar, name), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        } catch (Throwable t) {
            return new Service(name, "", -1, -1);
        }
        if (svc.address() == 0) return new Service(name, "", -1, -1);
        try {
            int state = queryState(ar, svc);
            int[] startAndDisplay = new int[1];
            String display = queryConfig(ar, svc, startAndDisplay);
            return new Service(name, display, state, startAndDisplay[0]);
        } finally {
            closeHandle(svc);
        }
    }

    // dwCurrentState DE SERVICE_STATUS_PROCESS (BUFFER FIJO DE 36 BYTES), O -1 SI FALLA
    private static int queryState(Arena ar, MemorySegment svc) {
        MemorySegment buf = ar.allocate(STATUS_SIZE);
        MemorySegment needed = ar.allocate(JAVA_INT);
        try {
            if ((int) QUERY_STATUS.invokeExact(svc, SC_STATUS_PROCESS_INFO, buf, STATUS_SIZE, needed) == 0) return -1;
        } catch (Throwable t) {
            return -1;
        }
        return buf.get(JAVA_INT, OFF_CURRENT_STATE);
    }

    // dwStartType (EN start[0]) Y lpDisplayName DE QUERY_SERVICE_CONFIGW: TAMANO PRIMERO, ASIGNAR, LEER
    private static String queryConfig(Arena ar, MemorySegment svc, int[] start) {
        start[0] = -1;
        MemorySegment needed = ar.allocate(JAVA_INT);
        int rc;
        try {
            // PRIMERA LLAMADA CON buf=NULL, cb=0: FALLA CON ERROR_INSUFFICIENT_BUFFER Y needed RECIBE EL TAMANO
            rc = (int) QUERY_CONFIG.invokeExact(svc, MemorySegment.NULL, 0, needed);
        } catch (Throwable t) {
            return "";
        }
        int size = needed.get(JAVA_INT, 0);
        if (rc != 0 || size <= 0) return "";   // SIN ERROR DE BUFFER O TAMANO ABSURDO: NADA QUE LEER
        MemorySegment cfg = ar.allocate(size);
        try {
            if ((int) QUERY_CONFIG.invokeExact(svc, cfg, size, needed) == 0) return "";
        } catch (Throwable t) {
            return "";
        }
        start[0] = cfg.get(JAVA_INT, OFF_START_TYPE);
        long displayPtr = cfg.get(ADDRESS, OFF_DISPLAY_NAME).address();
        return displayPtr == 0 ? "" : wstr(displayPtr);
    }

    private static void closeHandle(MemorySegment h) {
        try {
            int ignored = (int) CLOSE_SVC.invokeExact(h);
        } catch (Throwable t) {
            LOGGER.debug(IT, "CloseServiceHandle failed", t);
        }
    }

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA LPCWSTR DE ENTRADA)
    private static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    // CADENA UTF-16 NULL-TERMINADA APUNTADA POR ptr (LPWSTR), ACOTADA DEFENSIVAMENTE
    private static String wstr(long ptr) {
        if (ptr == 0) return "";
        MemorySegment s = MemorySegment.ofAddress(ptr).reinterpret(1024);
        StringBuilder b = new StringBuilder(64);
        for (long i = 0; i < 512; i++) {
            char c = (char) (s.get(JAVA_SHORT, i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }
}
