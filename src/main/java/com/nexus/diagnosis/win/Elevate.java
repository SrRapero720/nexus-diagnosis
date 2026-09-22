package com.nexus.diagnosis.win;

import com.nexus.diagnosis.NexusBootstrap;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

// ELEVA EL PROPIO EJECUTABLE COMO AYUDANTE MEDIANTE SHELL32 Y EL VERBO RUNAS.
// LA RUTA PROCEDE DEL PROCESO ACTUAL; EL RECHAZO DE UAC DEVUELVE DECLINED SIN REINTENTAR.
@SuppressWarnings("restricted")
public final class Elevate {
    private static final Marker IT = MarkerManager.getMarker(Elevate.class.getSimpleName());

    private static final int SEE_MASK_NOCLOSEPROCESS = 0x00000040, SEE_MASK_NOASYNC = 0x00000100;
    private static final int SW_HIDE = 0, ERROR_CANCELLED = 1223, COINIT_APARTMENTTHREADED = 0x2;
    private static final int MAX_PATH_WCHARS = 32768;

    // SHELLEXECUTEINFOW x64 (112): cbSize@0, fMask@4, hwnd@8, lpVerb@16, lpFile@24, lpParameters@32,
    // lpDirectory@40, nShow@48, hInstApp@56, lpIDList@64, lpClass@72, hkeyClass@80, dwHotKey@88, hIcon@96, hProcess@104
    private static final StructLayout SEI_LAYOUT = MemoryLayout.structLayout(
            JAVA_INT.withName("cbSize"), JAVA_INT.withName("fMask"), ADDRESS.withName("hwnd"),
            ADDRESS.withName("lpVerb"), ADDRESS.withName("lpFile"), ADDRESS.withName("lpParameters"),
            ADDRESS.withName("lpDirectory"), JAVA_INT.withName("nShow"), MemoryLayout.paddingLayout(4),
            ADDRESS.withName("hInstApp"), ADDRESS.withName("lpIDList"), ADDRESS.withName("lpClass"),
            ADDRESS.withName("hkeyClass"), JAVA_INT.withName("dwHotKey"), MemoryLayout.paddingLayout(4),
            ADDRESS.withName("hIcon"), ADDRESS.withName("hProcess"));
    public static final long SEI_SIZE = SEI_LAYOUT.byteSize();
    private static final long OFF_CBSIZE = 0, OFF_FMASK = 4, OFF_VERB = 16, OFF_FILE = 24, OFF_PARAMS = 32,
            OFF_DIR = 40, OFF_NSHOW = 48, OFF_HPROCESS = 104;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        // ShellExecuteExW (CON CAPTURA), GetProcessId, CloseHandle
        public static final FunctionDescriptor SHELL_EXEC = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor MOD_FILE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT);
        // WaitForSingleObject, CoInitializeEx
        public static final FunctionDescriptor WAIT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor EXIT_CODE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CO_UNINIT = FunctionDescriptor.ofVoid();
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));

    private static final MethodHandle SHELL_EXEC, GET_MODULE_FILE, GET_PROCESS_ID, WAIT_OBJECT, GET_EXIT_CODE,
            CLOSE_HANDLE, CO_INIT, CO_UNINIT;

    static {
        MethodHandle shell = null, modFile = null, procId = null, wait = null, exit = null, close = null,
                coInit = null, coUninit = null;
        try {
            SymbolLookup sh = SymbolLookup.libraryLookup("shell32.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup ole = SymbolLookup.libraryLookup("ole32.dll", Arena.global());
            shell = LINKER.downcallHandle(sh.findOrThrow("ShellExecuteExW"), Desc.SHELL_EXEC, Desc.CAPTURE);
            modFile = LINKER.downcallHandle(k32.findOrThrow("GetModuleFileNameW"), Desc.MOD_FILE);
            procId = LINKER.downcallHandle(k32.findOrThrow("GetProcessId"), Desc.SHELL_EXEC);
            wait = LINKER.downcallHandle(k32.findOrThrow("WaitForSingleObject"), Desc.WAIT);
            exit = LINKER.downcallHandle(k32.findOrThrow("GetExitCodeProcess"), Desc.EXIT_CODE);
            close = LINKER.downcallHandle(k32.findOrThrow("CloseHandle"), Desc.SHELL_EXEC);
            coInit = LINKER.downcallHandle(ole.findOrThrow("CoInitializeEx"), Desc.WAIT);
            coUninit = LINKER.downcallHandle(ole.findOrThrow("CoUninitialize"), Desc.CO_UNINIT);
            LOGGER.info(IT, "Native elevation bound (shell32 ShellExecuteExW), SHELLEXECUTEINFOW size={}", SEI_SIZE);
            if (SEI_SIZE != 112)
                LOGGER.warn(IT, "SHELLEXECUTEINFOW computed size {} != expected 112 — layout mismatch", SEI_SIZE);
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native elevation unavailable: {}", t.toString());
        }
        SHELL_EXEC = shell;
        GET_MODULE_FILE = modFile;
        GET_PROCESS_ID = procId;
        WAIT_OBJECT = wait;
        GET_EXIT_CODE = exit;
        CLOSE_HANDLE = close;
        CO_INIT = coInit;
        CO_UNINIT = coUninit;
    }

    private Elevate() {}

    // ESTADO DEL LANZAMIENTO ELEVADO.
    public enum State {LAUNCHED, DECLINED, FAILED, UNAVAILABLE_IN_DEV}

    // RESULTADO DEL LANZAMIENTO: ESTADO, PID, HANDLE ABIERTO Y CÓDIGO WIN32 DEL FALLO.
    // EL LLAMADOR DEBE ESPERAR Y CERRAR EL HANDLE AL TERMINAR.
    public record Result(State state, long pid, long process, int error) {}

    // INDICA SI EL ENLACE NATIVO CONTRA SHELL32 QUEDO ENLAZADO.
    public static boolean available() {
        return SHELL_EXEC != null;
    }

    // ¿SE EJECUTA DENTRO DE LA IMAGEN NATIVA? (NO OLFATEAR NOMBRES DE EJECUTABLE)
    private static boolean imageRuntime() {
        return "runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode"));
    }

    // LANZA EL AYUDANTE CON ENDPOINT, SECRETO Y PID LOCAL PARA UNA SESION AUTORIZADA POR UAC.
    // EN DESARROLLO REQUIERE ACTIVAR LA OPCIÓN DE ELEVACIÓN; SIN ELLA DEVUELVE UNAVAILABLE_IN_DEV.
    public static Result launch(String helperId, String token) {
        return launch(helperId, token, Boolean.getBoolean("nexus.dev.elevate"));
    }

    public static Result launch(String helperId, String token, boolean development) {
        if (SHELL_EXEC == null) return new Result(State.FAILED, 0, 0, -1);
        boolean image = imageRuntime();
        // DEV SIN LA PROPIEDAD EXPLICITA: NO SE ELEVA NADA (Y NO SE DISPARA NINGUN UAC EN PRUEBAS)
        if (!image && !development) {
            LOGGER.info(IT, "Elevation unavailable in dev (not a native image, -Dnexus.dev.elevate not set)");
            return new Result(State.UNAVAILABLE_IN_DEV, 0, 0, 0);
        }

        // EL SECRETO VIAJA SOLO AQUI: LA LINEA DE COMANDOS DE UN PROCESO DE INTEGRIDAD ALTA NO LA LEE UNO MEDIO
        String switches = "--helper=" + helperId + " --token=" + token + " --parent=" + ProcessHandle.current().pid();
        String file, params;
        if (image) {
            file = moduleFileName();
            if (file == null) {
                LOGGER.warn(IT, "GetModuleFileNameW failed; cannot resolve own image path");
                return new Result(State.FAILED, 0, 0, -1);
            }
            params = switches;
        } else {
            // DEV: CONSERVA JAVAFX EN EL MODULE PATH CUANDO OPENJFX LO SEPARA DEL CLASSPATH.
            file = ProcessHandle.current().info().command().orElse(System.getProperty("java.home") + "\\bin\\java.exe");
            params = developmentArguments(System.getProperty("java.class.path"), System.getProperty("jdk.module.path"))
                    .stream().map(argument -> "\"" + argument.replaceAll("(\\\\+)$", "$1$1") + "\"")
                    .collect(Collectors.joining(" ")) + " " + switches;
        }

        boolean coInit = coInitialize();
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment sei = ar.allocate(SEI_SIZE);
            sei.set(JAVA_INT, OFF_CBSIZE, (int) SEI_SIZE);
            sei.set(JAVA_INT, OFF_FMASK, SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC);
            sei.set(ADDRESS, OFF_VERB, WinTools.wide(ar, "runas"));
            sei.set(ADDRESS, OFF_FILE, WinTools.wide(ar, file));
            sei.set(ADDRESS, OFF_PARAMS, WinTools.wide(ar, params));
            sei.set(ADDRESS, OFF_DIR, MemorySegment.NULL);   // CWD NEUTRO; EL LOG DEL HELPER YA VA A UNA RUTA POR-USUARIO ABSOLUTA
            sei.set(JAVA_INT, OFF_NSHOW, SW_HIDE);

            MemorySegment cap = ar.allocate(CAP_LAYOUT);
            int ok;
            try {
                ok = (int) SHELL_EXEC.invokeExact(cap, sei);
            } catch (Throwable t) {
                throw new IllegalStateException("ShellExecuteExW threw", t);
            }
            long hProcess = sei.get(ADDRESS, OFF_HPROCESS).address();
            if (ok == 0) {
                int err = (int) LAST_ERROR.get(cap, 0L);
                if (err == ERROR_CANCELLED) {
                    LOGGER.info(IT, "User declined the UAC elevation prompt");
                    return new Result(State.DECLINED, 0, 0, err);
                }
                LOGGER.warn(IT, "ShellExecuteExW failed err={}", err);
                return new Result(State.FAILED, 0, 0, err);
            }
            // TRUE PERO hProcess NULL: NO HAY PROCESO AL QUE FIJARSE
            if (hProcess == 0) {
                LOGGER.warn(IT, "ShellExecuteExW returned TRUE but hProcess is NULL");
                return new Result(State.FAILED, 0, 0, 0);
            }
            long pid = processId(hProcess);
            LOGGER.info(IT, "Elevated helper launched pid={}", pid);
            return new Result(State.LAUNCHED, pid, hProcess, 0);
        } finally {
            if (coInit) coUninitialize();
        }
    }

    // ARGUMENTOS COMUNES DEL HELPER JVM; LOS MODULOS DEL PADRE SIGUEN RESUELTOS EN EL PROCESO HIJO.
    static List<String> developmentArguments(String classpath, String modulePath) {
        List<String> arguments = new ArrayList<>();
        arguments.add("--enable-native-access=ALL-UNNAMED");
        arguments.add("-cp");
        arguments.add(classpath);
        if (modulePath != null && !modulePath.isBlank()) {
            arguments.add("--module-path");
            arguments.add(modulePath);
            arguments.add("--add-modules=ALL-MODULE-PATH");
        }
        arguments.add(NexusBootstrap.class.getName());
        return List.copyOf(arguments);
    }

    // ESPERA AL AYUDANTE HASTA EL PLAZO EN MILISEGUNDOS, LEE EL CÓDIGO DE SALIDA Y CIERRA EL HANDLE.
    public static int reap(long hProcess, int timeoutMs) {
        if (hProcess == 0 || WAIT_OBJECT == null) return -1;
        MemorySegment h = MemorySegment.ofAddress(hProcess);
        int code = -1;
        try (Arena ar = Arena.ofConfined()) {
            int ignored = (int) WAIT_OBJECT.invokeExact(h, timeoutMs);
            MemorySegment out = ar.allocate(JAVA_INT);
            if ((int) GET_EXIT_CODE.invokeExact(h, out) != 0) code = out.get(JAVA_INT, 0);
        } catch (Throwable t) {
            LOGGER.debug(IT, "reap failed", t);
        } finally {
            try {
                int ignored = (int) CLOSE_HANDLE.invokeExact(h);
            } catch (Throwable t) {
                LOGGER.debug(IT, "CloseHandle(hProcess) failed", t);
            }
        }
        return code;
    }

    // ===================== HELPERS NATIVOS =====================

    // RUTA DE LA IMAGEN EN EJECUCION VIA GetModuleFileNameW(NULL): AUTORITATIVA Y SIN OLFATEO DE NOMBRES
    private static String moduleFileName() {
        if (GET_MODULE_FILE == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment buf = ar.allocate((long) MAX_PATH_WCHARS * 2);
            int n = (int) GET_MODULE_FILE.invokeExact(MemorySegment.NULL, buf, MAX_PATH_WCHARS);
            if (n <= 0) return null;
            StringBuilder b = new StringBuilder(n);
            for (int i = 0; i < n; i++) {
                char c = (char) (buf.get(JAVA_SHORT, (long) i * 2) & 0xFFFF);
                if (c == 0) break;
                b.append(c);
            }
            return b.toString();
        } catch (Throwable t) {
            LOGGER.warn(IT, "GetModuleFileNameW threw", t);
            return null;
        }
    }

    private static long processId(long hProcess) {
        try {
            return (int) GET_PROCESS_ID.invokeExact(MemorySegment.ofAddress(hProcess)) & 0xFFFFFFFFL;
        } catch (Throwable t) {
            LOGGER.debug(IT, "GetProcessId failed", t);
            return 0;
        }
    }

    // STA BEST-EFFORT: SOLO SE DES-INICIALIZA SI ESTA LLAMADA FUE LA DUENA (S_OK); S_FALSE/RPC_E_CHANGED_MODE NO
    private static boolean coInitialize() {
        if (CO_INIT == null) return false;
        try {
            int hr = (int) CO_INIT.invokeExact(MemorySegment.NULL, COINIT_APARTMENTTHREADED);
            return hr == 0;
        } catch (Throwable t) {
            LOGGER.debug(IT, "CoInitializeEx failed", t);
            return false;
        }
    }

    private static void coUninitialize() {
        try {
            CO_UNINIT.invokeExact();
        } catch (Throwable t) {
            LOGGER.debug(IT, "CoUninitialize failed", t);
        }
    }

}
