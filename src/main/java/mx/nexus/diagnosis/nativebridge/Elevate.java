package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.NexusBootstrap;
import mx.nexus.diagnosis.boot.Installation;
import mx.nexus.diagnosis.boot.InstanceGuard;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.nio.file.Path;
import java.lang.management.ManagementFactory;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.SMOKE;
import static java.lang.foreign.ValueLayout.*;

/** Eleva el propio ejecutable como ayudante mediante Shell32 y el verbo runas, el rechazo de UAC devuelve DECLINED sin reintentar. */
@SuppressWarnings("restricted")
public final class Elevate {
    private static final Marker IT = MarkerManager.getMarker(Elevate.class.getSimpleName());

    private static final int SEE_MASK_NOCLOSEPROCESS = 0x00000040, SEE_MASK_NOASYNC = 0x00000100;
    private static final int SW_HIDE = 0, SW_SHOWNORMAL = 1, ERROR_CANCELLED = 1223, COINIT_APARTMENTTHREADED = 0x2;
    private static final String ELEVATED_START = "--elevated-start";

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

    /** Descriptores FFM puros de Shell32, Kernel32 y User32, separados para que ForeignFeature los lea sin cargar la DLL. */
    public static final class Desc {
        // ShellExecuteExW (CON CAPTURA), GetProcessId, CloseHandle; MOD_FILE LO ENLAZA WinTools.moduleFileName
        public static final FunctionDescriptor SHELL_EXEC = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor MOD_FILE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT);
        // WaitForSingleObject, CoInitializeEx
        public static final FunctionDescriptor WAIT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor EXIT_CODE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CO_UNINIT = FunctionDescriptor.ofVoid();
        public static final FunctionDescriptor MESSAGE_BOX = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));

    private static final MethodHandle SHELL_EXEC, GET_PROCESS_ID, WAIT_OBJECT, GET_EXIT_CODE,
            CLOSE_HANDLE, CO_INIT, CO_UNINIT;

    static {
        MethodHandle shell = null, procId = null, wait = null, exit = null, close = null,
                coInit = null, coUninit = null;
        try {
            SymbolLookup sh = SymbolLookup.libraryLookup("shell32.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup ole = SymbolLookup.libraryLookup("ole32.dll", Arena.global());
            shell = LINKER.downcallHandle(sh.findOrThrow("ShellExecuteExW"), Desc.SHELL_EXEC, Desc.CAPTURE);
            procId = LINKER.downcallHandle(k32.findOrThrow("GetProcessId"), Desc.SHELL_EXEC);
            wait = LINKER.downcallHandle(k32.findOrThrow("WaitForSingleObject"), Desc.WAIT);
            exit = LINKER.downcallHandle(k32.findOrThrow("GetExitCodeProcess"), Desc.EXIT_CODE);
            close = LINKER.downcallHandle(k32.findOrThrow("CloseHandle"), Desc.SHELL_EXEC);
            coInit = LINKER.downcallHandle(ole.findOrThrow("CoInitializeEx"), Desc.WAIT);
            coUninit = LINKER.downcallHandle(ole.findOrThrow("CoUninitialize"), Desc.CO_UNINIT);
            LOGGER.info(IT, "Native elevation bound (shell32 ShellExecuteExW), SHELLEXECUTEINFOW size={}", SEI_SIZE);
            if (SEI_SIZE != 112)
                LOGGER.warn(IT, "SHELLEXECUTEINFOW computed size {} != expected 112: layout mismatch", SEI_SIZE);
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native elevation unavailable", t);
        }
        SHELL_EXEC = shell;
        GET_PROCESS_ID = procId;
        WAIT_OBJECT = wait;
        GET_EXIT_CODE = exit;
        CLOSE_HANDLE = close;
        CO_INIT = coInit;
        CO_UNINIT = coUninit;
    }

    private Elevate() {}

    /** Decide si el proceso puede abrir la ventana, y sin token elevado relanza el ejecutable con UAC o muestra el aviso. */
    public static boolean allowGui(String[] args) {
        if (SMOKE || Privilege.elevated()) return true;
        if (!List.of(args).contains(ELEVATED_START)) {
            // LA COPIA DE Program Files SE ELEVA CON SU TAREA PROGRAMADA, SIN UAC; CUALQUIER OTRA COPIA PIDE UAC.
            if (imageRuntime() && Installation.installed(WinTools.moduleFileName()) && Installation.launch()) {
                InstanceGuard.awaitGui(30_000);
                return false;
            }
            String file = imageRuntime() ? WinTools.moduleFileName()
                    : Path.of(System.getProperty("java.home"), "bin", "javaw.exe").toString();
            List<String> arguments = new ArrayList<>();
            // LA IMAGEN CONSUME -XX/-D ANTES DE main: SE REENVIAN PARA QUE EL PROCESO ELEVADO CONSERVE GC, HEAP Y PROPIEDADES.
            if (imageRuntime()) arguments.addAll(ManagementFactory.getRuntimeMXBean().getInputArguments());
            else {
                for (String option: ManagementFactory.getRuntimeMXBean().getInputArguments())
                    if (option.startsWith("-Xmx") || option.startsWith("-Xms") || option.startsWith("-XX:MaxNewSize="))
                        arguments.add(option);
                arguments.addAll(developmentArguments(System.getProperty("java.class.path"), System.getProperty("jdk.module.path")));
            }
            arguments.addAll(List.of(args));
            arguments.add(ELEVATED_START);
            LOGGER.info(IT, "Relaunching the GUI elevated with {}", imageRuntime() ? arguments : List.of(args));
            Result result = execute("runas", file, arguments.stream().map(Elevate::quote).collect(Collectors.joining(" ")),
                    Path.of("").toAbsolutePath().toString(), SW_SHOWNORMAL);
            if (result.state() == State.LAUNCHED) {
                InstanceGuard.awaitLaunch(result.process());
                reap(result.process(), 0);
                return false;
            }
        }
        try (Arena arena = Arena.ofConfined()) {
            SymbolLookup user = SymbolLookup.libraryLookup("user32.dll", arena);
            MethodHandle message = LINKER.downcallHandle(user.findOrThrow("MessageBoxW"), Desc.MESSAGE_BOX);
            int ignored = (int) message.invokeExact(MemorySegment.NULL,
                    WinTools.wide(arena, "Nexus Diagnosis necesita privilegios de administrador para ejecutarse. La aplicación se cerrará."),
                    WinTools.wide(arena, "Nexus Diagnosis"), 0x00010030);
        } catch (Throwable failure) {
            LOGGER.error(IT, "Cannot display the native administrator requirement dialog", failure);
        }
        return false;
    }

    // LAS COMILLAS Y BARRAS FINALES SIGUEN LAS REGLAS DE CommandLineToArgvW, TAMBIEN PARA ARGUMENTOS VACIOS.
    static String quote(String argument) {
        return "\"" + argument.replaceAll("(\\\\*)\"", "$1$1\\\\\"").replaceAll("(\\\\+)$", "$1$1") + "\"";
    }

    /** Estado del lanzamiento elevado. */
    public enum State {LAUNCHED, DECLINED, FAILED, UNAVAILABLE_IN_DEV}

    /** Resultado del lanzamiento con estado, PID, handle abierto y código Win32 del fallo. El llamador debe esperar y cerrar el handle al terminar. */
    public record Result(State state, long pid, long process, int error) {}

    /** Indica si el enlace nativo contra Shell32 quedó enlazado. */
    public static boolean available() {
        return SHELL_EXEC != null;
    }

    // ¿SE EJECUTA DENTRO DE LA IMAGEN NATIVA? (NO OLFATEAR NOMBRES DE EJECUTABLE)
    private static boolean imageRuntime() {
        return "runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode"));
    }

    /** Lanza el ayudante con endpoint, secreto y PID local, en desarrollo exige la opción de elevación o devuelve UNAVAILABLE_IN_DEV. */
    public static Result launch(String helperId, String token) {
        return launch(helperId, token, Boolean.getBoolean("nexus.dev.elevate"));
    }

    /** Variante de launch con el modo de desarrollo indicado explícitamente. */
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
            file = WinTools.moduleFileName();
            if (file == null) {
                LOGGER.warn(IT, "GetModuleFileNameW failed; cannot resolve own image path");
                return new Result(State.FAILED, 0, 0, -1);
            }
            params = switches;
        } else {
            // DEV: CONSERVA JAVAFX EN EL MODULE PATH CUANDO OPENJFX LO SEPARA DEL CLASSPATH.
            file = ProcessHandle.current().info().command().orElse(System.getProperty("java.home") + "\\bin\\java.exe");
            params = developmentArguments(System.getProperty("java.class.path"), System.getProperty("jdk.module.path"))
                    .stream().map(Elevate::quote)
                    .collect(Collectors.joining(" ")) + " " + switches;
        }

        // UN PADRE YA ELEVADO LANZA CON "open": EL HIJO HEREDA SU TOKEN COMPLETO SIN PEDIR CONSENTIMIENTO NI MOSTRAR UAC
        return execute(Privilege.elevated() ? "open" : "runas", file, params, null, SW_HIDE);
    }

    private static Result execute(String verb, String file, String params, String directory, int show) {
        if (SHELL_EXEC == null || file == null) return new Result(State.FAILED, 0, 0, -1);
        // S_OK Y S_FALSE AUMENTAN EL CONTADOR COM; AMBOS EXIGEN CoUninitialize, RPC_E_CHANGED_MODE NO.
        boolean coInit = false;
        if (CO_INIT != null) try {
            coInit = (int) CO_INIT.invokeExact(MemorySegment.NULL, COINIT_APARTMENTTHREADED) >= 0;
        } catch (Throwable t) {
            LOGGER.debug(IT, "CoInitializeEx failed", t);
        }
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment sei = ar.allocate(SEI_SIZE);
            sei.set(JAVA_INT, OFF_CBSIZE, (int) SEI_SIZE);
            sei.set(JAVA_INT, OFF_FMASK, SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | 0x400);
            sei.set(ADDRESS, OFF_VERB, WinTools.wide(ar, verb));
            sei.set(ADDRESS, OFF_FILE, WinTools.wide(ar, file));
            sei.set(ADDRESS, OFF_PARAMS, WinTools.wide(ar, params));
            sei.set(ADDRESS, OFF_DIR, directory == null ? MemorySegment.NULL : WinTools.wide(ar, directory));
            // STARTUPINFO GOBIERNA EL PRIMER ShowWindow: LA GUI REQUIERE SHOW_NORMAL Y EL HELPER NO MUESTRA NADA.
            sei.set(JAVA_INT, OFF_NSHOW, show);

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
            long pid = 0;
            try {
                pid = (int) GET_PROCESS_ID.invokeExact(MemorySegment.ofAddress(hProcess)) & 0xFFFFFFFFL;
            } catch (Throwable t) {
                LOGGER.debug(IT, "GetProcessId failed", t);
            }
            LOGGER.info(IT, "Elevated process launched pid={}", pid);
            return new Result(State.LAUNCHED, pid, hProcess, 0);
        } finally {
            if (coInit) try {
                CO_UNINIT.invokeExact();
            } catch (Throwable t) {
                LOGGER.debug(IT, "CoUninitialize failed", t);
            }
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

    /** Espera al ayudante hasta el plazo, lee su código de salida y cierra el handle, devuelve -1 si falla. */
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

}
