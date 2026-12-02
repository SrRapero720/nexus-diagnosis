package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.Elevate;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Tray;
import mx.nexus.diagnosis.nativebridge.WinTools;
import mx.nexus.diagnosis.support.Threads;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.Set;
import static mx.nexus.diagnosis.NexusDiagnosis.SMOKE;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Una instancia por sesión de Windows, independiente de carpeta, caché o versión.
 * El evento permite pedir foco desde integridad media a la propia GUI elevada.
 */
@SuppressWarnings("restricted")
public final class InstanceGuard {
    /** Argumento del arranque oculto en segundo plano (tarea de inicio de sesión). */
    public static final String BACKGROUND_ARG = "--background";
    static final String GUI_EVENT = "Local\\NexusDiagnosis-Gui";
    static final String QUIT_EVENT = "Local\\NexusDiagnosis-Quit";
    static final String STARTUP_MUTEX = "Local\\NexusDiagnosis-Startup";
    // MARCADOR DEL PROCESO DE LA GUI (SE AÑADE EL PID) CON DUEÑO ADMINISTRADORES EXPLICITO, QUE UN PROCESO SIN ELEVAR NO PUEDE
    // FIJAR. LOS USUARIOS SOLO LEEN SU DESCRIPTOR PARA COMPROBAR ESE DUEÑO
    static final String GUI_MARKER = "Local\\NexusDiagnosis-Pid-";
    private static final String MARKER_SDDL = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120000;;;AU)S:(ML;;NW;;;ME)";
    private static final Set<String> TRUSTED_OWNERS = Set.of("S-1-5-32-544", "S-1-5-18");
    private static final int SYNCHRONIZE = 0x00100000, EVENT_MODIFY_STATE = 2, READ_CONTROL = 0x0002_0000, ERROR_ALREADY_EXISTS = 183,
            KERNEL_OBJECT = 6, OWNER_INFO = 1, WINDOWS_MAX = 32;
    private static final StructLayout CAPTURE = Linker.Option.captureStateLayout();
    private static final VarHandle ERROR = CAPTURE.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static MemorySegment startup = MemorySegment.NULL;
    private static volatile MemorySegment gui = MemorySegment.NULL, quit = MemorySegment.NULL, marker = MemorySegment.NULL;
    private static volatile boolean listening;

    /** Descriptores FFM puros, separados para que ForeignFeature los lea sin disparar la carga de la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor CREATE = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor OPEN = FunctionDescriptor.of(ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor HANDLE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor WAIT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor WAIT_MANY = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor SECURITY = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE = FunctionDescriptor.of(ADDRESS, ADDRESS);
        /** FindWindowExW(HWND, HWND, LPCWSTR, LPCWSTR). */
        public static final FunctionDescriptor FIND_WINDOW = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        /** GetSecurityInfo(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID*, PSID*, PACL*, PACL*, PSECURITY_DESCRIPTOR*). */
        public static final FunctionDescriptor GET_SECURITY = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS,
                ADDRESS, ADDRESS, ADDRESS);
        /** ConvertSidToStringSidW(PSID, LPWSTR*). */
        public static final FunctionDescriptor SID_TEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor WINDOW_PID = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FOREGROUND = FunctionDescriptor.of(JAVA_INT, JAVA_INT);
        public static final Linker.Option STATE = Linker.Option.captureCallState("GetLastError");
        private Desc() {}
    }

    private InstanceGuard() {}

    /** Indica si este proceso puede arrancar, o false si ya hay otra instancia y se le pidió el foco. */
    public static boolean allowLaunch(String[] args) {
        if (excluded(args) || !System.getProperty("os.name", "").startsWith("Windows")) return true;
        if (gui.address() != 0) return true;
        // EL ARRANQUE EN SEGUNDO PLANO NUNCA TRAE AL FRENTE OTRA INSTANCIA NI PIDE UAC: SIN TOKEN ELEVADO O CON OTRA GUI, SALE
        boolean background = Arrays.asList(args).contains(BACKGROUND_ARG);
        try {
            Native api = Native.INSTANCE;
            if (background && (!Privilege.elevated() || running())) return false;
            if (!background && activateExisting(0)) return false;
            boolean pending;
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment state = arena.allocate(CAPTURE);
                startup = (MemorySegment) api.createMutex.invokeExact(state, MemorySegment.NULL,
                        wide(arena, STARTUP_MUTEX), 0, SYNCHRONIZE);
                if (startup.address() == 0) throw new IllegalStateException("Cannot create startup marker");
                pending = (int) ERROR.get(state, 0L) == ERROR_ALREADY_EXISTS;
            }
            // EL HIJO RETIENE EL MARCADOR ANTES DE LEER SU TOKEN; SOBREVIVE A LA SALIDA O TIMEOUT DEL PADRE.
            // UN SWITCH MANUAL SIN TOKEN ELEVADO NUNCA ATRAVIESA LA EXCLUSIVIDAD NI AUTORIZA LA GUI.
            boolean continuation = Arrays.asList(args).contains("--elevated-start") && Privilege.elevated();
            if (pending && !continuation) {
                releaseStartup();
                if (!background) activateExisting(15_000);
                return false;
            }
            if (background ? running() : activateExisting(0)) { releaseStartup(); return false; }
            try {
                if (!Elevate.allowGui(args)) return false;
                return registerGui();
            } finally { releaseStartup(); }
        } catch (Throwable failure) {
            releaseStartup();
            throw new IllegalStateException("Cannot initialize the single application instance", failure);
        }
    }

    static boolean registerGui() throws Throwable {
        // SOLO SE COMPARTE LA SEÑAL DE ACTIVACION; EL HELPER NO USA ESTE OBJETO.
        MemorySegment handle = event(GUI_EVENT, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;AU)S:(ML;;NW;;;ME)", true);
        if (handle.address() == 0) return false;
        gui = handle;
        // EL CIERRE SOLO LO PIDE UN PROCESO ELEVADO (EL INSTALADOR AL ACTUALIZAR O DESINSTALAR); SIN ESTE EVENTO
        // EL INSTALADOR TERMINA EL PROCESO TRAS SU ESPERA, ASI QUE SU AUSENCIA NO IMPIDE ABRIR LA GUI.
        try {
            MemorySegment exit = event(QUIT_EVENT, "D:P(A;;GA;;;SY)(A;;GA;;;BA)", false);
            if (exit.address() != 0) quit = exit;
        } catch (IllegalStateException unavailable) {
            System.err.println("Nexus quit event unavailable: " + unavailable.getMessage());
        }
        // SIN MARCADOR (PROCESO SIN ELEVAR) LA GUI FUNCIONA, PERO OTRA INSTANCIA NO LE CEDE EL PRIMER PLANO
        try {
            MemorySegment own = event(GUI_MARKER + ProcessHandle.current().pid(), MARKER_SDDL, false);
            if (own.address() != 0) marker = own;
        } catch (IllegalStateException unavailable) {
            System.err.println("Nexus process marker unavailable: " + unavailable.getMessage());
        }
        return true;
    }

    // CREA EL EVENTO CON EL DESCRIPTOR SDDL; SI YA EXISTIA LO LIBERA (SEÑALANDOLO SOLO CON signal) Y DEVUELVE NULL.
    private static MemorySegment event(String name, String permissions, boolean signal) throws Throwable {
        Native api = Native.INSTANCE;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment descriptor = arena.allocate(ADDRESS);
            if ((int) api.security.invokeExact(wide(arena, permissions), 1, descriptor, MemorySegment.NULL) == 0)
                throw new IllegalStateException("Cannot prepare event security");
            MemorySegment sd = descriptor.get(ADDRESS, 0);
            try {
                MemorySegment attributes = arena.allocate(24, 8);
                attributes.set(JAVA_INT, 0, 24);
                attributes.set(ADDRESS, 8, sd);
                MemorySegment state = arena.allocate(CAPTURE);
                MemorySegment handle = (MemorySegment) api.createEvent.invokeExact(state, attributes,
                        wide(arena, name), 0, SYNCHRONIZE | EVENT_MODIFY_STATE);
                if (handle.address() == 0) throw new IllegalStateException("Cannot create event " + name);
                if ((int) ERROR.get(state, 0L) == ERROR_ALREADY_EXISTS) {
                    if (signal) api.setEvent.invoke(handle);
                    api.close.invoke(handle);
                    return MemorySegment.NULL;
                }
                return handle;
            } finally { MemorySegment ignored = (MemorySegment) api.free.invokeExact(sd); }
        }
    }

    static boolean excluded(String[] args) {
        if (SMOKE) return true;
        if (args == null) return false;
        for (String arg: args) if (arg != null && (arg.startsWith("--helper=") || arg.equals("--self-test")
                || arg.startsWith("--install=") || arg.equals("--uninstall"))) return true;
        return false;
    }

    /** Pide a la GUI en ejecución que se cierre; devuelve false si no hay GUI que lo reciba. */
    public static boolean requestQuit() {
        try (Arena arena = Arena.ofConfined()) {
            Native api = Native.INSTANCE;
            MemorySegment event = (MemorySegment) api.openEvent.invokeExact(EVENT_MODIFY_STATE, 0, wide(arena, QUIT_EVENT));
            if (event.address() == 0) return false;
            try { return (int) api.setEvent.invokeExact(event) != 0; }
            finally { api.close.invoke(event); }
        } catch (Throwable failure) {
            throw new IllegalStateException("Cannot request the application to quit", failure);
        }
    }

    /** Permite a cualquier proceso tomar el primer plano hasta la siguiente entrada del usuario (ASFW_ANY). */
    public static void allowForeground() {
        try {
            if ((int) Native.INSTANCE.allowForeground.invokeExact(-1) == 0)
                System.err.println("Nexus foreground permission was not granted");
        } catch (Throwable failure) { System.err.println("Nexus foreground permission: " + failure); }
    }

    /** Indica si hay una GUI registrada en esta sesión de Windows. */
    public static boolean running() {
        try (Arena arena = Arena.ofConfined()) {
            Native api = Native.INSTANCE;
            MemorySegment event = (MemorySegment) api.openEvent.invokeExact(SYNCHRONIZE, 0, wide(arena, GUI_EVENT));
            if (event.address() == 0) return false;
            api.close.invoke(event);
            return true;
        } catch (Throwable failure) {
            throw new IllegalStateException("Cannot inspect the application instance", failure);
        }
    }

    /** Espera hasta el plazo a que una GUI se registre y la trae al frente; devuelve si apareció. */
    public static boolean awaitGui(int timeoutMs) {
        try { return activateExisting(timeoutMs); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return false; }
        catch (Throwable failure) { throw new IllegalStateException("Cannot wait for the elevated application", failure); }
    }

    /** Mantiene el marcador del padre hasta que el hijo registra la GUI o termina, sin hueco entre procesos. */
    public static void awaitLaunch(long process) {
        long deadline = System.nanoTime() + 30_000_000_000L;
        try {
            do {
                if (activateExisting(0)) return;
                if ((int) Native.INSTANCE.wait.invokeExact(MemorySegment.ofAddress(process), 0) == 0) return;
                Thread.sleep(50);
            } while (System.nanoTime() < deadline);
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (Throwable failure) { throw new IllegalStateException("Cannot wait for elevated application", failure); }
    }

    /** Escucha los eventos de activación y de salida en un hilo dedicado e invoca el callback correspondiente. */
    public static void listen(Runnable activate, Runnable exit) {
        if (gui.address() == 0 || listening) return;
        listening = true;
        MemorySegment handle = gui, stop = quit;
        // UN SOLO HILO DEDICADO ESPERA AMBOS EVENTOS DEL KERNEL CON WaitForMultipleObjects (EL DE SALIDA PRIMERO, ASI GANA
        // SI LOS DOS LLEGAN JUNTOS); EL PLAZO DE 1 s DEJA QUE close() LO DETENGA Y QUE ESTE HILO CIERRE SUS HANDLES
        Threads.start("nexus-instance", () -> {
            int count = stop.address() != 0 ? 2 : 1, activation = count - 1;
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment handles = arena.allocate(ADDRESS, count);
                if (count == 2) handles.setAtIndex(ADDRESS, 0, stop);
                handles.setAtIndex(ADDRESS, activation, handle);
                while (listening) {
                    int waited = (int) Native.INSTANCE.waitMany.invokeExact(count, handles, 0, 1000);
                    if (waited == 258) continue;
                    if (!listening) break;
                    if (waited == activation) activate.run();
                    else {
                        if (waited == 0) exit.run();
                        break;
                    }
                }
            } catch (Throwable failure) { System.err.println("Nexus instance listener: " + failure); }
            finally {
                try { Native.INSTANCE.close.invoke(handle); } catch (Throwable ignored) {}
                try { if (count == 2) Native.INSTANCE.close.invoke(stop); } catch (Throwable ignored) {}
                gui = MemorySegment.NULL;
                quit = MemorySegment.NULL;
            }
        });
    }

    /** Libera los eventos de la instancia, con escucha activa los cierra el propio hilo de escucha. */
    public static void close() {
        // CON ESCUCHA ACTIVA SU HILO CIERRA LOS HANDLES AL VENCER SU ESPERA DE 1 s; TOCARLOS DESDE AQUI
        // CORRERIA CONTRA ESE CIERRE Y PODRIA SEÑALAR UN HANDLE YA REUTILIZADO
        if (!listening) {
            try {
                if (gui.address() != 0) Native.INSTANCE.close.invoke(gui);
                if (quit.address() != 0) Native.INSTANCE.close.invoke(quit);
            } catch (Throwable ignored) {}
            gui = MemorySegment.NULL;
            quit = MemorySegment.NULL;
        }
        try { if (marker.address() != 0) Native.INSTANCE.close.invoke(marker); } catch (Throwable ignored) {}
        marker = MemorySegment.NULL;
        listening = false;
        releaseStartup();
    }

    private static boolean activateExisting(int waitMs) throws Throwable {
        long deadline = System.nanoTime() + waitMs * 1_000_000L;
        Native api = Native.INSTANCE;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name = wide(arena, GUI_EVENT), title = wide(arena, "Nexus Diagnosis"), tray = wide(arena, Tray.CLASS);
            do {
                MemorySegment event = (MemorySegment) api.openEvent.invokeExact(EVENT_MODIFY_STATE, 0, name);
                Window window = window(api, arena, MemorySegment.NULL, title);
                if (event.address() != 0) {
                    try {
                        // OCULTA, LA GUI NO TIENE VENTANA PRINCIPAL: SU VENTANA DE BANDEJA IDENTIFICA EL PROCESO AL QUE SE CEDE EL FOCO
                        Window owner = window != null ? window : window(api, arena, tray, MemorySegment.NULL);
                        if (owner != null) api.allowForeground.invoke(owner.pid());
                        api.setEvent.invoke(event);
                        return true;
                    } finally { api.close.invoke(event); }
                }
                // UNA VENTANA EXISTENTE DE LA GUI, INCLUSO OCULTA, TAMBIEN LA IDENTIFICA. LOS HELPERS NO CREAN VENTANAS.
                if (window != null) {
                    api.showWindow.invoke(window.handle(), 9);
                    api.foreground.invoke(window.handle());
                    return true;
                }
                if (waitMs == 0) return false;
                Thread.sleep(50);
            } while (System.nanoTime() < deadline);
        }
        return false;
    }

    // VENTANA DE NIVEL SUPERIOR Y EL PROCESO DE LA GUI QUE LA POSEE
    private record Window(MemorySegment handle, int pid) {}

    // PRIMERA VENTANA CON ESA CLASE O TITULO CUYO PROCESO ES LA GUI DE NEXUS. OTRO PROGRAMA CON EL MISMO TITULO O CLASE NUNCA
    // RECIBE EL PRIMER PLANO NI SE MUESTRA COMO SI FUERA NEXUS
    private static Window window(Native api, Arena arena, MemorySegment type, MemorySegment title) throws Throwable {
        MemorySegment pid = arena.allocate(JAVA_INT), found = MemorySegment.NULL;
        for (int seen = 0; seen < WINDOWS_MAX; seen++) {
            found = (MemorySegment) api.findWindow.invokeExact(MemorySegment.NULL, found, type, title);
            if (found.address() == 0) return null;
            api.windowPid.invoke(found, pid);
            if (trusted(pid.get(JAVA_INT, 0))) return new Window(found, pid.get(JAVA_INT, 0));
        }
        return null;
    }

    // EL PROCESO ES LA GUI DE NEXUS SI SU MARCADOR TIENE DUEÑO ADMINISTRADORES O SYSTEM (SOLO LA GUI ELEVADA LO FIJA) Y, SI SU
    // IMAGEN ES LEGIBLE, ES ESTE EJECUTABLE O EL INSTALADO
    static boolean trusted(long pid) {
        if (pid <= 0) return false;
        Native api = Native.INSTANCE;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment event = (MemorySegment) api.openEvent.invokeExact(READ_CONTROL, 0, wide(arena, GUI_MARKER + pid));
            if (event.address() == 0) return false;
            try {
                MemorySegment owner = arena.allocate(ADDRESS), descriptor = arena.allocate(ADDRESS), text = arena.allocate(ADDRESS);
                if ((int) api.getSecurity.invokeExact(event, KERNEL_OBJECT, OWNER_INFO, owner, MemorySegment.NULL, MemorySegment.NULL,
                        MemorySegment.NULL, descriptor) != 0) return false;
                try {
                    if ((int) api.sidText.invokeExact(owner.get(ADDRESS, 0), text) == 0) return false;
                    String sid = WinTools.wstr(text.get(ADDRESS, 0));
                    MemorySegment released = (MemorySegment) api.free.invokeExact(text.get(ADDRESS, 0));
                    if (!TRUSTED_OWNERS.contains(sid)) return false;
                } finally { MemorySegment released = (MemorySegment) api.free.invokeExact(descriptor.get(ADDRESS, 0)); }
            } finally { api.close.invoke(event); }
        } catch (Throwable unavailable) {
            return false;
        }
        // DESDE UN PROCESO SIN ELEVAR LA IMAGEN DE LA GUI ELEVADA NO ES LEGIBLE: AHI DECIDE EL MARCADOR
        String image = ProcessHandle.of(pid).flatMap(process -> process.info().command()).orElse("");
        return image.isEmpty() || image.equalsIgnoreCase(String.valueOf(WinTools.moduleFileName())) || Installation.installed(image);
    }

    private static void releaseStartup() {
        try { if (startup.address() != 0) Native.INSTANCE.close.invoke(startup); } catch (Throwable ignored) {}
        startup = MemorySegment.NULL;
    }

    private static MemorySegment wide(Arena arena, String value) {
        MemorySegment text = arena.allocate((value.length() + 1L) * 2, 2);
        for (int i = 0; i < value.length(); i++) text.set(JAVA_SHORT, i * 2L, (short) value.charAt(i));
        return text;
    }

    private static final class Native {
        static final Native INSTANCE = new Native();
        final MethodHandle createMutex, createEvent, openEvent, setEvent, close, wait, waitMany, security, free,
                findWindow, windowPid, allowForeground, showWindow, foreground, getSecurity, sidText;
        Native() {
            Linker linker = Linker.nativeLinker();
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            SymbolLookup user = SymbolLookup.libraryLookup("user32.dll", Arena.global());
            createMutex = linker.downcallHandle(kernel.findOrThrow("CreateMutexExW"), Desc.CREATE, Desc.STATE);
            createEvent = linker.downcallHandle(kernel.findOrThrow("CreateEventExW"), Desc.CREATE, Desc.STATE);
            openEvent = linker.downcallHandle(kernel.findOrThrow("OpenEventW"), Desc.OPEN);
            setEvent = linker.downcallHandle(kernel.findOrThrow("SetEvent"), Desc.HANDLE);
            close = linker.downcallHandle(kernel.findOrThrow("CloseHandle"), Desc.HANDLE);
            wait = linker.downcallHandle(kernel.findOrThrow("WaitForSingleObject"), Desc.WAIT);
            waitMany = linker.downcallHandle(kernel.findOrThrow("WaitForMultipleObjects"), Desc.WAIT_MANY);
            security = linker.downcallHandle(advapi.findOrThrow("ConvertStringSecurityDescriptorToSecurityDescriptorW"), Desc.SECURITY);
            free = linker.downcallHandle(kernel.findOrThrow("LocalFree"), Desc.FREE);
            findWindow = linker.downcallHandle(user.findOrThrow("FindWindowExW"), Desc.FIND_WINDOW);
            getSecurity = linker.downcallHandle(advapi.findOrThrow("GetSecurityInfo"), Desc.GET_SECURITY);
            sidText = linker.downcallHandle(advapi.findOrThrow("ConvertSidToStringSidW"), Desc.SID_TEXT);
            windowPid = linker.downcallHandle(user.findOrThrow("GetWindowThreadProcessId"), Desc.WINDOW_PID);
            allowForeground = linker.downcallHandle(user.findOrThrow("AllowSetForegroundWindow"), Desc.FOREGROUND);
            showWindow = linker.downcallHandle(user.findOrThrow("ShowWindowAsync"), Desc.WAIT);
            foreground = linker.downcallHandle(user.findOrThrow("SetForegroundWindow"), Desc.HANDLE);
        }
    }
}
