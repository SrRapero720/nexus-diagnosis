package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.support.Threads;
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
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.VarHandle;
import java.util.function.IntFunction;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Icono de NeXus en el área de notificación sin AWT: una ventana oculta propia con su bucle de mensajes en un hilo
 * dedicado. Clic izquierdo abre la ventana y el menú contextual ofrece abrir, revocar los accesos MCP o salir.
 */
@SuppressWarnings("restricted")
public final class Tray implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(Tray.class.getSimpleName());
    /** Clase de la ventana oculta. La instancia única la busca para ceder el primer plano a este proceso. */
    public static final String CLASS = "NexusDiagnosisTray";
    // NOTIFYICONDATAW x64 (976): OFFSETS VERIFICADOS CON offsetof DE MSVC SOBRE shellapi.h DEL SDK 10.0.26100
    static final long NOTIFY_SIZE = 976, OFF_HWND = 8, OFF_ID = 16, OFF_FLAGS = 20, OFF_CALLBACK = 24, OFF_ICON = 32,
            OFF_TIP = 40, OFF_VERSION = 816;
    static final int TIP_CHARS = 128;
    // WNDCLASSEXW x64 (80) Y MSG x64 (48) CON LA MISMA VERIFICACION
    static final long CLASS_SIZE = 80, OFF_PROC = 8, OFF_INSTANCE = 24, OFF_CLASS = 64, MESSAGE_SIZE = 48;
    // BITMAPINFOHEADER (40) DEL ICONO EN FORMATO DE RECURSO
    static final int DIB_HEADER = 40;
    private static final int NIM_ADD = 0, NIM_DELETE = 2, NIM_SETVERSION = 4, NIF_MESSAGE = 0x1, NIF_ICON = 0x2, NIF_TIP = 0x4,
            NIF_SHOWTIP = 0x80, NOTIFYICON_VERSION_4 = 4, ICON_ID = 1;
    // MENSAJES: EL ICONO AVISA POR WM_APP + 1 Y EN LA VERSION 4 EL EVENTO VIAJA EN LA PALABRA BAJA DE lParam. WM_APP + 2
    // PIDE EL CIERRE Y SOLO VALE CUANDO ESTE PROCESO MARCO closed: OTRO PROCESO NUNCA CIERRA LA BANDEJA
    private static final int WM_NULL = 0, WM_DESTROY = 0x2, WM_CLOSE = 0x10, WM_CONTEXTMENU = 0x7B, WM_COMMAND = 0x111,
            WM_TIMER = 0x113, NIN_SELECT = 0x400, NIN_KEYSELECT = 0x401, WM_TRAY = 0x8001, WM_SHUTDOWN = 0x8002;
    private static final int WS_EX_TOOLWINDOW = 0x80, SM_CXSMICON = 49, MF_STRING = 0, MF_SEPARATOR = 0x800,
            TPM_RIGHTBUTTON = 0x2, TPM_NONOTIFY = 0x80, TPM_RETURNCMD = 0x100, ERROR_CLASS_ALREADY_EXISTS = 1410, ICON_VERSION = 0x0003_0000;
    // ChangeWindowMessageFilterEx: MSGFLT_ALLOW. MSG x64: message@8, lParam@24 (offsetof DE MSVC, SDK 10.0.26100)
    private static final int MSGFLT_ALLOW = 1;
    private static final long OFF_MSG_MESSAGE = 8, OFF_MSG_LPARAM = 24;
    // COMANDOS DEL MENU Y REINTENTO DE NIM_ADD MIENTRAS EL EXPLORADOR AUN NO CREA EL AREA (INICIO DE SESION)
    private static final int OPEN = 1, EXIT = 2, REVOKE = 3, RETRY_TIMER = 1, RETRY_MS = 2_000, RETRY_LIMIT = 60;
    private static final long CLOSE_MS = 2_000;

    /** Descriptores FFM puros que ForeignFeature registra sin cargar DLL. */
    public static final class Desc {
        /** WNDPROC y DefWindowProcW: LRESULT (HWND, UINT, WPARAM, LPARAM). */
        public static final FunctionDescriptor WNDPROC = FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT, JAVA_LONG, JAVA_LONG);
        /** Shell_NotifyIconW(DWORD, PNOTIFYICONDATAW). */
        public static final FunctionDescriptor NOTIFY = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS);
        /** RegisterClassExW: ATOM (const WNDCLASSEXW*). */
        public static final FunctionDescriptor REGISTER = FunctionDescriptor.of(JAVA_SHORT, ADDRESS);
        /** UnregisterClassW(LPCWSTR, HINSTANCE). */
        public static final FunctionDescriptor UNREGISTER = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        /** CreateWindowExW con sus doce parámetros. */
        public static final FunctionDescriptor CREATE = FunctionDescriptor.of(ADDRESS, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT,
                JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        /** BOOL o UINT (puntero): DestroyWindow, DestroyIcon, DestroyMenu, SetForegroundWindow y RegisterWindowMessageW. */
        public static final FunctionDescriptor POINTER = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        /** GetMessageW(LPMSG, HWND, UINT, UINT). */
        public static final FunctionDescriptor GET_MESSAGE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        /** DispatchMessageW: LRESULT (const MSG*). */
        public static final FunctionDescriptor DISPATCH = FunctionDescriptor.of(JAVA_LONG, ADDRESS);
        /** PostMessageW(HWND, UINT, WPARAM, LPARAM). */
        public static final FunctionDescriptor POST = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_LONG, JAVA_LONG);
        /** PostQuitMessage(int). */
        public static final FunctionDescriptor QUIT = FunctionDescriptor.ofVoid(JAVA_INT);
        /** GetModuleHandleW(LPCWSTR). */
        public static final FunctionDescriptor MODULE = FunctionDescriptor.of(ADDRESS, ADDRESS);
        /** CreateIconFromResourceEx(PBYTE, DWORD, BOOL, DWORD, int, int, UINT). */
        public static final FunctionDescriptor ICON = FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT,
                JAVA_INT, JAVA_INT);
        /** CreatePopupMenu(void). */
        public static final FunctionDescriptor MENU = FunctionDescriptor.of(ADDRESS);
        /** AppendMenuW(HMENU, UINT, UINT_PTR, LPCWSTR). */
        public static final FunctionDescriptor APPEND = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_LONG, ADDRESS);
        /** TrackPopupMenu(HMENU, UINT, int, int, int, HWND, const RECT*). */
        public static final FunctionDescriptor TRACK = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT,
                ADDRESS, ADDRESS);
        /** GetSystemMetrics(int). */
        public static final FunctionDescriptor METRIC = FunctionDescriptor.of(JAVA_INT, JAVA_INT);
        /** SetTimer(HWND, UINT_PTR, UINT, TIMERPROC). */
        public static final FunctionDescriptor SET_TIMER = FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS);
        /** KillTimer(HWND, UINT_PTR). */
        public static final FunctionDescriptor KILL_TIMER = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG);
        /** ChangeWindowMessageFilterEx(HWND, UINT, DWORD, PCHANGEFILTERSTRUCT). */
        public static final FunctionDescriptor FILTER = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        /** Captura de GetLastError para registrar la clase, crear la ventana y agregar el icono. */
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final StructLayout STATE = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = STATE.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MethodHandle NOTIFY, REGISTER, UNREGISTER, CREATE, DESTROY_WINDOW, DESTROY_ICON, DESTROY_MENU, FOREGROUND,
            TEXT_MESSAGE, GET_MESSAGE, DISPATCH, DEFAULT, POST, QUIT, MODULE, ICON, MENU, APPEND, TRACK, METRIC, SET_TIMER, KILL_TIMER,
            FILTER;

    static {
        MethodHandle notify, register = null, unregister = null, create = null, destroyWindow = null, destroyIcon = null,
                destroyMenu = null, foreground = null, textMessage = null, getMessage = null, dispatch = null, fallback = null,
                post = null, quit = null, module = null, icon = null, menu = null, append = null, track = null, metric = null,
                setTimer = null, killTimer = null, filter = null;
        try {
            SymbolLookup user = SymbolLookup.libraryLookup("user32.dll", Arena.global());
            SymbolLookup shell = SymbolLookup.libraryLookup("shell32.dll", Arena.global());
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            notify = LINKER.downcallHandle(shell.findOrThrow("Shell_NotifyIconW"), Desc.NOTIFY, Desc.CAPTURE);
            register = LINKER.downcallHandle(user.findOrThrow("RegisterClassExW"), Desc.REGISTER, Desc.CAPTURE);
            unregister = LINKER.downcallHandle(user.findOrThrow("UnregisterClassW"), Desc.UNREGISTER);
            create = LINKER.downcallHandle(user.findOrThrow("CreateWindowExW"), Desc.CREATE, Desc.CAPTURE);
            destroyWindow = LINKER.downcallHandle(user.findOrThrow("DestroyWindow"), Desc.POINTER);
            destroyIcon = LINKER.downcallHandle(user.findOrThrow("DestroyIcon"), Desc.POINTER);
            destroyMenu = LINKER.downcallHandle(user.findOrThrow("DestroyMenu"), Desc.POINTER);
            foreground = LINKER.downcallHandle(user.findOrThrow("SetForegroundWindow"), Desc.POINTER);
            textMessage = LINKER.downcallHandle(user.findOrThrow("RegisterWindowMessageW"), Desc.POINTER);
            getMessage = LINKER.downcallHandle(user.findOrThrow("GetMessageW"), Desc.GET_MESSAGE);
            dispatch = LINKER.downcallHandle(user.findOrThrow("DispatchMessageW"), Desc.DISPATCH);
            fallback = LINKER.downcallHandle(user.findOrThrow("DefWindowProcW"), Desc.WNDPROC);
            post = LINKER.downcallHandle(user.findOrThrow("PostMessageW"), Desc.POST);
            quit = LINKER.downcallHandle(user.findOrThrow("PostQuitMessage"), Desc.QUIT);
            module = LINKER.downcallHandle(kernel.findOrThrow("GetModuleHandleW"), Desc.MODULE);
            icon = LINKER.downcallHandle(user.findOrThrow("CreateIconFromResourceEx"), Desc.ICON);
            menu = LINKER.downcallHandle(user.findOrThrow("CreatePopupMenu"), Desc.MENU);
            append = LINKER.downcallHandle(user.findOrThrow("AppendMenuW"), Desc.APPEND);
            track = LINKER.downcallHandle(user.findOrThrow("TrackPopupMenu"), Desc.TRACK);
            metric = LINKER.downcallHandle(user.findOrThrow("GetSystemMetrics"), Desc.METRIC);
            setTimer = LINKER.downcallHandle(user.findOrThrow("SetTimer"), Desc.SET_TIMER);
            killTimer = LINKER.downcallHandle(user.findOrThrow("KillTimer"), Desc.KILL_TIMER);
            filter = LINKER.downcallHandle(user.findOrThrow("ChangeWindowMessageFilterEx"), Desc.FILTER);
        } catch (Throwable failure) {
            LOGGER.warn(IT, "Notification area bindings unavailable", failure);
            notify = null;
        }
        NOTIFY = notify;
        REGISTER = register;
        UNREGISTER = unregister;
        CREATE = create;
        DESTROY_WINDOW = destroyWindow;
        DESTROY_ICON = destroyIcon;
        DESTROY_MENU = destroyMenu;
        FOREGROUND = foreground;
        TEXT_MESSAGE = textMessage;
        GET_MESSAGE = getMessage;
        DISPATCH = dispatch;
        DEFAULT = fallback;
        POST = post;
        QUIT = quit;
        MODULE = module;
        ICON = icon;
        MENU = menu;
        APPEND = append;
        TRACK = track;
        METRIC = metric;
        SET_TIMER = setTimer;
        KILL_TIMER = killTimer;
        FILTER = filter;
    }

    private final String tooltip;
    private final IntFunction<int[]> pixels;
    private final Runnable open, revoke, exit;
    private volatile MemorySegment window = MemorySegment.NULL;
    // closed: ESTE PROCESO PIDIO CERRAR. UNA BANDEJA QUE AUN ARRANCA LO VE ANTES DE AGREGAR EL ICONO Y NUNCA DEJA UNO HUERFANO
    private volatile boolean added, closed;
    private Thread thread;
    // SOLO EL HILO DE LA BANDEJA: DATOS DEL ICONO, MENSAJE DEL EXPLORADOR, REINTENTOS Y DESTRUCCION PROPIA EN CURSO
    private MemorySegment data = MemorySegment.NULL;
    private int taskbarCreated, retries;
    private boolean failed, retrying, destroying;

    private Tray(final String tooltip, final IntFunction<int[]> pixels, final Runnable open, final Runnable revoke, final Runnable exit) {
        this.tooltip = tooltip;
        this.pixels = pixels;
        this.open = open;
        this.revoke = revoke;
        this.exit = exit;
    }

    /** Indica si las funciones de user32, shell32 y kernel32 quedaron enlazadas. */
    public static boolean available() {
        return NOTIFY != null;
    }

    /**
     * Crea el icono con su ventana oculta y su hilo y vuelve en seguida, sin esperar a Windows (se llama desde el hilo FX).
     * {@code pixels} entrega el ARGB del lado pedido por Windows y las acciones corren en el hilo de la bandeja. Sin
     * {@code revoke} (MCP apagado) el menú omite "Revocar accesos MCP". Si Windows no permite crear la ventana, el hilo lo
     * registra y termina. Devuelve null solo sin las funciones de user32.
     */
    public static Tray open(final String tooltip, final IntFunction<int[]> pixels, final Runnable open, final Runnable revoke, final Runnable exit) {
        if (!available()) return null;
        final Tray tray = new Tray(tooltip, pixels, open, revoke, exit);
        tray.thread = Threads.start("nexus-tray", tray::loop);
        return tray;
    }

    /** Indica si el icono está visible en el área de notificación. */
    public boolean added() {
        return this.added;
    }

    /** Retira el icono, destruye la ventana oculta y espera acotado a que termine su hilo. Sirve también mientras arranca. */
    @Override
    public void close() {
        // ORDEN COMO EN DEKKER: closed ANTES DE LEER window Y, EN EL HILO, window ANTES DE LEER closed. ASI UNA BANDEJA QUE
        // TODAVIA ARRANCA VE EL CIERRE O ESTE CIERRE VE SU VENTANA, NUNCA NINGUNO DE LOS DOS
        this.closed = true;
        final MemorySegment hwnd = this.window;
        if (hwnd.address() != 0) try {
            final int ignored = (int) POST.invokeExact(hwnd, WM_SHUTDOWN, 0L, 0L);
        } catch (Throwable failure) {
            LOGGER.warn(IT, "Cannot ask the notification area window to close", failure);
        }
        final Thread worker = this.thread;
        if (worker == null || worker == Thread.currentThread()) return;
        try {
            worker.join(CLOSE_MS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    // HILO DE LA BANDEJA: CLASE, VENTANA, ICONO Y BUCLE DE MENSAJES. TODO SE CREA Y SE DESTRUYE AQUI
    private void loop() {
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment instance = (MemorySegment) MODULE.invokeExact(MemorySegment.NULL);
            final MemorySegment name = WinTools.wide(arena, CLASS);
            MemorySegment icon = MemorySegment.NULL;
            boolean registered = false;
            try {
                // CALLBACK DE INSTANCIA: findVirtual + bindTo(this) ES LA FORMA QUE registerForUpcall ENLAZA EN LA IMAGEN NATIVA
                final MemorySegment procedure = LINKER.upcallStub(MethodHandles.lookup().findVirtual(Tray.class, "message",
                        MethodType.methodType(long.class, MemorySegment.class, int.class, long.class, long.class)).bindTo(this),
                        Desc.WNDPROC, arena);
                final MemorySegment type = arena.allocate(CLASS_SIZE, 8);
                type.set(JAVA_INT, 0, (int) CLASS_SIZE);
                type.set(ADDRESS, OFF_PROC, procedure);
                type.set(ADDRESS, OFF_INSTANCE, instance);
                type.set(ADDRESS, OFF_CLASS, name);
                final MemorySegment state = arena.allocate(STATE);
                short atom = (short) REGISTER.invokeExact(state, type);
                // UNA CLASE HUERFANA DE UNA BANDEJA ANTERIOR APUNTARIA A UN CALLBACK YA LIBERADO: SE REEMPLAZA
                if (atom == 0 && (int) LAST_ERROR.get(state, 0L) == ERROR_CLASS_ALREADY_EXISTS) {
                    final int ignored = (int) UNREGISTER.invokeExact(name, instance);
                    atom = (short) REGISTER.invokeExact(state, type);
                }
                if (atom == 0) {
                    LOGGER.warn(IT, "Notification area window class failed (error {})", (int) LAST_ERROR.get(state, 0L));
                    return;
                }
                registered = true;
                final MemorySegment hwnd = (MemorySegment) CREATE.invokeExact(state, WS_EX_TOOLWINDOW, name,
                        WinTools.wide(arena, "NeXus Diagnosis Tray"), 0, 0, 0, 0, 0, MemorySegment.NULL, MemorySegment.NULL, instance,
                        MemorySegment.NULL);
                if (hwnd.address() == 0) {
                    LOGGER.warn(IT, "Notification area window failed (error {})", (int) LAST_ERROR.get(state, 0L));
                    return;
                }
                // EL EXPLORADOR DIFUNDE TaskbarCreated AL REINICIARSE: UNA VENTANA SOLO DE MENSAJES NO LO RECIBIRIA
                this.taskbarCreated = (int) TEXT_MESSAGE.invokeExact(WinTools.wide(arena, "TaskbarCreated"));
                // EL EXPLORADOR CORRE CON INTEGRIDAD MEDIA Y ESTA VENTANA ELEVADA: UIPI SOLO DEJA PASAR DESDE ABAJO EL AVISO DEL
                // ICONO Y TaskbarCreated. NUNCA WM_COMMAND, WM_CLOSE NI WM_TIMER
                for (final int allowed: new int[]{WM_TRAY, this.taskbarCreated})
                    if (allowed != 0 && (int) FILTER.invokeExact(hwnd, allowed, MSGFLT_ALLOW, MemorySegment.NULL) == 0)
                        LOGGER.warn(IT, "Notification area message 0x{} stays filtered by UIPI", Integer.toHexString(allowed));
                final int side = Math.max(16, (int) METRIC.invokeExact(SM_CXSMICON));
                try {
                    final MemorySegment image = dib(arena, this.pixels.apply(side), side);
                    icon = (MemorySegment) ICON.invokeExact(image, (int) image.byteSize(), 1, ICON_VERSION, side, side, 0);
                } catch (RuntimeException invalid) {
                    LOGGER.warn(IT, "Notification area icon image is invalid", invalid);
                }
                if (icon.address() == 0) LOGGER.warn(IT, "Notification area icon could not be built, the slot stays blank");
                this.data = arena.allocate(NOTIFY_SIZE, 8);
                this.data.set(JAVA_INT, 0, (int) NOTIFY_SIZE);
                this.data.set(ADDRESS, OFF_HWND, hwnd);
                this.data.set(JAVA_INT, OFF_ID, ICON_ID);
                this.data.set(JAVA_INT, OFF_FLAGS, NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP);
                this.data.set(JAVA_INT, OFF_CALLBACK, WM_TRAY);
                this.data.set(ADDRESS, OFF_ICON, icon);
                for (int index = 0; index < Math.min(this.tooltip.length(), TIP_CHARS - 1); index++)
                    this.data.set(JAVA_SHORT, OFF_TIP + index * 2L, (short) this.tooltip.charAt(index));
                this.window = hwnd;
                // UN CIERRE PEDIDO MIENTRAS ARRANCABA TERMINA AQUI, ANTES DE AGREGAR EL ICONO
                if (this.closed) return;
                add(hwnd);
                final MemorySegment message = arena.allocate(MESSAGE_SIZE, 8);
                while ((int) GET_MESSAGE.invokeExact(message, MemorySegment.NULL, 0, 0) > 0) {
                    // UN WM_TIMER CON TIMERPROC LO MANDA OTRO PROCESO: DispatchMessage SALTARIA A ESA DIRECCION. ESTA VENTANA NO USA NINGUNO
                    if (message.get(JAVA_INT, OFF_MSG_MESSAGE) == WM_TIMER && message.get(JAVA_LONG, OFF_MSG_LPARAM) != 0) continue;
                    final long ignored = (long) DISPATCH.invokeExact(message);
                }
            } finally {
                // LA LIMPIEZA CORRE ANTES DE CERRAR LA ARENA: LOS DATOS DEL ICONO Y EL CALLBACK SIGUEN VIVOS
                remove();
                final MemorySegment hwnd = this.window;
                this.window = MemorySegment.NULL;
                if (hwnd.address() != 0) {
                    this.destroying = true;
                    final int ignored = (int) DESTROY_WINDOW.invokeExact(hwnd);
                }
                if (icon.address() != 0) {
                    final int ignored = (int) DESTROY_ICON.invokeExact(icon);
                }
                if (registered) {
                    final int ignored = (int) UNREGISTER.invokeExact(name, instance);
                }
            }
        } catch (Throwable failure) {
            LOGGER.warn(IT, "Notification area icon stopped", failure);
        }
    }

    // WNDPROC (UPCALL): CUERPO TOTAL, UNA EXCEPCION QUE ESCAPE AL NATIVO TERMINARIA EL PROCESO
    long message(final MemorySegment hwnd, final int message, final long wParam, final long lParam) {
        try {
            if (message == WM_TRAY) {
                final int event = (int) (lParam & 0xFFFF);
                if (event == NIN_SELECT || event == NIN_KEYSELECT) this.open.run();
                else if (event == WM_CONTEXTMENU) menu(hwnd, (short) (wParam & 0xFFFF), (short) (wParam >>> 16 & 0xFFFF));
                return 0;
            }
            // EL EXPLORADOR SE REINICIO (O CAMBIO SU ESCALA): EL ICONO SE VUELVE A AGREGAR
            if (this.taskbarCreated != 0 && message == this.taskbarCreated) {
                remove();
                this.retries = 0;
                add(hwnd);
                return 0;
            }
            // CIERRE, DESTRUCCION Y REINTENTO SOLO VALEN SI ESTE PROCESO LOS PIDIO: UN MENSAJE AJENO NO TIENE EFECTO
            switch (message) {
                case WM_TIMER -> {
                    if (this.retrying && wParam == RETRY_TIMER && !this.added) add(hwnd);
                    return 0;
                }
                case WM_SHUTDOWN -> {
                    if (!this.closed) return 0;
                    remove();
                    this.destroying = true;
                    final int ignored = (int) DESTROY_WINDOW.invokeExact(hwnd);
                    return 0;
                }
                case WM_CLOSE, WM_COMMAND -> {
                    return 0;
                }
                case WM_DESTROY -> {
                    if (!this.destroying) return 0;
                    this.window = MemorySegment.NULL;
                    QUIT.invokeExact(0);
                    return 0;
                }
                default -> {}
            }
            return (long) DEFAULT.invokeExact(hwnd, message, wParam, lParam);
        } catch (Throwable failure) {
            if (!this.failed) {
                this.failed = true;
                LOGGER.warn(IT, "Notification area message {} failed", message, failure);
            }
            return 0;
        }
    }

    // NIM_ADD Y VERSION 4. SI EL AREA AUN NO EXISTE (INICIO DE SESION) SE REINTENTA CON UN TEMPORIZADOR DE LA VENTANA
    private void add(final MemorySegment hwnd) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment state = arena.allocate(STATE);
            if ((int) NOTIFY.invokeExact(state, NIM_ADD, this.data) != 0) {
                this.data.set(JAVA_INT, OFF_VERSION, NOTIFYICON_VERSION_4);
                if ((int) NOTIFY.invokeExact(state, NIM_SETVERSION, this.data) == 0)
                    LOGGER.warn(IT, "Notification area rejected version 4 callbacks");
                this.added = true;
                this.retries = 0;
                this.retrying = false;
                final int ignored = (int) KILL_TIMER.invokeExact(hwnd, (long) RETRY_TIMER);
                LOGGER.info(IT, "Notification area icon added");
                return;
            }
            final int error = (int) LAST_ERROR.get(state, 0L);
            if (this.retries++ == 0) LOGGER.info(IT, "Notification area not ready (error {}), retrying every {} ms", error, RETRY_MS);
            if (this.retries < RETRY_LIMIT) {
                this.retrying = true;
                final long ignored = (long) SET_TIMER.invokeExact(hwnd, (long) RETRY_TIMER, RETRY_MS, MemorySegment.NULL);
                return;
            }
            this.retrying = false;
            final int ignored = (int) KILL_TIMER.invokeExact(hwnd, (long) RETRY_TIMER);
            LOGGER.warn(IT, "Notification area icon unavailable (error {}); it returns when Explorer restarts", error);
        }
    }

    // NIM_DELETE ANTES DE DESTRUIR LA VENTANA: SIN ESTO QUEDA UN ICONO FANTASMA HASTA PASAR EL RATON
    private void remove() throws Throwable {
        if (!this.added || this.data.address() == 0) return;
        this.added = false;
        try (Arena arena = Arena.ofConfined()) {
            final int ignored = (int) NOTIFY.invokeExact(arena.allocate(STATE), NIM_DELETE, this.data);
        }
    }

    // MENU EMERGENTE SOBRE EL ANCLA DEL ICONO. SIN EL PRIMER PLANO NO SE CIERRA AL HACER CLIC FUERA Y WM_NULL LO TERMINA
    private void menu(final MemorySegment hwnd, final int x, final int y) throws Throwable {
        final MemorySegment menu = (MemorySegment) MENU.invokeExact();
        if (menu.address() == 0) return;
        final int command;
        try (Arena arena = Arena.ofConfined()) {
            int ignored = (int) APPEND.invokeExact(menu, MF_STRING, (long) OPEN, WinTools.wide(arena, "Abrir NeXus Diagnosis"));
            if (this.revoke != null) ignored = (int) APPEND.invokeExact(menu, MF_STRING, (long) REVOKE, WinTools.wide(arena, "Revocar accesos MCP"));
            ignored = (int) APPEND.invokeExact(menu, MF_SEPARATOR, 0L, MemorySegment.NULL);
            ignored = (int) APPEND.invokeExact(menu, MF_STRING, (long) EXIT, WinTools.wide(arena, "Salir"));
            ignored = (int) FOREGROUND.invokeExact(hwnd);
            command = (int) TRACK.invokeExact(menu, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD, x, y, 0, hwnd, MemorySegment.NULL);
            ignored = (int) POST.invokeExact(hwnd, WM_NULL, 0L, 0L);
        } finally {
            final int ignored = (int) DESTROY_MENU.invokeExact(menu);
        }
        if (command == OPEN) this.open.run();
        else if (command == REVOKE && this.revoke != null) this.revoke.run();
        else if (command == EXIT) this.exit.run();
    }

    // UTILITY

    // IMAGEN DE ICONO EN FORMATO DE RECURSO: CABECERA CON ALTO DOBLE, PIXELES BGRA DE ABAJO HACIA ARRIBA Y MASCARA AND EN CERO
    // (CON 32 bpp MANDA EL ALFA). EL ENTERO ARGB EN LITTLE ENDIAN YA QUEDA COMO B, G, R, A EN MEMORIA
    static MemorySegment dib(final Arena arena, final int[] argb, final int side) {
        if (argb == null || side < 1 || argb.length != side * side) throw new IllegalArgumentException("Icon pixels do not match the side");
        final long mask = (side + 31) / 32 * 4L * side;
        final MemorySegment image = arena.allocate(DIB_HEADER + 4L * side * side + mask, 4);
        image.set(JAVA_INT, 0, DIB_HEADER);
        image.set(JAVA_INT, 4, side);
        image.set(JAVA_INT, 8, side * 2);
        image.set(JAVA_SHORT, 12, (short) 1);
        image.set(JAVA_SHORT, 14, (short) 32);
        image.set(JAVA_INT, 20, 4 * side * side);
        for (int row = 0; row < side; row++)
            for (int column = 0; column < side; column++)
                image.set(JAVA_INT, DIB_HEADER + 4L * ((long) (side - 1 - row) * side + column), argb[row * side + column]);
        return image;
    }
}
