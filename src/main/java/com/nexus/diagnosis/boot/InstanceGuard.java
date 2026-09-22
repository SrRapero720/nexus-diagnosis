package com.nexus.diagnosis.boot;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

// IMPIDE DOS INTERFACES DEL MISMO EXE PORTABLE ANTES DE INICIALIZAR LOGS, NATIVOS DE JAVAFX O DIAGNOSTICOS.
// EL HELPER ELEVADO USA EL MISMO BINARIO, PERO NO ES UNA INSTANCIA DE INTERFAZ Y QUEDA FUERA DEL CONTROL.
@SuppressWarnings("restricted")
public final class InstanceGuard {
    private static final String EXE = "NexusDiagnosis.exe";
    private static final String HELPER = "--helper=";
    private static final String MUTEX_PREFIX = "Local\\NexusDiagnosis-";
    private static final int ERROR_ALREADY_EXISTS = 183;
    private static final int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private static final int TH32CS_SNAPPROCESS = 0x00000002;
    private static final int WAIT_OBJECT_0 = 0;
    private static final int WAIT_ABANDONED = 0x00000080;
    private static final int SW_SHOW = 5;
    private static final int SW_RESTORE = 9;
    private static final int SWP_NOSIZE = 0x0001;
    private static final int SWP_NOMOVE = 0x0002;
    private static final int SWP_NOACTIVATE = 0x0010;
    private static final int SWP_SHOWWINDOW = 0x0040;
    private static final int ACTIVATE_WAIT_MS = 15_000;
    private static final MemorySegment INVALID_HANDLE = MemorySegment.ofAddress(-1L);
    private static final MemorySegment HWND_TOPMOST = MemorySegment.ofAddress(-1L);
    private static final MemorySegment HWND_NOTOPMOST = MemorySegment.ofAddress(-2L);
    private static final StructLayout CAPTURE_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAPTURE_LAYOUT.varHandle(
            MemoryLayout.PathElement.groupElement("GetLastError"));
    private static MemorySegment instanceMutex = MemorySegment.NULL;

    public static final class Desc {
        public static final FunctionDescriptor GET_MODULE_FILE = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor CREATE_MUTEX = FunctionDescriptor.of(ValueLayout.ADDRESS,
                ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");
        public static final FunctionDescriptor WAIT = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor SNAPSHOT = FunctionDescriptor.of(ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor PROCESS_ITER = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        public static final FunctionDescriptor CURRENT_PID = FunctionDescriptor.of(ValueLayout.JAVA_INT);
        public static final FunctionDescriptor NO_ARG_WINDOW = FunctionDescriptor.of(ValueLayout.ADDRESS);
        public static final FunctionDescriptor OPEN_PROCESS = FunctionDescriptor.of(ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor QUERY_IMAGE = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        public static final FunctionDescriptor HANDLE_BOOL = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS);
        public static final FunctionDescriptor FIND_WINDOW = FunctionDescriptor.of(ValueLayout.ADDRESS,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        public static final FunctionDescriptor WINDOW_PID = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        public static final FunctionDescriptor WINDOW_SHOW = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor WINDOW_POPUP = FunctionDescriptor.of(ValueLayout.ADDRESS,
                ValueLayout.ADDRESS);
        public static final FunctionDescriptor ATTACH_THREAD = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor WINDOW_POS = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT);

        private Desc() {}
    }

    private InstanceGuard() {}

    public static boolean allowLaunch(String[] args) {
        if (helper(args) || !System.getProperty("os.name", "").startsWith("Windows")) return true;
        try {
            Native api = Native.bind();
            String image = api.currentImage();
            if (!targetImage(image)) return true;

            try (Arena arena = Arena.ofConfined()) {
                MemorySegment capture = arena.allocate(CAPTURE_LAYOUT);
                MemorySegment handle = (MemorySegment) api.createMutex.invokeExact(capture, MemorySegment.NULL,
                        1, wide(arena, mutexName(image)));
                if (invalid(handle)) return !api.activateExisting(image);
                int error = (int) LAST_ERROR.get(capture, 0L);
                if (error != ERROR_ALREADY_EXISTS) {
                    instanceMutex = handle;
                    return true;
                }

                boolean allow = api.activateOrTakeOwnership(image, handle);
                if (allow) instanceMutex = handle;
                else api.closeHandle(handle);
                return allow;
            }
        } catch (Throwable ignored) {
            // EL CONTROL DE INSTANCIA DEGRADA ABIERTO SI WINDOWS NO OFRECE LOS BINDINGS; NUNCA ROMPE EL ARRANQUE NORMAL.
            return true;
        }
    }

    static boolean helper(String[] args) {
        if (args == null) return false;
        for (String arg: args) if (arg != null && arg.startsWith(HELPER)) return true;
        return false;
    }

    static boolean targetImage(String image) {
        if (image == null) return false;
        int slash = Math.max(image.lastIndexOf('\\'), image.lastIndexOf('/'));
        return image.substring(slash + 1).equalsIgnoreCase(EXE);
    }

    static boolean sameImage(String first, String second) {
        return first != null && second != null && normalize(first).equals(normalize(second));
    }

    static String mutexName(String image) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(normalize(image).getBytes(StandardCharsets.UTF_8));
            return MUTEX_PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    private static String normalize(String image) {
        String path = image.replace('/', '\\');
        if (path.regionMatches(true, 0, "\\\\?\\UNC\\", 0, 8)) path = "\\\\" + path.substring(8);
        else if (path.startsWith("\\\\?\\")) path = path.substring(4);
        return path.toUpperCase(Locale.ROOT);
    }

    private static boolean invalid(MemorySegment handle) {
        return handle.address() == 0 || handle.address() == INVALID_HANDLE.address();
    }

    private static MemorySegment wide(Arena arena, String value) {
        MemorySegment text = arena.allocate((value.length() + 1L) * 2, 2);
        for (int i = 0; i < value.length(); i++) text.set(ValueLayout.JAVA_SHORT, i * 2L, (short) value.charAt(i));
        text.set(ValueLayout.JAVA_SHORT, value.length() * 2L, (short) 0);
        return text;
    }

    private static final class Native {
        private final MethodHandle getModuleFile;
        private final MethodHandle createMutex;
        private final MethodHandle wait;
        private final MethodHandle snapshot;
        private final MethodHandle processFirst;
        private final MethodHandle processNext;
        private final MethodHandle currentPid;
        private final MethodHandle currentThread;
        private final MethodHandle openProcess;
        private final MethodHandle queryImage;
        private final MethodHandle close;
        private final MethodHandle findWindow;
        private final MethodHandle foregroundWindow;
        private final MethodHandle windowPid;
        private final MethodHandle visible;
        private final MethodHandle iconic;
        private final MethodHandle showWindow;
        private final MethodHandle lastPopup;
        private final MethodHandle attachThread;
        private final MethodHandle activeWindow;
        private final MethodHandle focusWindow;
        private final MethodHandle foreground;
        private final MethodHandle bringToTop;
        private final MethodHandle setWindowPos;

        private Native() {
            Linker linker = Linker.nativeLinker();
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup user = SymbolLookup.libraryLookup("user32.dll", Arena.global());
            getModuleFile = linker.downcallHandle(kernel.findOrThrow("GetModuleFileNameW"), Desc.GET_MODULE_FILE);
            createMutex = linker.downcallHandle(kernel.findOrThrow("CreateMutexW"), Desc.CREATE_MUTEX, Desc.CAPTURE);
            wait = linker.downcallHandle(kernel.findOrThrow("WaitForSingleObject"), Desc.WAIT);
            snapshot = linker.downcallHandle(kernel.findOrThrow("CreateToolhelp32Snapshot"), Desc.SNAPSHOT);
            processFirst = linker.downcallHandle(kernel.findOrThrow("Process32FirstW"), Desc.PROCESS_ITER);
            processNext = linker.downcallHandle(kernel.findOrThrow("Process32NextW"), Desc.PROCESS_ITER);
            currentPid = linker.downcallHandle(kernel.findOrThrow("GetCurrentProcessId"), Desc.CURRENT_PID);
            currentThread = linker.downcallHandle(kernel.findOrThrow("GetCurrentThreadId"), Desc.CURRENT_PID);
            openProcess = linker.downcallHandle(kernel.findOrThrow("OpenProcess"), Desc.OPEN_PROCESS);
            queryImage = linker.downcallHandle(kernel.findOrThrow("QueryFullProcessImageNameW"), Desc.QUERY_IMAGE);
            close = linker.downcallHandle(kernel.findOrThrow("CloseHandle"), Desc.HANDLE_BOOL);
            findWindow = linker.downcallHandle(user.findOrThrow("FindWindowExW"), Desc.FIND_WINDOW);
            foregroundWindow = linker.downcallHandle(user.findOrThrow("GetForegroundWindow"), Desc.NO_ARG_WINDOW);
            windowPid = linker.downcallHandle(user.findOrThrow("GetWindowThreadProcessId"), Desc.WINDOW_PID);
            visible = linker.downcallHandle(user.findOrThrow("IsWindowVisible"), Desc.HANDLE_BOOL);
            iconic = linker.downcallHandle(user.findOrThrow("IsIconic"), Desc.HANDLE_BOOL);
            showWindow = linker.downcallHandle(user.findOrThrow("ShowWindowAsync"), Desc.WINDOW_SHOW);
            lastPopup = linker.downcallHandle(user.findOrThrow("GetLastActivePopup"), Desc.WINDOW_POPUP);
            attachThread = linker.downcallHandle(user.findOrThrow("AttachThreadInput"), Desc.ATTACH_THREAD);
            activeWindow = linker.downcallHandle(user.findOrThrow("SetActiveWindow"), Desc.WINDOW_POPUP);
            focusWindow = linker.downcallHandle(user.findOrThrow("SetFocus"), Desc.WINDOW_POPUP);
            foreground = linker.downcallHandle(user.findOrThrow("SetForegroundWindow"), Desc.HANDLE_BOOL);
            bringToTop = linker.downcallHandle(user.findOrThrow("BringWindowToTop"), Desc.HANDLE_BOOL);
            setWindowPos = linker.downcallHandle(user.findOrThrow("SetWindowPos"), Desc.WINDOW_POS);
        }

        private static Native bind() {
            return new Native();
        }

        private String currentImage() throws Throwable {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment buffer = arena.allocate(32768L * 2, 2);
                int length = (int) getModuleFile.invokeExact(MemorySegment.NULL, buffer, 32768);
                return length == 0 || length >= 32768 ? null : readWide(buffer, length);
            }
        }

        private boolean activateOrTakeOwnership(String image, MemorySegment mutex) throws Throwable {
            long deadline = System.nanoTime() + ACTIVATE_WAIT_MS * 1_000_000L;
            boolean found = false;
            do {
                int pid = findProcess(image);
                if (pid != 0) {
                    found = true;
                    MemorySegment window = findVisibleWindow(pid);
                    if (window.address() != 0) {
                        try {
                            activate(window);
                        } catch (Throwable ignored) {
                            // LA EXCLUSIVIDAD SIGUE SIENDO VALIDA AUN SI WINDOWS RECHAZA UNA OPERACION DE FOCO.
                        }
                        return false;
                    }
                }

                int state = (int) wait.invokeExact(mutex, 0);
                if (state == WAIT_OBJECT_0 || state == WAIT_ABANDONED) return true;
                try {
                    Thread.sleep(60);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            } while (System.nanoTime() < deadline);
            return !found;
        }

        private boolean activateExisting(String image) throws Throwable {
            int pid = findProcess(image);
            if (pid == 0) return false;
            MemorySegment window = findVisibleWindow(pid);
            if (window.address() != 0) {
                try {
                    activate(window);
                } catch (Throwable ignored) {
                    // EL PROCESO EXISTENTE SIGUE TENIENDO PRIORIDAD AUN SIN TRANSFERENCIA DE FOCO.
                }
            }
            return true;
        }

        private int findProcess(String image) throws Throwable {
            MemorySegment shot = (MemorySegment) snapshot.invokeExact(TH32CS_SNAPPROCESS, 0);
            if (invalid(shot)) return 0;
            try (Arena arena = Arena.ofConfined()) {
                long entrySize = ValueLayout.ADDRESS.byteSize() == 8 ? 568 : 556;
                MemorySegment entry = arena.allocate(entrySize, ValueLayout.ADDRESS.byteAlignment());
                entry.set(ValueLayout.JAVA_INT, 0, (int) entrySize);
                int ownPid = (int) currentPid.invokeExact();
                int match = 0;
                int more = (int) processFirst.invokeExact(shot, entry);
                while (more != 0) {
                    int pid = entry.get(ValueLayout.JAVA_INT, 8);
                    if (pid != 0 && pid != ownPid && sameImage(image, processImage(pid, arena))) {
                        if (match == 0) match = pid;
                        if (findVisibleWindow(pid).address() != 0) return pid;
                    }
                    more = (int) processNext.invokeExact(shot, entry);
                }
                return match;
            } finally {
                closeHandle(shot);
            }
        }

        private String processImage(int pid, Arena arena) throws Throwable {
            MemorySegment process = (MemorySegment) openProcess.invokeExact(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if (invalid(process)) return null;
            try {
                MemorySegment buffer = arena.allocate(32768L * 2, 2);
                MemorySegment size = arena.allocate(ValueLayout.JAVA_INT);
                size.set(ValueLayout.JAVA_INT, 0, 32768);
                int queried = (int) queryImage.invokeExact(process, 0, buffer, size);
                int length = size.get(ValueLayout.JAVA_INT, 0);
                return queried == 0 || length <= 0 || length >= 32768 ? null : readWide(buffer, length);
            } finally {
                closeHandle(process);
            }
        }

        private MemorySegment findVisibleWindow(int pid) throws Throwable {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment owner = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment window = MemorySegment.NULL;
                while (true) {
                    window = (MemorySegment) findWindow.invokeExact(MemorySegment.NULL, window,
                            MemorySegment.NULL, MemorySegment.NULL);
                    if (window.address() == 0) return MemorySegment.NULL;
                    owner.set(ValueLayout.JAVA_INT, 0, 0);
                    windowPid.invoke(window, owner);
                    if (owner.get(ValueLayout.JAVA_INT, 0) == pid && (int) visible.invokeExact(window) != 0) {
                        MemorySegment popup = (MemorySegment) lastPopup.invokeExact(window);
                        if (popup.address() != 0 && (int) visible.invokeExact(popup) != 0) return popup;
                        return window;
                    }
                }
            }
        }

        private void activate(MemorySegment window) throws Throwable {
            int command = (int) iconic.invokeExact(window) != 0 ? SW_RESTORE : SW_SHOW;
            showWindow.invoke(window, command);
            int targetThread = (int) windowPid.invokeExact(window, MemorySegment.NULL);
            int callerThread = (int) currentThread.invokeExact();
            MemorySegment previous = (MemorySegment) foregroundWindow.invokeExact();
            int previousThread = previous.address() == 0 ? 0
                    : (int) windowPid.invokeExact(previous, MemorySegment.NULL);
            boolean attachedTarget = targetThread != 0 && targetThread != callerThread
                    && (int) attachThread.invokeExact(callerThread, targetThread, 1) != 0;
            boolean attachedPrevious = previousThread != 0 && previousThread != callerThread
                    && previousThread != targetThread
                    && (int) attachThread.invokeExact(callerThread, previousThread, 1) != 0;
            int flags = SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW;
            try {
                setWindowPos.invoke(window, HWND_TOPMOST, 0, 0, 0, 0, flags);
                bringToTop.invoke(window);
                activeWindow.invoke(window);
                focusWindow.invoke(window);
                foreground.invoke(window);
                try {
                    Thread.sleep(80);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
                setWindowPos.invoke(window, HWND_NOTOPMOST, 0, 0, 0, 0, flags | SWP_NOACTIVATE);
            } finally {
                if (attachedPrevious) attachThread.invoke(callerThread, previousThread, 0);
                if (attachedTarget) attachThread.invoke(callerThread, targetThread, 0);
            }
        }

        private void closeHandle(MemorySegment handle) throws Throwable {
            close.invoke(handle);
        }

        private static String readWide(MemorySegment buffer, int length) {
            StringBuilder text = new StringBuilder(length);
            for (int i = 0; i < length; i++) text.append((char) (buffer.get(ValueLayout.JAVA_SHORT, i * 2L) & 0xFFFF));
            return text.toString();
        }
    }
}
