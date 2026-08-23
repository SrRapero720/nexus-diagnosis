package com.nexus.diagnosis.boot;

import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.NexusDiagnosis;
import com.nexus.diagnosis.win.WinTools;

/**
 * Persiste excepciones no capturadas y stderr fuera del directorio de trabajo, incluso en la imagen nativa sin consola.
 */
@SuppressWarnings("restricted")
public final class CrashReporter {
    public static final class Desc {
        public static final FunctionDescriptor CREATE_FILE = FunctionDescriptor.of(ValueLayout.ADDRESS,
                ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS);
        public static final FunctionDescriptor SET_FILE_POINTER = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor SET_STD_HANDLE = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT, ValueLayout.ADDRESS);
        public static final FunctionDescriptor OPEN_OS_HANDLE = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor DUP_FD = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT);
        public static final FunctionDescriptor WRITE_FD = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT);

        private Desc() {}
    }

    private static final Path DIR = dataDir().resolve("crash");
    private static final Path CRASH_FILE = DIR.resolve("crash.log");
    private static final Path STDERR_FILE = DIR.resolve("stderr.log");
    private static final Path NATIVE_STDERR_FILE = DIR.resolve("native-stderr.log");
    private static final Thread.UncaughtExceptionHandler HANDLER = CrashReporter::uncaught;
    private static final ThreadLocal<Boolean> REPORTING = ThreadLocal.withInitial(() -> false);
    private static PrintStream stderr;
    private static MemorySegment nativeStderr = MemorySegment.NULL;
    private static boolean handlerReady, javaStderrReady, nativeStderrReady, loggingReady;

    private CrashReporter() {}

    /** Carpeta estable por usuario compartida por el reporter, los logs elevados y los datos de soporte. */
    public static Path dataDir() {
        String local = System.getenv("LOCALAPPDATA");
        if (local == null || local.isBlank()) local = System.getProperty("user.home") + "\\AppData\\Local";
        return Path.of(local, "NexusDiagnosis");
    }

    /** Prepara el archivo de emergencia sin inicializar Log4j; puede ejecutarse desde el bootstrap estatico. */
    public static synchronized void prepare() {
        if (!handlerReady) {
            Thread.setDefaultUncaughtExceptionHandler(HANDLER);
            handlerReady = true;
        }
        attach();
        if (!javaStderrReady) {
            try {
                Files.createDirectories(DIR);
                stderr = new PrintStream(Files.newOutputStream(STDERR_FILE, StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE, StandardOpenOption.APPEND), true, StandardCharsets.UTF_8);
                System.setErr(stderr);
                stderr.println("\n=== Nexus Diagnosis stderr · " + Instant.now() + " · pid="
                        + ProcessHandle.current().pid() + " ===");
                javaStderrReady = true;
            } catch (Throwable error) {
                write("REPORTER_INIT", Thread.currentThread(), error, "Could not redirect Java stderr");
            }
        }
        if (!nativeStderrReady && "runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode")))
            nativeStderrReady = redirectNativeStderr();
    }

    /** Activa el reporter completo una vez que el bootstrap ya fijo el archivo correcto de Log4j para GUI o helper. */
    public static synchronized void install() {
        prepare();
        loggingReady = true;
        LogManager.getLogger("NexusDiagnosis").info(MarkerManager.getMarker(CrashReporter.class.getSimpleName()),
                "Crash diagnostics active at {}", DIR);
    }

    /** Asocia el hilo actual al mismo reporter global; JavaFX instala politicas propias durante su arranque. */
    public static void attach() {
        Thread.currentThread().setUncaughtExceptionHandler(HANDLER);
    }

    /** Escribe un punto de progreso sincronico para delimitar una posible caida dentro de codigo nativo. */
    public static void breadcrumb(String detail) {
        write("BREADCRUMB", Thread.currentThread(), null, detail);
    }

    private static void uncaught(Thread thread, Throwable error) {
        if (Boolean.TRUE.equals(REPORTING.get())) return;
        REPORTING.set(true);
        try {
            write("UNCAUGHT", thread, error, "Unhandled exception");
            try {
                if (loggingReady) LogManager.getLogger("NexusDiagnosis").fatal(
                        MarkerManager.getMarker(CrashReporter.class.getSimpleName()), "Unhandled exception in {}",
                        thread == null ? "unknown" : thread.getName(), error);
            } catch (Throwable ignored) {
                // EL ARCHIVO DE EMERGENCIA YA QUEDO FORZADO; EL LOGGER ES SOLO UNA SEGUNDA RUTA
            }
        } finally {
            REPORTING.remove();
        }
    }

    private static synchronized void write(String kind, Thread thread, Throwable error, String detail) {
        try {
            Files.createDirectories(DIR);
            StringBuilder text = new StringBuilder(512)
                    .append('\n').append(Instant.now()).append(" [").append(kind).append("] pid=")
                    .append(ProcessHandle.current().pid()).append(" version=").append(NexusDiagnosis.VERSION)
                    .append(" thread=").append(thread == null ? "unknown" : thread.getName()).append('\n')
                    .append(detail == null ? "" : detail).append('\n');
            if (error != null) {
                StringWriter stack = new StringWriter(2048);
                error.printStackTrace(new PrintWriter(stack));
                text.append(stack);
            }
            ByteBuffer bytes = StandardCharsets.UTF_8.encode(text.toString());
            try (FileChannel channel = FileChannel.open(CRASH_FILE, StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
                while (bytes.hasRemaining()) channel.write(bytes);
                if (!"BREADCRUMB".equals(kind)) channel.force(true);
            }
        } catch (Throwable fallback) {
            try {
                System.err.println("Nexus Diagnosis crash reporter failed: " + fallback);
                if (error != null) error.printStackTrace(System.err);
            } catch (Throwable ignored) {
                // NO QUEDA UNA RUTA SEGURA EN UN PROCESO QUE YA ESTA FALLANDO
            }
        }
    }

    // LA IMAGEN /SUBSYSTEM:WINDOWS NO TIENE CONSOLA: CONECTA EL STDERR NATIVO DE GLASS/SUBSTRATEVM A UN ARCHIVO FIJO
    private static boolean redirectNativeStderr() {
        try (Arena arena = Arena.ofConfined()) {
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            Linker linker = Linker.nativeLinker();
            MethodHandle create = linker.downcallHandle(kernel.findOrThrow("CreateFileW"), Desc.CREATE_FILE);
            MethodHandle seek = linker.downcallHandle(kernel.findOrThrow("SetFilePointerEx"), Desc.SET_FILE_POINTER);
            MethodHandle set = linker.downcallHandle(kernel.findOrThrow("SetStdHandle"), Desc.SET_STD_HANDLE);
            SymbolLookup crt = SymbolLookup.libraryLookup("ucrtbase.dll", Arena.global());
            MethodHandle openFd = linker.downcallHandle(crt.findOrThrow("_open_osfhandle"), Desc.OPEN_OS_HANDLE);
            MethodHandle dupFd = linker.downcallHandle(crt.findOrThrow("_dup2"), Desc.DUP_FD);
            MethodHandle writeFd = linker.downcallHandle(crt.findOrThrow("_write"), Desc.WRITE_FD);
            nativeStderr = (MemorySegment) create.invokeExact(WinTools.wide(arena, NATIVE_STDERR_FILE.toString()),
                    0x40000000, 3, MemorySegment.NULL, 4, 0x80, MemorySegment.NULL);
            if (nativeStderr.address() == 0 || nativeStderr.address() == -1L)
                throw new IllegalStateException("CreateFileW returned an invalid handle");
            int moved = (int) seek.invokeExact(nativeStderr, 0L, MemorySegment.NULL, 2);
            int assigned = (int) set.invokeExact(-12, nativeStderr);
            int fd = (int) openFd.invokeExact(nativeStderr.address(), 0x8009);
            int duplicated = fd < 0 ? -1 : (int) dupFd.invokeExact(fd, 2);
            if (moved == 0 || assigned == 0 || duplicated != 0)
                throw new IllegalStateException("Could not bind native stderr");
            byte[] marker = ("\r\n=== Nexus Diagnosis native stderr · " + Instant.now() + " · pid="
                    + ProcessHandle.current().pid() + " ===\r\n").getBytes(StandardCharsets.UTF_8);
            MemorySegment buffer = arena.allocate(marker.length);
            buffer.copyFrom(MemorySegment.ofArray(marker));
            int written = (int) writeFd.invokeExact(2, buffer, marker.length);
            if (written != marker.length) throw new IllegalStateException("Could not verify native stderr");
            return true;
        } catch (Throwable error) {
            write("REPORTER_INIT", Thread.currentThread(), error, "Could not redirect native stderr");
            return false;
        }
    }
}
