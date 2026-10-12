package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;

// PERSISTE EXCEPCIONES NO CAPTURADAS Y STDERR FUERA DEL DIRECTORIO DE TRABAJO, INCLUSO EN LA IMAGEN NATIVA SIN CONSOLA.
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

    // LOGGER SOLO SE TOCA TRAS install(): INICIALIZAR NexusDiagnosis ES LO QUE CONFIGURA LOG4J
    private static final Marker IT = MarkerManager.getMarker(CrashReporter.class.getSimpleName());
    private static final Path DIR = own(dataDir(), "crash");
    private static final Path CRASH_FILE = DIR.resolve("crash.log");
    private static final Path STDERR_FILE = DIR.resolve("stderr.log");
    private static final Path NATIVE_STDERR_FILE = DIR.resolve("native-stderr.log");
    private static final Thread.UncaughtExceptionHandler HANDLER = CrashReporter::uncaught;
    private static final ThreadLocal<Boolean> REPORTING = ThreadLocal.withInitial(() -> false);
    private static PrintStream stderr;
    private static MemorySegment nativeStderr = MemorySegment.NULL;
    private static boolean handlerReady, javaStderrReady, nativeStderrReady, loggingReady;

    private CrashReporter() {}

    // CARPETA LOCAL POR USUARIO COMPARTIDA POR EL REPORTER, LOS LOGS Y EL HELPER (%LOCALAPPDATA%\NexusDiagnosis).
    public static Path dataDir() {
        return own(profile().resolve("AppData\\Local"), "NexusDiagnosis");
    }

    // CARPETA ITINERANTE DE CONFIGURACIÓN (settings.toml DE waterconfig Y TOKEN MCP); LOGS Y CACHÉS QUEDAN EN dataDir.
    public static Path configDir() {
        return own(profile().resolve("AppData\\Roaming"), "nexus-diagnosis");
    }

    /**
     * Crea las subcarpetas propias bajo {@code root} como carpetas reales: un enlace o junction plantado en su lugar
     * se retira (solo el enlace) antes de que la GUI elevada escriba en ellas.
     *
     * @throws IllegalStateException si un enlace no se puede retirar
     */
    public static Path own(Path root, String... children) {
        Path current = root;
        for (String child: children) {
            current = current.resolve(child);
            try {
                BasicFileAttributes attributes = Files.readAttributes(current, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!attributes.isSymbolicLink() && !attributes.isOther()) continue;
                Files.delete(current);
            } catch (NoSuchFileException absent) {
                // FALTA: SE CREA ABAJO
            } catch (IOException held) {
                // UN ENLACE ABIERTO SIN FILE_SHARE_DELETE NO SE PUEDE BORRAR: createDirectories LO SEGUIRIA, ASI QUE SE ABORTA
                throw new IllegalStateException("Cannot remove the link planted at " + current, held);
            }
            try {
                Files.createDirectory(current);
            } catch (IOException unavailable) {
                // LA ESCRITURA POSTERIOR INFORMA EL FALLO CON SU PROPIO CONTEXTO
            }
        }
        return current;
    }

    // PERFIL SEGUN ProfileList DE HKLM: NI LAS VARIABLES NI LAS REDIRECCIONES DE HKCU MUEVEN LOS DATOS DE LA GUI ELEVADA
    private static Path profile() {
        File profile = UserFolders.profile();
        return profile != null ? profile.toPath() : Path.of(System.getProperty("user.home"));
    }

    // PREPARA EL ARCHIVO DE EMERGENCIA SIN INICIALIZAR LOG4J; PUEDE EJECUTARSE DESDE EL BOOTSTRAP ESTATICO.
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

    // ACTIVA EL REPORTER COMPLETO UNA VEZ QUE EL BOOTSTRAP YA FIJO EL ARCHIVO CORRECTO DE LOG4J PARA GUI O HELPER.
    public static synchronized void install() {
        prepare();
        loggingReady = true;
        LOGGER.info(IT, "Crash diagnostics active at {}", DIR);
    }

    // ASOCIA EL HILO ACTUAL AL MISMO REPORTER GLOBAL; JAVAFX INSTALA POLITICAS PROPIAS DURANTE SU ARRANQUE.
    public static void attach() {
        Thread.currentThread().setUncaughtExceptionHandler(HANDLER);
    }

    // ESCRIBE UN PUNTO DE PROGRESO SINCRONICO PARA DELIMITAR UNA POSIBLE CAIDA DENTRO DE CODIGO NATIVO.
    public static void breadcrumb(String detail) {
        write("BREADCRUMB", Thread.currentThread(), null, detail);
    }

    private static void uncaught(Thread thread, Throwable error) {
        if (Boolean.TRUE.equals(REPORTING.get())) return;
        REPORTING.set(true);
        try {
            write("UNCAUGHT", thread, error, "Unhandled exception");
            try {
                if (loggingReady) LOGGER.fatal(IT, "Unhandled exception in {}", thread == null ? "unknown" : thread.getName(), error);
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
                    .append(ProcessHandle.current().pid()).append(" version=").append(VERSION)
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
