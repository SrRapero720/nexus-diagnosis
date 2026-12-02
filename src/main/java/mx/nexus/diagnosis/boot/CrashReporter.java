package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.SecureFolder;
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
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;

/**
 * Persiste excepciones no capturadas y stderr fuera del directorio de trabajo, incluso en la imagen nativa sin consola.
 * También es el único punto que decide dónde escribe la aplicación (Folder).
 */
@SuppressWarnings("restricted")
public final class CrashReporter {
    /** Descriptores FFM puros, separados para que ForeignFeature los lea sin disparar la carga de la DLL. */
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

    /**
     * Archivos que escribe la aplicación, cada uno en una sola carpeta. Sin elevar viven en el perfil del usuario. Elevado,
     * en su carpeta protegida {@code %ProgramData%\NeXus Diagnosis\<SID>}, que solo SYSTEM y Administradores modifican.
     */
    public enum Folder {
        /** settings.toml de waterconfig y devices.json. */
        CONFIG("AppData\\Roaming\\nexus-diagnosis", ""),
        /** connection.json del endpoint MCP, legible por los agentes del usuario. */
        MCP("AppData\\Roaming\\nexus-diagnosis\\.nexus-mcp", "mcp"),
        /** Historial del escáner persistente. */
        HISTORY("AppData\\Local\\NexusDiagnosis\\history", "history"),
        /** Log de la interfaz. */
        LOGS("AppData\\Local\\NexusDiagnosis\\logs", "logs"),
        /** Log del helper elevado (helper.log junto al de la interfaz en la carpeta protegida). */
        HELPER("AppData\\Local\\NexusDiagnosis\\helper", "logs"),
        /** crash.log, stderr.log y native-stderr.log. */
        CRASH("AppData\\Local\\NexusDiagnosis\\crash", "crash");

        private final String profile, secured;

        Folder(final String profile, final String secured) {
            this.profile = profile;
            this.secured = secured;
        }
    }

    // LOGGER SOLO SE TOCA TRAS install(): INICIALIZAR NexusDiagnosis ES LO QUE CONFIGURA LOG4J
    private static final Marker IT = MarkerManager.getMarker(CrashReporter.class.getSimpleName());
    // AVISOS DE LA CARPETA PROTEGIDA (REPARACIONES Y FALLOS) RESUELTA ANTES DE LOG4J. install() LOS REGISTRA
    private static final List<String> NOTES = Collections.synchronizedList(new ArrayList<>());
    private static final Map<Folder, Path> READY = new EnumMap<>(Folder.class);
    // SIN CARPETA SEGURA EL REPORTER SOLO ESCRIBE EN EL STDERR ORIGINAL: NUNCA EN UNA RUTA QUE OTRO PROCESO CONTROLE
    private static final Path DIR = crashFolder();
    private static final Thread.UncaughtExceptionHandler HANDLER = CrashReporter::uncaught;
    private static final ThreadLocal<Boolean> REPORTING = ThreadLocal.withInitial(() -> false);
    private static PrintStream stderr;
    private static MemorySegment nativeStderr = MemorySegment.NULL;
    private static boolean handlerReady, javaStderrReady, nativeStderrReady, loggingReady;

    private CrashReporter() {}

    /**
     * Devuelve la carpeta creada de un tipo de archivo. El proceso elevado solo recibe su carpeta protegida, verificada al
     * primer uso (dueño, DACL y ningún punto de reanálisis), así no escribe ni borra donde un proceso sin elevar decide.
     *
     * @throws IllegalStateException si la carpeta no se puede crear o asegurar
     */
    public static synchronized Path folder(final Folder kind) {
        final Path ready = READY.get(kind);
        if (ready != null) return ready;
        final Path folder;
        try {
            if (!Privilege.elevated()) folder = Files.createDirectories(profile().resolve(kind.profile));
            else {
                final Path base = Secured.BASE;
                if (base == null) throw new IllegalStateException("The protected data folder is unavailable: " + Secured.FAILURE);
                folder = kind.secured.isEmpty() ? base : SecureFolder.child(base, kind.secured, null, NOTES::add);
            }
        } catch (IOException failure) {
            throw new IllegalStateException("Cannot prepare the " + kind.name().toLowerCase(Locale.ROOT) + " folder: " + failure.getMessage(), failure);
        }
        READY.put(kind, folder);
        return folder;
    }

    // CARPETA PROTEGIDA DEL USUARIO DEL TOKEN ELEVADO, RESUELTA UNA VEZ. null (CON SU MOTIVO) SI NO SE PUDO ASEGURAR
    private static final class Secured {
        static final Path BASE;
        static final String FAILURE;

        static {
            Path base = null;
            String failure = "";
            try {
                final String sid = Privilege.user();
                if (sid == null) throw new IOException("Windows did not report the user SID of the process");
                base = SecureFolder.child(SecureFolder.root(NOTES::add), sid, SecureFolder.user(sid), NOTES::add);
            } catch (IOException | RuntimeException unavailable) {
                failure = String.valueOf(unavailable.getMessage());
                NOTES.add("Protected data folder unavailable, nothing is written to disk: " + failure);
            }
            BASE = base;
            FAILURE = failure;
        }
    }

    private static Path crashFolder() {
        try {
            return folder(Folder.CRASH);
        } catch (RuntimeException unavailable) {
            return null;
        }
    }

    // PERFIL SEGUN ProfileList DE HKLM: NI LAS VARIABLES NI LAS REDIRECCIONES DE HKCU MUEVEN LOS DATOS DE UNA COPIA SIN ELEVAR
    private static Path profile() {
        File profile = UserFolders.profile();
        return profile != null ? profile.toPath() : Path.of(System.getProperty("user.home"));
    }

    /** Prepara el archivo de emergencia sin inicializar Log4j, puede ejecutarse desde el bootstrap estático. */
    public static synchronized void prepare() {
        if (!handlerReady) {
            Thread.setDefaultUncaughtExceptionHandler(HANDLER);
            handlerReady = true;
        }
        attach();
        if (!javaStderrReady && DIR != null) {
            try {
                stderr = new PrintStream(Files.newOutputStream(DIR.resolve("stderr.log"), StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE, StandardOpenOption.APPEND), true, StandardCharsets.UTF_8);
                System.setErr(stderr);
                stderr.println("\n=== Nexus Diagnosis stderr · " + Instant.now() + " · pid="
                        + ProcessHandle.current().pid() + " ===");
                javaStderrReady = true;
            } catch (Throwable error) {
                write("REPORTER_INIT", Thread.currentThread(), error, "Could not redirect Java stderr");
            }
        }
        if (!nativeStderrReady && DIR != null && "runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode")))
            nativeStderrReady = redirectNativeStderr();
    }

    /** Activa el reporter completo cuando el bootstrap ya fijó el archivo correcto de Log4j para la GUI o el helper. */
    public static synchronized void install() {
        prepare();
        loggingReady = true;
        synchronized (NOTES) {
            for (final String note: NOTES) LOGGER.warn(IT, "{}", note);
            NOTES.clear();
        }
        if (DIR == null) LOGGER.error(IT, "Crash diagnostics have no safe folder, they only reach stderr");
        else LOGGER.info(IT, "Crash diagnostics active at {}", DIR);
    }

    /** Asocia el hilo actual al mismo reporter global, JavaFX instala políticas propias durante su arranque. */
    public static void attach() {
        Thread.currentThread().setUncaughtExceptionHandler(HANDLER);
    }

    /** Escribe un punto de progreso síncrono para delimitar una posible caída dentro de código nativo. */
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
            if (DIR == null) throw new IOException("no safe crash folder");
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
            try (FileChannel channel = FileChannel.open(DIR.resolve("crash.log"), StandardOpenOption.CREATE,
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
            nativeStderr = (MemorySegment) create.invokeExact(WinTools.wide(arena, DIR.resolve("native-stderr.log").toString()),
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
