package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Extrae las DLL embebidas a runtime\ junto al exe y limita el cargador de Windows a exe, System32 y runtime.
 * Solo actúa en la imagen nativa, en la JVM el complemento de JavaFX provee las bibliotecas.
 */
@SuppressWarnings("restricted")
public final class NativeLibs {
    private static final Marker IT = MarkerManager.getMarker(NativeLibs.class.getSimpleName());
    private static final String ZIP = "/natives.zip";
    private static final String STAMP = "/natives.stamp";
    private static final int LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x1000;

    /** Descriptores FFM puros, separados para que ForeignFeature los lea sin disparar la carga de la DLL. */
    public static final class Desc {
        // SetDefaultDllDirectories(DWORD) -> BOOL, AddDllDirectory(PCWSTR) -> DLL_DIRECTORY_COOKIE
        public static final FunctionDescriptor DEFAULT_DIRS = FunctionDescriptor.of(JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor ADD_DIR = FunctionDescriptor.of(ADDRESS, ADDRESS);

        private Desc() {}
    }

    private NativeLibs() {}

    /** Prepara las bibliotecas nativas, no hace nada fuera de la imagen nativa. */
    public static void prepare() {
        // SOLO EN IMAGEN NATIVA: EN LA JVM EL PLUGIN DE JAVAFX YA EXTRAE SUS DLL Y FIJA java.library.path
        if (!"runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode"))) return;

        try {
            // FINGERPRINT EMBEBIDO (sha256 DEL zip), null SI EL BUILD NO LO GENERO
            String want;
            try (InputStream in = NativeLibs.class.getResourceAsStream(STAMP)) {
                want = in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
            }
            // JUNTO AL EXE: INSTALADO VIVE EN Program Files, DONDE UN PROCESO SIN ELEVAR NO PUEDE PLANTAR DLL
            // QUE LA GUI ELEVADA CARGARIA; EL INSTALADOR LA DEJA YA EXTRAIDA.
            String exe = WinTools.moduleFileName();
            if (exe == null) throw new IllegalStateException("Cannot resolve the executable path");
            Path dir = Path.of(exe).getParent().resolve("runtime"), stamp = dir.resolve(".stamp");

            // LA COPIA INSTALADA ABIERTA SIN ELEVAR NO PUEDE ESCRIBIR EN Program Files: CON LA HUELLA AL DIA SOLO LEE.
            // SI HAY QUE EXTRAER, EL LOCK SERIALIZA INSTANCIAS SIMULTANEAS Y LA HUELLA SE REVISA DE NUEVO DENTRO
            if (!current(want, stamp)) {
                Files.createDirectories(dir);
                try (FileChannel ch = FileChannel.open(dir.resolve(".lock"),
                        StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                     FileLock ignored = ch.lock()) {
                    if (!current(want, stamp)) {
                        extract(dir);
                        if (want != null) Files.writeString(stamp, want);
                        LOGGER.info(IT, "Native libraries extracted to {}", dir);
                    }
                }
            }

            // SOLO runtime: LA RUTA POR DEFECTO INCLUYE EL PATH DEL USUARIO Y UNA DLL OPCIONAL AUSENTE SE BUSCARIA AHI.
            // EL CARGADOR DEJA DE MIRAR PATH Y EL DIRECTORIO ACTUAL; runtime SIGUE RESOLVIENDO prism_d3d -> msvcp140
            System.setProperty("java.library.path", dir.toString());
            try (Arena arena = Arena.ofConfined()) {
                Linker linker = Linker.nativeLinker();
                SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", arena);
                MethodHandle add = linker.downcallHandle(kernel.findOrThrow("AddDllDirectory"), Desc.ADD_DIR);
                MethodHandle defaults = linker.downcallHandle(kernel.findOrThrow("SetDefaultDllDirectories"), Desc.DEFAULT_DIRS);
                if (((MemorySegment) add.invokeExact(WinTools.wide(arena, dir.toString()))).address() == 0)
                    throw new IllegalStateException("AddDllDirectory rejected " + dir);
                if ((int) defaults.invokeExact(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) == 0)
                    throw new IllegalStateException("SetDefaultDllDirectories failed");
            }
        } catch (Throwable t) {
            // SIN NATIVAS NO HAY VENTANA; SE REGISTRA CLARO PARA QUE EL LOG DELATE LA CAUSA
            LOGGER.error(IT, "Failed to prepare embedded native libraries; the UI will not start", t);
        }
    }

    // HUELLA DEL SET EMBEBIDO CONTRA LA DEL YA EXTRAIDO: DISTINTA O AUSENTE -> RE-EXTRAE (ACTUALIZACION / DLL CAMBIADAS)
    private static boolean current(String want, Path stamp) throws Exception {
        return want != null && Files.isRegularFile(stamp) && want.equals(Files.readString(stamp).trim());
    }

    // VUELCA CADA DLL APLANANDO EL NOMBRE (SIN RUTAS): EVITA zip-slip Y DEJA TODO JUNTO PARA EL LOADER
    private static void extract(Path dir) throws Exception {
        try (InputStream in = NativeLibs.class.getResourceAsStream(ZIP)) {
            if (in == null)
                throw new IllegalStateException("Embedded " + ZIP + " missing; the native build is incomplete");
            byte[] buf = new byte[1 << 16];
            try (ZipInputStream zin = new ZipInputStream(in)) {
                for (ZipEntry e; (e = zin.getNextEntry()) != null; zin.closeEntry()) {
                    if (e.isDirectory()) continue;
                    Path out = dir.resolve(Path.of(e.getName()).getFileName().toString());
                    try (OutputStream os = Files.newOutputStream(out)) {
                        for (int n; (n = zin.read(buf)) > 0; ) os.write(buf, 0, n);
                    }
                }
            }
        }
    }
}
