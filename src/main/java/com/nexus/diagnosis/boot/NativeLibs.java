package com.nexus.diagnosis.boot;

import com.nexus.diagnosis.NexusDiagnosis;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Autoextraccion de las DLL nativas embebidas en el .exe. El binario nativo viaja como un solo archivo:
 * JavaFX carga Prism/glass/CRT con {@link System#loadLibrary} desde {@code java.library.path}, no desde
 * dentro del .exe, asi que en el primer arranque se vuelca {@code /natives.zip} a una cache por-usuario y
 * se antepone esa ruta a {@code java.library.path} antes de que arranque el toolkit. Sin esto la ventana
 * nunca abre (QuantumRenderer no encuentra pipeline). En la JVM ({@code gradle run}) no hace nada: el
 * plugin de JavaFX ya provee sus nativas.
 */
public final class NativeLibs {
    private static final Marker IT = MarkerManager.getMarker(NativeLibs.class.getSimpleName());
    private static final String ZIP = "/natives.zip";
    private static final String STAMP = "/natives.stamp";

    private NativeLibs() {
    }

    public static void prepare() {
        // SOLO EN IMAGEN NATIVA: EN LA JVM EL PLUGIN DE JAVAFX YA EXTRAE SUS DLL Y FIJA java.library.path
        if (!"runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode"))) return;

        try {
            String want = readStamp();
            Path dir = NexusDiagnosis.dataDir().resolve("runtime");
            Files.createDirectories(dir);

            // LOCK ENTRE INSTANCIAS: SI EL USUARIO ABRE DOS A LA VEZ, SOLO UNA EXTRAE Y LA OTRA ESPERA
            try (FileChannel ch = FileChannel.open(dir.resolve(".lock"),
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 FileLock ignored = ch.lock()) {
                Path stampFile = dir.resolve(".stamp");
                // FINGERPRINT DEL SET EMBEBIDO CONTRA EL YA EXTRAIDO: DISTINTO -> RE-EXTRAE (UPGRADE / DLL CAMBIADAS)
                boolean fresh = want != null
                        && Files.exists(stampFile)
                        && want.equals(Files.readString(stampFile).trim());
                if (!fresh) {
                    extract(dir);
                    if (want != null) Files.writeString(stampFile, want);
                    LOGGER.info(IT, "Native libraries extracted to {}", dir);
                } else {
                    LOGGER.debug(IT, "Native libraries already current at {}", dir);
                }
            }

            // PREPEND: EL loadLibrary DE JAVAFX RESUELVE PRIMERO AQUI; LAS DEPENDENCIAS TRANSITIVAS
            // (prism_d3d -> msvcp140 -> vcruntime/ucrt) SALEN DE ESTE MISMO DIR AL ESTAR CO-UBICADAS
            String prev = System.getProperty("java.library.path", "");
            System.setProperty("java.library.path", prev.isEmpty() ? dir.toString() : dir + File.pathSeparator + prev);
        } catch (Throwable t) {
            // SIN NATIVAS NO HAY VENTANA; SE REGISTRA CLARO PARA QUE EL LOG DELATE LA CAUSA
            LOGGER.error(IT, "Failed to prepare embedded native libraries; the UI will not start", t);
        }
    }

    // FINGERPRINT EMBEBIDO (sha256 DEL zip), null SI EL BUILD NO LO GENERO
    private static String readStamp() throws Exception {
        try (InputStream in = NativeLibs.class.getResourceAsStream(STAMP)) {
            return in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
        }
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
