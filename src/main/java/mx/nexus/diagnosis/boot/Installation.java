package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.backend.Json;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.Elevate;
import mx.nexus.diagnosis.nativebridge.Registry;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;

/**
 * Instalación en Program Files: cierra la instancia activa, copia el ejecutable y sus bibliotecas nativas,
 * registra la tarea que abre la aplicación elevada sin UAC, los accesos directos y la entrada de desinstalación.
 */
public final class Installation {
    private static final Marker IT = MarkerManager.getMarker(Installation.class.getSimpleName());
    public static final String NAME = "NeXus Diagnosis";
    private static final String EXE = "NexusDiagnosis.exe", TASK = "\\NeXus\\NeXus Diagnosis";
    private static final String UNINSTALL_KEY = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NeXusDiagnosis";
    private static final String SCRIPT = "/windows/setup.ps1";
    private static volatile Boolean current;

    private Installation() {}

    /**
     * Variable de entorno de soporte (NEXUS_*), o null en la copia instalada: esa copia se eleva sin UAC con el
     * entorno del usuario, así que ningún proceso sin privilegios puede dirigirla desde HKCU\Environment.
     */
    public static String env(String name) {
        Boolean installed = current;
        if (installed == null) current = installed = installed(WinTools.moduleFileName());
        return installed ? null : System.getenv(name);
    }

    /** Carpeta de instalación dentro de Program Files, resuelta sin variables de entorno. */
    public static Path directory() {
        File programFiles = UserFolders.programFiles();
        return Path.of(programFiles == null ? "C:\\Program Files" : programFiles.getPath(), NAME);
    }

    /** Indica si la ruta corresponde al ejecutable instalado. */
    public static boolean installed(String module) {
        if (module == null || module.isBlank()) return false;
        return Path.of(module).toAbsolutePath().normalize().toString().equalsIgnoreCase(directory().resolve(EXE).toString());
    }

    /** Versión de la entrada de desinstalación, o null si no hay instalación registrada. */
    public static String installedVersion() {
        return Registry.sz(Registry.HKLM, UNINSTALL_KEY, "DisplayVersion");
    }

    /** Abre la copia instalada mediante su tarea elevada; false si la tarea no existe o no arrancó. */
    public static boolean launch() {
        File system = UserFolders.system();
        if (system == null) return false;
        // LA GUI LA ARRANCA EL SERVICIO DE TAREAS: SIN ESTE PERMISO, QUIEN TIENE EL FOCO NO SE LO PODRIA CEDER
        InstanceGuard.allowForeground();
        int code = Elevate.open(system.toPath().resolve("schtasks.exe").toString(), "/run /tn \"" + TASK + "\"");
        if (code != 0) LOGGER.warn(IT, "Elevated task {} did not start (exit {})", TASK, code);
        return code == 0;
    }

    /** Instala o actualiza desde el ejecutable en curso y conserva {@code uninstaller} como uninstall.exe. */
    public static void install(Path uninstaller, boolean desktop, Consumer<String> step) throws Exception {
        String module = WinTools.moduleFileName();
        if (module == null) throw new IOException("No se pudo resolver el ejecutable del instalador.");
        if (!Files.isRegularFile(uninstaller)) throw new IOException("No se encontró el desinstalador " + uninstaller + '.');
        Path source = Path.of(module), directory = directory(), runtime = directory.resolve("runtime");
        step.accept("Cerrando NeXus Diagnosis…");
        close(directory);
        step.accept("Copiando archivos…");
        // SIN HUELLA MIENTRAS SE COPIA Y EL EXE AL FINAL: UNA COPIA INTERRUMPIDA OBLIGA A CUALQUIER EXE A REEXTRAER
        // SUS DLL, NUNCA A CARGAR UNA MEZCLA DE VERSIONES
        Files.createDirectories(runtime);
        Path natives = source.getParent().resolve("runtime"), stamp = runtime.resolve(".stamp");
        Files.deleteIfExists(stamp);
        long size = Files.size(source) + Files.size(uninstaller);
        Set<Path> libraries = new HashSet<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(natives)) {
            for (Path file: files) {
                Path name = file.getFileName();
                if (name.toString().startsWith(".") || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) continue;
                replace(file, runtime.resolve(name));
                libraries.add(name);
                size += Files.size(file);
            }
        }
        // LAS DLL QUE LA VERSION NUEVA YA NO TRAE SALEN: java.library.path SOLO MIRA runtime
        try (DirectoryStream<Path> files = Files.newDirectoryStream(runtime)) {
            for (Path file: files) {
                Path name = file.getFileName();
                if (!name.toString().startsWith(".") && !libraries.contains(name)) Files.deleteIfExists(file);
            }
        }
        replace(natives.resolve(".stamp"), stamp);
        replace(uninstaller, directory.resolve("uninstall.exe"));
        replace(source, directory.resolve(EXE));
        step.accept("Registrando el inicio sin UAC y los accesos directos…");
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("action", "install");
        request.put("directory", directory.toString());
        request.put("version", VERSION);
        request.put("desktop", desktop);
        request.put("sizeKb", size / 1024);
        script(request);
        LOGGER.info(IT, "Installed {} {} at {}", NAME, VERSION, directory);
    }

    /** Cierra la aplicación y retira tarea, accesos y registro; uninstall.exe borra después la carpeta. */
    public static void uninstall(Consumer<String> step) throws Exception {
        Path directory = directory();
        step.accept("Cerrando NeXus Diagnosis…");
        close(directory);
        step.accept("Quitando la tarea, los accesos directos y el registro…");
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("action", "uninstall");
        request.put("directory", directory.toString());
        script(request);
        LOGGER.info(IT, "Uninstalled {} from {}", NAME, directory);
    }

    // CIERRA LA GUI CON SU EVENTO DE SALIDA Y TERMINA LO QUE SIGA VIVO DESDE LA CARPETA INSTALADA (HELPER INCLUIDO).
    // EL PROCESO ACTUAL Y SU PADRE (Setup O uninstall.exe) QUEDAN FUERA.
    static void close(Path directory) throws Exception {
        boolean signalled = InstanceGuard.requestQuit();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (signalled && InstanceGuard.running() && System.nanoTime() < deadline) Thread.sleep(100);
        long self = ProcessHandle.current().pid();
        long parent = ProcessHandle.current().parent().map(ProcessHandle::pid).orElse(-1L);
        String prefix = directory.toString().toLowerCase() + File.separator;
        List<ProcessHandle> remaining = new ArrayList<>();
        ProcessHandle.allProcesses().forEach(process -> {
            if (process.pid() == self || process.pid() == parent) return;
            String command = process.info().command().orElse("").toLowerCase();
            if (command.startsWith(prefix) && command.endsWith(EXE.toLowerCase())) remaining.add(process);
        });
        for (ProcessHandle process: remaining) {
            if (process.onExit().completeOnTimeout(process, 5, TimeUnit.SECONDS).get().isAlive()) {
                LOGGER.warn(IT, "Terminating {} (pid {}) before replacing files", EXE, process.pid());
                process.destroyForcibly();
                process.onExit().completeOnTimeout(process, 5, TimeUnit.SECONDS).get();
            }
        }
        if (InstanceGuard.running()) throw new IOException("NeXus Diagnosis sigue abierto; ciérralo y vuelve a intentarlo.");
    }

    // COPIA A UN TEMPORAL HERMANO Y LO MUEVE ENCIMA: EL DESTINO NUNCA QUEDA A MEDIAS.
    private static void replace(Path source, Path target) throws IOException {
        if (source.toAbsolutePath().normalize().equals(target.toAbsolutePath().normalize())) return;
        Path temporary = target.resolveSibling(target.getFileName() + ".new");
        try {
            Files.copy(source, temporary, REPLACE_EXISTING);
            Files.move(temporary, target, REPLACE_EXISTING, ATOMIC_MOVE);
        } catch (IOException failure) {
            Files.deleteIfExists(temporary);
            throw failure;
        }
    }

    // EL CODIGO VIAJA EMPAQUETADO EN EL EXE; LOS VALORES, POR STDIN COMO JSON.
    private static void script(Map<String, Object> request) throws Exception {
        File system = UserFolders.system();
        if (system == null) throw new IOException("Windows PowerShell no está disponible.");
        byte[] source;
        try (InputStream resource = Installation.class.getResourceAsStream(SCRIPT)) {
            if (resource == null) throw new IOException("Falta el recurso de instalación " + SCRIPT + '.');
            source = resource.readAllBytes();
        }
        Process process = WinTools.process(system.toPath().resolve("WindowsPowerShell\\v1.0\\powershell.exe").toString(),
                "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", AdapterDriver.encodedScript(source))
                .redirectErrorStream(true).start();
        try (OutputStream input = process.getOutputStream()) {
            input.write(Json.write(request).getBytes(StandardCharsets.UTF_8));
        }
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        if (!process.waitFor(2, TimeUnit.MINUTES)) {
            process.destroyForcibly();
            throw new IOException("Windows no completó el registro de la instalación.");
        }
        if (process.exitValue() != 0) {
            LOGGER.error(IT, "Setup script {} failed: {}", request.get("action"), output);
            String[] lines = output.split("\\R");
            throw new IOException(lines.length == 0 || lines[0].isBlank() ? "Windows rechazó el registro de la instalación." : lines[0]);
        }
    }
}
