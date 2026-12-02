package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.Com;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Registry;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;
import static mx.nexus.diagnosis.config.NexusConfig.BACKGROUND;
import static mx.nexus.diagnosis.nativebridge.Registry.HKLM;

/**
 * Instalación en Program Files: cierra la instancia activa, copia el ejecutable y sus bibliotecas nativas,
 * registra la tarea que abre la aplicación elevada sin UAC, los accesos directos y la entrada de desinstalación.
 */
public final class Installation {
    private static final Marker IT = MarkerManager.getMarker(Installation.class.getSimpleName());
    public static final String NAME = "NeXus Diagnosis";
    private static final String EXE = "NexusDiagnosis.exe", LINK = NAME + ".lnk";
    // LA TAREA VIVE EN \NeXus\NeXus Diagnosis Y EL ACCESO DEL MENU INICIO NO CAMBIA DE NOMBRE (computer-use LO BUSCA).
    // LA SEGUNDA TAREA ABRE NEXUS OCULTO AL INICIAR SESION MIENTRAS ALGUNA OPCION DE SEGUNDO PLANO ESTE ACTIVA
    private static final String TASK_FOLDER = "NeXus", TASK_NAME = NAME, LOGON_TASK = NAME + " (inicio)";
    private static final String UNINSTALL_KEY = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NeXusDiagnosis";
    private static final String CLSID_SCHEDULER = "0f87369f-a4e5-4cfc-bd3e-73e6154572dd", IID_SERVICE = "2faba4c7-4da9-4013-9697-20cc3fd40f85";
    private static final String CLSID_LINK = "00021401-0000-0000-c000-000000000046", IID_LINK = "000214f9-0000-0000-c000-000000000046",
            IID_PERSIST = "0000010b-0000-0000-c000-000000000046";
    // TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, TASK_ENUM_HIDDEN Y HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
    private static final int TASK_CREATE_OR_UPDATE = 6, TASK_LOGON_INTERACTIVE_TOKEN = 3, TASK_ENUM_HIDDEN = 1, NOT_FOUND = 0x80070002;
    private static final long SETUP_MS = 60_000, LAUNCH_MS = 15_000;
    private static volatile Boolean current;
    private static boolean autostartWarned;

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
        return Registry.sz(HKLM, UNINSTALL_KEY, "DisplayVersion");
    }

    /** Abre la copia instalada mediante su tarea elevada; false si la tarea no existe o no arrancó. */
    public static boolean launch() {
        // LA GUI LA ARRANCA EL SERVICIO DE TAREAS: SIN ESTE PERMISO, QUIEN TIENE EL FOCO NO SE LO PODRIA CEDER
        InstanceGuard.allowForeground();
        try {
            Com.run(LAUNCH_MS, scope -> {
                MemorySegment folder = scope.object(service(scope), 7, Com.Desc.PTR_PTR, "ITaskService.GetFolder", scope.bstr('\\' + TASK_FOLDER));
                MemorySegment task = scope.object(folder, 13, Com.Desc.PTR_PTR, "ITaskFolder.GetTask", scope.bstr(TASK_NAME));
                // Run DEVUELVE LA INSTANCIA EN CURSO; BASTA CON QUE EL SERVICIO LA ACEPTE
                scope.object(task, 12, Com.Desc.RUN_TASK, "IRegisteredTask.Run", scope.variant());
                return null;
            });
            return true;
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(IT, "Elevated task \\{}\\{} did not start: {}", TASK_FOLDER, TASK_NAME, e.getMessage());
            return false;
        }
    }

    /** Instala o actualiza desde el ejecutable en curso y conserva {@code uninstaller} como uninstall.exe. */
    public static void install(Path uninstaller, boolean desktop, Consumer<String> step) throws Exception {
        String module = WinTools.moduleFileName();
        if (module == null) throw new IOException("No se pudo resolver el ejecutable del instalador.");
        if (!Files.isRegularFile(uninstaller)) throw new IOException("No se encontró el desinstalador " + uninstaller + '.');
        Path source = Path.of(module), directory = protectedDirectory(), runtime = directory.resolve("runtime");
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
        // SE BORRA TODA DLL QUE ESTE PAQUETE NO TRAIGA: java.library.path SOLO MIRA runtime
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
        Path exe = directory.resolve(EXE);
        if (!Files.isRegularFile(exe)) throw new IOException("Falta el ejecutable instalado.");
        // LA TAREA Y EL ESCRITORIO SON DEL USUARIO ELEVADO QUE INSTALA; EL MENU INICIO ES COMUN A TODOS
        String user = Privilege.user();
        File menu = UserFolders.commonPrograms(), desk = UserFolders.desktop();
        if (user == null) throw new IOException("Windows no identificó al usuario que instala.");
        if (menu == null || desktop && desk == null) throw new IOException("Windows no resolvió las carpetas de los accesos directos.");
        boolean deskSafe = desk != null && !redirected(desk.toPath());
        if (desk != null && !deskSafe) LOGGER.warn(IT, "Desktop folder {} resolves elsewhere; its shortcut is left untouched", desk);
        String xml = task(user, exe, directory, false), logon = task(user, exe, directory, true);
        Com.run(SETUP_MS, scope -> {
            MemorySegment service = service(scope);
            MemorySegment folder = folder(scope, service);
            if (folder == null) folder = scope.object(scope.object(service, 7, Com.Desc.PTR_PTR, "ITaskService.GetFolder", scope.bstr("\\")),
                    11, Com.Desc.CREATE_FOLDER, "ITaskFolder.CreateFolder", scope.bstr(TASK_FOLDER), scope.variant());
            // EL USUARIO Y EL MODO DE INICIO VIAJAN EN EL XML (SID + InteractiveToken); LOS VARIANT VACIOS NO LOS SUSTITUYEN
            scope.object(folder, 16, Com.Desc.REGISTER_TASK, "ITaskFolder.RegisterTask", scope.bstr(TASK_NAME), scope.bstr(xml),
                    TASK_CREATE_OR_UPDATE, scope.variant(), scope.variant(), TASK_LOGON_INTERACTIVE_TOKEN, scope.variant());
            // EL INSTALADOR NO CARGA LOS AJUSTES DEL USUARIO: LA TAREA DE INICIO DE SESION SOLO SE REFRESCA SI YA EXISTIA
            MemorySegment existing = scope.arena().allocate(ADDRESS);
            if (Com.call(folder, 13, Com.Desc.PTR_PTR, scope.bstr(LOGON_TASK), existing) >= 0) {
                scope.track(existing.get(ADDRESS, 0));
                scope.object(folder, 16, Com.Desc.REGISTER_TASK, "ITaskFolder.RegisterTask", scope.bstr(LOGON_TASK), scope.bstr(logon),
                        TASK_CREATE_OR_UPDATE, scope.variant(), scope.variant(), TASK_LOGON_INTERACTIVE_TOKEN, scope.variant());
            }
            link(scope, menu.toPath().resolve(LINK), exe, directory);
            if (desktop && deskSafe) link(scope, desk.toPath().resolve(LINK), exe, directory);
            return null;
        });
        if (!desktop && deskSafe) Files.deleteIfExists(desk.toPath().resolve(LINK));
        // LA CARPETA PROTEGIDA DEL USUARIO QUE INSTALA (ProgramData\NeXus Diagnosis\<SID>) QUEDA LISTA ANTES DEL PRIMER ARRANQUE.
        // SIN ELLA LA APLICACION FUNCIONA PERO NO GUARDA AJUSTES, HISTORIAL NI LOGS
        try {
            LOGGER.info(IT, "Protected data folder ready at {}", CrashReporter.folder(CrashReporter.Folder.CONFIG));
        } catch (IllegalStateException unavailable) {
            LOGGER.warn(IT, "Protected data folder not prepared: {}", unavailable.getMessage());
        }
        // LA CLAVE SE BORRA Y SE RECREA: NINGUN VALOR DE UNA VERSION ANTERIOR SOBREVIVE A LA ACTUALIZACION
        Registry.delete(HKLM, UNINSTALL_KEY);
        Registry.put(HKLM, UNINSTALL_KEY, "DisplayName", NAME);
        Registry.put(HKLM, UNINSTALL_KEY, "DisplayVersion", VERSION);
        Registry.put(HKLM, UNINSTALL_KEY, "Publisher", "ReplicatedStudios");
        Registry.put(HKLM, UNINSTALL_KEY, "DisplayIcon", exe + ",0");
        Registry.put(HKLM, UNINSTALL_KEY, "InstallLocation", directory.toString());
        Registry.put(HKLM, UNINSTALL_KEY, "UninstallString", '"' + directory.resolve("uninstall.exe").toString() + "\" --uninstall");
        Registry.put(HKLM, UNINSTALL_KEY, "NoModify", 1);
        Registry.put(HKLM, UNINSTALL_KEY, "NoRepair", 1);
        Registry.put(HKLM, UNINSTALL_KEY, "EstimatedSize", (int) (size / 1024));
        LOGGER.info(IT, "Installed {} {} at {}", NAME, VERSION, directory);
    }

    /** Cierra la aplicación y retira tarea, accesos y registro; uninstall.exe borra después la carpeta. */
    public static void uninstall(Consumer<String> step) throws Exception {
        Path directory = protectedDirectory();
        step.accept("Cerrando NeXus Diagnosis…");
        close(directory);
        step.accept("Quitando la tarea, los accesos directos y el registro…");
        // UNA TAREA YA BORRADA O INACCESIBLE NO DETIENE LA DESINSTALACION
        try {
            Com.run(SETUP_MS, scope -> {
                MemorySegment service = service(scope);
                MemorySegment folder = folder(scope, service);
                if (folder == null) return null;
                Com.call(folder, 15, Com.Desc.PTR_INT, scope.bstr(TASK_NAME), 0);
                Com.call(folder, 15, Com.Desc.PTR_INT, scope.bstr(LOGON_TASK), 0);
                MemorySegment tasks = scope.object(folder, 14, Com.Desc.INT_PTR, "ITaskFolder.GetTasks", TASK_ENUM_HIDDEN);
                if (scope.number(tasks, 7, "IRegisteredTaskCollection.Count") == 0)
                    Com.check(Com.call(scope.object(service, 7, Com.Desc.PTR_PTR, "ITaskService.GetFolder", scope.bstr("\\")),
                            12, Com.Desc.PTR_INT, scope.bstr(TASK_FOLDER), 0), "ITaskFolder.DeleteFolder");
                return null;
            });
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(IT, "Scheduled task removal incomplete: {}", e.getMessage());
        }
        File menu = UserFolders.commonPrograms(), desk = UserFolders.desktop();
        if (menu != null) Files.deleteIfExists(menu.toPath().resolve(LINK));
        if (desk != null && !redirected(desk.toPath())) Files.deleteIfExists(desk.toPath().resolve(LINK));
        Registry.delete(HKLM, UNINSTALL_KEY);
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

    // LO QUE SE REGISTRA CON PRIVILEGIOS SOLO PUEDE APUNTAR A LA CARPETA PROTEGIDA DE Program Files
    private static Path protectedDirectory() throws IOException {
        File programFiles = UserFolders.programFiles();
        Path directory = directory().toAbsolutePath().normalize();
        String prefix = programFiles == null ? null : programFiles.getPath() + '\\';
        if (prefix == null || !directory.toString().regionMatches(true, 0, prefix, 0, prefix.length()))
            throw new IOException("La carpeta de instalación debe estar dentro de Program Files.");
        return directory;
    }

    /**
     * Borra la tarea que abre NeXus oculto al iniciar sesión cuando las opciones de segundo plano están apagadas y solo la
     * crea con {@code create}, que fija un cambio del usuario en la ventana durante esta sesión: ningún archivo de ajustes
     * basta para registrar un arranque elevado. Solo la copia instalada la administra. Corre COM: nunca desde el hilo FX.
     */
    public static synchronized void autostart(boolean create) {
        boolean wanted = BACKGROUND.enabled();
        // AL ARRANCAR (SIN create) UNA TAREA QUE YA EXISTE SE CONSERVA Y UNA QUE FALTA NO SE CREA
        if (wanted && !create) return;
        if (!installed(WinTools.moduleFileName())) {
            if (!autostartWarned) {
                autostartWarned = true;
                LOGGER.info(IT, "Logon autostart is managed only by the installed copy, skipped");
            }
            return;
        }
        try {
            String user = Privilege.user();
            if (wanted && user == null) throw new IOException("Windows no identificó al usuario actual.");
            Path directory = directory();
            boolean changed = Com.run(SETUP_MS, scope -> {
                MemorySegment service = service(scope);
                MemorySegment folder = folder(scope, service);
                if (folder == null && !wanted) return false;
                if (folder == null) folder = scope.object(scope.object(service, 7, Com.Desc.PTR_PTR, "ITaskService.GetFolder", scope.bstr("\\")),
                        11, Com.Desc.CREATE_FOLDER, "ITaskFolder.CreateFolder", scope.bstr(TASK_FOLDER), scope.variant());
                if (wanted) {
                    scope.object(folder, 16, Com.Desc.REGISTER_TASK, "ITaskFolder.RegisterTask", scope.bstr(LOGON_TASK),
                            scope.bstr(task(user, directory.resolve(EXE), directory, true)), TASK_CREATE_OR_UPDATE, scope.variant(),
                            scope.variant(), TASK_LOGON_INTERACTIVE_TOKEN, scope.variant());
                    return true;
                }
                int hr = Com.call(folder, 15, Com.Desc.PTR_INT, scope.bstr(LOGON_TASK), 0);
                if (hr == NOT_FOUND) return false;
                Com.check(hr, "ITaskFolder.DeleteTask");
                return true;
            });
            if (changed) LOGGER.info(IT, "Logon autostart task \\{}\\{} {}", TASK_FOLDER, LOGON_TASK, wanted ? "registered" : "removed");
        } catch (IOException | RuntimeException failure) {
            LOGGER.warn(IT, "Logon autostart task could not be {}: {}", wanted ? "registered" : "removed", failure.getMessage());
        }
    }

    // HighestAvailable ABRE LA APP ELEVADA SIN UAC, CON PRIORIDAD NORMAL Y SIN EL LIMITE DE 72 h DE WINDOWS. LA VARIANTE DE
    // INICIO DE SESION SOLO AÑADE EL DISPARADOR DEL USUARIO (CON UNA PAUSA PARA EL ESCRITORIO) Y ARRANCA OCULTA
    static String task(String user, Path exe, Path directory, boolean logon) {
        String triggers = !logon ? "" : """
                  <Triggers>
                    <LogonTrigger>
                      <Enabled>true</Enabled>
                      <UserId>%s</UserId>
                      <Delay>PT15S</Delay>
                    </LogonTrigger>
                  </Triggers>
                """.formatted(escape(user));
        return """
                <?xml version="1.0" encoding="UTF-16"?>
                <Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                  <RegistrationInfo>
                    <Author>ReplicatedStudios</Author>
                    <Description>%s</Description>
                  </RegistrationInfo>
                %s  <Principals>
                    <Principal id="Author">
                      <UserId>%s</UserId>
                      <LogonType>InteractiveToken</LogonType>
                      <RunLevel>HighestAvailable</RunLevel>
                    </Principal>
                  </Principals>
                  <Settings>
                    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
                    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                    <AllowHardTerminate>true</AllowHardTerminate>
                    <StartWhenAvailable>false</StartWhenAvailable>
                    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                    <IdleSettings>
                      <StopOnIdleEnd>false</StopOnIdleEnd>
                      <RestartOnIdle>false</RestartOnIdle>
                    </IdleSettings>
                    <AllowStartOnDemand>true</AllowStartOnDemand>
                    <Enabled>true</Enabled>
                    <Hidden>false</Hidden>
                    <RunOnlyIfIdle>false</RunOnlyIfIdle>
                    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                    <Priority>4</Priority>
                  </Settings>
                  <Actions Context="Author">
                    <Exec>
                      <Command>"%s"</Command>
                      <Arguments>%s</Arguments>
                      <WorkingDirectory>%s</WorkingDirectory>
                    </Exec>
                  </Actions>
                </Task>
                """.formatted(logon ? "Inicia NeXus Diagnosis en segundo plano al iniciar sesión."
                        : "Abre NeXus Diagnosis con privilegios de administrador sin solicitar UAC.", triggers, escape(user),
                escape(exe.toString()), logon ? InstanceGuard.BACKGROUND_ARG : "--elevated-start", escape(directory.toString()));
    }

    // LOS CINCO CARACTERES RESERVADOS DE XML SE ESCAPAN EN EL SID Y EN LAS RUTAS DE LA TAREA
    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&apos;");
    }

    // Connect SIN ARGUMENTOS: EQUIPO LOCAL CON EL TOKEN DEL PROCESO
    private static MemorySegment service(Com.Scope scope) throws IOException {
        MemorySegment service = scope.create(CLSID_SCHEDULER, IID_SERVICE);
        MemorySegment empty = scope.variant();
        Com.check(Com.call(service, 10, Com.Desc.TASK_CONNECT, empty, empty, empty, empty), "ITaskService.Connect");
        return service;
    }

    // EL ESCRITORIO ES ESCRIBIBLE SIN ELEVACION: SI LA CARPETA RESUELVE A OTRA RUTA (UNION O ENLACE SIMBOLICO PLANTADO),
    // ESCRIBIR O BORRAR EL ACCESO CON PRIVILEGIOS ALCANZARIA ESE DESTINO
    static boolean redirected(Path folder) {
        try {
            return !folder.toRealPath().toString().equalsIgnoreCase(folder.toAbsolutePath().normalize().toString());
        } catch (IOException e) {
            return true;
        }
    }

    // CARPETA \NeXus, O null SI AUN NO EXISTE
    private static MemorySegment folder(Com.Scope scope, MemorySegment service) throws IOException {
        MemorySegment out = scope.arena().allocate(ADDRESS);
        int hr = Com.call(service, 7, Com.Desc.PTR_PTR, scope.bstr('\\' + TASK_FOLDER), out);
        if (hr == NOT_FOUND) return null;
        Com.check(hr, "ITaskService.GetFolder");
        return scope.track(out.get(ADDRESS, 0));
    }

    // ACCESO DIRECTO CON DESTINO, CARPETA DE TRABAJO, ICONO "exe,0" Y DESCRIPCION. LA ENTRADA PREVIA SE BORRA ANTES DE
    // GUARDAR: BORRAR NO SIGUE ENLACES Y Save CREA UN ARCHIVO NUEVO EN VEZ DE ESCRIBIR A TRAVES DE UN ENLACE DURO O SIMBOLICO
    static void link(Com.Scope scope, Path path, Path exe, Path directory) throws IOException {
        Files.deleteIfExists(path);
        MemorySegment link = scope.create(CLSID_LINK, IID_LINK);
        Com.check(Com.call(link, 20, Com.Desc.PTR, WinTools.wide(scope.arena(), exe.toString())), "IShellLinkW.SetPath");
        Com.check(Com.call(link, 9, Com.Desc.PTR, WinTools.wide(scope.arena(), directory.toString())), "IShellLinkW.SetWorkingDirectory");
        Com.check(Com.call(link, 17, Com.Desc.PTR_INT, WinTools.wide(scope.arena(), exe.toString()), 0), "IShellLinkW.SetIconLocation");
        Com.check(Com.call(link, 7, Com.Desc.PTR, WinTools.wide(scope.arena(), NAME)), "IShellLinkW.SetDescription");
        Com.check(Com.call(scope.query(link, IID_PERSIST), 6, Com.Desc.PTR_INT, WinTools.wide(scope.arena(), path.toString()), 1),
                "IPersistFile.Save");
    }
}
