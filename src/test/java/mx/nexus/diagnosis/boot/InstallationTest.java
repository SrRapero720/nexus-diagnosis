package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.nativebridge.Com;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// LA COPIA INSTALADA SE IDENTIFICA POR SU RUTA PROTEGIDA; LA TAREA SOLO SE CONSTRUYE Y LOS ACCESOS VAN A UNA CARPETA TEMPORAL.
class InstallationTest {
    @Test
    void installDirectoryLivesInsideTheRegistryProgramFiles() {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows known folders required");
        File programFiles = UserFolders.programFiles();
        assertNotNull(programFiles);
        assertEquals(programFiles.toPath().resolve("NeXus Diagnosis"), Installation.directory());
    }

    @Test
    void onlyTheProgramFilesCopyCountsAsInstalled() {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows known folders required");
        Path exe = Installation.directory().resolve("NexusDiagnosis.exe");
        assertTrue(Installation.installed(exe.toString()));
        assertTrue(Installation.installed(exe.toString().toUpperCase()));
        assertTrue(Installation.installed(Installation.directory().resolve("runtime\\..\\NexusDiagnosis.exe").toString()));
        assertFalse(Installation.installed(Installation.directory().resolve(".setup\\NexusDiagnosis.exe").toString()));
        assertFalse(Installation.installed("A:\\dev\\java\\nexus-diagnosis\\build\\native\\nativeCompile\\NexusDiagnosis.exe"));
        assertFalse(Installation.installed(null));
        assertFalse(Installation.installed(""));
    }

    @Test
    void supportVariablesReachOnlyCopiesOutsideProgramFiles() {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows known folders required");
        // LA JVM DE PRUEBAS NO ES LA COPIA INSTALADA: EL ENTORNO LLEGA INTACTO
        assertFalse(Installation.installed(WinTools.moduleFileName()));
        assertEquals(System.getenv("PATH"), Installation.env("PATH"));
        assertNull(Installation.env("NEXUS_UNDEFINED_SUPPORT_VARIABLE"));
    }

    @Test
    void taskDefinitionIsValidXmlWithEscapedIdentity() throws Exception {
        Path directory = Path.of("C:\\Program Files\\NeXus & 'Diagnosis'");
        String xml = Installation.task("S-1-5-21-1&2<>\"", directory.resolve("NexusDiagnosis.exe"), directory, false);
        assertTrue(xml.contains("S-1-5-21-1&amp;2&lt;&gt;&quot;") && xml.contains("NeXus &amp; &apos;Diagnosis&apos;"));
        // LA DECLARACION UTF-16 DESCRIBE EL BSTR QUE RECIBE RegisterTask; AQUI SE ANALIZA COMO TEXTO
        Document task = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.replace("encoding=\"UTF-16\"", "encoding=\"UTF-8\"").getBytes(StandardCharsets.UTF_8)));
        assertEquals("S-1-5-21-1&2<>\"", task.getElementsByTagName("UserId").item(0).getTextContent());
        assertEquals('"' + directory.resolve("NexusDiagnosis.exe").toString() + '"', task.getElementsByTagName("Command").item(0).getTextContent());
        assertEquals(directory.toString(), task.getElementsByTagName("WorkingDirectory").item(0).getTextContent());
        assertEquals("--elevated-start", task.getElementsByTagName("Arguments").item(0).getTextContent());
        assertEquals("InteractiveToken", task.getElementsByTagName("LogonType").item(0).getTextContent());
        assertEquals("HighestAvailable", task.getElementsByTagName("RunLevel").item(0).getTextContent());
        assertEquals("PT0S", task.getElementsByTagName("ExecutionTimeLimit").item(0).getTextContent());
        assertEquals(0, task.getElementsByTagName("Triggers").getLength());
    }

    @Test
    void logonTaskStartsHiddenForTheSameUserWithTheSamePrincipal() throws Exception {
        Path directory = Path.of("C:\\Program Files\\NeXus Diagnosis");
        String xml = Installation.task("S-1-5-21-1&2", directory.resolve("NexusDiagnosis.exe"), directory, true);
        Document task = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.replace("encoding=\"UTF-16\"", "encoding=\"UTF-8\"").getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, task.getElementsByTagName("LogonTrigger").getLength());
        Element trigger = (Element) task.getElementsByTagName("LogonTrigger").item(0);
        // EL DISPARADOR SOLO ATIENDE EL INICIO DE SESION DEL MISMO USUARIO QUE LA TAREA PRINCIPAL, CON UNA PAUSA PARA EL ESCRITORIO
        assertEquals("S-1-5-21-1&2", trigger.getElementsByTagName("UserId").item(0).getTextContent());
        assertEquals("PT15S", trigger.getElementsByTagName("Delay").item(0).getTextContent());
        assertEquals("true", trigger.getElementsByTagName("Enabled").item(0).getTextContent());
        assertEquals(InstanceGuard.BACKGROUND_ARG, task.getElementsByTagName("Arguments").item(0).getTextContent());
        Element principal = (Element) task.getElementsByTagName("Principal").item(0);
        assertEquals("S-1-5-21-1&2", principal.getElementsByTagName("UserId").item(0).getTextContent());
        assertEquals("InteractiveToken", principal.getElementsByTagName("LogonType").item(0).getTextContent());
        assertEquals("HighestAvailable", principal.getElementsByTagName("RunLevel").item(0).getTextContent());
        assertEquals("PT0S", task.getElementsByTagName("ExecutionTimeLimit").item(0).getTextContent());
    }

    @Test
    void taskSchedulerAcceptsBothDefinitions() throws Exception {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows Task Scheduler required");
        String user = Privilege.user();
        assumeTrue(user != null, "Windows did not resolve the current user");
        Path directory = Installation.directory();
        for (boolean logon: new boolean[]{false, true}) {
            String xml = Installation.task(user, directory.resolve("NexusDiagnosis.exe"), directory, logon);
            // TASK_VALIDATE_ONLY (1): EL SERVICIO REVISA EL ESQUEMA SIN REGISTRAR NADA NI PEDIR ELEVACION
            int hr = Com.run(30_000, scope -> {
                MemorySegment service = scope.create("0f87369f-a4e5-4cfc-bd3e-73e6154572dd", "2faba4c7-4da9-4013-9697-20cc3fd40f85");
                MemorySegment empty = scope.variant();
                Com.check(Com.call(service, 10, Com.Desc.TASK_CONNECT, empty, empty, empty, empty), "ITaskService.Connect");
                MemorySegment root = scope.object(service, 7, Com.Desc.PTR_PTR, "ITaskService.GetFolder", scope.bstr("\\"));
                MemorySegment registered = scope.arena().allocate(ADDRESS);
                return Com.call(root, 16, Com.Desc.REGISTER_TASK, scope.bstr("NexusDiagnosisValidateOnly"), scope.bstr(xml), 1,
                        scope.variant(), scope.variant(), 3, scope.variant(), registered);
            });
            assertTrue(hr >= 0, "Task Scheduler rejected the " + (logon ? "logon" : "main") + " task: 0x" + Integer.toHexString(hr));
        }
    }

    @Test
    void shortcutKeepsTargetDirectoryIconAndDescription(@TempDir Path folder) throws Exception {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows shell required");
        File system = UserFolders.system();
        assumeTrue(system != null, "System32 unavailable");
        Path exe = system.toPath().resolve("notepad.exe"), link = folder.resolve("NeXus Diagnosis.lnk");
        Com.run(30_000, scope -> {
            Installation.link(scope, link, exe, system.toPath());
            return null;
        });
        assertTrue(Files.isRegularFile(link));
        // LECTURA INDEPENDIENTE CON WScript.Shell, OTRA IMPLEMENTACION DEL MISMO FORMATO .lnk
        String read = TestShell.ps("$l = (New-Object -ComObject WScript.Shell).CreateShortcut('" + link.toString().replace("'", "''")
                + "'); $l.TargetPath; $l.WorkingDirectory; $l.IconLocation; $l.Description").strip();
        // EL SHELL GUARDA EL DESTINO CON LA CAPITALIZACION REAL DEL SISTEMA DE ARCHIVOS
        assertEquals(String.join("\n", exe.toString(), system.getPath(), exe + ",0", "NeXus Diagnosis").toLowerCase(Locale.ROOT),
                read.replace("\r", "").toLowerCase(Locale.ROOT));
    }

    @Test
    void shortcutNeverWritesThroughAPlantedHardLink(@TempDir Path folder) throws Exception {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows shell required");
        File system = UserFolders.system();
        assumeTrue(system != null, "System32 unavailable");
        Path victim = Files.writeString(folder.resolve("victim.txt"), "intact"), link = folder.resolve("NeXus Diagnosis.lnk");
        Files.createLink(link, victim);
        Com.run(30_000, scope -> {
            Installation.link(scope, link, system.toPath().resolve("notepad.exe"), system.toPath());
            return null;
        });
        assertEquals("intact", Files.readString(victim));
        assertTrue(Files.size(link) > 0);
    }

    @Test
    void junctionedFoldersCountAsRedirected(@TempDir Path folder) throws Exception {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows junctions required");
        Path target = Files.createDirectory(folder.resolve("target")), junction = folder.resolve("Desktop");
        Process mklink = new ProcessBuilder("cmd", "/c", "mklink", "/J", junction.toString(), target.toString()).redirectErrorStream(true).start();
        assumeTrue(mklink.waitFor() == 0 && Files.isDirectory(junction), "mklink /J unavailable");
        assertTrue(Installation.redirected(junction));
        assertFalse(Installation.redirected(target));
    }
}
