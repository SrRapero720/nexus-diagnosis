package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.nativebridge.Com;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.w3c.dom.Document;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;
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
        String xml = Installation.task("S-1-5-21-1&2<>\"", directory.resolve("NexusDiagnosis.exe"), directory);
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
