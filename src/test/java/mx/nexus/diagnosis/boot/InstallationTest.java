package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// LA COPIA INSTALADA SE IDENTIFICA POR SU RUTA PROTEGIDA Y EL SCRIPT EMBEBIDO ES VALIDO SIN EJECUTARLO.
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
    void embeddedSetupScriptParsesAndFitsTheEncodedCommandLimit() throws Exception {
        byte[] source;
        try (InputStream resource = Installation.class.getResourceAsStream("/windows/setup.ps1")) {
            assertNotNull(resource, "setup.ps1 must be bundled");
            source = resource.readAllBytes();
        }
        assertTrue(AdapterDriver.encodedScript(source).length() < 30000);
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows PowerShell required");
        File system = UserFolders.system();
        assertNotNull(system);
        Path script = Files.createTempFile("nexus-setup", ".ps1");
        try {
            Files.write(script, source);
            String parse = "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('"
                    + script.toString().replace("'", "''") + "',[ref]$t,[ref]$e);$e.Count";
            Process process = new ProcessBuilder(system.toPath().resolve("WindowsPowerShell\\v1.0\\powershell.exe").toString(),
                    "-NoProfile", "-NonInteractive", "-Command", parse).redirectErrorStream(true).start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            assertTrue(process.waitFor(60, TimeUnit.SECONDS));
            assertEquals("0", output, "setup.ps1 must parse without syntax errors");
        } finally { Files.deleteIfExists(script); }
    }
}
