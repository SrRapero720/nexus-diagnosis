package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// CONFIRMA QUE LA RUTA VIENE DEL KNOWN FOLDER DE WINDOWS Y ES UTILIZABLE POR EL FILE CHOOSER.
class UserFoldersTest {
    @Test
    void documentsResolvesToAnExistingDirectoryForTheActiveUser() {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows known folders required");
        File documents = UserFolders.documents();
        assertNotNull(documents, "Windows Documents known folder must be available");
        assertTrue(documents.isDirectory());
        assertTrue(Files.isDirectory(documents.toPath()));

        assumeTrue(Registry.available(), "registry binding unavailable");
        String registryDocuments = Registry.sz(Registry.HKCU,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Personal");
        assumeTrue(registryDocuments != null && !registryDocuments.isBlank(), "Documents registry value unavailable");
        assertEquals(Path.of(registryDocuments).toAbsolutePath().normalize(),
                documents.toPath().toAbsolutePath().normalize());
    }

    @Test
    void systemFoldersComeFromTheMachineRegistryNotTheEnvironment() {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows known folders required");
        File system = UserFolders.system(), programFiles = UserFolders.programFiles(), programData = UserFolders.programData();
        assertNotNull(system);
        assertTrue(new File(system, "cmd.exe").isFile() && new File(system, "WindowsPowerShell\\v1.0\\powershell.exe").isFile());
        assertNotNull(programFiles);
        assertNotNull(programData);
        assumeTrue(Registry.available(), "registry binding unavailable");
        String registryProgramFiles = Registry.sz(Registry.HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir");
        assumeTrue(registryProgramFiles != null && !registryProgramFiles.isBlank(), "ProgramFilesDir registry value unavailable");
        assertEquals(Path.of(registryProgramFiles).toAbsolutePath().normalize(), programFiles.toPath().toAbsolutePath().normalize());
    }
}
