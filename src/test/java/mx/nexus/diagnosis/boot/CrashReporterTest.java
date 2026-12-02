package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.boot.CrashReporter.Folder;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.SecureFolder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica que cada archivo de la aplicación tiene una sola carpeta: el perfil sin elevar y la protegida al elevar. */
@DisplayName("Carpetas de la aplicación")
public class CrashReporterTest {
    @Test
    @DisplayName("Cada tipo resuelve una carpeta creada y estable")
    void foldersExistAndStay() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"), "Windows known folders required");
        for (Folder kind: Folder.values()) {
            Path folder = CrashReporter.folder(kind);
            assertTrue(Files.isDirectory(folder), kind + " -> " + folder);
            assertSame(folder, CrashReporter.folder(kind));
        }
    }

    @Test
    @DisplayName("Sin elevar conserva las rutas del perfil y elevado todo vive bajo ProgramData\\NeXus Diagnosis\\<SID>")
    void layoutFollowsElevation() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"), "Windows known folders required");
        Path config = CrashReporter.folder(Folder.CONFIG), logs = CrashReporter.folder(Folder.LOGS);
        if (!Privilege.elevated()) {
            assertTrue(config.endsWith(Path.of("AppData", "Roaming", "nexus-diagnosis")), config.toString());
            assertTrue(CrashReporter.folder(Folder.MCP).endsWith(Path.of("nexus-diagnosis", ".nexus-mcp")));
            assertTrue(CrashReporter.folder(Folder.HISTORY).endsWith(Path.of("AppData", "Local", "NexusDiagnosis", "history")));
            assertNotEquals(logs, CrashReporter.folder(Folder.HELPER));
            return;
        }
        assertEquals(Privilege.user(), config.getFileName().toString());
        assertEquals(SecureFolder.ROOT, config.getParent().getFileName().toString());
        for (Folder kind: Folder.values()) assertTrue(CrashReporter.folder(kind).startsWith(config), kind.toString());
        assertEquals(config.resolve("mcp"), CrashReporter.folder(Folder.MCP));
        assertEquals(logs, CrashReporter.folder(Folder.HELPER));
    }
}
