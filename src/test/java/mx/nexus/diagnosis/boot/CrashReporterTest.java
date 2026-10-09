package mx.nexus.diagnosis.boot;

import mx.nexus.diagnosis.nativebridge.UserFolders;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// LAS CARPETAS PROPIAS DE LA GUI ELEVADA EXISTEN COMO CARPETAS REALES Y NUNCA SIGUEN UN JUNCTION PLANTADO.
class CrashReporterTest {
    @TempDir Path root;

    @Test
    void ownCreatesEveryMissingFolder() {
        Path owned = CrashReporter.own(root, "nexus-diagnosis", ".nexus-mcp");
        assertEquals(root.resolve("nexus-diagnosis").resolve(".nexus-mcp"), owned);
        assertTrue(real(owned));
        assertEquals(owned, CrashReporter.own(root, "nexus-diagnosis", ".nexus-mcp"));
    }

    @Test
    void ownReplacesAPlantedJunctionWithoutTouchingItsTarget() throws Exception {
        assumeTrue(System.getProperty("os.name", "").toLowerCase().contains("win"), "Windows junctions required");
        File system = UserFolders.system();
        assertNotNull(system);
        Path target = Files.createDirectory(root.resolve("target")), link = root.resolve("logs");
        Process mklink = new ProcessBuilder(system.toPath().resolve("cmd.exe").toString(), "/d", "/c", "mklink", "/J",
                link.toString(), target.toString()).redirectErrorStream(true).start();
        mklink.getInputStream().readAllBytes();
        assertTrue(mklink.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, mklink.exitValue(), "mklink /J must create the junction");
        // UN JUNCTION ES DIRECTORIO Y REPARSE POINT A LA VEZ: isOther LO DISTINGUE DE UNA CARPETA REAL
        assertFalse(real(link), "the junction must read as a reparse point");

        Path owned = CrashReporter.own(root, "logs", "helper");
        assertTrue(real(link));
        assertTrue(real(owned));
        assertFalse(Files.exists(target.resolve("helper")), "the junction target must stay untouched");
        assertTrue(Files.isDirectory(target), "only the link is removed");
    }

    // CARPETA REAL: DIRECTORIO SIN REPARSE POINT NI ENLACE SIMBOLICO
    private static boolean real(Path path) {
        try {
            BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attributes.isDirectory() && !attributes.isOther() && !attributes.isSymbolicLink();
        } catch (IOException absent) {
            return false;
        }
    }
}
