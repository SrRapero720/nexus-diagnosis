package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica que las carpetas del proceso elevado nunca siguen un enlace, apartan lo ajeno y reparan su DACL. */
@DisplayName("Carpetas protegidas del proceso elevado")
public class SecureFolderTest {
    @TempDir Path root;
    private final List<String> notes = new ArrayList<>();
    private String sid;

    @BeforeEach
    void bindings() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && SecureFolder.available(), "Windows security bindings required");
        this.sid = Privilege.user();
        assertNotNull(this.sid);
    }

    @Nested
    @DisplayName("Verificación y reparación")
    class Verification {
        @Test
        @DisplayName("Crea la carpeta con su DACL protegida y una segunda pasada no repara nada")
        void createsAndKeeps() throws IOException {
            Path folder = SecureFolder.secure(root.resolve("data"), own(), Set.of(sid), notes::add);
            assertTrue(real(folder));
            assertEquals(folder, SecureFolder.secure(folder, own(), Set.of(sid), notes::add));
            assertTrue(notes.isEmpty(), "a correct folder is left untouched: " + notes);
        }

        @Test
        @DisplayName("Una DACL alterada se repara y la carpeta conserva su contenido")
        void repairsTheDacl() throws Exception {
            Path folder = SecureFolder.secure(root.resolve("data"), own(), Set.of(sid), notes::add);
            Files.writeString(folder.resolve("settings.toml"), "x");
            run("icacls.exe", folder.toString(), "/grant", "*S-1-1-0:(OI)(CI)F");
            SecureFolder.secure(folder, own(), Set.of(sid), notes::add);
            assertEquals(1, notes.size(), "the grant to Everyone is removed: " + notes);
            assertTrue(notes.getFirst().startsWith("Repaired"));
            assertTrue(Files.exists(folder.resolve("settings.toml")));
            notes.clear();
            SecureFolder.secure(folder, own(), Set.of(sid), notes::add);
            assertTrue(notes.isEmpty(), "the repaired DACL matches: " + notes);
        }

        @Test
        @DisplayName("Una subcarpeta con solo el dueño hereda la DACL del padre")
        void childInherits() throws IOException {
            Path parent = SecureFolder.secure(root.resolve("data"), own(), Set.of(sid), notes::add);
            Path child = SecureFolder.secure(parent.resolve("history"), "O:" + sid, Set.of(sid), notes::add);
            assertTrue(real(child));
            assertTrue(notes.isEmpty());
        }
    }

    @Nested
    @DisplayName("Lo ajeno se aparta")
    class Untrusted {
        @Test
        @DisplayName("Un junction se aparta sin tocar su destino y queda una carpeta real")
        void junctionIsMovedAside() throws Exception {
            Path target = Files.createDirectory(root.resolve("target")), link = root.resolve("logs");
            run("cmd.exe", "/d", "/c", "mklink", "/J", link.toString(), target.toString());
            assertFalse(real(link));
            Path folder = SecureFolder.secure(link, own(), Set.of(sid), notes::add);
            assertTrue(real(folder));
            assertTrue(Files.isDirectory(target) && isEmpty(target), "the junction target stays untouched");
            assertEquals(1, notes.size());
            assertTrue(notes.getFirst().contains("link or a file"), notes.getFirst());
        }

        @Test
        @DisplayName("Un archivo con el nombre de la carpeta se aparta")
        void fileIsMovedAside() throws IOException {
            Files.writeString(root.resolve("mcp"), "planted");
            Path folder = SecureFolder.secure(root.resolve("mcp"), "O:" + sid, Set.of(sid), notes::add);
            assertTrue(real(folder));
            assertEquals(1, notes.size());
        }

        @Test
        @DisplayName("Sin un dueño confiable falla cerrado tras apartar lo que recrea")
        void untrustedOwnerFailsClosed() {
            // ELEVADO, LO QUE CREA EL PROCESO YA ES DE ADMINISTRADORES
            assumeFalse(Privilege.elevated(), "needs a non-elevated owner");
            IOException failure = assertThrows(IOException.class, () -> SecureFolder.secure(root.resolve("crash"), "O:" + sid, Set.of("BA", "SY"), notes::add));
            assertTrue(failure.getMessage().contains("keeps replacing"), failure.getMessage());
            assertFalse(notes.isEmpty());
            assertTrue(notes.stream().allMatch(note -> note.contains("its owner is")), notes.toString());
        }

        @Test
        @DisplayName("Sin elevación la raíz de ProgramData nunca se crea ni se toma")
        void rootNeedsElevation() throws IOException {
            if (Privilege.elevated()) {
                Path secured = SecureFolder.root(notes::add);
                assertEquals(SecureFolder.ROOT, secured.getFileName().toString());
                assertTrue(real(secured));
            } else assertThrows(IOException.class, () -> SecureFolder.root(notes::add));
        }
    }

    @Nested
    @DisplayName("Entradas")
    class Inputs {
        @Test
        @DisplayName("La DACL se compara sin las marcas de herencia automática")
        void normalizesInheritanceFlags() {
            assertEquals("D:P(A;OICI;FA;;;SY)", SecureFolder.normal("D:PAI(A;OICI;FA;;;SY)"));
            assertEquals("D:(A;OICIID;FA;;;SY)", SecureFolder.normal("D:AI(A;OICIID;FA;;;SY)"));
            assertEquals("D:P", SecureFolder.normal("D:P"));
        }

        @Test
        @DisplayName("El descriptor del usuario exige un SID válido y le da solo lectura")
        void userDescriptor() {
            assertEquals("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001)", SecureFolder.user("S-1-5-21-1-2-3-1001"));
            assertThrows(IllegalArgumentException.class, () -> SecureFolder.user("S-1-5-21-1)(A;;FA;;;WD"));
            assertThrows(IllegalArgumentException.class, () -> SecureFolder.user(null));
        }

        @Test
        @DisplayName("Una subcarpeta nunca sale de su padre")
        void childNamesStayInside() {
            for (String name: List.of("", ".", "..", "a\\b", "a/b", "c:x"))
                assertThrows(IllegalArgumentException.class, () -> SecureFolder.child(root, name, null, notes::add), name);
        }
    }

    // MISMO DESCRIPTOR QUE LA CARPETA DE UN USUARIO, CON EL USUARIO DE LA PRUEBA COMO DUEÑO (SIN ELEVAR NO PUEDE SER BA)
    private String own() {
        return "O:" + sid + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")";
    }

    private static void run(String tool, String... arguments) throws Exception {
        File system = UserFolders.system();
        assertNotNull(system);
        List<String> command = new ArrayList<>(List.of(system.toPath().resolve(tool).toString()));
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        process.getInputStream().readAllBytes();
        assertTrue(process.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), String.join(" ", command));
    }

    private static boolean isEmpty(Path folder) throws IOException {
        try (var entries = Files.list(folder)) {
            return entries.findAny().isEmpty();
        }
    }

    // CARPETA REAL: DIRECTORIO SIN PUNTO DE REANALISIS NI ENLACE SIMBOLICO
    private static boolean real(Path path) {
        try {
            BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attributes.isDirectory() && !attributes.isOther() && !attributes.isSymbolicLink();
        } catch (IOException absent) {
            return false;
        }
    }
}
