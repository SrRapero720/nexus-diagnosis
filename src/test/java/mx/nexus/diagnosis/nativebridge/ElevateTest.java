package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.helper.HelperPipe;
import mx.nexus.diagnosis.helper.HelperProtocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import mx.nexus.diagnosis.NexusBootstrap;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// PRUEBA UNAVAILABLE_IN_DEV SIN UAC NI LLAMADAS NATIVAS EN DESARROLLO SIN HABILITACIÓN EXPLÍCITA.
// VERIFICA EL TAMAÑO DE SHELLEXECUTEINFOW Y SU COHERENCIA CON EL TAMAÑO DECLARADO.
class ElevateTest {

    @Test
    void quotesWindowsArgumentsWithoutLosingEmbeddedQuotesOrTrailingSlashes() {
        assertEquals("\"\"", Elevate.quote(""));
        assertEquals("\"space value\"", Elevate.quote("space value"));
        assertEquals("\"literal\\\"quote\"", Elevate.quote("literal\"quote"));
        assertEquals("\"C:\\path\\\\\"", Elevate.quote("C:\\path\\"));
        assertEquals("\"slash\\\\\\\"quote\"", Elevate.quote("slash\\\"quote"));
    }

    @Test
    void launchIsUnavailableInDevWithoutFiringAnything() {
        // ESTE JVM NO ES UNA IMAGEN NATIVA Y NO SE PASA -Dnexus.dev.elevate: NO SE LANZA NI SE ELEVA NADA
        assumeTrue(Elevate.available(), "shell32 not bound (non-Windows?)");
        Elevate.Result r = Elevate.launch("0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210");
        assertSame(Elevate.State.UNAVAILABLE_IN_DEV, r.state(),
                "dev without the explicit property must not reach ShellExecuteExW");
        assertEquals(0, r.pid());
        assertEquals(0, r.process());
    }

    @Test
    void shellExecuteInfoSizeMatchesCbSize() {
        // cbSize SE FIJA AL byteSize DEL LAYOUT DERIVADO DEL ORDEN DE CAMPOS DEL SDK; UN cbSize MAL FALLA VISIBLEMENTE
        assertEquals(112, Elevate.SEI_SIZE, "SHELLEXECUTEINFOW x64 is 112 bytes");
        assertTrue(HelperPipe.SA_SIZE == 24, "SECURITY_ATTRIBUTES x64 is 24 bytes");
    }

    @Test
    void developmentArgumentsKeepClasspathOnlyLaunchesUnchanged() {
        List<String> expected = List.of("--enable-native-access=ALL-UNNAMED", "-cp", "classes;dependencies",
                NexusBootstrap.class.getName());
        assertEquals(expected, Elevate.developmentArguments("classes;dependencies", null));
        assertEquals(expected, Elevate.developmentArguments("classes;dependencies", ""));
    }

    @Test
    @Timeout(40)
    void helperAuthenticatesWhenJavafxExistsOnlyOnTheModulePath() throws Exception {
        assumeTrue(HelperPipe.available(), "named pipes are unavailable");
        List<String> classpath = new ArrayList<>(), modules = new ArrayList<>();
        for (String entry: System.getProperty("java.class.path").split(File.pathSeparator)) {
            String name = Path.of(entry).getFileName().toString();
            if (name.startsWith("javafx-")) {
                // LOS JARS SIN CLASIFICADOR ESTAN VACIOS; SOLO LOS DE WINDOWS CONTIENEN LOS MODULOS.
                if (name.endsWith("-win.jar")) modules.add(entry);
            } else classpath.add(entry);
        }
        assertFalse(modules.isEmpty(), "the regression requires JavaFX modules on the test runtime path");
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
        command.addAll(Elevate.developmentArguments(String.join(File.pathSeparator, classpath),
                String.join(File.pathSeparator, modules)));
        try (HelperPipe.Server server = HelperPipe.create()) {
            assertNotNull(server);
            command.add("--helper=" + server.id());
            command.add("--token=" + server.token());
            command.add("--parent=" + ProcessHandle.current().pid());
            Process child = new ProcessBuilder(command)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            try {
                try (HelperPipe.Peer peer = server.accept(child.pid(), 20_000)) {
                    assertNotNull(peer, "the helper must load Application from javafx.graphics before authenticating");
                    assertTrue(HelperProtocol.answerChallenge(peer, server.token()));
                    // CONFIRMAR SIN TRANSACCION ABIERTA NO TIENE EFECTOS: SOLO PRUEBA QUE EL HELPER ATIENDE
                    HelperProtocol.writeRequest(peer, HelperProtocol.Op.COMMIT_CONFIG, null);
                    HelperProtocol.Response response = HelperProtocol.readResponse(peer);
                    assertNotNull(response);
                    assertEquals(HelperProtocol.Status.BAD_REQUEST, response.status());
                }
            } finally {
                child.destroyForcibly();
                child.waitFor(5, TimeUnit.SECONDS);
            }
        }
    }
}
