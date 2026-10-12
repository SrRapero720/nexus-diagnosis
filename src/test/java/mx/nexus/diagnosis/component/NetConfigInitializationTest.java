package mx.nexus.diagnosis.component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class NetConfigInitializationTest {
    @Test
    @Timeout(30)
    void descriptorsCanInitializeBeforeTheirNativeBindings() throws Exception {
        assumeTrue(System.getProperty("os.name").startsWith("Windows"));
        // EL PROCESO NUEVO REPRODUCE EL ORDEN DE FOREIGNFEATURE SIN ESCRITURAS NI ELEVACION.
        Process process = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java.exe").toString(),
                "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
                DescriptorProbe.class.getName()).redirectErrorStream(true).start();
        try {
            assertTrue(process.waitFor(20, TimeUnit.SECONDS), "native descriptor initialization must finish");
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertEquals(0, process.exitValue(), output);
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
                process.waitFor(5, TimeUnit.SECONDS);
            }
        }
    }

    public static final class DescriptorProbe {
        public static void main(String[] args) {
            if (NetConfig.Desc.SET_DNS.argumentLayouts().getFirst().byteSize() != 16)
                throw new AssertionError("SetInterfaceDnsSettings must receive a 16-byte GUID by value");
            if (!NetConfig.available())
                throw new AssertionError("Loading descriptors first must not disable the native write bindings");
        }
    }
}
