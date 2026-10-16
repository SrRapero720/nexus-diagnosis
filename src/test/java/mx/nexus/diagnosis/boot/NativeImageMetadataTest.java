package mx.nexus.diagnosis.boot;

import javafx.scene.effect.Blend;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;

// PRISM CREA LOS PEERS DE EFECTOS Y LOS DELEGADOS DE SOFTWARE POR REFLEXION (Class.forName + CONSTRUCTOR): SI LA
// IMAGEN NATIVA NO LOS REGISTRA, EL FRAME QUE LOS NECESITA (UN CLIP REDONDEADO, UNA SOMBRA) NO SE PINTA
class NativeImageMetadataTest {
    private static final Pattern REFLECTIVE = Pattern.compile(
            "com/sun/scenario/effect/impl/((prism/ps/PPS|sw/sse/SSE|sw/java/JSW)\\w*Peer|sw/(java/JSW|sse/SSE)RendererDelegate)\\.class");
    private static final Pattern NAME = Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"");

    @Test
    void everyDecoraPeerOfTheBundledJavaFxIsRegisteredForReflection() throws Exception {
        Set<String> expected;
        Path graphics = Path.of(Blend.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (JarFile jar = new JarFile(graphics.toFile())) {
            expected = jar.stream().map(entry -> REFLECTIVE.matcher(entry.getName())).filter(Matcher::matches)
                    .map(matcher -> matcher.group().replace('/', '.').replace(".class", "")).collect(Collectors.toCollection(TreeSet::new));
        }
        Set<String> registered = new TreeSet<>();
        try (InputStream config = Objects.requireNonNull(NativeImageMetadataTest.class
                .getResourceAsStream("/META-INF/native-image/nexus-manual/reflect-config.json"), "reflect-config.json")) {
            Matcher names = NAME.matcher(new String(config.readAllBytes(), StandardCharsets.UTF_8));
            while (names.find()) registered.add(names.group(1));
        }
        expected.removeAll(registered);
        assertEquals(Set.of(), expected, "effect peers missing from nexus-manual/reflect-config.json");
    }
}
