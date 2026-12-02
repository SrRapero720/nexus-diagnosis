package mx.nexus.diagnosis.support;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Verifica el saneado único del texto de red y radio: controles, formato invisible, espacios y largo. */
@DisplayName("Texto no confiable")
public class TextTest {
    @Nested
    @DisplayName("Texto para mostrar")
    class Display {
        @Test
        @DisplayName("Controles y espacios seguidos quedan en un espacio y los extremos se recortan")
        void collapsesControlsAndSpaces() {
            assertEquals("A B C", Text.clean("  A\tB\r\nC  ", 80));
            assertEquals("a b", Text.clean("a\u0007b", 80));
            assertEquals("", Text.clean(null, 80));
            assertEquals("", Text.clean(" \t\r\n", 80));
        }

        @Test
        @DisplayName("Quita bidi, ancho cero y etiquetas invisibles sin dejar hueco")
        void removesFormatCharacters() {
            // U+202E INVIERTE EL TEXTO, U+200B NO SE VE Y U+E0041 ES UNA ETIQUETA INVISIBLE (PAR SUSTITUTO)
            assertEquals("evilgnp.exe", Text.clean("evil‮gnp.exe", 80));
            assertEquals("Sala", Text.clean("Sa​la", 80));
            assertEquals("Hola", Text.clean("Hola󠁁󠁂", 80));
        }

        @Test
        @DisplayName("El corte respeta el límite y nunca parte un par sustituto")
        void capsWithoutSplittingSurrogates() {
            assertEquals("x".repeat(80), Text.clean("x".repeat(90) + "\u0000", 80));
            assertEquals("ab", Text.clean("ab😀", 3));
            assertEquals("ab😀", Text.clean("ab😀", 4));
            assertEquals("", Text.clean("abc", 0));
        }
    }

    @Nested
    @DisplayName("Identificadores")
    class Identifiers {
        @Test
        @DisplayName("Un SSID sin controles ni formato vuelve intacto, con sus espacios")
        void keepsCleanIdentifiers() {
            final String ssid = " Casa  2 ";
            assertEquals(ssid, Text.identifier(ssid, 32));
            assertEquals("Café ☕", Text.identifier("Café ☕", 32));
        }

        @Test
        @DisplayName("Quita el formato y cambia cada control por un espacio sin juntar ni recortar")
        void neutralizesControlsAndFormat() {
            assertEquals("Red evil", Text.identifier("Red‮ evil", 32));
            assertEquals("a  b", Text.identifier("a\r\nb", 32));
            assertEquals("", Text.identifier(null, 32));
        }
    }
}
