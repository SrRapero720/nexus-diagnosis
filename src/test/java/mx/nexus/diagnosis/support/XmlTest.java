package mx.nexus.diagnosis.support;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica el lector XML acotado para documentos de equipos no confiables. */
@DisplayName("Lector XML seguro")
public class XmlTest {
    private static Xml.Node parse(String xml) throws IOException {
        return Xml.parse(xml.getBytes(StandardCharsets.UTF_8), 64 * 1024);
    }

    @Nested
    @DisplayName("Lectura")
    class Reading {
        @Test
        @DisplayName("Compara por nombre local sin importar el prefijo ni las mayúsculas")
        void namespacesAreIgnored() throws IOException {
            final Xml.Node root = parse("<?xml version=\"1.0\"?>\n<s:Envelope xmlns:s=\"urn:soap\" s:encodingStyle=\"enc\">"
                    + "<s:Body><u:GetExternalIPAddressResponse xmlns:u=\"urn:igd\"><NewExternalIPAddress> 203.0.113.9 </NewExternalIPAddress>"
                    + "</u:GetExternalIPAddressResponse></s:Body></s:Envelope>");
            assertEquals("Envelope", root.name());
            assertEquals("enc", root.attr("ENCODINGSTYLE"));
            assertEquals("", root.attr("xmlns"));
            assertEquals("203.0.113.9", root.find("getexternalipaddressresponse").childText("NewExternalIPAddress"));
            assertNotNull(root.child("body"));
            assertNull(root.child("Missing"));
            assertEquals("", root.childText("Missing"));
            assertNull(root.find("Missing"));
        }

        @Test
        @DisplayName("Devuelve los hijos en orden, el texto recortado y CDATA literal")
        void childrenTextAndCdata() throws IOException {
            final Xml.Node root = parse("<root><!-- nota --><item>a</item><other/><item><![CDATA[<b>&amp;</b>]]></item></root>");
            assertEquals(3, root.children().size());
            assertEquals(2, root.children("ITEM").size());
            assertEquals("<b>&amp;</b>", root.children("item").get(1).text());
            assertEquals("", root.childText("other"));
        }

        @Test
        @DisplayName("Decodifica las entidades predefinidas y numéricas, deja literal una desconocida")
        void entities() throws IOException {
            final Xml.Node root = parse("<r a='x &quot;y&quot;'>&lt;p&gt; &amp; &#65;&#x42; &xxe; &#0; &nbsp</r>");
            assertEquals("x \"y\"", root.attr("a"));
            assertEquals("<p> & AB &xxe; &#0; &nbsp", root.text());
        }

        @Test
        @DisplayName("Respeta una declaración Latin-1 y el BOM de UTF-8")
        void encodings() throws IOException {
            final byte[] latin = "<?xml version='1.0' encoding='ISO-8859-1'?><r>Señal</r>".getBytes(StandardCharsets.ISO_8859_1);
            assertEquals("Señal", Xml.parse(latin, 1024).text());
            final byte[] bom = "\uFEFF<r>año</r>".getBytes(StandardCharsets.UTF_8);
            assertEquals("año", Xml.parse(bom, 1024).text());
        }

        @Test
        @DisplayName("Ignora lo que sigue al cierre de la raíz")
        void trailingDataIsIgnored() throws IOException {
            assertEquals("r", parse("<r/>\u0000\u0000garbage").name());
        }
    }

    @Nested
    @DisplayName("Defensas")
    class Defenses {
        @Test
        @DisplayName("Rechaza DTD: billion laughs y entidades externas nunca se expanden")
        void doctypeIsRejected() {
            final String laughs = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;\">]>"
                    + "<lolz>&lol2;</lolz>";
            final String external = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///c:/windows/win.ini\">]><r>&xxe;</r>";
            assertThrows(IOException.class, () -> parse(laughs));
            assertThrows(IOException.class, () -> parse(external));
            assertThrows(IOException.class, () -> parse("<r><!ENTITY x \"y\"></r>"));
        }

        @Test
        @DisplayName("Rechaza documentos mayores que el límite, demasiado profundos o mal formados")
        void limitsAndMalformedDocuments() {
            assertThrows(IOException.class, () -> Xml.parse("<r>0123456789</r>".getBytes(StandardCharsets.UTF_8), 8));
            assertThrows(IOException.class, () -> parse("<a>".repeat(100) + "</a>".repeat(100)));
            assertThrows(IOException.class, () -> parse("<a><b></a></b>"));
            assertThrows(IOException.class, () -> parse("<a><b>"));
            assertThrows(IOException.class, () -> parse("<a b=c/>"));
            assertThrows(IOException.class, () -> parse("texto <a/>"));
            assertThrows(IOException.class, () -> parse(""));
            assertThrows(IOException.class, () -> Xml.parse(null, 10));
            assertThrows(IllegalArgumentException.class, () -> Xml.parse(new byte[0], 0));
        }

        @Test
        @DisplayName("Acota la cantidad de elementos")
        void elementCountIsBounded() {
            final byte[] flood = ("<r>" + "<i/>".repeat(20_001) + "</r>").getBytes(StandardCharsets.UTF_8);
            final IOException failure = assertThrows(IOException.class, () -> Xml.parse(flood, 1 << 20));
            assertTrue(failure.getMessage().contains("elements"));
        }
    }
}
