package mx.nexus.diagnosis.support;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lector XML mínimo para documentos de equipos no confiables (UPnP, SOAP, TR-064). Rechaza DTD y declaraciones, nunca
 * expande entidades propias ni externas, acota tamaño, profundidad y nodos, y compara nombres por su nombre local.
 */
public final class Xml {
    // COTAS PARA UN DOCUMENTO HOSTIL: PROFUNDIDAD DE LA PILA, ELEMENTOS TOTALES Y ATRIBUTOS POR ELEMENTO
    private static final int MAX_DEPTH = 64, MAX_NODES = 20_000, MAX_ATTRIBUTES = 64, ENTITY_SIZE = 12;
    private static final Pattern ENCODING = Pattern.compile("^\\s*<\\?xml[^>]*?encoding\\s*=\\s*[\"']([A-Za-z0-9._-]+)[\"']");

    private Xml() {}

    /**
     * Elemento XML: nombre local sin prefijo, texto directo recortado, atributos por nombre local e hijos en orden de
     * documento. Las búsquedas por nombre ignoran mayúsculas porque los equipos no respetan siempre el esquema.
     */
    public record Node(String name, String text, Map<String, String> attributes, List<Node> children) {
        /** Copia defensivamente los atributos y los hijos. */
        public Node {
            attributes = Map.copyOf(attributes);
            children = List.copyOf(children);
        }

        /** Devuelve el valor del atributo con ese nombre local, vacío si no existe. */
        public String attr(String localName) {
            for (final Map.Entry<String, String> entry: this.attributes.entrySet())
                if (entry.getKey().equalsIgnoreCase(localName)) return entry.getValue();
            return "";
        }

        /** Devuelve el primer hijo directo con ese nombre local, null si no existe. */
        public Node child(String localName) {
            for (final Node node: this.children) if (node.name.equalsIgnoreCase(localName)) return node;
            return null;
        }

        /** Devuelve los hijos directos con ese nombre local, en orden de documento. */
        public List<Node> children(String localName) {
            final List<Node> out = new ArrayList<>();
            for (final Node node: this.children) if (node.name.equalsIgnoreCase(localName)) out.add(node);
            return out;
        }

        /** Devuelve el texto del primer hijo directo con ese nombre local, vacío si no existe. */
        public String childText(String localName) {
            final Node node = this.child(localName);
            return node == null ? "" : node.text;
        }

        /** Devuelve el primer elemento con ese nombre local en profundidad, empezando por este mismo, null si no hay. */
        public Node find(String localName) {
            if (this.name.equalsIgnoreCase(localName)) return this;
            for (final Node node: this.children) {
                final Node found = node.find(localName);
                if (found != null) return found;
            }
            return null;
        }
    }

    // ELEMENTO ABIERTO MIENTRAS SE LEE SU CONTENIDO
    private static final class Open {
        private final String raw;
        private final StringBuilder text = new StringBuilder();
        private final Map<String, String> attributes = new LinkedHashMap<>();
        private final List<Node> children = new ArrayList<>();

        private Open(String raw) { this.raw = raw; }

        private Node close() {
            return new Node(local(this.raw), this.text.toString().strip(), this.attributes, this.children);
        }
    }

    /**
     * Lee un documento de hasta {@code limitBytes} y devuelve su elemento raíz. Lo que sigue al cierre de la raíz se
     * ignora, una entidad desconocida queda literal.
     *
     * @throws IOException si el documento excede el límite, declara DTD o no está bien formado
     */
    public static Node parse(byte[] data, int limitBytes) throws IOException {
        if (limitBytes < 1) throw new IllegalArgumentException("Invalid XML size limit");
        if (data == null) throw new IOException("Missing XML document");
        if (data.length > limitBytes) throw new IOException("XML document exceeds " + limitBytes + " bytes");
        final String xml = decode(data);
        final Deque<Open> open = new ArrayDeque<>();
        final int length = xml.length();
        int at = 0, nodes = 0;
        Node root = null;
        while (root == null) {
            final int lt = xml.indexOf('<', at);
            final String text = xml.substring(at, lt < 0 ? length : lt);
            if (!open.isEmpty()) open.peek().text.append(entities(text));
            else if (!text.isBlank()) throw new IOException("Text outside the XML root element");
            if (lt < 0) break;
            if (xml.startsWith("<!--", lt)) {
                at = end(xml, lt + 4, "-->");
                continue;
            }
            if (xml.startsWith("<![CDATA[", lt)) {
                if (open.isEmpty()) throw new IOException("CDATA outside the XML root element");
                final int close = xml.indexOf("]]>", lt + 9);
                if (close < 0) throw new IOException("Truncated XML CDATA section");
                open.peek().text.append(xml, lt + 9, close);
                at = close + 3;
                continue;
            }
            // SIN DTD NO HAY ENTIDADES QUE EXPANDIR: ES LA DEFENSA CONTRA XXE Y BILLION LAUGHS
            if (xml.startsWith("<!", lt)) throw new IOException("XML DTD and declarations are not allowed");
            if (xml.startsWith("<?", lt)) {
                at = end(xml, lt + 2, "?>");
                continue;
            }
            if (xml.startsWith("</", lt)) {
                final int close = xml.indexOf('>', lt);
                if (close < 0) throw new IOException("Truncated XML end tag");
                final Open closing = open.poll();
                if (closing == null || !closing.raw.equals(xml.substring(lt + 2, close).strip()))
                    throw new IOException("Mismatched XML end tag");
                final Node node = closing.close();
                if (open.isEmpty()) root = node;
                else open.peek().children.add(node);
                at = close + 1;
                continue;
            }
            // ETIQUETA DE APERTURA: NOMBRE, ATRIBUTOS ENTRE COMILLAS Y CIERRE ">" O "/>"
            int cursor = name(xml, lt + 1);
            if (cursor == lt + 1) throw new IOException("Malformed XML start tag");
            final Open element = new Open(xml.substring(lt + 1, cursor));
            boolean empty = false;
            while (true) {
                cursor = space(xml, cursor);
                if (cursor >= length) throw new IOException("Truncated XML start tag");
                if (xml.charAt(cursor) == '>') {
                    cursor++;
                    break;
                }
                if (xml.startsWith("/>", cursor)) {
                    empty = true;
                    cursor += 2;
                    break;
                }
                final int nameEnd = name(xml, cursor);
                if (nameEnd == cursor) throw new IOException("Malformed XML attribute");
                final String attribute = xml.substring(cursor, nameEnd);
                cursor = space(xml, nameEnd);
                if (cursor >= length || xml.charAt(cursor) != '=') throw new IOException("Malformed XML attribute");
                cursor = space(xml, cursor + 1);
                final char quote = cursor < length ? xml.charAt(cursor) : 0;
                if (quote != '"' && quote != '\'') throw new IOException("Unquoted XML attribute");
                final int close = xml.indexOf(quote, cursor + 1);
                if (close < 0) throw new IOException("Truncated XML attribute");
                final String value = xml.substring(cursor + 1, close);
                if (value.indexOf('<') >= 0) throw new IOException("Malformed XML attribute value");
                if (element.attributes.size() >= MAX_ATTRIBUTES) throw new IOException("Too many XML attributes");
                // LAS DECLARACIONES DE ESPACIO DE NOMBRES NO SON DATOS: LOS NOMBRES SE COMPARAN SIN PREFIJO
                if (!attribute.equals("xmlns") && !attribute.startsWith("xmlns:"))
                    element.attributes.putIfAbsent(local(attribute), entities(value));
                cursor = close + 1;
            }
            if (++nodes > MAX_NODES) throw new IOException("Too many XML elements");
            if (open.size() >= MAX_DEPTH) throw new IOException("XML nesting is too deep");
            if (!empty) open.push(element);
            else if (open.isEmpty()) root = element.close();
            else open.peek().children.add(element.close());
            at = cursor;
        }
        if (root == null) throw new IOException(open.isEmpty() ? "Empty XML document" : "Truncated XML document");
        return root;
    }

    // UTF-8 POR OMISION, RESPETA EL BOM Y UNA DECLARACION LATIN-1 O ASCII DEL PROLOGO
    private static String decode(byte[] data) {
        if (data.length >= 3 && (data[0] & 255) == 0xEF && (data[1] & 255) == 0xBB && (data[2] & 255) == 0xBF)
            return new String(data, 3, data.length - 3, StandardCharsets.UTF_8);
        if (data.length >= 2 && (data[0] & 255) == 0xFE && (data[1] & 255) == 0xFF)
            return new String(data, 2, data.length - 2, StandardCharsets.UTF_16BE);
        if (data.length >= 2 && (data[0] & 255) == 0xFF && (data[1] & 255) == 0xFE)
            return new String(data, 2, data.length - 2, StandardCharsets.UTF_16LE);
        final Matcher declared = ENCODING.matcher(new String(data, 0, Math.min(data.length, 200), StandardCharsets.ISO_8859_1));
        final Charset charset = !declared.find() ? StandardCharsets.UTF_8 : switch (declared.group(1).toLowerCase(Locale.ROOT)) {
            case "iso-8859-1", "iso8859-1", "latin1", "windows-1252" -> StandardCharsets.ISO_8859_1;
            case "us-ascii", "ascii" -> StandardCharsets.US_ASCII;
            default -> StandardCharsets.UTF_8;
        };
        return new String(data, charset);
    }

    // SOLO LAS CINCO ENTIDADES PREDEFINIDAS Y LAS REFERENCIAS NUMERICAS, CUALQUIER OTRA QUEDA LITERAL, NUNCA SE EXPANDE
    private static String entities(String text) {
        int amp = text.indexOf('&');
        if (amp < 0) return text;
        final StringBuilder out = new StringBuilder(text.length());
        int at = 0;
        while (amp >= 0) {
            out.append(text, at, amp);
            final int semicolon = text.indexOf(';', amp);
            final String entity = semicolon < 0 || semicolon - amp > ENTITY_SIZE ? "" : text.substring(amp + 1, semicolon);
            final String value = switch (entity) {
                case "lt" -> "<";
                case "gt" -> ">";
                case "amp" -> "&";
                case "quot" -> "\"";
                case "apos" -> "'";
                default -> character(entity);
            };
            if (value == null) {
                out.append('&');
                at = amp + 1;
            } else {
                out.append(value);
                at = semicolon + 1;
            }
            amp = text.indexOf('&', at);
        }
        return out.append(text, at, text.length()).toString();
    }

    // REFERENCIA NUMERICA (&#N O &#xH) A UN CARACTER VALIDO DE XML, null SI NO LO ES
    private static String character(String entity) {
        if (!entity.startsWith("#") || entity.length() < 2) return null;
        final boolean hex = entity.charAt(1) == 'x' || entity.charAt(1) == 'X';
        final String digits = entity.substring(hex ? 2 : 1);
        if (digits.isEmpty() || digits.length() > 8) return null;
        try {
            final int code = Integer.parseInt(digits, hex ? 16 : 10);
            final boolean valid = code == 0x9 || code == 0xA || code == 0xD || code >= 0x20 && code <= 0xD7FF
                    || code >= 0xE000 && code <= 0xFFFD || code >= 0x1_0000 && code <= 0x10_FFFF;
            return valid ? Character.toString(code) : null;
        } catch (NumberFormatException invalid) {
            return null;
        }
    }

    private static int end(String xml, int from, String terminator) throws IOException {
        final int close = xml.indexOf(terminator, from);
        if (close < 0) throw new IOException("Truncated XML markup");
        return close + terminator.length();
    }

    private static int name(String xml, int from) {
        int at = from;
        while (at < xml.length()) {
            final char c = xml.charAt(at);
            if (Character.isWhitespace(c) || c == '/' || c == '>' || c == '=' || c == '<' || c == '"' || c == '\'') break;
            at++;
        }
        return at;
    }

    private static int space(String xml, int from) {
        int at = from;
        while (at < xml.length() && Character.isWhitespace(xml.charAt(at))) at++;
        return at;
    }

    private static String local(String raw) {
        return raw.substring(raw.lastIndexOf(':') + 1);
    }
}
