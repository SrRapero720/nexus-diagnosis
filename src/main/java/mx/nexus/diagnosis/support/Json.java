package mx.nexus.diagnosis.support;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** JSON acotado para el plano de control con objetos, listas y valores escalares. */
public final class Json {
    private static final int MAX_DEPTH = 16;

    private Json() {}

    // ===================== ESCRITURA =====================

    /** Escribe el objeto como JSON, con objetos y listas anidados sujetos al límite de profundidad del lector. */
    public static String write(Map<String, Object> fields) {
        StringBuilder b = new StringBuilder(96);
        b.append('{');
        boolean first = true;
        for (Map.Entry<String, Object> e: fields.entrySet()) {
            if (!first) b.append(',');
            first = false;
            b.append('"');
            escape(b, e.getKey());
            b.append("\":");
            val(b, e.getValue(), 0);
        }
        b.append('}');
        return b.toString();
    }

    private static void val(StringBuilder b, Object v, int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("JSON nesting exceeds limit");
        if (v == null) {
            b.append("null");
        } else if (v instanceof Boolean || v instanceof Long || v instanceof Integer) {
            b.append(v);
        } else if (v instanceof Map<?, ?> map) {
            b.append('{');
            boolean first = true;
            for (var entry: map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) throw new IllegalArgumentException("JSON object key must be text");
                if (!first) b.append(',');
                first = false;
                b.append('"'); escape(b, key); b.append("\":"); val(b, entry.getValue(), depth + 1);
            }
            b.append('}');
        } else if (v instanceof List<?> list) {
            b.append('[');
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) b.append(',');
                val(b, list.get(i), depth + 1);
            }
            b.append(']');
        } else {
            b.append('"');
            escape(b, v.toString());
            b.append('"');
        }
    }

    // SOLO SE ESCAPAN COMILLA, BARRA Y CONTROL; EL RESTO SALE EN UTF-8 TAL CUAL
    private static void escape(StringBuilder b, String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
    }

    // ===================== LECTURA =====================

    // PARSEO CRUDO A Object (Map/List/String/Long/Double/Boolean/null); LANZA EN MALFORMADO. SOLO LO USA object()
    private static Object parse(String text) {
        return new Parser(text).top();
    }

    /** Lee un objeto plano, null si el texto no es JSON válido ni un objeto. Nunca lanza. */
    public static Map<String, Object> object(String text) {
        Object v;
        try {
            v = parse(text);
        } catch (RuntimeException e) {
            return null;
        }
        if (v instanceof Map<?, ?> m) {
            @SuppressWarnings("unchecked")
            Map<String, Object> mm = (Map<String, Object>) m;
            return mm;
        }
        return null;
    }

    /** Devuelve el texto de la clave, null si falta o no es texto. */
    public static String str(Map<String, Object> m, String key) {
        return m.get(key) instanceof String s ? s : null;
    }

    /** Devuelve el booleano de la clave, falso si falta o no es booleano. */
    public static boolean bool(Map<String, Object> m, String key) {
        return m.get(key) instanceof Boolean b && b;
    }

    private static final class Parser {
        private final String s;
        private int i;

        private Parser(String s) {
            this.s = s;
        }

        private Object top() {
            ws();
            Object v = value(0);
            ws();
            if (i != s.length()) throw new IllegalArgumentException("trailing content");
            return v;
        }

        private Object value(int depth) {
            if (depth > MAX_DEPTH) throw new IllegalArgumentException("too deep");
            ws();
            char c = peek();
            return switch (c) {
                case '{' -> object(depth);
                case '[' -> array(depth);
                case '"' -> string();
                case 't', 'f' -> bool();
                case 'n' -> nul();
                default -> number();
            };
        }

        private Map<String, Object> object(int depth) {
            Map<String, Object> m = new LinkedHashMap<>();
            i++;   // '{'
            ws();
            if (peek() == '}') {
                i++;
                return m;
            }
            while (true) {
                ws();
                if (peek() != '"') throw new IllegalArgumentException("key expected");
                String key = string();
                ws();
                if (next() != ':') throw new IllegalArgumentException("colon expected");
                m.put(key, value(depth + 1));
                ws();
                char c = next();
                if (c == '}') return m;
                if (c != ',') throw new IllegalArgumentException("comma expected");
            }
        }

        private List<Object> array(int depth) {
            List<Object> a = new ArrayList<>();
            i++;   // '['
            ws();
            if (peek() == ']') {
                i++;
                return a;
            }
            while (true) {
                a.add(value(depth + 1));
                ws();
                char c = next();
                if (c == ']') return a;
                if (c != ',') throw new IllegalArgumentException("comma expected");
            }
        }

        private String string() {
            i++;   // COMILLA DE APERTURA
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = next();
                if (c == '"') return b.toString();
                if (c == '\\') {
                    char e = next();
                    switch (e) {
                        case '"' -> b.append('"');
                        case '\\' -> b.append('\\');
                        case '/' -> b.append('/');
                        case 'n' -> b.append('\n');
                        case 'r' -> b.append('\r');
                        case 't' -> b.append('\t');
                        case 'b' -> b.append('\b');
                        case 'f' -> b.append('\f');
                        case 'u' -> {
                            if (i + 4 > s.length()) throw new IllegalArgumentException("short unicode escape");
                            for (int end = i + 4, j = i; j < end; j++) {
                                char hex = s.charAt(j);
                                if (!(hex >= '0' && hex <= '9' || hex >= 'a' && hex <= 'f' || hex >= 'A' && hex <= 'F'))
                                    throw new IllegalArgumentException("bad unicode escape");
                            }
                            b.append((char) Integer.parseInt(s, i, i + 4, 16));
                            i += 4;
                        }
                        default -> throw new IllegalArgumentException("bad escape");
                    }
                } else {
                    if (c < 0x20) throw new IllegalArgumentException("unescaped control character");
                    b.append(c);
                }
            }
        }

        private Boolean bool() {
            if (s.startsWith("true", i)) {
                i += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i)) {
                i += 5;
                return Boolean.FALSE;
            }
            throw new IllegalArgumentException("bad literal");
        }

        private Object nul() {
            if (s.startsWith("null", i)) {
                i += 4;
                return null;
            }
            throw new IllegalArgumentException("bad literal");
        }

        private Object number() {
            int start = i;
            if (peek() == '-') i++;
            if (peek() == '0') i++;
            else digits();
            boolean decimal = false;
            if (i < s.length() && s.charAt(i) == '.') {
                decimal = true;
                i++;
                digits();
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                decimal = true;
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                digits();
            }
            if (!decimal) return Long.parseLong(s, start, i, 10);
            double value = Double.parseDouble(s.substring(start, i));
            if (!Double.isFinite(value)) throw new IllegalArgumentException("number out of range");
            return value;
        }

        private void digits() {
            int start = i;
            while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
            if (i == start) throw new IllegalArgumentException("digit expected");
        }

        private void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++;
                else break;
            }
        }

        private char peek() {
            if (i >= s.length()) throw new IllegalArgumentException("unexpected end");
            return s.charAt(i);
        }

        private char next() {
            if (i >= s.length()) throw new IllegalArgumentException("unexpected end");
            return s.charAt(i++);
        }
    }
}
