package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.support.Text;
import java.lang.reflect.Array;
import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/** Serializador de valores y records, que no recorre objetos vivos de JavaFX ni campos privados. */
public final class McpJson {
    // TOPE POR CADENA DE TEXTO NO CONFIABLE
    static final int TEXT_CAP = 1_024;

    private McpJson() {}

    /** Serializa el valor completo con los nulos explícitos (sobres JSON-RPC y archivos). */
    public static String write(Object value) {
        StringBuilder out = new StringBuilder();
        append(out, value, 0, false, false);
        return out.toString();
    }

    /** Serializa omitiendo campos nulos o no finitos de mapas y records, para respuestas de protocolo con menos tokens. */
    public static String lean(Object value) {
        StringBuilder out = new StringBuilder();
        append(out, value, 0, true, false);
        return out.toString();
    }

    /**
     * Serializa un resultado de herramienta: ligero y con cada texto saneado y acotado, porque nombres de red, SSID,
     * banners y mensajes de eventos llegan de equipos ajenos y no deben inyectar instrucciones ni caracteres invisibles.
     */
    public static String data(Object value) {
        StringBuilder out = new StringBuilder();
        append(out, value, 0, true, true);
        return out.toString();
    }

    /** Quita caracteres de control y de formato (como Text.clean) y recorta el texto al tope indicado con puntos suspensivos. */
    public static String clean(String text, int max) {
        String plain = Text.clean(text, text.length());
        if (plain.length() <= max) return plain;
        int end = max - 3;
        if (Character.isHighSurrogate(plain.charAt(end - 1))) end--;
        return plain.substring(0, end) + "...";
    }

    private static void append(StringBuilder out, Object value, int depth, boolean lean, boolean untrusted) {
        if (depth > 48) throw new IllegalArgumentException("MCP result is nested too deeply");
        if (value == null) { out.append("null"); return; }
        if (value instanceof Boolean) { out.append(value); return; }
        if (value instanceof Number number) {
            out.append(Double.isFinite(number.doubleValue()) ? number.toString() : "null");
            return;
        }
        // LA VALIDEZ DE CERTIFICADOS CONSERVA UTC Y PRECISION, NO DEPENDE DE LA ZONA DEL EQUIPO.
        // IP, MAC Y PREFIJO VIAJAN COMO SU TEXTO CANONICO, NO COMO LOS BITS DE SU RECORD
        if (value instanceof CharSequence || value instanceof Enum<?> || value instanceof Instant || value instanceof Ip
                || value instanceof Mac || value instanceof Prefix) {
            String text = value instanceof Enum<?> item ? item.name() : value.toString();
            String wrapped = Json.write(Map.of("v", untrusted && value instanceof CharSequence ? clean(text, TEXT_CAP) : text));
            out.append(wrapped, 5, wrapped.length() - 1);
            return;
        }
        if (value.getClass().isRecord()) {
            Map<String, Object> fields = new LinkedHashMap<>();
            for (RecordComponent component: value.getClass().getRecordComponents()) {
                try { fields.put(component.getName(), component.getAccessor().invoke(value)); }
                catch (ReflectiveOperationException failure) { throw new IllegalStateException("Cannot serialize " + component, failure); }
            }
            append(out, fields, depth + 1, lean, untrusted);
            return;
        }
        if (value instanceof Map<?, ?> map) {
            out.append('{');
            boolean first = true;
            for (var entry: map.entrySet()) {
                // EN MODO LIGERO UN CAMPO AUSENTE YA SIGNIFICA "SIN DATO": EL NULO SOLO GASTARIA TOKENS
                if (lean && (entry.getValue() == null || entry.getValue() instanceof Number number && !Double.isFinite(number.doubleValue())))
                    continue;
                if (!first) out.append(',');
                first = false;
                append(out, entry.getKey().toString(), depth + 1, lean, untrusted);
                out.append(':');
                append(out, entry.getValue(), depth + 1, lean, untrusted);
            }
            out.append('}');
            return;
        }
        if (value instanceof Collection<?> values) {
            out.append('[');
            boolean first = true;
            for (Object item: values) {
                if (!first) out.append(',');
                first = false;
                append(out, item, depth + 1, lean, untrusted);
            }
            out.append(']');
            return;
        }
        if (value.getClass().isArray()) {
            out.append('[');
            for (int i = 0; i < Array.getLength(value); i++) {
                if (i > 0) out.append(',');
                append(out, Array.get(value, i), depth + 1, lean, untrusted);
            }
            out.append(']');
            return;
        }
        throw new IllegalArgumentException("Unsupported MCP value: " + value.getClass().getName());
    }
}
