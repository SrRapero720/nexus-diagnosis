package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.support.Json;
import java.lang.reflect.Array;
import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

// SOLO SERIALIZA VALORES Y RECORDS; NO RECORRE OBJETOS VIVOS DE JAVAFX NI CAMPOS PRIVADOS.
public final class McpJson {
    private McpJson() {}

    public static String write(Object value) {
        StringBuilder out = new StringBuilder();
        append(out, value, 0);
        return out.toString();
    }

    private static void append(StringBuilder out, Object value, int depth) {
        if (depth > 48) throw new IllegalArgumentException("MCP result is nested too deeply");
        if (value == null) { out.append("null"); return; }
        if (value instanceof Boolean) { out.append(value); return; }
        if (value instanceof Number number) {
            out.append(Double.isFinite(number.doubleValue()) ? number.toString() : "null");
            return;
        }
        // LA VALIDEZ DE CERTIFICADOS CONSERVA UTC Y PRECISIÓN; NO DEPENDE DE LA ZONA DEL EQUIPO.
        // IP, MAC Y PREFIJO VIAJAN COMO SU TEXTO CANONICO, NO COMO LOS BITS DE SU RECORD.
        if (value instanceof CharSequence || value instanceof Enum<?> || value instanceof Instant || value instanceof Ip
                || value instanceof Mac || value instanceof Prefix) {
            String wrapped = Json.write(Map.of("v", value instanceof Enum<?> item ? item.name() : value.toString()));
            out.append(wrapped, 5, wrapped.length() - 1);
            return;
        }
        if (value.getClass().isRecord()) {
            Map<String, Object> fields = new LinkedHashMap<>();
            for (RecordComponent component: value.getClass().getRecordComponents()) {
                try { fields.put(component.getName(), component.getAccessor().invoke(value)); }
                catch (ReflectiveOperationException failure) { throw new IllegalStateException("Cannot serialize " + component, failure); }
            }
            append(out, fields, depth + 1);
            return;
        }
        if (value instanceof Map<?, ?> map) {
            out.append('{');
            boolean first = true;
            for (var entry: map.entrySet()) {
                if (!first) out.append(',');
                first = false;
                append(out, entry.getKey().toString(), depth + 1);
                out.append(':');
                append(out, entry.getValue(), depth + 1);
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
                append(out, item, depth + 1);
            }
            out.append(']');
            return;
        }
        if (value.getClass().isArray()) {
            out.append('[');
            for (int i = 0; i < Array.getLength(value); i++) {
                if (i > 0) out.append(',');
                append(out, Array.get(value, i), depth + 1);
            }
            out.append(']');
            return;
        }
        throw new IllegalArgumentException("Unsupported MCP value: " + value.getClass().getName());
    }
}
