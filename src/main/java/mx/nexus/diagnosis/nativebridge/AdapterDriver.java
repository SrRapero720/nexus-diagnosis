package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.backend.Json;
import mx.nexus.diagnosis.backend.NetConfig;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPOutputStream;

public final class AdapterDriver {
    private static final int MAX_PAYLOAD = 32 * 1024;
    private static final int MAX_OUTPUT = 2 * 1024 * 1024;
    private static final String SCRIPT = "/windows/adapter-driver.ps1";

    public enum Kind {CHOICE, NUMBER, TEXT, READ_ONLY}

    public record Choice(String value, String label) {}

    public record Setting(String key, String label, List<String> values, Kind kind, List<Choice> choices,
                          Long min, Long max, Long step, Integer maxLength, String note, boolean optional, boolean uppercase) {
        public Setting {
            values = List.copyOf(values);
            choices = List.copyOf(choices);
        }
    }

    public record Value(String section, String name, String type, String value) {}

    public record Snapshot(NetConfig.Target target, String deviceId, String name, long capturedAt,
                           List<Setting> settings, List<Value> values, List<String> notes) {
        public Snapshot {
            settings = List.copyOf(settings);
            values = List.copyOf(values);
            notes = List.copyOf(notes);
        }
    }

    public record Change(String key, List<String> expected, List<String> values) {
        public Change {
            expected = List.copyOf(expected);
            values = List.copyOf(values);
        }
    }

    public record Edit(NetConfig.Target target, String deviceId, List<Change> changes, boolean restart) {
        public Edit {
            changes = List.copyOf(changes);
        }
    }

    public record Result(boolean applied, boolean reverted, boolean restartRequired, String reason) {}

    private AdapterDriver() {}

    public static Snapshot capture(NetConfig.Target target) {
        try {
            if (!validTarget(target)) throw new IllegalArgumentException("Identidad del adaptador inválida.");
            Map<String, Object> request = targetFields(target);
            request.put("operation", "capture");
            return snapshot(run(bytes(request), 30, false), target);
        } catch (Exception e) {
            return new Snapshot(target, "", "", System.currentTimeMillis(), List.of(), List.of(), List.of(reason(e)));
        }
    }

    public static Result apply(Edit edit) {
        if (!Privilege.elevated()) return new Result(false, false, false, "Se requieren permisos de administrador.");
        try {
            String problem = validate(edit, capture(edit == null ? null : edit.target()));
            if (!problem.isEmpty()) return new Result(false, false, false, problem);
            Result result = decodeResult(run(encode(edit), 90, true).getBytes(StandardCharsets.UTF_8));
            return result == null ? new Result(false, false, true, "El controlador no confirmó el resultado; actualiza el informe.") : result;
        } catch (Exception e) {
            // UN TIMEOUT PUEDE OCURRIR DESPUÉS DE ESCRIBIR: NUNCA AFIRMAMOS QUE NO HUBO CAMBIOS.
            return new Result(false, false, true, reason(e) + " No se pudo confirmar el estado; actualiza el informe.");
        }
    }

    public static String validate(Edit edit, Snapshot current) {
        if (edit == null || !validTarget(edit.target())) return "Identidad del adaptador inválida.";
        if (current == null || !validTarget(current.target()) || !sameTarget(edit.target(), current.target())
                || edit.deviceId() == null || edit.deviceId().isBlank()
                || !edit.deviceId().equalsIgnoreCase(current.deviceId())) return "El adaptador cambió; vuelve a abrir sus ajustes.";
        if (edit.changes().isEmpty() || edit.changes().size() > 128) return "La cantidad de cambios no es válida.";
        var seen = new HashSet<String>();
        for (Change change: edit.changes()) {
            if (change == null || change.key() == null || !seen.add(change.key())) return "Ajuste duplicado o inválido.";
            List<Setting> matches = current.settings().stream().filter(s -> s.key().equals(change.key())).toList();
            if (matches.size() != 1) return "El ajuste ya no está disponible: " + change.key();
            Setting setting = matches.getFirst();
            if (setting.kind() == Kind.READ_ONLY) return "El ajuste es de solo lectura: " + setting.label();
            if (!setting.values().equals(change.expected())) return "El valor cambió; actualiza los ajustes: " + setting.label();
            if (change.values().size() != 1 || change.expected().size() != 1) return "El ajuste requiere un único valor: " + setting.label();
            String value = change.values().getFirst();
            if (value.length() > 4096 || value.chars().anyMatch(c -> c < 32 || c == 127)) return "El valor contiene caracteres inválidos: " + setting.label();
            switch (setting.kind()) {
                case CHOICE -> {
                    if (setting.choices().stream().noneMatch(c -> c.value().equals(value))) return "Opción no admitida: " + setting.label();
                }
                case NUMBER -> {
                    try {
                        if (!value.matches("-?[0-9]+")) throw new NumberFormatException();
                        long number = Long.parseLong(value);
                        if (setting.min() == null || setting.max() == null || setting.step() == null || setting.step() <= 0
                                || number < setting.min() || number > setting.max()
                                || Math.floorMod(number, setting.step()) != Math.floorMod(setting.min(), setting.step()))
                            return "Valor fuera del rango o intervalo del controlador: " + setting.label();
                    } catch (NumberFormatException e) {
                        return "Número entero inválido: " + setting.label();
                    }
                }
                case TEXT -> {
                    if (setting.maxLength() == null || setting.maxLength() < 1 || value.length() > setting.maxLength())
                        return "Texto fuera del límite del controlador: " + setting.label();
                    if (!setting.optional() && value.isEmpty()) return "El valor no puede quedar vacío: " + setting.label();
                    if (setting.uppercase() && !value.equals(value.toUpperCase(Locale.ROOT))) return "El controlador requiere letras mayúsculas: " + setting.label();
                }
                case READ_ONLY -> throw new IllegalStateException();
            }
        }
        try {
            encode(edit);
        } catch (IllegalArgumentException e) {
            return "La petición excede el tamaño permitido.";
        }
        return "";
    }

    public static byte[] encode(Edit edit) {
        if (edit == null || !validTarget(edit.target())) throw new IllegalArgumentException("Invalid adapter identity");
        Map<String, Object> fields = targetFields(edit.target());
        fields.put("operation", "apply");
        fields.put("deviceId", edit.deviceId());
        fields.put("restart", edit.restart());
        fields.put("changes", edit.changes().stream().map(c -> Map.of("key", c.key(), "expected", c.expected(), "values", c.values())).toList());
        return bytes(fields);
    }

    public static Edit decodeEdit(byte[] payload) {
        try {
            Map<String, Object> fields = object(payload);
            if (!"apply".equals(fields.get("operation")) || !(fields.get("restart") instanceof Boolean)) return null;
            NetConfig.Target target = target(fields);
            List<Change> changes = new ArrayList<>();
            for (Object item: list(fields, "changes")) {
                Map<String, Object> change = map(item);
                changes.add(new Change(string(change, "key"), strings(change, "expected"), strings(change, "values")));
            }
            Edit edit = new Edit(target, string(fields, "deviceId"), changes, Json.bool(fields, "restart"));
            return validTarget(target) && changes.size() <= 128 ? edit : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    public static byte[] encode(Result result) {
        return bytes(Map.of("applied", result.applied(), "reverted", result.reverted(), "restartRequired", result.restartRequired(), "reason", result.reason()));
    }

    public static Result decodeResult(byte[] payload) {
        try {
            Map<String, Object> fields = object(payload);
            if (!(fields.get("applied") instanceof Boolean) || !(fields.get("reverted") instanceof Boolean)
                    || !(fields.get("restartRequired") instanceof Boolean)) return null;
            return new Result(Json.bool(fields, "applied"), Json.bool(fields, "reverted"), Json.bool(fields, "restartRequired"), string(fields, "reason"));
        } catch (RuntimeException e) {
            return null;
        }
    }

    static Snapshot snapshot(String json, NetConfig.Target requested) {
        Map<String, Object> fields = Json.object(json);
        if (fields == null) throw new IllegalArgumentException("Windows devolvió una respuesta inválida.");
        if (fields.get("error") instanceof String error) throw new IllegalArgumentException(error);
        NetConfig.Target target = target(fields);
        if (!sameTarget(target, requested)) throw new IllegalArgumentException("La identidad del adaptador cambió durante la lectura.");
        List<Setting> settings = new ArrayList<>();
        for (Object item: list(fields, "settings")) {
            Map<String, Object> setting = map(item);
            List<Choice> choices = new ArrayList<>();
            for (Object choice: list(setting, "choices")) {
                Map<String, Object> entry = map(choice);
                choices.add(new Choice(string(entry, "value"), string(entry, "label")));
            }
            Long maxLength = number(setting, "maxLength");
            settings.add(new Setting(string(setting, "key"), string(setting, "label"), strings(setting, "values"),
                    Kind.valueOf(string(setting, "kind")), choices, number(setting, "min"), number(setting, "max"),
                    number(setting, "step"), maxLength == null ? null : Math.toIntExact(maxLength), string(setting, "note"),
                    Json.bool(setting, "optional"), Json.bool(setting, "uppercase")));
        }
        List<Value> values = new ArrayList<>();
        for (Object item: list(fields, "values")) {
            Map<String, Object> value = map(item);
            values.add(new Value(string(value, "section"), string(value, "name"), string(value, "type"),
                    value.get("value") == null ? null : string(value, "value")));
        }
        return new Snapshot(target, string(fields, "deviceId"), string(fields, "name"), System.currentTimeMillis(), settings, values, strings(fields, "notes"));
    }

    private static String run(byte[] payload, int timeout, boolean finishOnInterrupt) throws Exception {
        File system = UserFolders.system();
        if (system == null) throw new IOException("Windows PowerShell no está disponible.");
        Path executable = system.toPath().resolve("WindowsPowerShell\\v1.0\\powershell.exe").toAbsolutePath();
        if (!Files.isRegularFile(executable)) throw new IOException("Windows PowerShell no está disponible.");
        Process process = WinTools.process(executable.toString(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                "-EncodedCommand", encodedScript()).start();
        FutureTask<byte[]> output = new FutureTask<>(() -> read(process.getInputStream(), MAX_OUTPUT, process));
        FutureTask<byte[]> errors = new FutureTask<>(() -> read(process.getErrorStream(), 65536, process));
        Thread.ofVirtual().start(output);
        Thread.ofVirtual().start(errors);
        boolean interrupted = false;
        try {
            try (var input = process.getOutputStream()) {
                input.write(payload);
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeout);
            while (process.isAlive()) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) throw new IOException("Windows agotó el tiempo de consulta del controlador.");
                try {
                    process.waitFor(remaining, TimeUnit.NANOSECONDS);
                } catch (InterruptedException e) {
                    if (!finishOnInterrupt) throw e;
                    // CERRAR LA UI NO INTERRUMPE UNA ESCRITURA VALIDADA NI SU POSIBLE REVERSION.
                    interrupted = true;
                }
            }
            String json = new String(output.get(3, TimeUnit.SECONDS), StandardCharsets.UTF_8).strip();
            String error = new String(errors.get(3, TimeUnit.SECONDS), StandardCharsets.UTF_8).strip();
            if (json.isEmpty()) throw new IOException(error.isBlank() ? "Windows no devolvió información del controlador." : "Windows PowerShell no pudo consultar el controlador.");
            return json;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Consulta cancelada.", e);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
            output.cancel(true);
            errors.cancel(true);
            process.getInputStream().close();
            process.getErrorStream().close();
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    // EL CÓDIGO PROVIENE SÓLO DEL RECURSO EMPAQUETADO; LOS VALORES DEL USUARIO VIAJAN POR STDIN COMO JSON.
    static String encodedScript() throws IOException {
        byte[] source;
        try (InputStream resource = AdapterDriver.class.getResourceAsStream(SCRIPT)) {
            if (resource == null) throw new IOException("Falta el recurso de consulta del controlador.");
            source = resource.readAllBytes();
        }
        return encodedScript(source);
    }

    /** Envuelve un script PowerShell empaquetado en un -EncodedCommand comprimido, dentro del límite de Windows. */
    public static String encodedScript(byte[] source) throws IOException {
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(compressed)) {
            gzip.write(source);
        }
        // ANTES DE CUALQUIER CMDLET: LOS MODULOS SOLO SE AUTOCARGAN DESDE $PSHOME, NUNCA DESDE DOCUMENTOS DEL USUARIO
        String script = "$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules');$global:ProgressPreference='SilentlyContinue';"
                + "$m=[IO.MemoryStream]::new([Convert]::FromBase64String('" + Base64.getEncoder().encodeToString(compressed.toByteArray())
                + "'));$g=[IO.Compression.GZipStream]::new($m,[IO.Compression.CompressionMode]::Decompress);"
                + "$r=[IO.StreamReader]::new($g,[Text.Encoding]::UTF8);&([ScriptBlock]::Create($r.ReadToEnd()))";
        String encoded = Base64.getEncoder().encodeToString(script.getBytes(StandardCharsets.UTF_16LE));
        if (encoded.length() > 30000) throw new IOException("El recurso del controlador supera el límite de Windows.");
        return encoded;
    }

    private static byte[] read(InputStream stream, int limit, Process process) throws IOException {
        try (stream; ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] block = new byte[8192];
            int length;
            while ((length = stream.read(block)) != -1) {
                if (bytes.size() + length > limit) {
                    process.destroyForcibly();
                    throw new IOException("La respuesta del controlador excede el límite permitido.");
                }
                bytes.write(block, 0, length);
            }
            return bytes.toByteArray();
        }
    }

    private static Map<String, Object> targetFields(NetConfig.Target target) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("ifIndex", target.ifIndex());
        fields.put("ifGuid", target.ifGuid());
        return fields;
    }

    private static NetConfig.Target target(Map<String, Object> fields) {
        Long index = number(fields, "ifIndex");
        return new NetConfig.Target(index == null ? 0 : Math.toIntExact(index), string(fields, "ifGuid"));
    }

    private static boolean validTarget(NetConfig.Target target) {
        if (target == null || target.ifIndex() < 1 || target.ifGuid() == null) return false;
        try {
            String raw = target.ifGuid();
            String guid = raw.length() == 38 && raw.charAt(0) == '{' && raw.charAt(37) == '}' ? raw.substring(1, 37) : raw;
            return guid.length() == 36 && UUID.fromString(guid).toString().equalsIgnoreCase(guid);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean sameTarget(NetConfig.Target left, NetConfig.Target right) {
        return validTarget(left) && validTarget(right) && left.ifIndex() == right.ifIndex()
                && left.ifGuid().replace("{", "").replace("}", "").equalsIgnoreCase(right.ifGuid().replace("{", "").replace("}", ""));
    }

    private static Map<String, Object> object(byte[] payload) {
        if (payload == null || payload.length > MAX_PAYLOAD) throw new IllegalArgumentException("Invalid payload size");
        Map<String, Object> fields = Json.object(new String(payload, StandardCharsets.UTF_8));
        if (fields == null) throw new IllegalArgumentException("Invalid JSON");
        return fields;
    }

    private static Map<String, Object> map(Object value) {
        if (!(value instanceof Map<?, ?>)) throw new IllegalArgumentException("Object required");
        @SuppressWarnings("unchecked") Map<String, Object> fields = (Map<String, Object>) value;
        return fields;
    }

    private static List<?> list(Map<String, Object> fields, String key) {
        if (!(fields.get(key) instanceof List<?> values)) throw new IllegalArgumentException("Array required: " + key);
        return values;
    }

    private static List<String> strings(Map<String, Object> fields, String key) {
        List<String> result = new ArrayList<>();
        for (Object value: list(fields, key)) {
            if (!(value instanceof String string)) throw new IllegalArgumentException("String array required");
            result.add(string);
        }
        return result;
    }

    private static String string(Map<String, Object> fields, String key) {
        if (!(fields.get(key) instanceof String value)) throw new IllegalArgumentException("String required: " + key);
        return value;
    }

    private static Long number(Map<String, Object> fields, String key) {
        Object value = fields.get(key);
        if (value == null) return null;
        if (!(value instanceof Long number)) throw new IllegalArgumentException("Integer required: " + key);
        return number;
    }

    private static byte[] bytes(Object value) {
        byte[] bytes = json(value).getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_PAYLOAD) throw new IllegalArgumentException("Driver payload exceeds limit");
        return bytes;
    }

    private static String json(Object value) {
        if (value == null) return "null";
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        if (value instanceof List<?> values) return "[" + String.join(",", values.stream().map(AdapterDriver::json).toList()) + "]";
        if (value instanceof Map<?, ?> values) return "{" + String.join(",", values.entrySet().stream()
                .map(e -> json(e.getKey().toString()) + ":" + json(e.getValue())).toList()) + "}";
        String quoted = Json.write(Map.of("s", value.toString()));
        return quoted.substring(5, quoted.length() - 1);
    }

    private static String reason(Exception error) {
        String message = error.getMessage();
        return message == null || message.isBlank() ? "No se pudo consultar el controlador." : message;
    }
}
