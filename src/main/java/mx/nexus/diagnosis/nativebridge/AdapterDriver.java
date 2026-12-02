package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.data.Device;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.nativebridge.Registry.HKLM;
import static mx.nexus.diagnosis.nativebridge.Registry.REG_DWORD;
import static mx.nexus.diagnosis.nativebridge.Registry.REG_EXPAND_SZ;
import static mx.nexus.diagnosis.nativebridge.Registry.REG_MULTI_SZ;
import static mx.nexus.diagnosis.nativebridge.Registry.REG_QWORD;
import static mx.nexus.diagnosis.nativebridge.Registry.REG_SZ;

/**
 * Informe y ajustes avanzados del controlador de un adaptador: la captura combina el registro del controlador
 * (Ndi\Params) con WMI, y la aplicación valida todo antes de escribir y revierte en orden inverso ante cualquier fallo.
 */
public final class AdapterDriver {
    private static final Marker IT = MarkerManager.getMarker(AdapterDriver.class.getSimpleName());
    private static final int MAX_PAYLOAD = 32 * 1024, MAX_CHANGES = 128, MAX_VALUE = 4096;
    private static final long CAPTURE_MS = 30_000;
    private static final String CLASS_PATH = "SYSTEM\\CurrentControlSet\\Control\\Class\\";
    // UNICA FORMA ACEPTADA DE LA SUBCLAVE DE CONTROLADOR: LA CLASE DE RED Y UN INDICE DE CUATRO DIGITOS
    private static final Pattern DRIVER_KEY = Pattern.compile("\\{4d36e972-e325-11ce-bfc1-08002be10318\\}\\\\[0-9]{4}", Pattern.CASE_INSENSITIVE);
    // REG_SZ, REG_EXPAND_SZ, REG_DWORD, REG_MULTI_SZ Y REG_QWORD: LOS TIPOS QUE REPRESENTAN UN VALOR DE TEXTO EDITABLE
    private static final Set<Integer> EDITABLE_TYPES = Set.of(REG_SZ, REG_EXPAND_SZ, REG_DWORD, REG_MULTI_SZ, REG_QWORD);
    private static final Set<String> NUMERIC_TYPES = Set.of("int", "long", "word", "dword");
    private static final Set<String> TEXT_KEYS = Set.of("type", "paramdesc", "default", "optional", "limittext", "uppercase");
    // CLASES MSFT_NetAdapter*SettingData DEL INFORME, EN EL ORDEN DE LOS CMDLETS QUE LAS PUBLICAN
    private static final List<String> SETTING_DATA = List.of("MSFT_NetAdapterStatisticsSettingData",
            "MSFT_NetAdapterHardwareInfoSettingData", "MSFT_NetAdapterPowerManagementSettingData",
            "MSFT_NetAdapterBindingSettingData", "MSFT_NetAdapterRssSettingData", "MSFT_NetAdapterRscSettingData");
    private static final List<String> IP_DATA = List.of("MSFT_NetIPAddress", "MSFT_NetIPInterface");
    private static final String STANDARD = "ROOT\\StandardCimv2", CIMV2 = "ROOT\\cimv2";
    private static final String ADAPTER = "MSFT_NetAdapter", ADVANCED = "MSFT_NetAdapterAdvancedPropertySettingData",
            PNP_DEVICE = "Dispositivo PnP", PNP_PROPERTIES = "Propiedades PnP";
    // NOMBRES DE DEVPROPTYPE (PnpDeviceProperty.Type); LOS ARREGLOS USAN 0x1000 Y LAS LISTAS 0x2000
    private static final List<String> DEVPROP_TYPES = List.of("Empty", "Null", "SByte", "Byte", "Int16", "UInt16", "Int32",
            "UInt32", "Int64", "UInt64", "Float", "Double", "Decimal", "Guid", "Currency", "Date", "FileTime", "Boolean", "String",
            "SecurityDescriptor", "SecurityDescriptorString", "DEVPROPKEY", "DEVPROPTYPE", "Error", "NTStatus", "StringIndirect");

    /** Tipo de control de un ajuste. */
    public enum Kind {CHOICE, NUMBER, TEXT, READ_ONLY}

    /** Opción de un ajuste de lista con su valor y etiqueta. */
    public record Choice(String value, String label) {}

    /** Ajuste de un adaptador con su tipo de control, valores, límites y opciones. */
    public record Setting(String key, String label, List<String> values, Kind kind, List<Choice> choices,
                          Long min, Long max, Long step, Integer maxLength, String note, boolean optional, boolean uppercase) {
        /** Copia las listas de valores y opciones para que el registro sea inmutable. */
        public Setting {
            values = List.copyOf(values);
            choices = List.copyOf(choices);
        }
    }

    /** Valor adicional de solo lectura de un adaptador, agrupado por sección. */
    public record Value(String section, String name, String type, String value) {}

    /** Foto de los ajustes y valores de un adaptador en un instante. */
    public record Snapshot(Adapter.Target target, String deviceId, String name, long capturedAt,
                           List<Setting> settings, List<Value> values, List<String> notes) {
        /** Copia las listas para que el registro sea inmutable. */
        public Snapshot {
            settings = List.copyOf(settings);
            values = List.copyOf(values);
            notes = List.copyOf(notes);
        }
    }

    /** Cambio de un ajuste con los valores esperados antes de escribir y los nuevos. */
    public record Change(String key, List<String> expected, List<String> values) {
        /** Copia defensivamente los valores esperados y nuevos. */
        public Change {
            expected = List.copyOf(expected);
            values = List.copyOf(values);
        }
    }

    /** Edición solicitada de los ajustes de un adaptador, con reinicio opcional. */
    public record Edit(Adapter.Target target, String deviceId, List<Change> changes, boolean restart) {
        /** Copia defensivamente los cambios. */
        public Edit {
            changes = List.copyOf(changes);
        }
    }

    /** Resultado de aplicar una edición: si se aplicó, si se revirtió, si exige reinicio y el motivo. */
    public record Result(boolean applied, boolean reverted, boolean restartRequired, String reason) {}

    // ADAPTADOR RESUELTO: IDENTIDAD DE LA INTERFAZ, ALIAS, INSTANCIA PNP ("" SIN DISPOSITIVO) Y SUBCLAVE DEL CONTROLADOR
    record Device(Adapter.Target target, String deviceId, String name, String driverKey) {}

    // PROPIEDAD AVANZADA COMO LA PUBLICA RegistryValue: VALORES ACTUALES (null SI NO HAY VALOR GUARDADO), TIPO REG_*
    // (0 SIN VALOR), METADATOS DE Ndi\Params SIN DISTINGUIR MAYUSCULAS Y OPCIONES DE SU SUBCLAVE Enum
    record Property(String key, List<String> values, int type, Map<String, String> meta, List<Choice> choices) {
        Property {
            Map<String, String> fields = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            fields.putAll(meta);
            meta = fields;
            choices = List.copyOf(choices);
        }
    }

    // PALABRA CLAVE DE Ndi\Params CON SUS VALORES CRUDOS (PARA EL INFORME) Y LAS OPCIONES DE Enum
    record Parameter(String key, List<Registry.Value> values, List<Choice> choices) {}

    // PASO DEL PLAN: VALOR VALIDADO ANTES Y DESPUES DE LA ESCRITURA
    record Plan(String key, List<String> before, List<String> after) {}

    // ESTADO QUE LA TRANSACCION LEE Y ESCRIBE; LAS PRUEBAS LO SUSTITUYEN POR UN DOBLE EN MEMORIA
    interface Backend {
        // deviceId NO NULO EXIGE LA MISMA INSTANCIA PNP QUE SE CAPTURO
        Device device(Adapter.Target target, String deviceId) throws IOException;

        List<Property> properties(Device device) throws IOException;

        void write(Device device, Property property, String value) throws IOException;

        // false CUANDO WINDOWS DEJA EL CAMBIO PENDIENTE DE REINICIAR EL EQUIPO
        boolean restart(Device device) throws IOException;
    }

    // REGISTRO DEL CONTROLADOR Y SETUPAPI REALES; LA ESCRITURA CONSERVA EL TIPO REG_* ORIGINAL DEL VALOR
    static final Backend NATIVE = new Backend() {
        @Override
        public Device device(Adapter.Target target, String deviceId) throws IOException {
            Iphlp.Identity identity = Iphlp.identity(target.ifIndex());
            if (identity == null || !sameGuid(identity.guid(), target.ifGuid()))
                throw new IOException("El adaptador ya no está disponible con la misma identidad.");
            NicHardware.Device pnp = NicHardware.device(identity.guid());
            String instance = pnp == null ? "" : pnp.instanceId();
            if (deviceId != null && !instance.equalsIgnoreCase(deviceId))
                throw new IOException("El dispositivo del adaptador cambió; vuelve a abrir sus ajustes.");
            String driver = pnp != null && DRIVER_KEY.matcher(pnp.driverKey()).matches() ? pnp.driverKey() : "";
            return new Device(target, instance, identity.alias(), driver);
        }

        @Override
        public List<Property> properties(Device device) throws IOException {
            if (device.driverKey().isEmpty()) throw new IOException("El adaptador no publica una clave de controlador.");
            List<Registry.Value> stored = Registry.values(HKLM, CLASS_PATH + device.driverKey());
            if (stored == null) throw new IOException("No se pudo leer la clave del controlador.");
            return AdapterDriver.properties(stored, parameters(device.driverKey()));
        }

        @Override
        public void write(Device device, Property property, String value) throws IOException {
            byte[] data;
            try {
                data = switch (property.type()) {
                    case REG_SZ, REG_EXPAND_SZ -> (value + '\0').getBytes(StandardCharsets.UTF_16LE);
                    case REG_MULTI_SZ -> (value + "\0\0").getBytes(StandardCharsets.UTF_16LE);
                    case REG_DWORD -> {
                        // EL VALOR SE LEE SIN SIGNO: SOLO 0..0xFFFFFFFF SE VERIFICA IGUAL TRAS ESCRIBIRLO
                        long number = Long.parseLong(value);
                        if (number < 0 || number > 0xFFFFFFFFL) throw new NumberFormatException();
                        yield ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) number).array();
                    }
                    case REG_QWORD -> {
                        BigInteger number = new BigInteger(value);
                        if (number.signum() < 0 || number.bitLength() > 64) throw new NumberFormatException();
                        yield ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(number.longValue()).array();
                    }
                    default -> throw new IOException("El tipo de registro de " + property.key() + " no es editable.");
                };
            } catch (NumberFormatException e) {
                throw new IOException("El valor de " + property.key() + " no cabe en su tipo de registro.");
            }
            Registry.write(HKLM, CLASS_PATH + device.driverKey(), property.key(), property.type(), data);
        }

        @Override
        public boolean restart(Device device) throws IOException {
            if (device.deviceId().isEmpty()) throw new IOException("El adaptador no publica una identidad de dispositivo PnP.");
            return NicHardware.restart(device.deviceId());
        }
    };

    private AdapterDriver() {}

    /** Captura el informe completo y los ajustes editables; ante un fallo devuelve una captura vacía con el motivo. */
    public static Snapshot capture(Adapter.Target target) {
        try {
            if (!validTarget(target)) throw new IllegalArgumentException("Identidad del adaptador inválida.");
            Device device = NATIVE.device(target, null);
            List<Value> rows = new ArrayList<>();
            List<String> notes = new ArrayList<>();
            List<Setting> settings = new ArrayList<>();
            long deadline = System.nanoTime() + CAPTURE_MS * 1_000_000;
            Map<String, Object> wmi;
            try {
                wmi = Com.run(CAPTURE_MS + 15_000, scope -> wmi(scope, device, deadline));
            } catch (IOException e) {
                wmi = Map.of();
                notes.add("WMI: " + reason(e));
            }
            section(rows, notes, ADAPTER, wmi.get(ADAPTER), "Windows no devuelve datos.");
            for (String source: SETTING_DATA) section(rows, notes, source, wmi.get(source), "el controlador no devuelve datos.");
            for (String source: IP_DATA) section(rows, notes, source, wmi.get(source), "no devuelve datos.");
            // UN ADAPTADOR SIN SUBCLAVE DE CONTROLADOR (SIN PNP) NO PUBLICA Ndi\Params: LA SECCION QUEDA VACIA SIN NOTA
            List<Parameter> parameters = List.of();
            try {
                if (!device.driverKey().isEmpty()) parameters = parameters(device.driverKey());
                for (Parameter parameter: parameters) for (Registry.Value value: parameter.values())
                    rows.add(raw("Ndi\\Params", parameter.key() + '\\' + value.name(), value));
            } catch (RuntimeException e) {
                notes.add("Ndi\\Params: " + reason(e));
            }
            try {
                if (device.driverKey().isEmpty()) throw new IOException("El adaptador no publica una clave de controlador.");
                List<Registry.Value> stored = Registry.values(HKLM, CLASS_PATH + device.driverKey());
                if (stored == null) throw new IOException("No se pudo leer la clave del controlador.");
                for (Property property: properties(stored, parameters)) settings.add(describe(property));
                if (settings.isEmpty()) notes.add("El controlador no publica propiedades avanzadas.");
            } catch (IOException | RuntimeException e) {
                notes.add("Propiedades avanzadas: " + reason(e));
            }
            if (wmi.get(ADVANCED) instanceof List<?> advanced) {
                for (Object item: advanced)
                    if (item instanceof Wmi.Instance instance) rows(rows, "Avanzado / " + text(instance.get("RegistryKeyword")), List.of(instance));
            } else if (wmi.get(ADVANCED) instanceof String error) notes.add(ADVANCED + ": " + error);
            if (device.deviceId().isEmpty()) notes.add("El adaptador no publica una identidad de dispositivo PnP.");
            else {
                section(rows, notes, PNP_DEVICE, wmi.get(PNP_DEVICE), "Windows no devuelve datos.");
                if (wmi.get(PNP_PROPERTIES) instanceof List<?> pnp) {
                    for (Object item: pnp) if (item instanceof Wmi.Instance property) {
                        Object raw = property.get("Type");
                        String type = text(raw);
                        if (raw instanceof Long value) {
                            int code = value.intValue(), base = code & 0xFFF;
                            type = base >= DEVPROP_TYPES.size() || (code & ~0x3FFF) != 0 ? Integer.toString(code)
                                    : (code & 0x2000) != 0 ? DEVPROP_TYPES.get(base) + "List"
                                    : (code & 0x1000) == 0 ? DEVPROP_TYPES.get(base) : base == 3 ? "Binary" : DEVPROP_TYPES.get(base) + "Array";
                        }
                        rows.add(new Value(PNP_PROPERTIES, text(property.get("KeyName")), type, text(property.get("Data"))));
                    }
                } else if (wmi.get(PNP_PROPERTIES) instanceof String error) notes.add(PNP_PROPERTIES + ": " + error);
            }
            // UNA INTERFAZ O DISPOSITIVO REEMPLAZADO DURANTE LA LECTURA INVALIDA TODA LA CAPTURA
            NATIVE.device(target, device.deviceId());
            return new Snapshot(target, device.deviceId(), device.name(), System.currentTimeMillis(), settings, rows, notes);
        } catch (Exception e) {
            return new Snapshot(target, "", "", System.currentTimeMillis(), List.of(), List.of(), List.of(reason(e)));
        }
    }

    /** Aplica los cambios del lote como una transacción verificada; requiere elevación. */
    public static Result apply(Edit edit) {
        if (!Privilege.elevated()) return new Result(false, false, false, "Se requieren permisos de administrador.");
        return apply(NATIVE, edit);
    }

    // RELEE EL CONTROLADOR Y VALIDA TODO EL LOTE ANTES DE LA PRIMERA ESCRITURA
    static Result apply(Backend backend, Edit edit) {
        List<Plan> plan = new ArrayList<>();
        try {
            if (edit == null || !validTarget(edit.target())) return new Result(false, false, false, "Identidad del adaptador inválida.");
            Device device = backend.device(edit.target(), edit.deviceId());
            List<Setting> settings = new ArrayList<>();
            for (Property property: backend.properties(device)) settings.add(describe(property));
            String problem = validate(edit, new Snapshot(device.target(), device.deviceId(), device.name(), System.currentTimeMillis(),
                    settings, List.of(), List.of()));
            if (!problem.isEmpty()) return new Result(false, false, false, problem);
            for (Change change: edit.changes())
                for (Setting setting: settings) if (setting.key().equals(change.key())) plan.add(new Plan(change.key(), setting.values(), change.values()));
        } catch (IOException | RuntimeException e) {
            return new Result(false, false, false, reason(e));
        }
        return commit(backend, edit, plan);
    }

    // CADA PASO RELEE EL VALOR (GUARDIA DE CONCURRENCIA) Y SE ANOTA ANTES DE ESCRIBIR: UNA ESCRITURA FALLIDA PUEDE HABER
    // LLEGADO AL REGISTRO. ANTE CUALQUIER FALLO SE REVIERTE EN ORDEN INVERSO Y SE VERIFICA EL RESULTADO
    static Result commit(Backend backend, Edit edit, List<Plan> plan) {
        List<Plan> written = new ArrayList<>();
        boolean restarted = false;
        try {
            for (Plan item: plan) {
                Device device = backend.device(edit.target(), edit.deviceId());
                Property current = find(backend.properties(device), item.key());
                if (current == null || !values(current).equals(item.before())) throw new IOException("El ajuste cambió durante la aplicación: " + item.key());
                written.add(item);
                backend.write(device, current, item.after().getFirst());
            }
            verify(backend, edit, plan, true, "El controlador no confirmó el valor de ");
            boolean live = true;
            if (edit.restart()) {
                restarted = true;
                live = backend.restart(backend.device(edit.target(), edit.deviceId()));
                verify(backend, edit, plan, true, "El controlador cambió el valor tras reiniciar: ");
            }
            if (!live) return new Result(true, false, true, "Ajustes guardados; Windows pide reiniciar el equipo para activarlos.");
            return new Result(true, false, !edit.restart(), edit.restart() ? "Ajustes aplicados y adaptador reiniciado."
                    : "Ajustes guardados; reinicia el adaptador para activarlos.");
        } catch (IOException | RuntimeException failure) {
            String reason = reason(failure);
            List<String> rollback = new ArrayList<>();
            for (int i = written.size() - 1; i >= 0; i--) {
                Plan item = written.get(i);
                try {
                    Device device = backend.device(edit.target(), edit.deviceId());
                    Property current = find(backend.properties(device), item.key());
                    if (current == null) throw new IOException("No se encuentra " + item.key());
                    backend.write(device, current, item.before().getFirst());
                } catch (IOException | RuntimeException e) {
                    rollback.add(reason(e));
                }
            }
            try {
                if (restarted && !written.isEmpty() && !backend.restart(backend.device(edit.target(), edit.deviceId())))
                    rollback.add("Windows pide reiniciar el equipo para completar la reversión.");
                verify(backend, edit, written, false, "No se pudo verificar la reversión de ");
            } catch (IOException | RuntimeException e) {
                rollback.add(reason(e));
            }
            if (!rollback.isEmpty()) reason += " Reversión incompleta: " + String.join("; ", rollback);
            else if (!written.isEmpty()) reason += " Se restauraron los valores anteriores.";
            LOGGER.warn(IT, "Adapter settings transaction failed: {}", reason);
            return new Result(false, !written.isEmpty() && rollback.isEmpty(), !rollback.isEmpty(), reason);
        }
    }

    /** Valida la edición contra la instantánea actual y devuelve el motivo del rechazo o una cadena vacía si es válida. */
    public static String validate(Edit edit, Snapshot current) {
        if (edit == null || !validTarget(edit.target())) return "Identidad del adaptador inválida.";
        if (current == null || !validTarget(current.target()) || current.target().ifIndex() != edit.target().ifIndex()
                || !sameGuid(current.target().ifGuid(), edit.target().ifGuid())
                || edit.deviceId() == null || edit.deviceId().isBlank()
                || !edit.deviceId().equalsIgnoreCase(current.deviceId())) return "El adaptador cambió; vuelve a abrir sus ajustes.";
        if (edit.changes().isEmpty() || edit.changes().size() > MAX_CHANGES) return "La cantidad de cambios no es válida.";
        var seen = new HashSet<String>();
        for (Change change: edit.changes()) {
            if (change == null || change.key() == null || !seen.add(change.key())) return "Ajuste duplicado o inválido.";
            List<Setting> matches = current.settings().stream().filter(s -> s.key().equals(change.key())).toList();
            if (matches.size() != 1) return "El ajuste ya no está disponible: " + change.key();
            Setting setting = matches.getFirst();
            if (setting.kind() == Kind.READ_ONLY) return "El ajuste es de solo lectura: " + setting.label();
            if (!setting.values().equals(change.expected())) return "El valor cambió; actualiza los ajustes: " + setting.label();
            if (change.values().size() != 1 || change.expected().size() != 1) return "El ajuste requiere un único valor: " + setting.label();
            String problem = problem(setting, change.values().getFirst());
            if (!problem.isEmpty()) return problem;
        }
        try {
            encode(edit);
        } catch (IllegalArgumentException e) {
            return "La petición excede el tamaño permitido.";
        }
        return "";
    }

    // REGLAS DE EDICION: OPCIONES DE Enum, NUMERO EN BASE 10 CON LIMITES Y PASO, O TEXTO CON
    // LONGITUD MAXIMA Y SIN RESTRICCIONES DESCONOCIDAS. UN VALOR ACTUAL QUE NO LAS CUMPLE QUEDA DE SOLO LECTURA
    static Setting describe(Property property) {
        Map<String, String> meta = property.meta();
        String key = property.key(), label = meta.getOrDefault("ParamDesc", ""), type = meta.getOrDefault("Type", "").strip();
        List<String> values = property.values() == null ? List.of("") : property.values();
        Kind kind = Kind.READ_ONLY;
        List<Choice> choices = List.of();
        Long min = null, max = null, step = null;
        Integer limit = null;
        boolean optional = false, uppercase = false;
        String note = "El controlador no publica restricciones editables para este valor.";
        if (!label.isBlank() && values.size() == 1 && EDITABLE_TYPES.contains(property.type())) {
            if (!property.choices().isEmpty()) {
                choices = property.choices();
                kind = Kind.CHOICE;
                note = "Opciones publicadas por el controlador.";
            } else if (NUMERIC_TYPES.contains(type.toLowerCase(Locale.ROOT))) {
                // EL PROVEEDOR CIM PUBLICA Base 10 Y Step 1 CUANDO Ndi\Params NO LOS DECLARA
                if (meta.getOrDefault("Base", "10").strip().equals("10")) {
                    min = number(meta.get("Min"));
                    max = number(meta.get("Max"));
                    step = number(meta.getOrDefault("Step", "1"));
                    if (min != null && max != null && step != null && step > 0 && max >= min) {
                        kind = Kind.NUMBER;
                        note = "Límites e intervalo publicados por el controlador.";
                    }
                }
            } else if (type.equalsIgnoreCase("edit")) {
                Long length = number(meta.get("LimitText"));
                boolean extra = meta.keySet().stream().anyMatch(name -> !TEXT_KEYS.contains(name.toLowerCase(Locale.ROOT)));
                if (!extra && length != null && length >= 1 && length <= MAX_VALUE) {
                    kind = Kind.TEXT;
                    limit = length.intValue();
                    note = "Longitud máxima publicada en Ndi\\Params.";
                    optional = "1".equals(meta.get("Optional"));
                    uppercase = "1".equals(meta.get("UpperCase"));
                } else if (extra) note = "El controlador publica restricciones de texto adicionales.";
            }
        }
        if (label.isBlank()) {
            label = key;
            note = "Valor interno del controlador.";
        }
        if (values.size() != 1) note = "El controlador no publica un valor individual restaurable.";
        Setting setting = new Setting(key, label, values, kind, choices, min, max, step, limit, note, optional, uppercase);
        if (kind == Kind.READ_ONLY || problem(setting, values.getFirst()).isEmpty()) return setting;
        return new Setting(key, label, values, Kind.READ_ONLY, choices, min, max, step, limit,
                "El valor actual no cumple las restricciones publicadas; no se puede garantizar su restauración.", optional, uppercase);
    }

    // PROPIEDADES COMO MSFT_NetAdapterAdvancedPropertySettingData CON AllProperties: LOS VALORES DE LA CLAVE DEL
    // CONTROLADOR EN SU ORDEN (SIN REG_BINARY) Y DESPUES LAS PALABRAS CLAVE DE Ndi\Params QUE NO TIENEN VALOR GUARDADO
    static List<Property> properties(List<Registry.Value> stored, List<Parameter> parameters) {
        Map<String, Parameter> byKey = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (Parameter parameter: parameters) byKey.putIfAbsent(parameter.key(), parameter);
        List<Property> out = new ArrayList<>();
        Set<String> seen = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (Registry.Value value: stored) {
            // VALOR COMO LO PUBLICA RegistryValue DEL PROVEEDOR CIM: CADENAS TAL CUAL (UN REG_MULTI_SZ VACIO ES UNA CADENA
            // VACIA) Y NUMEROS EN DECIMAL SIN SIGNO; REG_BINARY Y DEMAS TIPOS CRUDOS SE OMITEN COMO EN EL PROVEEDOR
            List<String> strings = value.strings();
            Long number = value.number();
            if (strings == null && number == null) continue;
            List<String> values = strings != null ? strings.isEmpty() ? List.of("") : strings
                    : List.of(value.type() == REG_QWORD ? Long.toUnsignedString(number) : number.toString());
            Parameter parameter = byKey.get(value.name());
            out.add(new Property(value.name(), values, value.type(), meta(parameter), parameter == null ? List.of() : parameter.choices()));
            seen.add(value.name());
        }
        for (Parameter parameter: parameters)
            if (seen.add(parameter.key())) out.add(new Property(parameter.key(), null, 0, meta(parameter), parameter.choices()));
        return out;
    }

    /** Codifica la edición como carga JSON y rechaza identidades de adaptador inválidas. */
    public static byte[] encode(Edit edit) {
        if (edit == null || !validTarget(edit.target())) throw new IllegalArgumentException("Invalid adapter identity");
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("ifIndex", edit.target().ifIndex());
        fields.put("ifGuid", edit.target().ifGuid());
        fields.put("operation", "apply");
        fields.put("deviceId", edit.deviceId());
        fields.put("restart", edit.restart());
        fields.put("changes", edit.changes().stream().map(c -> Map.of("key", c.key(), "expected", c.expected(), "values", c.values())).toList());
        return bytes(fields);
    }

    /** Decodifica una edición o devuelve {@code null} si la carga o la identidad no son válidas. */
    public static Edit decodeEdit(byte[] payload) {
        try {
            Map<String, Object> fields = object(payload);
            if (!"apply".equals(fields.get("operation")) || !(fields.get("restart") instanceof Boolean)) return null;
            Adapter.Target target = target(fields);
            List<Change> changes = new ArrayList<>();
            for (Object item: list(fields, "changes")) {
                Map<String, Object> change = map(item);
                changes.add(new Change(string(change, "key"), strings(change, "expected"), strings(change, "values")));
            }
            Edit edit = new Edit(target, string(fields, "deviceId"), changes, Json.bool(fields, "restart"));
            return validTarget(target) && changes.size() <= MAX_CHANGES ? edit : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Codifica el resultado de una edición como carga JSON. */
    public static byte[] encode(Result result) {
        return bytes(Map.of("applied", result.applied(), "reverted", result.reverted(), "restartRequired", result.restartRequired(), "reason", result.reason()));
    }

    /** Decodifica el resultado de una edición o devuelve {@code null} si la carga no es válida. */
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

    // ===================== CAPTURA =====================

    // TODAS LAS SECCIONES WMI EN UN SOLO TRABAJO DEL APARTAMENTO; CADA UNA GUARDA SUS OBJETOS O EL TEXTO DE SU FALLO
    private static Map<String, Object> wmi(Com.Scope scope, Device device, long deadline) {
        Map<String, Object> sections = new LinkedHashMap<>();
        String alias = wql(device.name());
        MemorySegment standard = connect(scope, STANDARD, sections);
        section(sections, ADAPTER, STANDARD, standard, () -> {
            // EL INDICE PUEDE REUTILIZARSE: SOLO CUENTA EL OBJETO CON EL MISMO GUID
            List<Wmi.Instance> found = new ArrayList<>();
            for (Wmi.Instance instance: Wmi.query(scope, standard, "SELECT * FROM " + ADAPTER + " WHERE InterfaceIndex = "
                    + device.target().ifIndex(), deadline, "IncludeHidden"))
                if (sameGuid(text(instance.get("InterfaceGuid")), device.target().ifGuid())) found.add(instance);
            return found;
        });
        for (String source: SETTING_DATA)
            section(sections, source, STANDARD, standard, () -> Wmi.query(scope, standard, "SELECT * FROM " + source + " WHERE Name = '"
                    + alias + '\'', deadline, "IncludeHidden"));
        for (String source: IP_DATA)
            section(sections, source, STANDARD, standard, () -> Wmi.query(scope, standard, "SELECT * FROM " + source + " WHERE InterfaceIndex = "
                    + device.target().ifIndex(), deadline));
        section(sections, ADVANCED, STANDARD, standard, () -> Wmi.query(scope, standard, "SELECT * FROM " + ADVANCED + " WHERE Name = '"
                + alias + '\'', deadline, "IncludeHidden", "AllProperties"));
        if (device.deviceId().isEmpty()) return sections;
        MemorySegment cimv2 = connect(scope, CIMV2, sections);
        section(sections, PNP_DEVICE, CIMV2, cimv2, () -> Wmi.query(scope, cimv2, "SELECT * FROM Win32_PnPEntity WHERE DeviceID = '"
                + wql(device.deviceId()) + '\'', deadline));
        section(sections, PNP_PROPERTIES, CIMV2, cimv2, () -> Wmi.instances(Wmi.invoke(scope, cimv2, "Win32_PnPEntity.DeviceID=\""
                + device.deviceId().replace("\\", "\\\\").replace("\"", "\\\"") + '"', "GetDeviceProperties", Map.of()).out().get("deviceProperties")));
        return sections;
    }

    // NAMESPACE CONECTADO, O null CON EL MOTIVO GUARDADO PARA LAS SECCIONES QUE DEPENDEN DE EL
    private static MemorySegment connect(Com.Scope scope, String namespace, Map<String, Object> sections) {
        try {
            return Wmi.connect(scope, namespace);
        } catch (IOException | RuntimeException e) {
            sections.put(namespace, reason(e));
            return null;
        }
    }

    private interface Query {
        List<Wmi.Instance> run() throws IOException;
    }

    // SIN CONEXION AL NAMESPACE LA SECCION HEREDA EL MOTIVO DEL FALLO DE ConnectServer
    private static void section(Map<String, Object> sections, String name, String namespace, MemorySegment services, Query query) {
        if (services == null) {
            sections.put(name, sections.get(namespace));
            return;
        }
        try {
            sections.put(name, query.run());
        } catch (IOException | RuntimeException e) {
            sections.put(name, reason(e));
        }
    }

    // FILAS DE UNA SECCION WMI O LA NOTA DE SU FALLO; UNA SECCION SIN OBJETOS TAMBIEN QUEDA ANOTADA
    private static void section(List<Value> rows, List<String> notes, String name, Object result, String empty) {
        if (result instanceof String error) notes.add(name + ": " + error);
        else if (result instanceof List<?> items) {
            List<Wmi.Instance> instances = Wmi.instances(items);
            if (instances.isEmpty()) notes.add(name + ": " + empty);
            rows(rows, name, instances);
        }
    }

    // CON VARIOS OBJETOS EN LA MISMA SECCION CADA PROPIEDAD LLEVA EL PREFIJO [n]
    private static void rows(List<Value> rows, String section, List<Wmi.Instance> instances) {
        for (int i = 0; i < instances.size(); i++)
            for (Wmi.Property property: instances.get(i).properties())
                rows.add(new Value(section, instances.size() > 1 ? "[" + (i + 1) + "] " + property.name() : property.name(),
                        property.type(), text(property.value())));
    }

    // Ndi\Params\<PALABRA CLAVE>: VALORES CRUDOS Y OPCIONES DE Enum (NOMBRE DEL VALOR = OPCION, DATO = ETIQUETA)
    static List<Parameter> parameters(String driverKey) {
        String root = CLASS_PATH + driverKey + "\\Ndi\\Params";
        List<String> keys = Registry.keys(HKLM, root);
        if (keys == null) return List.of();
        List<Parameter> out = new ArrayList<>();
        for (String key: keys) {
            List<Registry.Value> values = Registry.values(HKLM, root + '\\' + key);
            List<Registry.Value> options = Registry.values(HKLM, root + '\\' + key + "\\Enum");
            List<Choice> choices = new ArrayList<>();
            if (options != null) for (Registry.Value option: options) choices.add(new Choice(option.name(), WinTools.indirect(metaText(option))));
            out.add(new Parameter(key, values == null ? List.of() : values, choices));
        }
        return out;
    }

    // ParamDesc PUEDE SER UNA CADENA MUI "@archivo,-id": LA ETIQUETA VISIBLE ES SU TEXTO RESUELTO
    private static Map<String, String> meta(Parameter parameter) {
        Map<String, String> meta = new LinkedHashMap<>();
        if (parameter != null) for (Registry.Value value: parameter.values())
            meta.put(value.name(), value.name().equalsIgnoreCase("ParamDesc") ? WinTools.indirect(metaText(value)) : metaText(value));
        return meta;
    }

    // TEXTO DE UN METADATO PARA COMPARAR REGLAS: DWORD CON SIGNO (Int32) Y LISTAS SEPARADAS POR ESPACIOS
    private static String metaText(Registry.Value value) {
        List<String> strings = value.strings();
        if (strings != null) return String.join(" ", strings);
        Long number = value.number();
        if (number != null) return value.type() == REG_DWORD ? Integer.toString(number.intValue()) : number.toString();
        StringBuilder bytes = new StringBuilder();
        for (byte b: value.data()) bytes.append(bytes.isEmpty() ? "" : " ").append(b & 0xFF);
        return bytes.toString();
    }

    // FILA CRUDA CON EL NOMBRE DE TIPO .NET DE CADA VALOR DE REGISTRO (String, String[], Int32, Int64, Byte[])
    private static Value raw(String section, String name, Registry.Value value) {
        List<String> strings = value.strings();
        Long number = value.number();
        if (strings != null && value.type() != REG_MULTI_SZ) return new Value(section, name, "String", strings.getFirst());
        if (strings != null) return new Value(section, name, "String[]", json(strings));
        if (number != null && value.type() == REG_DWORD) return new Value(section, name, "Int32", Integer.toString(number.intValue()));
        if (number != null) return new Value(section, name, "Int64", number.toString());
        List<Object> bytes = new ArrayList<>();
        for (byte b: value.data()) bytes.add((long) (b & 0xFF));
        return new Value(section, name, "Byte[]", json(bytes));
    }

    // TEXTO DE UN VALOR DEL INFORME: CADENAS TAL CUAL, BOOLEANOS True/False, NUMEROS INVARIANTES Y EL RESTO COMO JSON
    static String text(Object value) {
        return switch (value) {
            case null -> null;
            case String string -> string;
            case Boolean bool -> bool ? "True" : "False";
            case Double real -> Double.isFinite(real) ? BigDecimal.valueOf(real).stripTrailingZeros().toPlainString() : real.toString();
            case Number number -> number.toString();
            default -> json(value);
        };
    }

    // LITERAL WQL ENTRE COMILLAS SIMPLES: LA BARRA INVERSA Y LA COMILLA SE ESCAPAN CON BARRA INVERSA
    private static String wql(String value) {
        return value.replace("\\", "\\\\").replace("'", "\\'");
    }

    // ===================== TRANSACCION =====================

    private static Property find(List<Property> properties, String key) {
        Property found = null;
        for (Property property: properties) if (property.key().equals(key)) {
            if (found != null) return null;
            found = property;
        }
        return found;
    }

    private static List<String> values(Property property) {
        return property.values() == null ? List.of("") : property.values();
    }

    private static void verify(Backend backend, Edit edit, List<Plan> items, boolean after, String message) throws IOException {
        List<Property> current = backend.properties(backend.device(edit.target(), edit.deviceId()));
        for (Plan item: items) {
            Property property = find(current, item.key());
            if (property == null || !values(property).equals(after ? item.after() : item.before())) throw new IOException(message + item.key());
        }
    }

    // VALIDACION DE UN VALOR CONTRA LAS REGLAS DEL AJUSTE; "" SI ES ACEPTABLE
    private static String problem(Setting setting, String value) {
        if (value.length() > MAX_VALUE || value.chars().anyMatch(c -> c < 32 || c == 127)) return "El valor contiene caracteres inválidos: " + setting.label();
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
            case READ_ONLY -> {
                return "El ajuste es de solo lectura: " + setting.label();
            }
        }
        return "";
    }

    // ===================== IDENTIDAD Y CODECS =====================

    private static Long number(String value) {
        try {
            return value == null ? null : Long.parseLong(value.strip());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Adapter.Target target(Map<String, Object> fields) {
        Long index = number(fields, "ifIndex");
        return new Adapter.Target(index == null ? 0 : Math.toIntExact(index), string(fields, "ifGuid"));
    }

    private static boolean validTarget(Adapter.Target target) {
        if (target == null || target.ifIndex() < 1 || target.ifGuid() == null) return false;
        try {
            String raw = target.ifGuid();
            String guid = raw.length() == 38 && raw.charAt(0) == '{' && raw.charAt(37) == '}' ? raw.substring(1, 37) : raw;
            return guid.length() == 36 && UUID.fromString(guid).toString().equalsIgnoreCase(guid);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean sameGuid(String left, String right) {
        return left != null && right != null && left.replace("{", "").replace("}", "").equalsIgnoreCase(right.replace("{", "").replace("}", ""));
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

    // JSON COMPACTO PARA CODECS Y VALORES COMPUESTOS DEL INFORME; UN OBJETO WMI EMBEBIDO SALE COMO OBJETO JSON
    private static String json(Object value) {
        if (value == null) return "null";
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        if (value instanceof List<?> values) return "[" + String.join(",", values.stream().map(AdapterDriver::json).toList()) + "]";
        if (value instanceof Map<?, ?> values) return "{" + String.join(",", values.entrySet().stream()
                .map(e -> json(e.getKey().toString()) + ":" + json(e.getValue())).toList()) + "}";
        if (value instanceof Wmi.Instance instance) return "{" + String.join(",", instance.properties().stream()
                .map(p -> json(p.name()) + ":" + json(p.value())).toList()) + "}";
        String quoted = Json.write(Map.of("s", value.toString()));
        return quoted.substring(5, quoted.length() - 1);
    }

    private static String reason(Exception error) {
        String message = error.getMessage();
        return message == null || message.isBlank() ? "No se pudo consultar el controlador." : message;
    }
}
