package mx.nexus.diagnosis.nativebridge;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

// CONSULTAS WMI SEMISINCRONAS DENTRO DEL APARTAMENTO COM: SOLO LECTURA, CON PLAZO Y SIN CALLBACKS.
// LAS PROPIEDADES SALEN CON SU TIPO CIM EN EL ORDEN QUE ENTREGA IWbemClassObject.Next, QUE ES ALFABETICO.
final class Wmi {
    private static final String CLSID_LOCATOR = "4590f811-1d3a-11d0-891f-00aa004b2e24", IID_LOCATOR = "dc12a687-737f-11cf-884d-00aa004b2e24";
    private static final String CLSID_CONTEXT = "674b6698-ee92-11d0-ad71-00c04fd8fdff", IID_CONTEXT = "44aca674-e8fc-11d0-a07c-00c04fb68820";
    private static final String IID_OBJECT = "dc12a681-737f-11cf-884d-00aa004b2e24";
    private static final int WBEM_FLAG_RETURN_IMMEDIATELY = 0x10, WBEM_FLAG_FORWARD_ONLY = 0x20, WBEM_FLAG_NONSYSTEM_ONLY = 0x40,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT = 0x80, WBEM_S_TIMEDOUT = 0x40004, WBEM_S_NO_MORE_DATA = 0x40005;
    private static final int CIM_SINT8 = 16, CIM_UINT8 = 17, CIM_SINT16 = 2, CIM_UINT16 = 18, CIM_SINT32 = 3, CIM_UINT32 = 19,
            CIM_SINT64 = 20, CIM_UINT64 = 21, CIM_REAL32 = 4, CIM_REAL64 = 5, CIM_BOOLEAN = 11, CIM_STRING = 8,
            CIM_DATETIME = 101, CIM_REFERENCE = 102, CIM_CHAR16 = 103, CIM_OBJECT = 13, CIM_FLAG_ARRAY = 0x2000;
    // OBJETOS EMBEBIDOS A MAS PROFUNDIDAD SE RECHAZAN EN LUGAR DE TRUNCARSE
    private static final int MAX_DEPTH = 16;

    // PROPIEDAD CIM: NOMBRE, TIPO (NOMBRE DE CimType) Y VALOR (null, String, Boolean, Long, BigInteger, Double, List O Instance)
    record Property(String name, String type, Object value) {}

    // OBJETO WMI (RESULTADO DE CONSULTA U OBJETO EMBEBIDO) CON SUS PROPIEDADES EN EL ORDEN DE WMI
    record Instance(List<Property> properties) {
        Instance {
            properties = List.copyOf(properties);
        }

        Object get(String name) {
            for (Property property: properties) if (property.name().equalsIgnoreCase(name)) return property.value();
            return null;
        }
    }

    private Wmi() {}

    // CONECTA AL NAMESPACE LOCAL Y FIJA LA SEGURIDAD DEL PROXY (SIN CoInitializeSecurity, QUE ES UNICO POR PROCESO)
    static MemorySegment connect(Com.Scope scope, String namespace) throws IOException {
        MemorySegment locator = scope.create(CLSID_LOCATOR, IID_LOCATOR);
        MemorySegment services = scope.object(locator, 3, Com.Desc.CONNECT_SERVER, "IWbemLocator.ConnectServer " + namespace,
                scope.bstr(namespace), MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL,
                WBEM_FLAG_CONNECT_USE_MAX_WAIT, MemorySegment.NULL, MemorySegment.NULL);
        Com.check(Com.secure(services), "CoSetProxyBlanket");
        return services;
    }

    // EJECUTA UNA CONSULTA WQL; options SON VALORES BOOLEANOS DEL CONTEXTO (IncludeHidden, AllProperties) QUE LOS
    // PROVEEDORES MI RECIBEN COMO OPCIONES DE OPERACION, IGUAL QUE LOS SWITCHES DE LOS CMDLETS
    static List<Instance> query(Com.Scope scope, MemorySegment services, String wql, long deadline, String... options)
            throws IOException {
        MemorySegment context = MemorySegment.NULL;
        if (options.length > 0) {
            context = scope.create(CLSID_CONTEXT, IID_CONTEXT);
            for (String option: options)
                Com.check(Com.call(context, 8, Com.Desc.SET_VALUE, WinTools.wide(scope.arena(), option), 0, scope.variant(true)),
                        "IWbemContext.SetValue " + option);
        }
        MemorySegment enumerator = scope.object(services, 20, Com.Desc.EXEC_QUERY, "IWbemServices.ExecQuery",
                scope.bstr("WQL"), scope.bstr(wql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, context);
        // EL ENUMERADOR ES OTRO PROXY: SIN SU PROPIA SEGURIDAD Next USARIA LA IMPERSONACION POR DEFECTO (IDENTIFY)
        Com.secure(enumerator);
        List<Instance> rows = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment slot = arena.allocate(ADDRESS), returned = arena.allocate(JAVA_INT);
            while (true) {
                long remaining = (deadline - System.nanoTime()) / 1_000_000;
                if (remaining <= 0) throw new IOException("Windows agotó el tiempo de la consulta.");
                int hr = Com.call(enumerator, 4, Com.Desc.OBJECT_NEXT, (int) Math.min(remaining, Integer.MAX_VALUE), 1, slot, returned);
                if (hr == WBEM_S_TIMEDOUT) continue;
                Com.check(hr, "IEnumWbemClassObject.Next");
                if (returned.get(JAVA_INT, 0) == 0) return rows;
                MemorySegment object = slot.get(ADDRESS, 0);
                try {
                    rows.add(new Instance(properties(object, 0)));
                } finally {
                    Com.release(object);
                }
            }
        }
    }

    // INVOCA UN METODO SIN PARAMETROS DE ENTRADA Y DEVUELVE LOS OBJETOS DEL ARREGLO DE SALIDA output
    static List<Instance> invoke(Com.Scope scope, MemorySegment services, String path, String method, String output)
            throws IOException {
        MemorySegment out = scope.arena().allocate(ADDRESS);
        Com.check(Com.call(services, 24, Com.Desc.EXEC_METHOD, scope.bstr(path), scope.bstr(method), 0, MemorySegment.NULL,
                MemorySegment.NULL, out, MemorySegment.NULL), "IWbemServices.ExecMethod " + method);
        MemorySegment result = out.get(ADDRESS, 0);
        if (result.address() == 0) return List.of();
        scope.track(result);
        Object value;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment variant = arena.allocate(Com.Desc.VARIANT), type = arena.allocate(JAVA_INT);
            Com.check(Com.call(result, 4, Com.Desc.PROPERTY_GET, WinTools.wide(arena, output), 0, variant, type,
                    MemorySegment.NULL), "IWbemClassObject.Get " + output);
            try {
                value = value(variant, type.get(JAVA_INT, 0), 0);
            } finally {
                Com.clear(variant);
            }
        }
        List<Instance> rows = new ArrayList<>();
        if (value instanceof List<?> items) for (Object item: items) if (item instanceof Instance instance) rows.add(instance);
        return rows;
    }

    // ENUMERA LAS PROPIEDADES NO SISTEMA DE UN OBJETO; LOS OBJETOS EMBEBIDOS SE CONVIERTEN EN Instance
    private static List<Property> properties(MemorySegment object, int depth) throws IOException {
        if (depth > MAX_DEPTH)
            throw new IOException("La estructura del controlador excede la profundidad admitida; no se ha truncado su contenido.");
        Com.check(Com.call(object, 8, Com.Desc.INT, WBEM_FLAG_NONSYSTEM_ONLY), "IWbemClassObject.BeginEnumeration");
        List<Property> out = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name = arena.allocate(ADDRESS), variant = arena.allocate(Com.Desc.VARIANT), type = arena.allocate(JAVA_INT);
            while (true) {
                int hr = Com.call(object, 9, Com.Desc.PROPERTY_NEXT, 0, name, variant, type, MemorySegment.NULL);
                if (hr == WBEM_S_NO_MORE_DATA) return out;
                Com.check(hr, "IWbemClassObject.Next");
                try {
                    int cim = type.get(JAVA_INT, 0);
                    out.add(new Property(Com.string(name.get(ADDRESS, 0)), typeName(cim), value(variant, cim, depth)));
                } finally {
                    Com.free(name.get(ADDRESS, 0));
                    Com.clear(variant);
                }
            }
        } finally {
            Com.call(object, 10, Com.Desc.SELF);
        }
    }

    // EL VARIANT DE WMI NO CONSERVA EL SIGNO NI EL ANCHO CIM: UINT32 VIAJA COMO VT_I4 Y LOS 64 BITS COMO TEXTO
    private static Object value(MemorySegment variant, int cim, int depth) throws IOException {
        Object raw = Com.read(variant);
        int base = cim & ~CIM_FLAG_ARRAY;
        if (!(raw instanceof List<?> items)) return scalar(raw, base, depth);
        List<Object> values = new ArrayList<>(items.size());
        for (Object item: items) values.add(scalar(item, base, depth));
        return values;
    }

    private static Object scalar(Object raw, int base, int depth) throws IOException {
        if (raw == null) return null;
        return switch (base) {
            case CIM_UINT32 -> raw instanceof Long number ? number & 0xFFFFFFFFL : raw;
            case CIM_SINT64, CIM_UINT64 -> {
                if (!(raw instanceof String text) || text.isBlank()) yield raw;
                BigInteger value = new BigInteger(text.strip());
                yield value.bitLength() < 64 ? (Object) value.longValue() : value;
            }
            case CIM_CHAR16 -> raw instanceof Long code ? String.valueOf((char) code.intValue()) : raw;
            case CIM_DATETIME -> raw instanceof String text ? dmtf(text) : raw;
            case CIM_OBJECT -> raw instanceof MemorySegment unknown && unknown.address() != 0 ? embedded(unknown, depth) : null;
            default -> raw;
        };
    }

    // EL PUNTERO DEL VARIANT ES PRESTADO: SE PIDE IWbemClassObject CON REFERENCIA PROPIA Y SE SUELTA AL LEERLO
    private static Instance embedded(MemorySegment unknown, int depth) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Com.check(Com.call(unknown, 0, Com.Desc.PTR_PTR, WinTools.guid(arena, IID_OBJECT), out), "QueryInterface IWbemClassObject");
            MemorySegment object = out.get(ADDRESS, 0);
            try {
                return new Instance(properties(object, depth + 1));
            } finally {
                Com.release(object);
            }
        }
    }

    // FECHA DMTF yyyymmddHHMMSS.mmmmmmsUUU A ISO-8601 CON 7 DECIMALES, COMO DateTime.ToString('o'). LOS INTERVALOS
    // (ddddddddHHMMSS.mmmmmm:000) SALEN COMO TimeSpan: SIN FRACCION NULA Y TOPADOS EN TimeSpan.MaxValue (VIDA INFINITA)
    static String dmtf(String text) {
        if (text.length() != 25 || text.charAt(14) != '.' || text.indexOf('*') >= 0) return text;
        char sign = text.charAt(21);
        String time = text.substring(8, 10) + ':' + text.substring(10, 12) + ':' + text.substring(12, 14) + '.' + text.substring(15, 21) + '0';
        if (sign == ':') {
            long days = Long.parseLong(text.substring(0, 8));
            if (days > 10_675_199) return "10675199.02:48:05.4775807";
            String span = time.endsWith(".0000000") ? time.substring(0, 8) : time;
            return days == 0 ? span : days + "." + span;
        }
        if (sign != '+' && sign != '-') return text;
        int offset = Integer.parseInt(text.substring(22, 25));
        return text.substring(0, 4) + '-' + text.substring(4, 6) + '-' + text.substring(6, 8) + 'T' + time + sign
                + String.format("%02d:%02d", offset / 60, offset % 60);
    }

    // NOMBRES DE Microsoft.Management.Infrastructure.CimType PARA LA COLUMNA DE TIPO DEL INFORME
    private static String typeName(int cim) {
        String base = switch (cim & ~CIM_FLAG_ARRAY) {
            case CIM_SINT8 -> "SInt8";
            case CIM_UINT8 -> "UInt8";
            case CIM_SINT16 -> "SInt16";
            case CIM_UINT16 -> "UInt16";
            case CIM_SINT32 -> "SInt32";
            case CIM_UINT32 -> "UInt32";
            case CIM_SINT64 -> "SInt64";
            case CIM_UINT64 -> "UInt64";
            case CIM_REAL32 -> "Real32";
            case CIM_REAL64 -> "Real64";
            case CIM_BOOLEAN -> "Boolean";
            case CIM_STRING -> "String";
            case CIM_DATETIME -> "DateTime";
            case CIM_REFERENCE -> "Reference";
            case CIM_CHAR16 -> "Char16";
            case CIM_OBJECT -> "Instance";
            default -> "Unknown";
        };
        return (cim & CIM_FLAG_ARRAY) != 0 ? base + "Array" : base;
    }
}
