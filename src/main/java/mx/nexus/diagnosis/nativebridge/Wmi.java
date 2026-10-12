package mx.nexus.diagnosis.nativebridge;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

// CONSULTAS, METODOS Y ESCRITURAS WMI SEMISINCRONAS DENTRO DEL APARTAMENTO COM, CON PLAZO Y SIN CALLBACKS.
// LAS PROPIEDADES SALEN CON SU TIPO CIM EN EL ORDEN QUE ENTREGA IWbemClassObject.Next, QUE ES ALFABETICO.
final class Wmi {
    private static final String CLSID_LOCATOR = "4590f811-1d3a-11d0-891f-00aa004b2e24", IID_LOCATOR = "dc12a687-737f-11cf-884d-00aa004b2e24";
    private static final String CLSID_CONTEXT = "674b6698-ee92-11d0-ad71-00c04fd8fdff", IID_CONTEXT = "44aca674-e8fc-11d0-a07c-00c04fb68820";
    private static final String IID_OBJECT = "dc12a681-737f-11cf-884d-00aa004b2e24";
    private static final int WBEM_FLAG_RETURN_IMMEDIATELY = 0x10, WBEM_FLAG_FORWARD_ONLY = 0x20, WBEM_FLAG_NONSYSTEM_ONLY = 0x40,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT = 0x80, WBEM_FLAG_UPDATE_ONLY = 0x1, WBEM_S_TIMEDOUT = 0x40004, WBEM_S_NO_MORE_DATA = 0x40005;
    private static final int CIM_SINT8 = 16, CIM_UINT8 = 17, CIM_SINT16 = 2, CIM_UINT16 = 18, CIM_SINT32 = 3, CIM_UINT32 = 19,
            CIM_SINT64 = 20, CIM_UINT64 = 21, CIM_REAL32 = 4, CIM_REAL64 = 5, CIM_BOOLEAN = 11, CIM_STRING = 8,
            CIM_DATETIME = 101, CIM_REFERENCE = 102, CIM_CHAR16 = 103, CIM_OBJECT = 13, CIM_FLAG_ARRAY = 0x2000;
    // OBJETOS EMBEBIDOS A MAS PROFUNDIDAD SE RECHAZAN EN LUGAR DE TRUNCARSE
    private static final int MAX_DEPTH = 16;

    // PROPIEDAD CIM: NOMBRE, TIPO (NOMBRE DE CimType) Y VALOR (null, String, Boolean, Long, BigInteger, Double, List O Instance)
    record Property(String name, String type, Object value) {}

    // OBJETO WMI: SU RUTA RELATIVA (__RELPATH, VACIA EN LOS EMBEBIDOS) Y SUS PROPIEDADES EN EL ORDEN DE WMI
    record Instance(String path, List<Property> properties) {
        Instance {
            properties = List.copyOf(properties);
        }

        Object get(String name) {
            for (Property property: properties) if (property.name().equalsIgnoreCase(name)) return property.value();
            return null;
        }
    }

    // RESULTADO DE UN METODO: SU ReturnValue Y EL OBJETO DE PARAMETROS DE SALIDA (VACIO SI NO DEVUELVE NADA)
    record Call(long code, Instance out) {}

    // RECIBE CADA OBJETO DE UNA ENUMERACION EN PRESTAMO; SE LIBERA AL VOLVER
    private interface Visitor {
        void visit(MemorySegment object) throws IOException;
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

    // CONSULTA WQL. CADA OPCION VIAJA EN EL IWbemContext COMO OPCION DE OPERACION DEL PROVEEDOR MI, IGUAL QUE LOS PARAMETROS
    // DE LOS CMDLETS: "Nombre" ES UN BOOLEANO VERDADERO (IncludeHidden) Y "Nombre=Valor" UNA CADENA (PolicyStore=ActiveStore)
    static List<Instance> query(Com.Scope scope, MemorySegment services, String wql, long deadline, String... options)
            throws IOException {
        List<Instance> rows = new ArrayList<>();
        enumerate(scope, services, wql, deadline, context(scope, options), object -> rows.add(instance(object, 0)));
        return rows;
    }

    // OBJETO POR SU RUTA RELATIVA (GetObject); LAS OPCIONES ELIGEN EL ALMACEN DEL PROVEEDOR MI
    static Instance get(Com.Scope scope, MemorySegment services, String path, String... options) throws IOException {
        MemorySegment object = fetch(scope, services, path, context(scope, options));
        try {
            return instance(object, 0);
        } finally {
            Com.release(object);
        }
    }

    // ESCRIBE values EN EL OBJETO DE ESA RUTA: GetObject, Put POR PROPIEDAD Y PutInstance SOLO DE ACTUALIZACION
    static void modify(Com.Scope scope, MemorySegment services, String path, Map<String, Object> values, String... options)
            throws IOException {
        MemorySegment context = context(scope, options);
        MemorySegment object = fetch(scope, services, path, context);
        try {
            for (Map.Entry<String, Object> value: values.entrySet()) put(scope, object, value.getKey(), value.getValue());
            Com.check(Com.call(services, 14, Com.Desc.PTR_INT_PTR_PTR, object, WBEM_FLAG_UPDATE_ONLY, context, MemorySegment.NULL),
                    "IWbemServices.PutInstance " + path);
        } finally {
            Com.release(object);
        }
    }

    // BORRA EL OBJETO DE ESA RUTA (DeleteInstance)
    static void delete(Com.Scope scope, MemorySegment services, String path, String... options) throws IOException {
        Com.check(Com.call(services, 16, Com.Desc.PTR_INT_PTR_PTR, scope.bstr(path), 0, context(scope, options), MemorySegment.NULL),
                "IWbemServices.DeleteInstance " + path);
    }

    // INVOCA UN METODO CON SUS PARAMETROS DE ENTRADA; path ES UN OBJETO O SOLO LA CLASE PARA LOS METODOS ESTATICOS. LA
    // INSTANCIA DE PARAMETROS NACE DE LA FIRMA DEL METODO (GetMethod + SpawnInstance) PARA QUE CADA Put CONOZCA SU TIPO CIM
    static Call invoke(Com.Scope scope, MemorySegment services, String path, String method, Map<String, Object> in, String... options)
            throws IOException {
        MemorySegment context = context(scope, options), params = MemorySegment.NULL;
        if (!in.isEmpty()) {
            int dot = path.indexOf('.');
            MemorySegment klass = scope.track(fetch(scope, services, dot < 0 ? path : path.substring(0, dot), context));
            MemorySegment signature = scope.arena().allocate(ADDRESS);
            Com.check(Com.call(klass, 19, Com.Desc.PTR_INT_PTR_PTR, WinTools.wide(scope.arena(), method), 0, signature, MemorySegment.NULL),
                    "IWbemClassObject.GetMethod " + method);
            MemorySegment inSignature = scope.track(signature.get(ADDRESS, 0));
            if (inSignature.address() == 0) throw new IOException(method + " no admite parámetros de entrada.");
            params = scope.object(inSignature, 15, Com.Desc.INT_PTR, "IWbemClassObject.SpawnInstance", 0);
            for (Map.Entry<String, Object> value: in.entrySet()) put(scope, params, value.getKey(), value.getValue());
        }
        MemorySegment out = scope.arena().allocate(ADDRESS);
        Com.check(Com.call(services, 24, Com.Desc.EXEC_METHOD, scope.bstr(path), scope.bstr(method), 0, context, params, out,
                MemorySegment.NULL), "IWbemServices.ExecMethod " + method);
        MemorySegment result = out.get(ADDRESS, 0);
        if (result.address() == 0) return new Call(0, new Instance("", List.of()));
        try {
            Instance instance = instance(result, 0);
            return new Call(instance.get("ReturnValue") instanceof Long code ? code : 0, instance);
        } finally {
            Com.release(result);
        }
    }

    // SOLO LOS OBJETOS EMBEBIDOS DE UN VALOR DE ARREGLO (PROPIEDADES InstanceArray)
    static List<Instance> instances(Object value) {
        List<Instance> rows = new ArrayList<>();
        if (value instanceof List<?> items) for (Object item: items) if (item instanceof Instance instance) rows.add(instance);
        return rows;
    }

    private static MemorySegment context(Com.Scope scope, String... options) throws IOException {
        if (options.length == 0) return MemorySegment.NULL;
        MemorySegment context = scope.create(CLSID_CONTEXT, IID_CONTEXT);
        for (String option: options) {
            int at = option.indexOf('=');
            String name = at < 0 ? option : option.substring(0, at);
            MemorySegment value = at < 0 ? scope.variant(true) : scope.variant(option.substring(at + 1));
            Com.check(Com.call(context, 8, Com.Desc.SET_VALUE, WinTools.wide(scope.arena(), name), 0, value), "IWbemContext.SetValue " + name);
        }
        return context;
    }

    // RECORRE EL ENUMERADOR SEMISINCRONO HASTA EL PLAZO; CADA OBJETO SE PRESTA AL VISITANTE Y SE LIBERA AL VOLVER
    private static void enumerate(Com.Scope scope, MemorySegment services, String wql, long deadline, MemorySegment context,
                                  Visitor visitor) throws IOException {
        MemorySegment enumerator = scope.object(services, 20, Com.Desc.EXEC_QUERY, "IWbemServices.ExecQuery",
                scope.bstr("WQL"), scope.bstr(wql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, context);
        // EL ENUMERADOR ES OTRO PROXY: SIN SU PROPIA SEGURIDAD Next USARIA LA IMPERSONACION POR DEFECTO (IDENTIFY)
        Com.secure(enumerator);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment slot = arena.allocate(ADDRESS), returned = arena.allocate(JAVA_INT);
            while (true) {
                long remaining = (deadline - System.nanoTime()) / 1_000_000;
                if (remaining <= 0) throw new IOException("Windows agotó el tiempo de la consulta.");
                int hr = Com.call(enumerator, 4, Com.Desc.OBJECT_NEXT, (int) Math.min(remaining, Integer.MAX_VALUE), 1, slot, returned);
                if (hr == WBEM_S_TIMEDOUT) continue;
                Com.check(hr, "IEnumWbemClassObject.Next");
                if (returned.get(JAVA_INT, 0) == 0) return;
                MemorySegment object = slot.get(ADDRESS, 0);
                try {
                    visitor.visit(object);
                } finally {
                    Com.release(object);
                }
            }
        }
    }

    // GetObject POR RUTA; EL LLAMADOR LIBERA EL OBJETO
    private static MemorySegment fetch(Com.Scope scope, MemorySegment services, String path, MemorySegment context) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Com.check(Com.call(services, 6, Com.Desc.GET_OBJECT, scope.bstr(path), 0, context, out, MemorySegment.NULL),
                    "IWbemServices.GetObject " + path);
            MemorySegment object = out.get(ADDRESS, 0);
            if (object.address() == 0) throw new IOException("Windows no devolvió el objeto " + path);
            return object;
        }
    }

    // ESCRIBE UNA PROPIEDAD CON EL VARIANT QUE EXIGE SU TIPO CIM: uint8 VT_UI1, sint8/sint16/char16 VT_I2, 64 BITS COMO
    // TEXTO DECIMAL, EL RESTO DE ENTEROS VT_I4, BOOLEANOS VT_BOOL Y CADENAS VT_BSTR; WMI RECHAZA OTRAS COMBINACIONES
    private static void put(Com.Scope scope, MemorySegment object, String name, Object value) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment probe = arena.allocate(Com.Desc.VARIANT), type = arena.allocate(JAVA_INT), wide = WinTools.wide(arena, name);
            Com.check(Com.call(object, 4, Com.Desc.PROPERTY_GET, wide, 0, probe, type, MemorySegment.NULL), "IWbemClassObject.Get " + name);
            Com.clear(probe);
            int cim = type.get(JAVA_INT, 0) & ~CIM_FLAG_ARRAY;
            MemorySegment variant = switch (value) {
                case String text -> scope.variant(text);
                case Boolean flag -> scope.variant(flag.booleanValue());
                case Number number -> switch (cim) {
                    case CIM_UINT8 -> scope.variant((byte) number.intValue());
                    case CIM_SINT8, CIM_SINT16, CIM_CHAR16 -> scope.variant((short) number.intValue());
                    case CIM_SINT64, CIM_UINT64 -> scope.variant(Long.toString(number.longValue()));
                    default -> scope.variant(number.intValue());
                };
                default -> throw new IllegalArgumentException("Unsupported WMI value " + value.getClass().getSimpleName());
            };
            Com.check(Com.call(object, 5, Com.Desc.PUT, wide, 0, variant, 0), "IWbemClassObject.Put " + name);
        }
    }

    // LOS EMBEBIDOS NO TIENEN RUTA PROPIA; SOLO EL OBJETO RAIZ LEE __RELPATH
    private static Instance instance(MemorySegment object, int depth) throws IOException {
        return new Instance(depth == 0 ? path(object) : "", properties(object, depth));
    }

    private static String path(MemorySegment object) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment variant = arena.allocate(Com.Desc.VARIANT);
            Com.check(Com.call(object, 4, Com.Desc.PROPERTY_GET, WinTools.wide(arena, "__RELPATH"), 0, variant, MemorySegment.NULL,
                    MemorySegment.NULL), "IWbemClassObject.Get __RELPATH");
            try {
                return Com.read(variant) instanceof String text ? text : "";
            } finally {
                Com.clear(variant);
            }
        }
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
                return instance(object, depth + 1);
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
