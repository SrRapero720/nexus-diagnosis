package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

// LEE, ENUMERA, ESCRIBE Y BORRA CLAVES DE HKCU/HKLM MEDIANTE ADVAPI32 Y FFM, SIN LANZAR PROCESOS.
// ABRE Y CIERRA LA CLAVE EN CADA OPERACION; LAS LECTURAS DEVUELVEN NULL ANTE FALLOS Y LAS ESCRITURAS LANZAN.
@SuppressWarnings("restricted")
public final class Registry {
    private static final Marker IT = MarkerManager.getMarker(Registry.class.getSimpleName());

    // RAIZ HKEY_CURRENT_USER.
    public static final long HKCU = 0x80000001L;
    // RAIZ HKEY_LOCAL_MACHINE.
    public static final long HKLM = 0x80000002L;
    /** Tipos de valor del registro (winnt.h). */
    public static final int REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_MULTI_SZ = 7, REG_QWORD = 11;

    private static final int KEY_READ = 0x20019, KEY_WRITE = 0x20006, KEY_SET_VALUE = 0x0002;
    private static final int ERROR_FILE_NOT_FOUND = 2, ERROR_MORE_DATA = 234, ERROR_NO_MORE_ITEMS = 259;
    // COTA DEFENSIVA DE UN VALOR: EVITA LEER BASURA SI cbData VIENE ABSURDO
    private static final int MAX_VALUE = 1 << 20;
    // NOMBRES MAXIMOS: 16383 CARACTERES PARA VALORES Y 255 PARA CLAVES (MAS EL NUL)
    private static final int VALUE_NAME_CHARS = 16384, KEY_NAME_CHARS = 256;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor REG_OPEN = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor REG_QUERY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor REG_CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        // RegEnumValueW Y RegEnumKeyExW COMPARTEN FORMA: (HKEY, INDICE, NOMBRE, LONGITUD, RESERVADO, Y 3 SALIDAS)
        public static final FunctionDescriptor REG_ENUM = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS,
                ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor REG_CREATE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT,
                JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor REG_SET = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor REG_DELETE_TREE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle REG_OPEN, REG_QUERY, REG_CLOSE, REG_ENUM_VALUE, REG_ENUM_KEY, REG_CREATE, REG_SET, REG_DELETE_TREE;

    static {
        MethodHandle open = null, query = null, close = null, enumValue = null, enumKey = null, create = null, set = null, delete = null;
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            open = LINKER.downcallHandle(adv.findOrThrow("RegOpenKeyExW"), Desc.REG_OPEN);
            query = LINKER.downcallHandle(adv.findOrThrow("RegQueryValueExW"), Desc.REG_QUERY);
            close = LINKER.downcallHandle(adv.findOrThrow("RegCloseKey"), Desc.REG_CLOSE);
            enumValue = LINKER.downcallHandle(adv.findOrThrow("RegEnumValueW"), Desc.REG_ENUM);
            enumKey = LINKER.downcallHandle(adv.findOrThrow("RegEnumKeyExW"), Desc.REG_ENUM);
            create = LINKER.downcallHandle(adv.findOrThrow("RegCreateKeyExW"), Desc.REG_CREATE);
            set = LINKER.downcallHandle(adv.findOrThrow("RegSetValueExW"), Desc.REG_SET);
            delete = LINKER.downcallHandle(adv.findOrThrow("RegDeleteTreeW"), Desc.REG_DELETE_TREE);
            LOGGER.info(IT, "Native registry bound (advapi32 read, enumerate, write, delete)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native registry unavailable: {}", t.toString());
        }
        REG_OPEN = open;
        REG_QUERY = query;
        REG_CLOSE = close;
        REG_ENUM_VALUE = enumValue;
        REG_ENUM_KEY = enumKey;
        REG_CREATE = create;
        REG_SET = set;
        REG_DELETE_TREE = delete;
    }

    private Registry() {}

    /** Valor crudo de una clave: nombre, tipo REG_* y bytes tal como los guarda Windows. */
    public record Value(String name, int type, byte[] data) {
        /** Cadenas de REG_SZ, REG_EXPAND_SZ (sin expandir) o REG_MULTI_SZ; null para otros tipos. */
        public List<String> strings() {
            if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_MULTI_SZ) return null;
            String text = new String(data, 0, data.length & ~1, StandardCharsets.UTF_16LE);
            List<String> out = new ArrayList<>();
            int start = 0;
            for (int i = 0; i <= text.length(); i++) {
                if (i < text.length() && text.charAt(i) != '\0') continue;
                // REG_MULTI_SZ TERMINA CON UNA CADENA VACIA; UN REG_SZ SOLO TIENE LA PRIMERA
                if (i == start && (type == REG_MULTI_SZ || !out.isEmpty())) break;
                out.add(text.substring(start, i));
                if (type != REG_MULTI_SZ) break;
                start = i + 1;
            }
            return out;
        }

        /** Número de REG_DWORD o REG_QWORD, sin signo (QWORD mayor que Long.MAX_VALUE queda negativo); null para otros tipos. */
        public Long number() {
            if (type == REG_DWORD && data.length >= 4) return Integer.toUnsignedLong(ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getInt());
            if (type == REG_QWORD && data.length >= 8) return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getLong();
            return null;
        }
    }

    // INDICA SI EL ENLACE NATIVO CONTRA ADVAPI32 QUEDO ENLAZADO.
    public static boolean available() {
        return REG_OPEN != null && REG_QUERY != null;
    }

    // LEE EL DWORD DE LA RUTA INDICADA; DEVUELVE NULL SI NO EXISTE, NO ES REG_DWORD O FALTA EL ENLACE NATIVO.
    public static Integer dword(long hive, String subkey, String value) {
        byte[] raw = read(hive, subkey, value, REG_DWORD);
        if (raw == null || raw.length < 4) return null;
        return (raw[0] & 0xFF) | ((raw[1] & 0xFF) << 8) | ((raw[2] & 0xFF) << 16) | ((raw[3] & 0xFF) << 24);
    }

    // LEE LA CADENA REG_SZ/REG_EXPAND_SZ DE LA RUTA INDICADA; DEVUELVE NULL SI NO EXISTE O NO ES CADENA.
    public static String sz(long hive, String subkey, String value) {
        byte[] raw = read(hive, subkey, value, REG_SZ);
        return raw == null ? null : new Value(value, REG_SZ, raw).strings().getFirst();
    }

    // LEE LOS BYTES CRUDOS DE CUALQUIER TIPO EN LA RUTA INDICADA; DEVUELVE NULL SI NO EXISTE O FALTA EL ENLACE.
    public static byte[] bytes(long hive, String subkey, String value) {
        return read(hive, subkey, value, 0);
    }

    /** Valores de la clave en el orden de enumeración de Windows, o null si la clave no puede abrirse. */
    public static List<Value> values(long hive, String path) {
        if (REG_ENUM_VALUE == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hkey = open(ar, hive, path, KEY_READ);
            if (hkey == null) return null;
            try {
                List<Value> out = new ArrayList<>();
                MemorySegment name = ar.allocate(VALUE_NAME_CHARS * 2L), length = ar.allocate(JAVA_INT),
                        type = ar.allocate(JAVA_INT), size = ar.allocate(JAVA_INT);
                int capacity = 4096;
                MemorySegment data = ar.allocate(capacity);
                for (int index = 0; ; ) {
                    length.set(JAVA_INT, 0, VALUE_NAME_CHARS);
                    size.set(JAVA_INT, 0, capacity);
                    int rc = (int) REG_ENUM_VALUE.invokeExact(hkey, index, name, length, MemorySegment.NULL, type, data, size);
                    if (rc == ERROR_NO_MORE_ITEMS) return out;
                    // EL BUFFER SE AGRANDA AL TAMANO PEDIDO Y SE REPITE EL MISMO INDICE
                    if (rc == ERROR_MORE_DATA && size.get(JAVA_INT, 0) > capacity && size.get(JAVA_INT, 0) <= MAX_VALUE) {
                        capacity = size.get(JAVA_INT, 0);
                        data = ar.allocate(capacity);
                        continue;
                    }
                    if (rc != 0) return null;
                    byte[] bytes = new byte[size.get(JAVA_INT, 0)];
                    MemorySegment.copy(data, JAVA_BYTE, 0, bytes, 0, bytes.length);
                    out.add(new Value(chars(name, length.get(JAVA_INT, 0)), type.get(JAVA_INT, 0), bytes));
                    index++;
                }
            } finally {
                close(hkey);
            }
        } catch (Throwable t) {
            LOGGER.debug(IT, "RegEnumValueW failed for {}", path, t);
            return null;
        }
    }

    /** Subclaves en el orden de enumeración de Windows, o null si la clave no puede abrirse. */
    public static List<String> keys(long hive, String path) {
        if (REG_ENUM_KEY == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hkey = open(ar, hive, path, KEY_READ);
            if (hkey == null) return null;
            try {
                List<String> out = new ArrayList<>();
                MemorySegment name = ar.allocate(KEY_NAME_CHARS * 2L), length = ar.allocate(JAVA_INT);
                for (int index = 0; ; index++) {
                    length.set(JAVA_INT, 0, KEY_NAME_CHARS);
                    int rc = (int) REG_ENUM_KEY.invokeExact(hkey, index, name, length, MemorySegment.NULL, MemorySegment.NULL,
                            MemorySegment.NULL, MemorySegment.NULL);
                    if (rc == ERROR_NO_MORE_ITEMS) return out;
                    if (rc != 0) return null;
                    out.add(chars(name, length.get(JAVA_INT, 0)));
                }
            } finally {
                close(hkey);
            }
        } catch (Throwable t) {
            LOGGER.debug(IT, "RegEnumKeyExW failed for {}", path, t);
            return null;
        }
    }

    /** Escribe un valor en una clave existente con el tipo y los bytes indicados. */
    public static void write(long hive, String path, String name, int type, byte[] data) throws IOException {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hkey = open(ar, hive, path, KEY_SET_VALUE);
            if (hkey == null) throw new IOException("No se pudo abrir " + path + " para escritura.");
            try {
                set(ar, hkey, path, name, type, data);
            } finally {
                close(hkey);
            }
        }
    }

    /** Crea la clave si falta y escribe un REG_SZ. */
    public static void put(long hive, String path, String name, String value) throws IOException {
        put(hive, path, name, REG_SZ, (value + '\0').getBytes(StandardCharsets.UTF_16LE));
    }

    /** Crea la clave si falta y escribe un REG_DWORD. */
    public static void put(long hive, String path, String name, int value) throws IOException {
        put(hive, path, name, REG_DWORD, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array());
    }

    /** Borra la clave con todas sus subclaves y valores; una clave inexistente no es un error. */
    public static void delete(long hive, String path) throws IOException {
        if (REG_DELETE_TREE == null) throw new IOException("El registro de Windows no está disponible.");
        try (Arena ar = Arena.ofConfined()) {
            int rc = (int) REG_DELETE_TREE.invokeExact(MemorySegment.ofAddress(hive), WinTools.wide(ar, path));
            if (rc != 0 && rc != ERROR_FILE_NOT_FOUND) throw new IOException("Windows no pudo borrar " + path + " (código " + rc + ").");
        } catch (IOException e) {
            throw e;
        } catch (Throwable t) {
            throw new IOException("RegDeleteTreeW failed", t);
        }
    }

    // ===================== HELPERS NATIVOS =====================

    private static void put(long hive, String path, String name, int type, byte[] data) throws IOException {
        if (REG_CREATE == null) throw new IOException("El registro de Windows no está disponible.");
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment out = ar.allocate(ADDRESS);
            int rc;
            try {
                rc = (int) REG_CREATE.invokeExact(MemorySegment.ofAddress(hive), WinTools.wide(ar, path), 0, MemorySegment.NULL, 0,
                        KEY_WRITE, MemorySegment.NULL, out, MemorySegment.NULL);
            } catch (Throwable t) {
                throw new IOException("RegCreateKeyExW failed", t);
            }
            if (rc != 0) throw new IOException("Windows no pudo crear " + path + " (código " + rc + ").");
            MemorySegment hkey = out.get(ADDRESS, 0);
            try {
                set(ar, hkey, path, name, type, data);
            } finally {
                close(hkey);
            }
        }
    }

    private static void set(Arena ar, MemorySegment hkey, String path, String name, int type, byte[] data) throws IOException {
        MemorySegment bytes = ar.allocate(Math.max(1, data.length));
        MemorySegment.copy(data, 0, bytes, JAVA_BYTE, 0, data.length);
        int rc;
        try {
            rc = (int) REG_SET.invokeExact(hkey, WinTools.wide(ar, name), 0, type, bytes, data.length);
        } catch (Throwable t) {
            throw new IOException("RegSetValueExW failed", t);
        }
        if (rc != 0) throw new IOException("Windows no pudo escribir " + path + '\\' + name + " (código " + rc + ").");
    }

    // ABRE LA CLAVE CON EL ACCESO PEDIDO; null SI NO EXISTE, SE DENIEGA O FALTA EL ENLACE
    private static MemorySegment open(Arena ar, long hive, String path, int access) {
        if (REG_OPEN == null) return null;
        MemorySegment out = ar.allocate(ADDRESS);
        try {
            int rc = (int) REG_OPEN.invokeExact(MemorySegment.ofAddress(hive), WinTools.wide(ar, path), 0, access, out);
            return rc == 0 ? out.get(ADDRESS, 0) : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static void close(MemorySegment hkey) {
        try {
            int ignored = (int) REG_CLOSE.invokeExact(hkey);
        } catch (Throwable t) {
            LOGGER.debug(IT, "RegCloseKey failed", t);
        }
    }

    private static String chars(MemorySegment buffer, int count) {
        char[] chars = new char[count];
        MemorySegment.copy(buffer, JAVA_CHAR, 0, chars, 0, count);
        return new String(chars);
    }

    // ABRE LA CLAVE, CONSULTA EL TAMANO, ASIGNA Y LEE. expectType!=0 EXIGE ESE TIPO (REG_SZ ACEPTA EXPAND_SZ)
    private static byte[] read(long hive, String subkey, String value, int expectType) {
        if (REG_OPEN == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hkey = open(ar, hive, subkey, KEY_READ);
            if (hkey == null) return null;
            try {
                MemorySegment name = WinTools.wide(ar, value);
                MemorySegment typeOut = ar.allocate(JAVA_INT);
                MemorySegment cbOut = ar.allocate(JAVA_INT);
                // PRIMERA LLAMADA CON data=NULL: cbData RECIBE EL TAMANO NECESARIO
                int q1 = (int) REG_QUERY.invokeExact(hkey, name, MemorySegment.NULL, typeOut, MemorySegment.NULL, cbOut);
                if (q1 != 0) return null;
                int type = typeOut.get(JAVA_INT, 0);
                if (expectType == REG_SZ && type != REG_SZ && type != REG_EXPAND_SZ) return null;
                if (expectType == REG_DWORD && type != REG_DWORD) return null;
                int cb = cbOut.get(JAVA_INT, 0);
                if (cb <= 0 || cb > MAX_VALUE) return cb == 0 ? new byte[0] : null;
                MemorySegment data = ar.allocate(cb);
                int q2 = (int) REG_QUERY.invokeExact(hkey, name, MemorySegment.NULL, typeOut, data, cbOut);
                if (q2 != 0) return null;
                int got = cbOut.get(JAVA_INT, 0);
                byte[] out = new byte[Math.min(got, cb)];
                MemorySegment.copy(data, JAVA_BYTE, 0, out, 0, out.length);
                return out;
            } catch (Throwable t) {
                LOGGER.debug(IT, "RegQueryValueExW failed for {}\\{}", subkey, value, t);
                return null;
            } finally {
                close(hkey);
            }
        }
    }
}
