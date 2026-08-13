package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Lector de registro compartido (advapi32) via FFM, sin lanzar procesos: abre una clave bajo HKCU/HKLM y
 * devuelve un valor tipado (DWORD, cadena o binario crudo), abriendo y cerrando la clave en cada lectura.
 * Es defensivo: ante cualquier fallo devuelve null en vez de lanzar, para que el consumidor degrade con gracia.
 */
@SuppressWarnings("restricted")
public final class Registry {
    private static final Marker IT = MarkerManager.getMarker(Registry.class.getSimpleName());

    /** Raiz HKEY_CURRENT_USER. */
    public static final long HKCU = 0x80000001L;
    /** Raiz HKEY_LOCAL_MACHINE. */
    public static final long HKLM = 0x80000002L;

    private static final int KEY_READ = 0x20019;
    // REG_SZ 1, REG_EXPAND_SZ 2, REG_BINARY 3, REG_DWORD 4
    private static final int REG_SZ = 1, REG_EXPAND_SZ = 2, REG_DWORD = 4;
    // COTA DEFENSIVA DE UN VALOR: LOS BLOBS DE PROXY SON PEQUENOS, ESTO EVITA LEER BASURA SI cbData VIENE ABSURDO
    private static final int MAX_VALUE = 1 << 20;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor REG_OPEN = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor REG_QUERY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor REG_CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle REG_OPEN, REG_QUERY, REG_CLOSE;

    static {
        MethodHandle open = null, query = null, close = null;
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            open = LINKER.downcallHandle(adv.findOrThrow("RegOpenKeyExW"), Desc.REG_OPEN);
            query = LINKER.downcallHandle(adv.findOrThrow("RegQueryValueExW"), Desc.REG_QUERY);
            close = LINKER.downcallHandle(adv.findOrThrow("RegCloseKey"), Desc.REG_CLOSE);
            LOGGER.info(IT, "Native registry bound (advapi32 RegOpenKeyExW/RegQueryValueExW)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native registry unavailable: {}", t.toString());
        }
        REG_OPEN = open;
        REG_QUERY = query;
        REG_CLOSE = close;
    }

    private Registry() {}

    /** Indica si el binding contra advapi32 quedo enlazado. */
    public static boolean available() {
        return REG_OPEN != null && REG_QUERY != null;
    }

    /** Valor DWORD de {@code hive\subkey\value}, o null si no existe / no es REG_DWORD / el binding falta. */
    public static Integer dword(long hive, String subkey, String value) {
        byte[] raw = read(hive, subkey, value, REG_DWORD);
        if (raw == null || raw.length < 4) return null;
        return (raw[0] & 0xFF) | ((raw[1] & 0xFF) << 8) | ((raw[2] & 0xFF) << 16) | ((raw[3] & 0xFF) << 24);
    }

    /** Valor de cadena (REG_SZ/REG_EXPAND_SZ) de {@code hive\subkey\value}, o null si no existe / no es cadena. */
    public static String sz(long hive, String subkey, String value) {
        byte[] raw = read(hive, subkey, value, REG_SZ);
        if (raw == null) return null;
        // UTF-16LE TERMINADA EN NULO: SE CORTA EN EL PRIMER WCHAR CERO
        StringBuilder b = new StringBuilder(raw.length / 2);
        for (int i = 0; i + 1 < raw.length; i += 2) {
            char c = (char) ((raw[i] & 0xFF) | ((raw[i + 1] & 0xFF) << 8));
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }

    /** Valor binario crudo (cualquier tipo) de {@code hive\subkey\value}, o null si no existe / el binding falta. */
    public static byte[] bytes(long hive, String subkey, String value) {
        return read(hive, subkey, value, 0);
    }

    // ===================== HELPERS NATIVOS =====================

    // ABRE LA CLAVE, CONSULTA EL TAMANO, ASIGNA Y LEE. expectType!=0 EXIGE ESE TIPO (REG_SZ ACEPTA EXPAND_SZ)
    private static byte[] read(long hive, String subkey, String value, int expectType) {
        if (REG_OPEN == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hkeyOut = ar.allocate(ADDRESS);
            int rc;
            try {
                rc = (int) REG_OPEN.invokeExact(MemorySegment.ofAddress(hive), wide(ar, subkey), 0, KEY_READ, hkeyOut);
            } catch (Throwable t) {
                return null;
            }
            if (rc != 0) return null;
            MemorySegment hkey = hkeyOut.get(ADDRESS, 0);
            try {
                MemorySegment name = wide(ar, value);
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
                try {
                    int ignored = (int) REG_CLOSE.invokeExact(hkey);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "RegCloseKey failed", t);
                }
            }
        }
    }

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA LPCWSTR DE ENTRADA)
    private static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }
}
