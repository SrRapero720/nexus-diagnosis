package mx.nexus.diagnosis.nativebridge;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import static java.lang.foreign.ValueLayout.*;

/** Convierte cadenas Java a UTF-16 nativo, lee cadenas Win32 UTF-16 o ANSI y resuelve cadenas MUI para los enlaces FFM. */
@SuppressWarnings("restricted")
public final class WinTools {
    // TOPE DE BYTES REINTERPRETADOS Y DE CARACTERES BARRIDOS EN UNA CADENA ANCHA
    private static final long WIDE_BYTES = 1024, WIDE_CHARS = 512;
    // TOPE PARA UNA CADENA ANSI (AdapterName = GUID CON LLAVES, MUY POR DEBAJO DE 128)
    private static final long ANSI_BYTES = 128;

    // TOPE DE UNA CADENA MUI RESUELTA (ETIQUETAS DE CONTROLADOR, MUY POR DEBAJO)
    private static final int INDIRECT_CHARS = 1024;

    private static volatile String module;

    /** Descriptores FFM puros que ForeignFeature lee sin cargar la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor INDIRECT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS);

        private Desc() {}
    }

    private WinTools() {}

    /** Texto de una cadena indirecta "@archivo,-id" (recurso MUI) vía SHLoadIndirectString; cualquier otro texto o un fallo devuelve el original. */
    public static String indirect(String text) {
        if (text == null || !text.startsWith("@")) return text;
        try (Arena arena = Arena.ofConfined()) {
            MethodHandle load = Linker.nativeLinker().downcallHandle(SymbolLookup.libraryLookup("shlwapi.dll", arena)
                    .findOrThrow("SHLoadIndirectString"), Desc.INDIRECT);
            MemorySegment out = arena.allocate(INDIRECT_CHARS * 2L);
            if ((int) load.invokeExact(wide(arena, text), out, INDIRECT_CHARS, MemorySegment.NULL) < 0) return text;
            StringBuilder value = new StringBuilder();
            for (long i = 0; i < INDIRECT_CHARS; i++) {
                char c = (char) (out.get(JAVA_SHORT, i * 2) & 0xFFFF);
                if (c == 0) break;
                value.append(c);
            }
            return value.toString();
        } catch (Throwable failure) {
            return text;
        }
    }

    /** Ruta del ejecutable en curso según GetModuleFileNameW, o null si no puede resolverse; no depende de log4j. */
    public static String moduleFileName() {
        String cached = module;
        if (cached != null) return cached;
        try (Arena arena = Arena.ofConfined()) {
            MethodHandle file = Linker.nativeLinker().downcallHandle(SymbolLookup.libraryLookup("kernel32.dll", arena)
                    .findOrThrow("GetModuleFileNameW"), Elevate.Desc.MOD_FILE);
            MemorySegment buffer = arena.allocate(32768L * 2);
            int length = (int) file.invokeExact(MemorySegment.NULL, buffer, 32768);
            if (length <= 0) return null;
            StringBuilder path = new StringBuilder(length);
            for (int i = 0; i < length; i++) path.append((char) (buffer.get(JAVA_SHORT, (long) i * 2) & 0xFFFF));
            return module = path.toString();
        } catch (Throwable failure) {
            return null;
        }
    }

    /**
     * Proceso hijo de un ejecutable del sistema con entorno mínimo construido desde carpetas conocidas.
     * La aplicación corre elevada sin UAC, así que nunca hereda COR_PROFILER, PATH ni rutas del usuario.
     */
    public static ProcessBuilder process(String... command) {
        File system = UserFolders.system();
        if (system == null) throw new IllegalStateException("Windows System32 folder is unavailable");
        String system32 = system.getPath(), windows = system.getParent();
        ProcessBuilder builder = new ProcessBuilder(command);
        Map<String, String> environment = builder.environment();
        environment.clear();
        environment.put("SystemRoot", windows);
        environment.put("windir", windows);
        environment.put("SystemDrive", windows.substring(0, 2));
        environment.put("ComSpec", system32 + "\\cmd.exe");
        environment.put("PATH", system32 + ';' + windows + ';' + system32 + "\\Wbem");
        environment.put("PATHEXT", ".COM;.EXE;.BAT;.CMD");
        environment.put("TEMP", windows + "\\Temp");
        environment.put("TMP", windows + "\\Temp");
        environment.put("PROCESSOR_ARCHITECTURE", "AMD64");
        return builder;
    }

    /** Crea una cadena UTF-16 terminada en nulo en el arena (para LPCWSTR de entrada). */
    public static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    /** Lee la cadena UTF-16 terminada en nulo apuntada por ptr (LPWSTR) con recorrido acotado. */
    public static String wstr(MemorySegment ptr) {
        if (ptr == null || ptr.address() == 0) return "";
        MemorySegment s = ptr.reinterpret(WIDE_BYTES);
        StringBuilder b = new StringBuilder(64);
        for (long i = 0; i < WIDE_CHARS; i++) {
            char c = (char) (s.get(JAVA_SHORT_UNALIGNED, i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }

    /** Igual que {@link #wstr(MemorySegment)} desde una dirección cruda. */
    public static String wstr(long ptr) {
        return wstr(MemorySegment.ofAddress(ptr));
    }

    /** Crea el GUID binario de 16 bytes desde su texto con o sin llaves. */
    public static MemorySegment guid(Arena ar, String text) {
        UUID uuid = UUID.fromString(text.replace("{", "").replace("}", ""));
        long high = uuid.getMostSignificantBits(), low = uuid.getLeastSignificantBits();
        MemorySegment seg = ar.allocate(16, 4);
        seg.set(JAVA_INT, 0, (int) (high >>> 32));
        seg.set(JAVA_SHORT, 4, (short) (high >>> 16));
        seg.set(JAVA_SHORT, 6, (short) high);
        for (int i = 0; i < 8; i++) seg.set(JAVA_BYTE, 8 + i, (byte) (low >>> (56 - 8 * i)));
        return seg;
    }

    /** Devuelve el texto {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} del GUID binario en seg desde off. */
    public static String guid(MemorySegment seg, long off) {
        long high = (Integer.toUnsignedLong(seg.get(JAVA_INT_UNALIGNED, off)) << 32)
                | (Short.toUnsignedLong(seg.get(JAVA_SHORT_UNALIGNED, off + 4)) << 16)
                | Short.toUnsignedLong(seg.get(JAVA_SHORT_UNALIGNED, off + 6));
        long low = 0;
        for (int i = 0; i < 8; i++) low = low << 8 | (seg.get(JAVA_BYTE, off + 8 + i) & 0xFF);
        return '{' + new UUID(high, low).toString().toUpperCase(Locale.ROOT) + '}';
    }

    /** Lee la cadena ANSI terminada en nulo apuntada por ptr (PCHAR). */
    public static String astr(long ptr) {
        if (ptr == 0) return "";
        MemorySegment s = MemorySegment.ofAddress(ptr).reinterpret(ANSI_BYTES);
        StringBuilder b = new StringBuilder(40);
        for (long i = 0; i < ANSI_BYTES; i++) {
            int c = s.get(JAVA_BYTE, i) & 0xFF;
            if (c == 0) break;
            b.append((char) c);
        }
        return b.toString();
    }
}
