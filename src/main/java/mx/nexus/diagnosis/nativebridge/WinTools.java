package mx.nexus.diagnosis.nativebridge;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.Map;

import static java.lang.foreign.ValueLayout.*;

// CONVIERTE CADENAS JAVA A UTF-16 NATIVO Y LEE CADENAS WIN32 UTF-16 O ANSI PARA LOS ENLACES FFM.
// LAS LECTURAS ACOTAN EL RECORRIDO Y ADMITEN PUNTEROS DESALINEADOS.
@SuppressWarnings("restricted")
public final class WinTools {
    // TOPE DE BYTES REINTERPRETADOS Y DE CARACTERES BARRIDOS EN UNA CADENA ANCHA
    private static final long WIDE_BYTES = 1024, WIDE_CHARS = 512;
    // TOPE PARA UNA CADENA ANSI (AdapterName = GUID CON LLAVES, MUY POR DEBAJO DE 128)
    private static final long ANSI_BYTES = 128;

    private static volatile String module;

    private WinTools() {}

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
     * La aplicación corre elevada sin UAC, así que nunca hereda COR_PROFILER, PSModulePath, PATH ni rutas del usuario.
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
        environment.put("PATH", system32 + ';' + windows + ';' + system32 + "\\Wbem;" + system32 + "\\WindowsPowerShell\\v1.0");
        environment.put("PATHEXT", ".COM;.EXE;.BAT;.CMD");
        environment.put("TEMP", windows + "\\Temp");
        environment.put("TMP", windows + "\\Temp");
        environment.put("PSModulePath", system32 + "\\WindowsPowerShell\\v1.0\\Modules");
        environment.put("PROCESSOR_ARCHITECTURE", "AMD64");
        return builder;
    }

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA LPCWSTR DE ENTRADA)
    public static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    // CADENA UTF-16 NULL-TERMINADA APUNTADA POR ptr (LPWSTR), ACOTADA DEFENSIVAMENTE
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

    // IGUAL QUE wstr(MemorySegment) A PARTIR DE UNA DIRECCION CRUDA (PWCHAR DEVUELTA POR VALOR)
    public static String wstr(long ptr) {
        return wstr(MemorySegment.ofAddress(ptr));
    }

    // CADENA ANSI NULL-TERMINADA APUNTADA POR ptr (PCHAR); AdapterName ES EL GUID CON LLAVES QUE validGuid EXIGE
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
