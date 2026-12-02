package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/** Fallo de una API Win32 con su código y el texto que Windows da para él en el idioma del usuario. */
@SuppressWarnings("restricted")
public final class Win32Exception extends IOException {
    private static final Marker IT = MarkerManager.getMarker(Win32Exception.class.getSimpleName());
    // FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS. UN HRESULT FACILITY_WIN32 SE REDUCE A SU CODIGO
    private static final int FROM_SYSTEM = 0x1000, IGNORE_INSERTS = 0x200, TEXT_CHARS = 512;

    /** Descriptores FFM puros. Leerlos no carga DLL. */
    public static final class Desc {
        // FormatMessageW(DWORD flags, LPCVOID source, DWORD id, DWORD lang, LPWSTR buffer, DWORD size, va_list args)
        public static final FunctionDescriptor FORMAT = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                JAVA_INT, ADDRESS);

        private Desc() {}
    }

    private static final MethodHandle FORMAT;

    static {
        MethodHandle format = null;
        try {
            format = Linker.nativeLinker().downcallHandle(SymbolLookup.libraryLookup("kernel32.dll", Arena.global())
                    .findOrThrow("FormatMessageW"), Desc.FORMAT);
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native FormatMessageW unavailable", t);
        }
        FORMAT = format;
    }

    private final String operation;
    private final int code;

    /** Crea el fallo de la operación nativa con el código que devolvió y el texto de sistema de ese código. */
    public Win32Exception(String operation, int code) {
        this(operation, code, text(code));
    }

    /** Crea el fallo con un texto propio, para códigos que no describe el sistema (RAS, WLAN). */
    public Win32Exception(String operation, int code, String message) {
        super(message);
        this.operation = operation;
        this.code = code;
    }

    /** Código Win32 o HRESULT que devolvió Windows. */
    public int code() {
        return this.code;
    }

    /** Nombre de la función nativa que falló. */
    public String operation() {
        return this.operation;
    }

    /** Texto de sistema del código en el idioma del usuario y el código entre paréntesis. Sin texto, solo el código. */
    public static String text(int code) {
        final String number = code < 0 || code > 0xFFFF ? String.format("0x%08X", code) : Integer.toString(code);
        if (FORMAT == null) return "Windows devolvió el código " + number + '.';
        final int id = (code & 0xFFFF0000) == 0x80070000 ? code & 0xFFFF : code;
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment buffer = arena.allocate(TEXT_CHARS * 2L);
            final int length = (int) FORMAT.invokeExact(FROM_SYSTEM | IGNORE_INSERTS, MemorySegment.NULL, id, 0, buffer, TEXT_CHARS,
                    MemorySegment.NULL);
            if (length <= 0) return "Windows devolvió el código " + number + '.';
            final String message = buffer.getString(0, StandardCharsets.UTF_16LE).strip();
            return message + " (código " + number + ')';
        } catch (Throwable t) {
            return "Windows devolvió el código " + number + '.';
        }
    }
}
