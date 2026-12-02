package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/** Escribe el proxy WinINet del usuario con InternetSetOptionW y avisa a los procesos vivos para que lo relean. */
@SuppressWarnings("restricted")
public final class WinInet {
    private static final Marker IT = MarkerManager.getMarker(WinInet.class.getSimpleName());
    // wininet.h DEL SDK 10.0.26100: OPCIONES GLOBALES, IDENTIFICADORES POR CONEXION Y BANDERAS DE TIPO DE PROXY
    private static final int OPTION_REFRESH = 37, OPTION_SETTINGS_CHANGED = 39, OPTION_PER_CONNECTION = 75;
    private static final int PER_CONN_FLAGS = 1, PER_CONN_PROXY_SERVER = 2, PER_CONN_PROXY_BYPASS = 3, PER_CONN_AUTOCONFIG_URL = 4;
    /** Banderas PROXY_TYPE_* de INTERNET_PER_CONN_FLAGS. */
    public static final int DIRECT = 0x1, PROXY = 0x2, AUTO_PROXY_URL = 0x4, AUTO_DETECT = 0x8;
    // INTERNET_PER_CONN_OPTION_LISTW x64 (32): dwSize@0, pszConnection@8, dwOptionCount@16, dwOptionError@20, pOptions@24.
    // INTERNET_PER_CONN_OPTIONW x64 (16): dwOption@0, Value (DWORD O LPWSTR)@8
    static final long LIST_SIZE = 32, OFF_L_CONNECTION = 8, OFF_L_COUNT = 16, OFF_L_ERROR = 20, OFF_L_OPTIONS = 24;
    static final long OPTION_SIZE = 16, OFF_O_VALUE = 8;

    /** Descriptores FFM puros. Leerlos no carga DLL. */
    public static final class Desc {
        // BOOL InternetSetOptionW(HINTERNET, DWORD, LPVOID, DWORD) CON GetLastError CAPTURADO
        public static final FunctionDescriptor SET_OPTION = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MethodHandle SET_OPTION;

    static {
        MethodHandle set = null;
        try {
            set = Linker.nativeLinker().downcallHandle(SymbolLookup.libraryLookup("wininet.dll", Arena.global())
                    .findOrThrow("InternetSetOptionW"), Desc.SET_OPTION, Desc.CAPTURE);
            LOGGER.info(IT, "Native wininet bound (InternetSetOptionW)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native wininet unavailable", t);
        }
        SET_OPTION = set;
    }

    private WinInet() {}

    /** Indica si InternetSetOptionW quedó enlazada. */
    public static boolean available() {
        return SET_OPTION != null;
    }

    /**
     * Fija el proxy de la conexión LAN del usuario: flags con PROXY_TYPE_*, y el servidor con su lista de excepciones y la
     * URL del PAC solo cuando no son null (los demás valores guardados se conservan). Devuelve 0 o el código Win32.
     */
    public static int proxy(int flags, String server, String bypass, String pacUrl) {
        if (SET_OPTION == null) return -1;
        try (Arena arena = Arena.ofConfined()) {
            int count = 1 + (server == null ? 0 : 2) + (pacUrl == null ? 0 : 1);
            MemorySegment options = arena.allocate(OPTION_SIZE * count, 8), list = arena.allocate(LIST_SIZE, 8);
            options.set(JAVA_INT, 0, PER_CONN_FLAGS);
            options.set(JAVA_INT, OFF_O_VALUE, flags);
            long at = OPTION_SIZE;
            if (server != null) {
                options.set(JAVA_INT, at, PER_CONN_PROXY_SERVER);
                options.set(ADDRESS, at + OFF_O_VALUE, WinTools.wide(arena, server));
                options.set(JAVA_INT, at + OPTION_SIZE, PER_CONN_PROXY_BYPASS);
                options.set(ADDRESS, at + OPTION_SIZE + OFF_O_VALUE, WinTools.wide(arena, bypass == null ? "" : bypass));
                at += 2 * OPTION_SIZE;
            }
            if (pacUrl != null) {
                options.set(JAVA_INT, at, PER_CONN_AUTOCONFIG_URL);
                options.set(ADDRESS, at + OFF_O_VALUE, WinTools.wide(arena, pacUrl));
            }
            // pszConnection NULL ES LA CONEXION LAN. LAS CONEXIONES RAS TIENEN SU PROPIO JUEGO DE OPCIONES
            list.set(JAVA_INT, 0, (int) LIST_SIZE);
            list.set(ADDRESS, OFF_L_CONNECTION, MemorySegment.NULL);
            list.set(JAVA_INT, OFF_L_COUNT, count);
            list.set(ADDRESS, OFF_L_OPTIONS, options);
            int rc = set(arena, OPTION_PER_CONNECTION, list, (int) LIST_SIZE);
            if (rc != 0) {
                LOGGER.warn(IT, "INTERNET_OPTION_PER_CONNECTION_OPTION failed: {} (option {})", rc, list.get(JAVA_INT, OFF_L_ERROR));
                return rc;
            }
            // SIN ESTOS AVISOS LOS PROCESOS QUE YA CARGARON WININET SIGUEN CON EL PROXY ANTERIOR
            rc = set(arena, OPTION_SETTINGS_CHANGED, MemorySegment.NULL, 0);
            if (rc == 0) rc = set(arena, OPTION_REFRESH, MemorySegment.NULL, 0);
            return rc;
        } catch (Throwable t) {
            LOGGER.warn(IT, "InternetSetOptionW failed", t);
            return -1;
        }
    }

    // InternetSetOptionW GLOBAL (HINTERNET NULL). 0 SI DEVUELVE TRUE, SI NO EL GetLastError DE LA MISMA LLAMADA
    private static int set(Arena arena, int option, MemorySegment buffer, int length) throws Throwable {
        MemorySegment capture = arena.allocate(CAP_LAYOUT);
        int ok = (int) SET_OPTION.invokeExact(capture, MemorySegment.NULL, option, buffer, length);
        int error = ok != 0 ? 0 : (int) LAST_ERROR.get(capture, 0L);
        return ok != 0 ? 0 : error == 0 ? -1 : error;
    }
}
