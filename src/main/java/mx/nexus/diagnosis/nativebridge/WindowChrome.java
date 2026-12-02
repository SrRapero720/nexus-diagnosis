package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/** Localiza la ventana por título y aplica la barra oscura con DWM y FFM, conservando la decoración predeterminada si falla. */
public final class WindowChrome {
    private static final Marker IT = MarkerManager.getMarker(WindowChrome.class.getSimpleName());

    /** Descriptores FFM puros que ForeignFeature lee sin cargar la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor FIND_WINDOW =
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        public static final FunctionDescriptor DWM_SET =
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT);

        private Desc() {}
    }

    // DWMWA_USE_IMMERSIVE_DARK_MODE: 20 EN WIN10 2004+, 19 EN 1809-1909
    private static final int DARK_MODE = 20;
    private static final int DARK_MODE_OLD = 19;

    private static final MethodHandle FIND_WINDOW = bind("user32", "FindWindowW", Desc.FIND_WINDOW);
    private static final MethodHandle DWM_SET = bind("dwmapi", "DwmSetWindowAttribute", Desc.DWM_SET);

    private WindowChrome() {}

    // CADA FUNCION SE ENLAZA POR SEPARADO; SI FALTA, LA VENTANA CONSERVA SU BARRA PREDETERMINADA
    private static MethodHandle bind(String library, String symbol, FunctionDescriptor descriptor) {
        try {
            MemorySegment addr = SymbolLookup.libraryLookup(library, Arena.global()).find(symbol).orElseThrow();
            return Linker.nativeLinker().downcallHandle(addr, descriptor);
        } catch (Throwable t) {
            LOGGER.debug(IT, "Cannot bind {}!{}", library, symbol, t);
            return null;
        }
    }

    /** Aplica la barra de título oscura a la ventana con ese título, devuelve false si no se pudo. */
    public static boolean applyDark(String title) {
        if (FIND_WINDOW == null || DWM_SET == null) return false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment hwnd = (MemorySegment) FIND_WINDOW.invoke(MemorySegment.NULL, WinTools.wide(arena, title));
            if (hwnd.address() == 0) return false;

            MemorySegment on = arena.allocate(ValueLayout.JAVA_INT);
            on.set(ValueLayout.JAVA_INT, 0, 1);
            int hr = (int) DWM_SET.invoke(hwnd, DARK_MODE, on, 4);
            if (hr != 0) hr = (int) DWM_SET.invoke(hwnd, DARK_MODE_OLD, on, 4);
            LOGGER.info(IT, "Dark title bar applied (hr={})", hr);
            return hr == 0;
        } catch (Throwable t) {
            LOGGER.debug(IT, "Dark title bar unavailable", t);
            return false;
        }
    }

}
