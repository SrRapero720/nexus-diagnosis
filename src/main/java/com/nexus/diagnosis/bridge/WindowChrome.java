package com.nexus.diagnosis.bridge;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Tinte oscuro de la barra de titulo del SO via DWM (FFM puro). Localiza el HWND por titulo con
 * {@code FindWindowW} y activa {@code DWMWA_USE_IMMERSIVE_DARK_MODE}. Si algo falla, la ventana conserva
 * su decoracion por defecto: nunca tumba la UI.
 */
public final class WindowChrome {
    private static final Marker IT = MarkerManager.getMarker(WindowChrome.class.getSimpleName());

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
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

    private static final MethodHandle FIND_WINDOW = bindFindWindow();
    private static final MethodHandle DWM_SET = bindDwmSet();

    private WindowChrome() {}

    private static MethodHandle bindFindWindow() {
        try {
            MemorySegment addr = SymbolLookup.libraryLookup("user32", Arena.global()).find("FindWindowW").orElseThrow();
            return Linker.nativeLinker().downcallHandle(addr, Desc.FIND_WINDOW);
        } catch (Throwable t) {
            LOGGER.debug(IT, "Cannot bind user32!FindWindowW", t);
            return null;
        }
    }

    private static MethodHandle bindDwmSet() {
        try {
            MemorySegment addr = SymbolLookup.libraryLookup("dwmapi", Arena.global()).find("DwmSetWindowAttribute").orElseThrow();
            return Linker.nativeLinker().downcallHandle(addr, Desc.DWM_SET);
        } catch (Throwable t) {
            LOGGER.debug(IT, "Cannot bind dwmapi!DwmSetWindowAttribute", t);
            return null;
        }
    }

    public static boolean applyDark(String title) {
        if (FIND_WINDOW == null || DWM_SET == null) return false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment hwnd = (MemorySegment) FIND_WINDOW.invoke(MemorySegment.NULL, wide(arena, title));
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

    // CADENA UTF-16LE TERMINADA EN NULO (LPCWSTR); allocate PONE A CERO LOS 2 BYTES FINALES
    private static MemorySegment wide(Arena arena, String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_16LE);
        MemorySegment seg = arena.allocate(bytes.length + 2L);
        MemorySegment.copy(bytes, 0, seg, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return seg;
    }
}
