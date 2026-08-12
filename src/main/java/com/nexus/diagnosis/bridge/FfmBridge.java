package com.nexus.diagnosis.bridge;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Puente FFM contra el shim nativo propio, via primaria para los bindings de Windows.
 * Los descriptores son constantes alcanzables en build time; solo el enlace del simbolo ocurre en runtime.
 */
@SuppressWarnings("restricted")
public final class FfmBridge {
    public static final String LIBRARY = "nexus_shim";

    private static final String SUM_SYMBOL = "nexus_sum";
    private static final Linker LINKER = Linker.nativeLinker();
    private static final FunctionDescriptor SUM_DESCRIPTOR = FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT);
    private static final MethodHandle SUM_HANDLE;

    static {
        MethodHandle handle = null;
        try {
            // LoadLibrary NO MIRA java.library.path: SE RESUELVE A RUTA ABSOLUTA ANTES DE CAER AL CARGADOR DEL SISTEMA
            SymbolLookup lookup = null;
            String fileName = System.mapLibraryName(LIBRARY);
            for (String entry: System.getProperty("java.library.path", "").split(File.pathSeparator)) {
                if (entry.isBlank()) continue;
                Path candidate = Path.of(entry.trim(), fileName);
                if (Files.isRegularFile(candidate)) {
                    lookup = SymbolLookup.libraryLookup(candidate.toAbsolutePath(), Arena.global());
                    break;
                }
            }
            if (lookup == null) lookup = SymbolLookup.libraryLookup(LIBRARY, Arena.global());

            handle = LINKER.downcallHandle(lookup.findOrThrow(SUM_SYMBOL), SUM_DESCRIPTOR);
            LOGGER.info("FFM bridge bound to {} ({})", LIBRARY, SUM_SYMBOL);
        } catch (Throwable t) {
            LOGGER.warn("FFM bridge unavailable, {} not loaded: {}", LIBRARY, t.toString());
        }
        SUM_HANDLE = handle;
    }

    private FfmBridge() {}

    /** Indica si el shim se cargo y el simbolo quedo enlazado. */
    public static boolean available() {
        return SUM_HANDLE != null;
    }

    /** Downcall de humo contra el shim; solo valido cuando {@link #available()} es cierto. */
    public static int sum(int a, int b) {
        if (SUM_HANDLE == null) throw new IllegalStateException("Native shim " + LIBRARY + " is not loaded");
        try {
            return (int) SUM_HANDLE.invokeExact(a, b);
        } catch (Throwable t) {
            throw new IllegalStateException("Downcall to " + SUM_SYMBOL + " failed", t);
        }
    }
}
