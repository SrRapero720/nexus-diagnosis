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
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Sonda minima del motor de filtros de Windows (WFP) via fwpuclnt: abre el motor con {@code FwpmEngineOpen0},
 * devuelve OK o el codigo Win32 exacto, y lo cierra con {@code FwpmEngineClose0}. No enumera nada y no toca
 * ningun struct: es solo la prueba de que el limite elevado alcanza territorio WFP, sobre la que X7b montara
 * la enumeracion completa de filtros. Un usuario sin elevacion no suele poder abrir el motor (el codigo real
 * depende del ACL del motor y de la pertenencia a grupos, por eso se reporta el codigo observado, no uno fijo).
 */
@SuppressWarnings("restricted")
public final class Wfp {
    private static final Marker IT = MarkerManager.getMarker(Wfp.class.getSimpleName());

    // authnService DE FwpmEngineOpen0: RPC_C_AUTHN_WINNT, EL VALOR CANONICO DEL EJEMPLO MSDN
    private static final int RPC_C_AUTHN_WINNT = 10;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor ENGINE_OPEN = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor ENGINE_CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle ENGINE_OPEN, ENGINE_CLOSE;

    static {
        MethodHandle open = null, close = null;
        try {
            SymbolLookup fw = SymbolLookup.libraryLookup("fwpuclnt.dll", Arena.global());
            open = LINKER.downcallHandle(fw.findOrThrow("FwpmEngineOpen0"), Desc.ENGINE_OPEN);
            close = LINKER.downcallHandle(fw.findOrThrow("FwpmEngineClose0"), Desc.ENGINE_CLOSE);
            LOGGER.info(IT, "Native WFP bound (fwpuclnt FwpmEngineOpen0/FwpmEngineClose0)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native WFP unavailable: {}", t.toString());
        }
        ENGINE_OPEN = open;
        ENGINE_CLOSE = close;
    }

    private Wfp() {}

    /**
     * Resultado de abrir el motor WFP: si se abrio y el codigo Win32 exacto ({@code ERROR_SUCCESS} = 0 al abrir,
     * o el error real observado). {@link #requiresElevation()} es cierto cuando no se pudo abrir.
     */
    public record EngineProbe(boolean opened, int code) {
        public boolean requiresElevation() {
            return !opened;
        }
    }

    /** Indica si el binding contra fwpuclnt quedo enlazado. */
    public static boolean available() {
        return ENGINE_OPEN != null && ENGINE_CLOSE != null;
    }

    // ABRE EL MOTOR WFP Y LO CIERRA; DEVUELVE EL CODIGO EXACTO. SIN elevacion SUELE FALLAR CON ERROR_ACCESS_DENIED
    public static EngineProbe probeEngine() {
        if (ENGINE_OPEN == null || ENGINE_CLOSE == null) return new EngineProbe(false, -1);
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment engineOut = ar.allocate(JAVA_LONG);
            int rc;
            try {
                rc = (int) ENGINE_OPEN.invokeExact(MemorySegment.NULL, RPC_C_AUTHN_WINNT,
                        MemorySegment.NULL, MemorySegment.NULL, engineOut);
            } catch (Throwable t) {
                throw new IllegalStateException("FwpmEngineOpen0 failed", t);
            }
            if (rc != 0) {
                LOGGER.info(IT, "WFP engine open denied rc={} (elevated={})", rc, Privilege.elevated());
                return new EngineProbe(false, rc);
            }
            long engine = engineOut.get(JAVA_LONG, 0);
            try {
                int cc = (int) ENGINE_CLOSE.invokeExact(MemorySegment.ofAddress(engine));
                if (cc != 0) LOGGER.warn(IT, "FwpmEngineClose0 rc={}", cc);
            } catch (Throwable t) {
                LOGGER.debug(IT, "FwpmEngineClose0 failed", t);
            }
            LOGGER.info(IT, "WFP engine opened and closed (elevated={})", Privilege.elevated());
            return new EngineProbe(true, 0);
        }
    }
}
