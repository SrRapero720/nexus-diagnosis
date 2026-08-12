package com.nexus.diagnosis.bridge;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Puente JNI contra el mismo shim nativo, reservado para APIs de modelo hostil (ETW, COM/WMI).
 * Se carga de forma tolerante: sin el shim compilado la aplicacion sigue funcionando degradada.
 */
@SuppressWarnings("restricted")
public final class JniBridge {
    private static final boolean AVAILABLE;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary(FfmBridge.LIBRARY);
            loaded = true;
            LOGGER.info("JNI bridge loaded {}", FfmBridge.LIBRARY);
        } catch (Throwable t) {
            LOGGER.warn("JNI bridge unavailable, {} not loaded: {}", FfmBridge.LIBRARY, t.toString());
        }
        AVAILABLE = loaded;
    }

    private JniBridge() {}

    /** Indica si el shim se cargo y los metodos nativos son invocables. */
    public static boolean available() {
        return AVAILABLE;
    }

    /** Llamada de humo al shim por JNI; lanza {@link UnsatisfiedLinkError} si la libreria no cargo. */
    public static native int jniSum(int a, int b);
}
