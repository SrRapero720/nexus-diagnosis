package com.nexus.diagnosis;

import com.nexus.diagnosis.boot.CrashReporter;

/** Punto de entrada minimo que instala el diagnostico antes de cargar la aplicacion o cualquier binding FFM. */
public final class NexusBootstrap {
    private NexusBootstrap() {}

    public static void main(String[] args) {
        CrashReporter.prepare();
        NexusDiagnosis.main(args);
    }
}
