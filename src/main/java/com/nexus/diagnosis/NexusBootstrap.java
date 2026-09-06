package com.nexus.diagnosis;

import com.nexus.diagnosis.boot.CrashReporter;

// PUNTO DE ENTRADA MINIMO QUE INSTALA EL DIAGNOSTICO ANTES DE CARGAR LA APLICACION O CUALQUIER BINDING FFM.
public final class NexusBootstrap {
    private NexusBootstrap() {}

    static void main(String[] args) {
        CrashReporter.prepare();
        NexusDiagnosis.main(args);
    }
}
