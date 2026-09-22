package com.nexus.diagnosis;

import com.nexus.diagnosis.boot.CrashReporter;
import com.nexus.diagnosis.boot.InstanceGuard;

// PUNTO DE ENTRADA MINIMO QUE INSTALA EL DIAGNOSTICO ANTES DE CARGAR LA APLICACION O CUALQUIER BINDING FFM.
public final class NexusBootstrap {
    private NexusBootstrap() {}

    public static void main(String[] args) {
        if (!InstanceGuard.allowLaunch(args)) return;
        CrashReporter.prepare();
        NexusDiagnosis.main(args);
    }
}
