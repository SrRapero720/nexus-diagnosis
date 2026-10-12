package mx.nexus.diagnosis;

import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.boot.InstanceGuard;

// PUNTO DE ENTRADA MINIMO QUE INSTALA EL DIAGNOSTICO ANTES DE CARGAR LA APLICACION O CUALQUIER BINDING FFM.
public final class NexusBootstrap {
    private NexusBootstrap() {}

    static void main(String[] args) {
        // COMPRUEBA QUE EL EJECUTABLE ARRANCA SIN CARGAR JAVAFX, RED O LOGS.
        for (String arg: args) if ("--self-test".equals(arg)) {
            System.exit(0);
            return;
        }
        if (!InstanceGuard.allowLaunch(args)) return;
        CrashReporter.prepare();
        NexusDiagnosis.main(args);
    }
}
