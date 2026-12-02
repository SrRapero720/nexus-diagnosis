package mx.nexus.diagnosis;

import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.boot.InstanceGuard;

/** Punto de entrada mínimo que instala el diagnóstico antes de cargar la aplicación o cualquier binding FFM. */
public final class NexusBootstrap {
    private NexusBootstrap() {}

    static void main(String[] args) {
        // TEXTO EN ESCALA DE GRISES: PRISM LEE ESTA PROPIEDAD AL ARRANCAR Y EL LCD DEJA FLECOS DE COLOR SOBRE FONDOS OSCUROS
        System.setProperty("prism.lcdtext", "false");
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
