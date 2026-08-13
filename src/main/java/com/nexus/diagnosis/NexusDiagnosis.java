package com.nexus.diagnosis;

import java.nio.file.Files;
import java.nio.file.Path;

import com.nexus.diagnosis.net.Helper;
import com.nexus.diagnosis.ui.DiagnosisApp;
import javafx.application.Application;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

/**
 * Punto de entrada de Nexus Diagnosis.
 * Vive fuera de {@link Application} para que JavaFX arranque desde el classpath sin modulos. El mismo binario
 * relanzado con {@code --helper=<id>} corre el helper elevado en vez de la GUI (privilege separation, §13).
 */
public final class NexusDiagnosis {
    static {
        // ANTES DE INICIAR LOG4J: SI SOMOS EL HELPER ELEVADO, REDIRIGE EL LOG A UNA RUTA POR-USUARIO FIJA
        // (runas HEREDA OTRO CWD; EL APPENDER POR DEFECTO CREARIA UN logs/ AJENO O PELEARIA CON LA GUI POR EL MISMO ARCHIVO)
        redirectHelperLog();
    }

    public static final String NAME = "Nexus Diagnosis";
    public static final Logger LOGGER = LogManager.getLogger("NexusDiagnosis");
    private static final Marker IT = MarkerManager.getMarker(NexusDiagnosis.class.getSimpleName());

    private NexusDiagnosis() {}

    public static void main(String[] args) {
        // FRONTERA DE ENTRADA DE UN PROCESO A PUNTO DE TENER DERECHOS DE ADMIN: SWITCH PRESENTE PERO INVALIDO -> RECHAZO Y SALIDA
        if (Helper.hasHelperSwitch(args)) {
            String id = Helper.helperId(args);
            if (id == null) {
                LOGGER.warn(IT, "helper switch present but malformed; refusing to run");
                System.exit(2);
                return;
            }
            System.exit(Helper.run(id));
            return;
        }
        LOGGER.info(IT, "{} starting - {} {} on {}", NAME, System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version());
        Application.launch(DiagnosisApp.class, args);
        LOGGER.info(IT, "{} stopped", NAME);
    }

    // DETECTA EL MODO HELPER POR LA LINEA DE COMANDOS (NO POR args, AUN NO DISPONIBLES) Y FIJA nexus.logdir/nexus.logfile
    private static void redirectHelperLog() {
        try {
            String cmd = System.getProperty("sun.java.command", "");
            boolean helper = cmd.contains("--helper=");
            if (!helper) {
                helper = ProcessHandle.current().info().commandLine().map(c -> c.contains("--helper=")).orElse(false);
            }
            if (!helper) return;
            String local = System.getenv("LOCALAPPDATA");
            if (local == null || local.isBlank()) local = System.getProperty("user.home") + "\\AppData\\Local";
            Path dir = Path.of(local, "NexusDiagnosis", "helper");
            try {
                Files.createDirectories(dir);
            } catch (Exception ignored) {
                // SI NO SE PUEDE CREAR, SE FIJA LA PROPIEDAD IGUAL Y LOG4J DEGRADA A CONSOLA SIN TOCAR EL CWD HEREDADO
            }
            System.setProperty("nexus.logdir", dir.toString());
            System.setProperty("nexus.logfile", "helper");
        } catch (Throwable ignored) {
            // NUNCA IMPEDIR EL ARRANQUE POR LA REDIRECCION DEL LOG
        }
    }
}
