package com.nexus.diagnosis;

import com.nexus.diagnosis.ui.DiagnosisApp;
import javafx.application.Application;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

/**
 * Punto de entrada de Nexus Diagnosis.
 * Vive fuera de {@link Application} para que JavaFX arranque desde el classpath sin modulos.
 */
public final class NexusDiagnosis {
    public static final String NAME = "Nexus Diagnosis";
    public static final Logger LOGGER = LogManager.getLogger("NexusDiagnosis");
    private static final Marker IT = MarkerManager.getMarker(NexusDiagnosis.class.getSimpleName());

    private NexusDiagnosis() {}

    public static void main(String[] args) {
        LOGGER.info(IT, "{} starting - {} {} on {}", NAME, System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version());
        Application.launch(DiagnosisApp.class, args);
        LOGGER.info(IT, "{} stopped", NAME);
    }
}
