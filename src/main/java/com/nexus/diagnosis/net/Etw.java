package com.nexus.diagnosis.net;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Sonda de capacidad ETW (§11), SOLO capacidad: el consumo en tiempo real necesita elevacion y una gran
 * superficie de TDH, y pertenece a X7. Aqui unicamente se responde si el proceso PODRIA consumir ETW: por
 * estar elevado o por pertenecer al grupo Performance Log Users. Reutiliza {@link Privilege} para el token;
 * no enlaza ninguna API de control de trazas (StartTrace/ControlTrace/EnableTrace), que dejarian sesiones
 * colgadas hasta el reinicio.
 */
public final class Etw {
    private static final Marker IT = MarkerManager.getMarker(Etw.class.getSimpleName());
    // GRUPO INTEGRADO "Performance Log Users": PERMITE CREAR SESIONES DE TRAZA SIN SER ADMINISTRADOR
    private static final String PERF_LOG_USERS = "S-1-5-32-559";

    private Etw() {}

    /** Capacidad de consumir ETW: si es posible y por que (elevado, grupo Performance Log Users, o ninguno). */
    public record EtwCapability(boolean available, String reason) {}

    // RESPONDE LA CAPACIDAD SEGUN EL TOKEN ACTUAL; NUNCA ARRANCA UNA SESION DE TRAZA
    public static EtwCapability probe() {
        EtwCapability cap;
        if (Privilege.elevated()) {
            cap = new EtwCapability(true, "process is elevated");
        } else if (Privilege.memberOf(PERF_LOG_USERS)) {
            cap = new EtwCapability(true, "member of Performance Log Users (S-1-5-32-559)");
        } else {
            cap = new EtwCapability(false, "not elevated and not in Performance Log Users; real-time ETW consumption is deferred to the elevated helper (X7)");
        }
        LOGGER.info(IT, "ETW capability: available={} ({})", cap.available(), cap.reason());
        return cap;
    }
}
