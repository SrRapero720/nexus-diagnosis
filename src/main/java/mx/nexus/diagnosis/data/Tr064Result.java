package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Interfaz TR-064 del router (configuración desde la LAN, típica de FRITZ!Box), probada sin enviar credenciales.
 *
 * @param present verdadero si el router publica la descripción TR-064 o su puerto HTTPS
 * @param host IP del router consultado
 * @param port puerto HTTP de la descripción, cero si no respondió
 * @param https verdadero si el puerto TLS 49443 acepta conexiones
 * @param manufacturer fabricante declarado
 * @param modelName modelo declarado
 * @param modelNumber número de modelo declarado
 * @param softwareVersion firmware que DeviceInfo entregó sin autenticación, vacío si lo protegió
 * @param hardwareVersion revisión de hardware que DeviceInfo entregó sin autenticación
 * @param services tipos de servicio publicados
 * @param actions acciones de consulta probadas y su acceso
 * @param findings observaciones de seguridad
 * @param state veredicto
 * @param summary explicación en español
 * @param at instante de la medición (epoch ms)
 */
public record Tr064Result(boolean present, Ip host, int port, boolean https, String manufacturer, String modelName,
                          String modelNumber, String softwareVersion, String hardwareVersion, List<String> services,
                          List<Action> actions, List<Finding> findings, State state, String summary, long at) {
    /** Copia defensivamente las listas y normaliza el estado nulo a neutro. */
    public Tr064Result {
        services = services == null ? List.of() : List.copyOf(services);
        actions = actions == null ? List.of() : List.copyOf(actions);
        findings = findings == null ? List.of() : List.copyOf(findings);
        state = state == null ? State.NEUTRAL : state;
    }

    /** Acceso a una acción de consulta sin credenciales. */
    public enum Access {
        OPEN("Sin autenticación"), PROTECTED("Protegida"), UNSUPPORTED("No disponible"), ERROR("Error");

        private final String label;
        Access(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }

    /**
     * Acción de consulta probada.
     *
     * @param service tipo de servicio
     * @param action nombre de la acción
     * @param access resultado del acceso sin credenciales
     * @param detail lo que expuso o el motivo del rechazo, en español
     */
    public record Action(String service, String action, Access access, String detail) {}
}
