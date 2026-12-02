package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Eventos de red del registro de Windows en una ventana de tiempo: estado de cada canal leído, eventos clasificados del
 * más nuevo al más viejo, conteos por categoría y el veredicto.
 */
public record EventReport(long at, long windowMs, List<Channel> channels, List<Event> events, List<Count> counts,
                          State state, String verdict) {
    /** Tope de eventos que conserva un informe. */
    public static final int MAX_EVENTS = 2_000;

    /** Copia defensivamente las listas y limita los eventos al tope. */
    public EventReport {
        channels = List.copyOf(channels);
        events = List.copyOf(events.size() > MAX_EVENTS ? events.subList(0, MAX_EVENTS) : events);
        counts = List.copyOf(counts);
    }

    /** Categoría de red de un evento, con su nombre visible. */
    public enum Category {
        LINK("Enlace y controlador"), DHCP("DHCP"), DNS("DNS"), WIFI("Wi-Fi"), IP_CONFLICT("Conflicto de IP"),
        CONNECTIVITY("Conectividad (NCSI)"), PROFILE("Perfil de red"), TCPIP("TCP/IP"), OTHER("Otros");

        private final String label;

        Category(final String label) {
            this.label = label;
        }

        /** Devuelve el nombre visible en español. */
        public String label() {
            return this.label;
        }
    }

    /** Estado de lectura de un canal: leído, deshabilitado, inexistente, sin permiso, fallido o sin API de eventos. */
    public enum Status {READ, DISABLED, ABSENT, DENIED, FAILED, UNAVAILABLE}

    /** Canal consultado: su estado, el código de Windows (0 si no hubo error), eventos leídos y si llegó al tope. */
    public record Channel(String name, Status status, int code, int events, boolean truncated) {}

    /**
     * Evento clasificado: canal, número de registro, hora, nivel (1 crítico, 2 error, 3 advertencia, 4 información),
     * proveedor, identificador, categoría, explicación breve, si cuenta como incidente (caída de enlace o falla DHCP) y
     * el mensaje de Windows saneado y acotado.
     */
    public record Event(String channel, long recordId, long at, int level, String provider, int id, Category category,
                        String explanation, boolean incident, String message) {
        /** Indica si el nivel es crítico o error. */
        public boolean error() {
            return this.level == 1 || this.level == 2;
        }
    }

    /** Conteo de una categoría: total, errores, advertencias, eventos de la última hora e incidentes. */
    public record Count(Category category, int total, int errors, int warnings, int lastHour, int incidents) {}
}
