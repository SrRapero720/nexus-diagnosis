package mx.nexus.diagnosis.data;

/**
 * Observación de una prueba de red con su gravedad y lo que el usuario puede hacer al respecto.
 *
 * @param state gravedad: BAD y AMBER piden acción, GOOD confirma y NEUTRAL solo informa
 * @param title resumen corto en español
 * @param detail explicación y consejo en español, vacío si no hay
 */
public record Finding(State state, String title, String detail) {
    /** Normaliza el estado nulo a neutro y los textos nulos a vacío. */
    public Finding {
        state = state == null ? State.NEUTRAL : state;
        title = title == null ? "" : title;
        detail = detail == null ? "" : detail;
    }
}
