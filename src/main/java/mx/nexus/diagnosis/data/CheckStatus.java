package mx.nexus.diagnosis.data;

/**
 * Estado de una prueba del árbol: veredicto, si ya se midió, resumen corto y, cuando está deshabilitada por un
 * prerrequisito, la prueba que causó el bloqueo.
 */
public record CheckStatus(Check check, State state, boolean measured, String summary, Check cause) {
    /** Valida la prueba y el estado y normaliza el resumen vacío. */
    public CheckStatus {
        if (check == null || state == null) throw new IllegalArgumentException("Prueba o estado nulos.");
        summary = summary == null ? "" : summary;
    }

    /** Prueba aún sin medir. */
    public static CheckStatus pending(final Check check) {
        return new CheckStatus(check, State.NEUTRAL, false, "", null);
    }

    /** Prueba medida con su veredicto y resumen. */
    public static CheckStatus of(final Check check, final State state, final boolean measured, final String summary) {
        return new CheckStatus(check, state, measured, summary, null);
    }

    /** Prueba que no aplica en esta red o equipo (gris, nunca es un error). */
    public static CheckStatus notApplicable(final Check check, final String summary) {
        return new CheckStatus(check, State.DISABLED, true, summary, null);
    }

    /** Indica si un prerrequisito fallido o ausente la deshabilitó. */
    public boolean blocked() {
        return this.cause != null;
    }
}
