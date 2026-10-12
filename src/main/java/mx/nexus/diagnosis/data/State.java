package mx.nexus.diagnosis.data;

// ESTADO VISUAL DE UNA PILDORA DE VEREDICTO: BUENO, MALO, AMBAR (CAUCION) O NEUTRAL (SIN MEDIR).
public enum State {
    GOOD, BAD, AMBER, NEUTRAL;

    /**
     * Gravedad para ordenar y combinar estados: BAD supera a AMBER y este al resto. Con strict lo no medido pesa
     * más que lo correcto, de modo que una parte pendiente impide dar el conjunto por bueno.
     */
    public int severity(boolean strict) {
        return switch (this) {
            case BAD -> 3;
            case AMBER -> 2;
            case NEUTRAL -> strict ? 1 : 0;
            case GOOD -> strict ? 0 : 1;
        };
    }

    /** Peor estado de un conjunto según {@link #severity(boolean)}; sin estados devuelve NEUTRAL. */
    public static State worst(boolean strict, State... states) {
        State result = NEUTRAL;
        int rank = -1;
        for (State state: states) {
            int next = state.severity(strict);
            if (next > rank) {
                rank = next;
                result = state;
            }
        }
        return result;
    }
}
