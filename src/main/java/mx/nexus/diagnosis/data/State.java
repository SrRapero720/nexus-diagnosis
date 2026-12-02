package mx.nexus.diagnosis.data;

/** Veredicto visual: bueno, malo, ámbar (precaución), neutral (sin medir) o deshabilitado (no aplica o bloqueado). */
public enum State {
    GOOD, BAD, AMBER, NEUTRAL, DISABLED;

    /**
     * Gravedad para ordenar y combinar estados: BAD supera a AMBER y este al resto. Con strict lo no medido pesa
     * más que lo correcto, de modo que una parte pendiente impide dar el conjunto por bueno. DISABLED nunca domina.
     */
    public int severity(boolean strict) {
        return switch (this) {
            case BAD -> 3;
            case AMBER -> 2;
            case NEUTRAL -> strict ? 1 : 0;
            case GOOD -> strict ? 0 : 1;
            case DISABLED -> -1;
        };
    }

    /** Peor estado de un conjunto según {@link #severity(boolean)}. Sin estados devuelve NEUTRAL. */
    public static State worst(boolean strict, State... states) {
        State result = NEUTRAL;
        int rank = Integer.MIN_VALUE;
        for (final State state: states) {
            final int next = state.severity(strict);
            if (next > rank) {
                rank = next;
                result = state;
            }
        }
        return result;
    }
}
