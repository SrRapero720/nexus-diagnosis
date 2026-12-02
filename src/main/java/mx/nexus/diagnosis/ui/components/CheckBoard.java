package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.State;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Tablero del árbol de pruebas: guarda lo que publicó el aviso de cada prueba y su resolución con dependencias. Solo el
 * hilo de JavaFX escribe y la resolución vigente es una foto inmutable legible desde cualquier hilo.
 */
public final class CheckBoard {
    private final Map<Check, CheckStatus> measured = new EnumMap<>(Check.class);
    private volatile Map<Check, CheckStatus> resolved = Collections.unmodifiableMap(Check.resolve(Map.of()));
    private volatile Set<Check> causes = Set.of();

    /**
     * Registra el último aviso de una prueba y vuelve a resolver el árbol. Un aviso sin medir nunca bloquea (queda
     * pendiente) y uno DISABLED medido es una prueba que no aplica. Devuelve true si cambió algún estado efectivo.
     */
    public boolean put(final Check check, final State state, final boolean measured, final String summary) {
        final String text = summary == null || summary.isBlank() ? word(state, measured) : summary;
        final CheckStatus status = !measured ? CheckStatus.of(check, State.NEUTRAL, false, text)
                : state == State.DISABLED ? CheckStatus.notApplicable(check, text) : CheckStatus.of(check, state, true, text);
        if (status.equals(this.measured.put(check, status))) return false;
        final Map<Check, CheckStatus> next = Check.resolve(this.measured);
        if (next.equals(this.resolved)) return false;
        this.causes = causes(next);
        this.resolved = Collections.unmodifiableMap(next);
        return true;
    }

    /** Fallas que deshabilitan a otras pruebas en una resolución, en orden del árbol. */
    public static Set<Check> causes(final Map<Check, CheckStatus> resolved) {
        // SOLO UNA FALLA ES CAUSA: UNA PRUEBA QUE NO APLICA TAMBIEN DESHABILITA A SUS HIJAS PERO NO ES UN ERROR
        final Set<Check> causes = EnumSet.noneOf(Check.class);
        for (final CheckStatus status: resolved.values())
            if (status.blocked() && resolved.get(status.cause()).state() == State.BAD) causes.add(status.cause());
        return Collections.unmodifiableSet(causes);
    }

    /** Resolución vigente de todas las pruebas, inmutable y segura desde cualquier hilo. */
    public Map<Check, CheckStatus> resolved() {
        return this.resolved;
    }

    /** Indica si la prueba falló y deshabilita al menos a otra: es la causa real que el árbol resalta. */
    public boolean cause(final Check check) {
        return this.causes.contains(check);
    }

    // RESUMEN POR DEFECTO CUANDO EL PRODUCTOR SOLO PUBLICA EL ESTADO
    private static String word(final State state, final boolean measured) {
        if (!measured) return "Sin medir";
        return switch (state) {
            case GOOD -> "Correcto";
            case AMBER -> "Con advertencias";
            case BAD -> "Con fallas";
            case NEUTRAL -> "Sin datos";
            case DISABLED -> "No aplica";
        };
    }
}
